package server

import (
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Satan1an/webtermin/internal/auth"
	"github.com/Satan1an/webtermin/internal/backup"
)

type scheduleView struct {
	Schedule backup.Schedule
	NextRun  *time.Time `json:"next_run"`
	Last     *backupState
	Disk     struct {
		Total, Free  uint64
		Used, Budget int64
		MinFree      int64 `json:"min_free"`
		Count        int
	}
}

// oldBackup records a scheduled backup made the given number of days ago,
// with a real file of the given size.
func oldBackup(t *testing.T, srv *Server, days int, size int) string {
	t.Helper()
	_ = os.MkdirAll(srv.backupDir(), 0o700)
	p := filepath.Join(srv.backupDir(), "auto-old-"+time.Now().AddDate(0, 0, -days).Format("20060102")+".tar.gz")
	if err := os.WriteFile(p, make([]byte, size), 0o600); err != nil {
		t.Fatal(err)
	}
	b, err := srv.Store.CreateBackup("auto", p, int64(size), []string{"/etc/webtermin"}, nil, true, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srv.Store.DB.Exec(`UPDATE backups SET created_at = ? WHERE id = ?`, time.Now().AddDate(0, 0, -days).Unix(), b.ID); err != nil {
		t.Fatal(err)
	}
	return p
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

func TestBackupSchedule_SettingsAndRoles(t *testing.T) {
	srv, h := newTestServer(t)
	op, opCSRF := loginAs(t, srv, h, "olga", "operator")
	var v scheduleView
	res := doJSON(t, h, http.MethodGet, "/api/backups/schedule", nil, nil, []*http.Cookie{op})
	if res.StatusCode != 200 {
		t.Fatalf("operator reading the schedule: %d", res.StatusCode)
	}
	decode(t, res, &v)
	if v.Schedule.Enabled || v.NextRun != nil || v.Schedule.KeepDaily != 7 || v.Disk.Total == 0 {
		t.Fatalf("defaults: %+v", v)
	}

	want := v.Schedule
	want.Enabled, want.Every, want.Hour, want.Weekday, want.KeepDaily, want.MaxPercent = true, "weekly", 4, 0, 3, 5
	if code := doJSON(t, h, http.MethodPut, "/api/backups/schedule", want,
		map[string]string{auth.CSRFHeaderName: opCSRF}, []*http.Cookie{op}).StatusCode; code != http.StatusForbidden {
		t.Fatalf("operator changing the schedule: got %d, want 403", code)
	}
	adm, csrf := loginAs(t, srv, h, "anna", "admin")
	hdr := map[string]string{auth.CSRFHeaderName: csrf}
	bad := want
	bad.MaxPercent = 0
	if code := doJSON(t, h, http.MethodPut, "/api/backups/schedule", bad, hdr, []*http.Cookie{adm}).StatusCode; code != 400 {
		t.Fatalf("a schedule with no disk share: got %d, want 400", code)
	}
	bad = want
	bad.Paths = []string{"/"}
	if code := doJSON(t, h, http.MethodPut, "/api/backups/schedule", bad, hdr, []*http.Cookie{adm}).StatusCode; code != 400 {
		t.Fatalf("a schedule backing up /: got %d, want 400", code)
	}
	res = doJSON(t, h, http.MethodPut, "/api/backups/schedule", want, hdr, []*http.Cookie{adm})
	if res.StatusCode != 200 {
		t.Fatalf("admin saving the schedule: %d", res.StatusCode)
	}
	decode(t, res, &v)
	if !v.Schedule.Enabled || v.Schedule.Every != "weekly" || v.Schedule.KeepDaily != 3 || v.NextRun == nil {
		t.Fatalf("saved: %+v", v)
	}
	if got := srv.backupSchedule(); !got.Enabled || got.Hour != 4 || got.MaxPercent != 5 {
		t.Fatalf("stored: %+v", got)
	}
	entries, _ := srv.Store.ListAudit(1)
	if len(entries) == 0 || entries[0].Action != "backup.schedule" || entries[0].Username != "anna" {
		t.Errorf("last audit entry = %+v", entries)
	}
}

func TestBackupSchedule_RunVerifiesAndLeavesOutItsOwnArchives(t *testing.T) {
	srv, h := newTestServer(t)
	adm, csrf := loginAs(t, srv, h, "anna", "admin")
	hdr := map[string]string{auth.CSRFHeaderName: csrf}
	if err := os.WriteFile(filepath.Join(srv.Cfg.DataDir, "state.txt"), []byte("panel state"), 0o600); err != nil {
		t.Fatal(err)
	}
	cache := filepath.Join(srv.Cfg.DataDir, "vulnscan", "cache")
	_ = os.MkdirAll(cache, 0o700)
	_ = os.WriteFile(filepath.Join(cache, "trivy.db"), make([]byte, 1<<20), 0o600)
	earlier := oldBackup(t, srv, 1, 1<<20)

	sched := backup.DefaultSchedule()
	sched.Paths = []string{srv.Cfg.DataDir}
	if code := doJSON(t, h, http.MethodPut, "/api/backups/schedule", sched, hdr, []*http.Cookie{adm}).StatusCode; code != 200 {
		t.Fatalf("saving: %d", code)
	}
	res := doJSON(t, h, http.MethodPost, "/api/backups/schedule/run", nil, hdr, []*http.Cookie{adm})
	if res.StatusCode != 200 {
		t.Fatalf("run now: %d", res.StatusCode)
	}
	var v scheduleView
	decode(t, res, &v)
	if v.Last == nil || v.Last.Outcome != backupOK || v.Disk.Count != 2 {
		t.Fatalf("after the run: last=%+v count=%d", v.Last, v.Disk.Count)
	}
	list, _ := srv.Store.ListBackups()
	newest := list[0]
	if !newest.Auto || !newest.Verified || newest.CreatedBy != nil {
		t.Fatalf("the scheduled backup is recorded as %+v", newest)
	}
	// Neither the megabyte of an earlier archive nor the scanner's cache is inside.
	if newest.SizeBytes > 200<<10 {
		t.Errorf("the archive is %d bytes: it swallowed earlier backups or caches", newest.SizeBytes)
	}
	if n, err := backup.Verify(newest.Path); err != nil || n < 2 {
		t.Errorf("verify: %d entries, %v", n, err)
	}
	if !exists(earlier) {
		t.Error("yesterday's backup is within what the schedule keeps")
	}
	entries, _ := srv.Store.ListAudit(1)
	if len(entries) == 0 || entries[0].Action != "backup.scheduled" || entries[0].Username != "schedule" {
		t.Errorf("last audit entry = %+v", entries)
	}
}

func TestBackupSchedule_RetentionFollowsTheDisk(t *testing.T) {
	srv, _ := newTestServer(t)
	_ = os.WriteFile(filepath.Join(srv.Cfg.DataDir, "state.txt"), []byte("panel state"), 0o600)
	sched := backup.DefaultSchedule() // keeps 7 daily; 10% of the disk
	sched.Paths = []string{srv.Cfg.DataDir}

	// Five daily backups of 300 KB on a "disk" of 10 MB: the budget is 1 MB,
	// so with the new one only the newest few fit.
	var old []string
	for d := 5; d >= 1; d-- {
		old = append(old, oldBackup(t, srv, d, 300<<10)) // oldest first
	}
	manual := filepath.Join(srv.backupDir(), "by-hand.tar.gz")
	_ = os.WriteFile(manual, make([]byte, 5<<20), 0o600)
	u, _ := srv.Store.CreateUser("anna", "x", "", "admin", true)
	if _, err := srv.Store.CreateBackup("by-hand", manual, 5<<20, nil, &u.ID, false, true); err != nil {
		t.Fatal(err)
	}
	srv.backupDisk = func(string) backup.Disk { return backup.Disk{Total: 10 << 20, Free: 6 << 20} }

	st := srv.runScheduledBackup(sched)
	if st.Outcome != backupOK || st.Removed != 2 {
		t.Fatalf("run: %+v, want ok with the 2 oldest removed", st)
	}
	if exists(old[0]) || exists(old[1]) || !exists(old[2]) || !exists(old[4]) {
		t.Error("the two oldest scheduled backups go, the newer stay")
	}
	if !exists(manual) {
		t.Error("a backup made by hand is never deleted by the schedule")
	}

	// A disk with no room: nothing is written, and the newest backup survives.
	srv.backupDisk = func(string) backup.Disk { return backup.Disk{Total: 10 << 20, Free: 100 << 10} }
	before, _ := srv.Store.ListBackups()
	st = srv.runScheduledBackup(sched)
	if st.Outcome != backupSkipped || st.Message == "" {
		t.Fatalf("run on a full disk: %+v, want skipped", st)
	}
	after, _ := srv.Store.ListBackups()
	if len(after) != 2 || !after[0].Auto || after[0].ID != before[0].ID {
		t.Fatalf("on a full disk %d backups remain (want the newest scheduled one and the manual one)", len(after))
	}
	if got := srv.backupLastState(); got.Outcome != backupSkipped {
		t.Errorf("stored state: %+v", got)
	}

	// The failed attempt counts: the same slot is not retried a minute later.
	sched.Enabled = true
	srv.backupMu.Lock()
	_ = srv.writeJSONFile(backupScheduleFile, sched)
	srv.backupMu.Unlock()
	srv.backupTick(time.Now().Add(time.Minute))
	if n, _ := srv.Store.ListAudit(1); len(n) == 0 || n[0].Action != "backup.scheduled" {
		t.Fatalf("audit: %+v", n)
	}
	if got := srv.backupLastState(); !got.At.Equal(st.At) {
		t.Error("the schedule ran again within the same slot")
	}
	// The next slot is tried again. (Archive names carry the second they were made in.)
	time.Sleep(1100 * time.Millisecond)
	srv.backupDisk = func(string) backup.Disk { return backup.Disk{Total: 10 << 20, Free: 6 << 20} }
	srv.backupTick(sched.Next(time.Now()).Add(time.Minute))
	if got := srv.backupLastState(); got.Outcome != backupOK {
		t.Errorf("at the next slot: %+v", got)
	}
}
