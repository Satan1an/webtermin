package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/shirou/gopsutil/v3/disk"

	"github.com/Satan1an/webtermin/internal/audit"
	"github.com/Satan1an/webtermin/internal/auth"
	"github.com/Satan1an/webtermin/internal/backup"
	"github.com/Satan1an/webtermin/internal/notify"
	"github.com/Satan1an/webtermin/internal/store"
)

// Scheduled backups: the schedule and the result of its last run live in two
// small files in the data directory, so both travel inside the backups
// themselves. Retention applies only to backups the schedule made; one made
// by hand stays until someone deletes it.

const (
	backupOK      = "ok"
	backupFailed  = "failed"
	backupSkipped = "skipped" // there was not enough room on the disk
)

// backupState is what the last scheduled run left behind.
type backupState struct {
	At      time.Time `json:"at,omitzero"`
	Outcome string    `json:"outcome,omitempty"`
	Message string    `json:"message,omitempty"`
	Removed int       `json:"removed,omitempty"` // old backups deleted by that run
}

func (s *Server) backupDir() string { return filepath.Join(s.Cfg.DataDir, "backups") }

// backupExcludes lists what never goes into an archive of the data
// directory: things the panel downloads again by itself. (The backups
// directory is left out by backup.Create.)
func (s *Server) backupExcludes() []string {
	v := filepath.Join(s.Cfg.DataDir, "vulnscan")
	return []string{
		filepath.Join(v, "cache"), filepath.Join(v, "bin"), filepath.Join(v, "osv"),
		filepath.Join(v, "kev.json"), filepath.Join(v, "epss.csv.gz"),
	}
}

// writeBackup makes an archive and reads it back. The caller holds backupRun.
func (s *Server) writeBackup(name string, paths []string) (string, int64, error) {
	// So the database file in the archive holds everything committed so far.
	if err := s.Store.Checkpoint(); err != nil {
		s.Log.Warn("backup: checkpoint failed, archiving anyway", "err", err)
	}
	full, size, err := backup.Create(s.backupDir(), name, paths, s.backupExcludes())
	if err != nil {
		return "", 0, err
	}
	if _, err := backup.Verify(full); err != nil {
		_ = os.Remove(full)
		return "", 0, fmt.Errorf("the archive did not read back: %w", err)
	}
	return full, size, nil
}

func diskOf(dir string) backup.Disk {
	_ = os.MkdirAll(dir, 0o700)
	u, err := disk.Usage(dir)
	if err != nil {
		return backup.Disk{}
	}
	return backup.Disk{Total: u.Total, Free: u.Free}
}

func (s *Server) readJSONFile(name string, v any) bool {
	b, err := os.ReadFile(filepath.Join(s.Cfg.DataDir, name)) // #nosec G304 -- fixed names in the data dir
	return err == nil && json.Unmarshal(b, v) == nil
}

func (s *Server) writeJSONFile(name string, v any) error {
	if err := os.MkdirAll(s.Cfg.DataDir, 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(v, "", " ")
	full := filepath.Join(s.Cfg.DataDir, name)
	if err := os.WriteFile(full+".tmp", b, 0o600); err != nil {
		return err
	}
	return os.Rename(full+".tmp", full)
}

const (
	backupScheduleFile = "backup-schedule.json"
	backupStateFile    = "backup-state.json"
)

// backupDefaults is the schedule before anyone saved one: off.
func (s *Server) backupDefaults() backup.Schedule { return backup.DefaultSchedule() }

func (s *Server) backupSchedule() backup.Schedule {
	s.backupMu.Lock()
	defer s.backupMu.Unlock()
	var saved backup.Schedule
	if s.readJSONFile(backupScheduleFile, &saved) && saved.Validate() == nil {
		return saved
	}
	return s.backupDefaults()
}

func (s *Server) backupLastState() backupState {
	s.backupMu.Lock()
	defer s.backupMu.Unlock()
	var st backupState
	s.readJSONFile(backupStateFile, &st)
	return st
}

func (s *Server) scheduledBackups() ([]*store.Backup, []backup.Item, error) {
	list, err := s.Store.ListBackups()
	if err != nil {
		return nil, nil, err
	}
	var auto []*store.Backup
	var items []backup.Item
	for _, b := range list {
		if b.Auto {
			auto = append(auto, b)
			items = append(items, backup.Item{ID: b.ID, At: b.CreatedAt, Size: b.SizeBytes})
		}
	}
	return auto, items, nil
}

// pruneBackups applies retention and returns how many backups it deleted.
func (s *Server) pruneBackups(sched backup.Schedule) int {
	auto, items, err := s.scheduledBackups()
	if err != nil {
		return 0
	}
	remove, why := sched.Prune(items, s.backupDisk(s.backupDir()))
	byID := map[int64]*store.Backup{}
	for _, b := range auto {
		byID[b.ID] = b
	}
	n := 0
	for _, it := range remove {
		b := byID[it.ID]
		if err := removeIfExists(b.Path); err != nil {
			s.auditSchedule("backup.prune", filepath.Base(b.Path), audit.OutcomeError, err.Error())
			continue
		}
		if err := s.Store.DeleteBackup(b.ID); err != nil {
			continue
		}
		n++
		s.auditSchedule("backup.prune", filepath.Base(b.Path), audit.OutcomeOK, why[it.ID]+", freed "+humanSize(b.SizeBytes))
	}
	return n
}

func (s *Server) auditSchedule(action, target, outcome, detail string) {
	s.Audit.Write(audit.Event{Username: "schedule", Action: action, Target: target, Outcome: outcome, Detail: detail})
}

// runScheduledBackup makes room, writes one backup and applies retention
// again. It records and returns what happened; a failure is also alerted.
func (s *Server) runScheduledBackup(sched backup.Schedule) backupState {
	s.backupRun.Lock()
	defer s.backupRun.Unlock()

	st := backupState{At: time.Now().UTC()}
	st.Removed = s.pruneBackups(sched)

	// Expect the next archive to be about as large as the last one, with a margin.
	var expect int64
	if _, items, err := s.scheduledBackups(); err == nil {
		var newest time.Time
		for _, it := range items {
			if it.At.After(newest) {
				newest, expect = it.At, it.Size+it.Size/2
			}
		}
	}
	d := s.backupDisk(s.backupDir())
	if !sched.RoomFor(expect, d) {
		st.Outcome = backupSkipped
		st.Message = fmt.Sprintf("Not enough room: %s free on the disk, a backup of about %s would leave less than the %d%% that must stay free.",
			humanSize(int64(d.Free)), humanSize(expect), sched.MinFreePercent) // #nosec G115 -- a disk size
	} else if full, size, err := s.writeBackup("auto", sched.Paths); err != nil {
		st.Outcome, st.Message = backupFailed, err.Error()
	} else if _, err := s.Store.CreateBackup("auto", full, size, sched.Paths, nil, true, true); err != nil {
		_ = os.Remove(full)
		st.Outcome, st.Message = backupFailed, err.Error()
	} else {
		st.Outcome = backupOK
		st.Message = filepath.Base(full) + ", " + humanSize(size)
		st.Removed += s.pruneBackups(sched)
	}

	s.backupMu.Lock()
	if err := s.writeJSONFile(backupStateFile, st); err != nil {
		s.Log.Warn("backup: state not stored", "err", err)
	}
	s.backupMu.Unlock()

	outcome := audit.OutcomeOK
	if st.Outcome != backupOK {
		outcome = audit.OutcomeError
		s.Notify.Notify(notify.EventBackup, "scheduled backup "+st.Outcome, st.Message, "Settings are on the Backup page.")
	}
	s.auditSchedule("backup.scheduled", "auto", outcome, st.Message)
	return st
}

// backupLoop runs the schedule. It looks once a minute, so a change of the
// settings takes effect without a restart.
func (s *Server) backupLoop(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			s.backupTick(now)
		}
	}
}

func (s *Server) backupTick(now time.Time) {
	sched := s.backupSchedule()
	if !sched.Enabled {
		return
	}
	// The last attempt counts even if it failed: the next try is at the next
	// slot, not a minute later.
	last := s.backupLastState().At
	if _, items, err := s.scheduledBackups(); err == nil {
		for _, it := range items {
			if it.At.After(last) {
				last = it.At
			}
		}
	}
	if sched.Due(now, last) {
		s.runScheduledBackup(sched)
	}
}

type backupScheduleOut struct {
	Schedule backup.Schedule `json:"schedule"`
	NextRun  *time.Time      `json:"next_run,omitempty"` // when the schedule is on
	Last     *backupState    `json:"last,omitempty"`     // the last scheduled run
	Disk     struct {
		Total   uint64 `json:"total"`
		Free    uint64 `json:"free"`
		Used    int64  `json:"used"`     // by scheduled backups
		Budget  int64  `json:"budget"`   // what they may take
		MinFree int64  `json:"min_free"` // what must stay free
		Count   int    `json:"count"`    // scheduled backups kept now
	} `json:"disk"`
}

func (s *Server) backupScheduleView() backupScheduleOut {
	sched := s.backupSchedule()
	out := backupScheduleOut{Schedule: sched}
	if sched.Enabled {
		next := sched.Next(time.Now())
		out.NextRun = &next
	}
	if st := s.backupLastState(); !st.At.IsZero() {
		out.Last = &st
	}
	d := s.backupDisk(s.backupDir())
	out.Disk.Total, out.Disk.Free = d.Total, d.Free
	out.Disk.Budget = sched.Budget(d)
	out.Disk.MinFree = sched.MinFree(d)
	if _, items, err := s.scheduledBackups(); err == nil {
		out.Disk.Count = len(items)
		for _, it := range items {
			out.Disk.Used += it.Size
		}
	}
	return out
}

func (s *Server) handleBackupScheduleGet(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, s.backupScheduleView())
}

func (s *Server) handleBackupSchedulePut(w http.ResponseWriter, r *http.Request) {
	var req backup.Schedule
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, 400, "bad request")
		return
	}
	paths := req.Paths[:0:0]
	for _, p := range req.Paths {
		if p = strings.TrimSpace(p); p != "" {
			paths = append(paths, filepath.Clean(p))
		}
	}
	if req.Paths = paths; len(paths) == 0 {
		req.Paths = s.backupDefaults().Paths
	}
	if err := req.Validate(); err != nil {
		writeJSONError(w, 400, err.Error())
		return
	}
	s.backupMu.Lock()
	err := s.writeJSONFile(backupScheduleFile, req)
	s.backupMu.Unlock()
	if err != nil {
		writeJSONError(w, 500, err.Error())
		return
	}
	state := "off"
	if req.Enabled {
		state = fmt.Sprintf("%s at %02d:00", req.Every, req.Hour)
	}
	s.auditBackup(r, "backup.schedule", state, audit.OutcomeOK,
		fmt.Sprintf("keep %d daily, %d weekly, %d monthly; at most %d%% of the disk, %d%% free; paths=%s",
			req.KeepDaily, req.KeepWeekly, req.KeepMonthly, req.MaxPercent, req.MinFreePercent, strings.Join(req.Paths, ",")))
	writeJSON(w, 200, s.backupScheduleView())
}

// handleBackupScheduleRun makes a scheduled backup now, with the saved
// settings, whether or not the schedule is on.
func (s *Server) handleBackupScheduleRun(w http.ResponseWriter, r *http.Request) {
	u := UserFrom(r)
	s.Audit.Write(audit.Event{UserID: &u.ID, Username: u.Username, IP: auth.ClientIP(r),
		Action: "backup.schedule.run", Target: "auto", Outcome: audit.OutcomeOK})
	st := s.runScheduledBackup(s.backupSchedule())
	if st.Outcome != backupOK {
		writeJSONError(w, 409, st.Message)
		return
	}
	writeJSON(w, 200, s.backupScheduleView())
}
