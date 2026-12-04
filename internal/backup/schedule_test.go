package backup

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func day(d int, h int) time.Time { return time.Date(2026, 12, d, h, 0, 0, 0, time.UTC) }

func TestSlotAndDue(t *testing.T) {
	daily := DefaultSchedule() // 03:00
	daily.Enabled = true
	if got := daily.Slot(day(4, 12)); !got.Equal(day(4, 3)) {
		t.Errorf("daily slot at noon = %v", got)
	}
	if got := daily.Slot(day(4, 2)); !got.Equal(day(3, 3)) {
		t.Errorf("daily slot before the hour = %v", got)
	}
	if !daily.Due(day(4, 3), day(3, 3)) || daily.Due(day(4, 12), day(4, 3)) {
		t.Error("due once per slot")
	}
	// Off for two days: one catch-up run, not two.
	if !daily.Due(day(6, 10), day(3, 3)) || daily.Due(day(6, 11), day(6, 10)) {
		t.Error("a missed slot is caught up once")
	}
	if !daily.Due(day(4, 3), time.Time{}) {
		t.Error("never backed up: due")
	}
	off := daily
	off.Enabled = false
	if off.Due(day(4, 12), time.Time{}) {
		t.Error("a schedule that is off is never due")
	}

	weekly := daily
	weekly.Every, weekly.Weekday = "weekly", 1                 // Monday; 2026-12-07 is one
	if got := weekly.Slot(day(4, 12)); !got.Equal(day(0, 3)) { // Monday 30 Nov
		t.Errorf("weekly slot on Friday = %v", got)
	}
	if got := weekly.Slot(day(7, 2)); !got.Equal(day(0, 3)) {
		t.Errorf("weekly slot on the day before the hour = %v", got)
	}
	if got := weekly.Next(day(4, 12)); !got.Equal(day(7, 3)) {
		t.Errorf("next weekly run = %v", got)
	}
}

func TestValidate(t *testing.T) {
	if err := DefaultSchedule().Validate(); err != nil {
		t.Fatalf("defaults must be valid: %v", err)
	}
	bad := []func(*Schedule){
		func(s *Schedule) { s.Every = "hourly" },
		func(s *Schedule) { s.Hour = 24 },
		func(s *Schedule) { s.KeepDaily, s.KeepWeekly, s.KeepMonthly = 0, 0, 0 },
		func(s *Schedule) { s.MaxPercent = 0 },
		func(s *Schedule) { s.MinFreePercent = 80 },
		func(s *Schedule) { s.Paths = []string{"/"} },
		func(s *Schedule) { s.Paths = nil },
	}
	for i, f := range bad {
		s := DefaultSchedule()
		f(&s)
		if s.Validate() == nil {
			t.Errorf("case %d must be refused", i)
		}
	}
}

func ids(items []Item) map[int64]bool {
	m := map[int64]bool{}
	for _, it := range items {
		m[it.ID] = true
	}
	return m
}

func TestPruneCalendar(t *testing.T) {
	s := DefaultSchedule()
	s.KeepDaily, s.KeepWeekly, s.KeepMonthly = 3, 2, 2
	// One backup a day for 60 days, newest id 60.
	var items []Item
	newest := time.Date(2026, 12, 4, 3, 0, 0, 0, time.UTC) // a Friday
	for i := 0; i < 60; i++ {
		items = append(items, Item{ID: int64(60 - i), At: newest.AddDate(0, 0, -i), Size: 1})
	}
	remove, _ := s.Prune(items, Disk{})
	gone := ids(remove)
	// Days: 4, 3, 2 Dec. Weeks: this one (4 Dec) and the previous (Sun 29 Nov).
	// Months: December (4 Dec) and November (30 Nov).
	for _, want := range []time.Time{day(4, 3), day(3, 3), day(2, 3),
		time.Date(2026, 11, 29, 3, 0, 0, 0, time.UTC), time.Date(2026, 11, 30, 3, 0, 0, 0, time.UTC)} {
		for _, it := range items {
			if it.At.Equal(want) && gone[it.ID] {
				t.Errorf("backup of %s must be kept", want.Format("2006-01-02"))
			}
		}
	}
	if kept := len(items) - len(remove); kept != 5 {
		t.Errorf("kept %d backups, want 5", kept)
	}
}

func TestPruneDisk(t *testing.T) {
	s := DefaultSchedule() // keep 7 daily; 10% budget; 10% free
	var items []Item
	for i := 0; i < 5; i++ {
		items = append(items, Item{ID: int64(5 - i), At: day(4-i+10, 3), Size: 300})
	}
	// 10 000-byte disk: budget 1000, so of five 300-byte backups three fit.
	remove, why := s.Prune(items, Disk{Total: 10000, Free: 5000})
	if len(remove) != 2 || !ids(remove)[1] || !ids(remove)[2] {
		t.Fatalf("over budget: removed %v, want the two oldest", remove)
	}
	if why[1] == "" {
		t.Error("every removal has a reason")
	}
	// Plenty of budget but the disk is nearly full: the oldest go until 10% is free.
	s.MaxPercent = 90
	remove, _ = s.Prune(items, Disk{Total: 10000, Free: 500})
	if len(remove) != 2 {
		t.Fatalf("low free space: removed %d, want 2 (500 + 2×300 ≥ 1000)", len(remove))
	}
	// Even a hopelessly full disk never costs the newest backup.
	remove, _ = s.Prune(items, Disk{Total: 10000, Free: 0})
	if len(remove) != 4 || ids(remove)[5] {
		t.Fatalf("full disk: removed %v, the newest must stay", remove)
	}
	if !s.RoomFor(300, Disk{Total: 10000, Free: 1400}) || s.RoomFor(300, Disk{Total: 10000, Free: 1200}) {
		t.Error("a new backup must leave the reserved free space alone")
	}
}

func TestCreateSkipsItsOwnDirAndExcludes(t *testing.T) {
	root := t.TempDir()
	data := filepath.Join(root, "data")
	out := filepath.Join(data, "backups")
	for name, body := range map[string]string{
		"webtermin.db": "db", "backups/old.tar.gz": "an earlier archive",
		"vulnscan/cache/db/trivy.db": "two gigabytes", "vulnscan/acks.json": "[]",
	} {
		p := filepath.Join(data, name)
		_ = os.MkdirAll(filepath.Dir(p), 0o700)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	full, _, err := Create(out, "auto", []string{data}, []string{filepath.Join(data, "vulnscan", "cache")})
	if err != nil {
		t.Fatal(err)
	}
	n, err := Verify(full)
	if err != nil {
		t.Fatal(err)
	}
	// data/, webtermin.db, vulnscan/, vulnscan/acks.json — and nothing else.
	if n != 4 {
		t.Errorf("archive has %d entries, want 4 (no earlier archives, no cache)", n)
	}
	// A truncated archive does not verify.
	b, _ := os.ReadFile(full)
	_ = os.WriteFile(full, b[:len(b)/2], 0o600)
	if _, err := Verify(full); err == nil {
		t.Error("a truncated archive must fail verification")
	}
}
