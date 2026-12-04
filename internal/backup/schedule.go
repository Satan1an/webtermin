package backup

import (
	"errors"
	"fmt"
	"sort"
	"time"
)

// Schedule is when backups are made by themselves and how many are kept.
type Schedule struct {
	Enabled bool     `json:"enabled"`
	Every   string   `json:"every"`   // "daily" or "weekly"
	Hour    int      `json:"hour"`    // 0–23, host time
	Weekday int      `json:"weekday"` // 0 = Sunday; used when weekly
	Paths   []string `json:"paths"`

	// How many scheduled backups to keep: the newest of each of the last N
	// days, weeks and months. A backup can count for several.
	KeepDaily   int `json:"keep_daily"`
	KeepWeekly  int `json:"keep_weekly"`
	KeepMonthly int `json:"keep_monthly"`

	// Disk limits, both as a share of the filesystem the backups live on.
	// Scheduled backups together may take at most MaxPercent of it, and they
	// give way when less than MinFreePercent is free.
	MaxPercent     int `json:"max_percent"`
	MinFreePercent int `json:"min_free_percent"`
}

// DefaultSchedule is off, with settings that suit a small server.
func DefaultSchedule() Schedule {
	return Schedule{
		Every: "daily", Hour: 3, Weekday: 1, Paths: append([]string(nil), DefaultPaths...),
		KeepDaily: 7, KeepWeekly: 4, KeepMonthly: 6,
		MaxPercent: 10, MinFreePercent: 10,
	}
}

func (s Schedule) Validate() error {
	switch {
	case s.Every != "daily" && s.Every != "weekly":
		return errors.New("every must be daily or weekly")
	case s.Hour < 0 || s.Hour > 23:
		return errors.New("hour must be between 0 and 23")
	case s.Weekday < 0 || s.Weekday > 6:
		return errors.New("weekday must be between 0 (Sunday) and 6")
	case s.KeepDaily < 0 || s.KeepWeekly < 0 || s.KeepMonthly < 0 || s.KeepDaily > 366 || s.KeepWeekly > 520 || s.KeepMonthly > 240:
		return errors.New("keep counts are out of range")
	case s.KeepDaily+s.KeepWeekly+s.KeepMonthly == 0:
		return errors.New("keep at least one backup: set a daily, weekly or monthly count")
	case s.MaxPercent < 1 || s.MaxPercent > 90:
		return errors.New("the share of the disk for backups must be between 1 and 90 percent")
	case s.MinFreePercent < 0 || s.MinFreePercent > 50:
		return errors.New("the free space to keep must be between 0 and 50 percent")
	case len(s.Paths) == 0:
		return errors.New("no paths to back up")
	}
	for _, p := range s.Paths {
		if !ValidPath(p) {
			return fmt.Errorf("invalid path: %s", p)
		}
	}
	return nil
}

// Slot returns the most recent moment at or before now when a backup was
// supposed to run.
func (s Schedule) Slot(now time.Time) time.Time {
	t := time.Date(now.Year(), now.Month(), now.Day(), s.Hour, 0, 0, 0, now.Location())
	if s.Every == "weekly" {
		t = t.AddDate(0, 0, -((int(now.Weekday()) - s.Weekday + 7) % 7))
	}
	if t.After(now) {
		if s.Every == "weekly" {
			return t.AddDate(0, 0, -7)
		}
		return t.AddDate(0, 0, -1)
	}
	return t
}

// Next returns when the next scheduled backup runs.
func (s Schedule) Next(now time.Time) time.Time {
	if s.Every == "weekly" {
		return s.Slot(now).AddDate(0, 0, 7)
	}
	return s.Slot(now).AddDate(0, 0, 1)
}

// Due reports whether a backup should run now: the schedule is on and the
// last scheduled backup is older than the current slot. A host that was off
// at the hour catches up once when it is back.
func (s Schedule) Due(now, last time.Time) bool {
	return s.Enabled && last.Before(s.Slot(now))
}

// Item is one scheduled backup, for retention.
type Item struct {
	ID   int64
	At   time.Time
	Size int64
}

// Disk describes the filesystem the backups live on.
type Disk struct {
	Total, Free uint64
}

// Budget is how many bytes scheduled backups may take on this disk.
func (s Schedule) Budget(d Disk) int64 {
	return int64(d.Total / 100 * uint64(s.MaxPercent)) // #nosec G115 -- MaxPercent is validated to 1..90
}

// MinFree is how many bytes should stay free on this disk.
func (s Schedule) MinFree(d Disk) int64 {
	return int64(d.Total / 100 * uint64(s.MinFreePercent)) // #nosec G115 -- validated to 0..50
}

// Prune decides which scheduled backups to delete. First the calendar rule
// (the newest backup of each of the last KeepDaily days, KeepWeekly weeks
// and KeepMonthly months stays), then the disk: the oldest go until the rest
// fit the budget and enough of the disk is free. The newest backup is never
// deleted, whatever the disk says: one copy beats none.
func (s Schedule) Prune(items []Item, d Disk) (remove []Item, why map[int64]string) {
	why = map[int64]string{}
	list := append([]Item(nil), items...)
	sort.Slice(list, func(a, b int) bool { return list[a].At.After(list[b].At) })

	keep := map[int64]bool{}
	mark := func(n int, bucket func(time.Time) string) {
		seen := map[string]bool{}
		for _, it := range list {
			if len(seen) >= n {
				return
			}
			if k := bucket(it.At); !seen[k] {
				seen[k] = true
				keep[it.ID] = true
			}
		}
	}
	mark(s.KeepDaily, func(t time.Time) string { return t.Format("2006-01-02") })
	mark(s.KeepWeekly, func(t time.Time) string { y, w := t.ISOWeek(); return fmt.Sprintf("%d-W%02d", y, w) })
	mark(s.KeepMonthly, func(t time.Time) string { return t.Format("2006-01") })

	var kept []Item // newest first
	var used int64
	free := int64(d.Free) // #nosec G115 -- a disk size
	for i, it := range list {
		if keep[it.ID] || i == 0 {
			kept = append(kept, it)
			used += it.Size
			continue
		}
		remove = append(remove, it)
		why[it.ID] = "older than the schedule keeps"
		free += it.Size
	}
	if d.Total == 0 {
		return remove, why // disk unknown: the calendar rule alone
	}
	budget, minFree := s.Budget(d), s.MinFree(d)
	for len(kept) > 1 {
		reason := ""
		switch {
		case used > budget:
			reason = fmt.Sprintf("backups exceeded %d%% of the disk", s.MaxPercent)
		case free < minFree:
			reason = fmt.Sprintf("less than %d%% of the disk was free", s.MinFreePercent)
		}
		if reason == "" {
			break
		}
		oldest := kept[len(kept)-1]
		kept = kept[:len(kept)-1]
		remove = append(remove, oldest)
		why[oldest.ID] = reason
		used -= oldest.Size
		free += oldest.Size
	}
	return remove, why
}

// RoomFor reports whether a new backup of about the expected size fits
// without eating into the space that must stay free.
func (s Schedule) RoomFor(expect int64, d Disk) bool {
	if d.Total == 0 {
		return true
	}
	return int64(d.Free)-expect >= s.MinFree(d) // #nosec G115
}
