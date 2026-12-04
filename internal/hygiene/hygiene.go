// Package hygiene answers "is this host looked after?": a short list of
// checks on how the server is set up (remote access, updates, what is exposed,
// recovery), each with a plain explanation and what to do about it. It only
// reads; nothing here changes the host.
package hygiene

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Statuses of a check.
const (
	StatusOK   = "ok"
	StatusWarn = "warn" // worth fixing
	StatusFail = "fail" // fix this
	StatusSkip = "skip" // does not apply here, or could not be determined
)

// Groups, in display order.
const (
	GroupAccess   = "Access"
	GroupUpdates  = "Updates"
	GroupNetwork  = "Network"
	GroupRecovery = "Recovery"
)

type Check struct {
	ID      string   `json:"id"`
	Group   string   `json:"group"`
	Title   string   `json:"title"`
	Status  string   `json:"status"`
	Summary string   `json:"summary"`
	Details []string `json:"details,omitempty"`
	Fix     string   `json:"fix,omitempty"` // what to do, for warn and fail
	Ack     *Ack     `json:"ack,omitempty"`

	// key identifies what exactly is wrong (which accounts, which ports). An
	// acknowledgement covers one key: if the finding changes, it lapses.
	key string
}

// Ack records that an admin looked at a finding and accepted it, with the
// reason and, optionally, a date to look again.
type Ack struct {
	ID        string    `json:"id"`
	Key       string    `json:"key"`
	Note      string    `json:"note"`
	By        string    `json:"by"`
	At        time.Time `json:"at"`
	ExpiresAt time.Time `json:"expires_at,omitzero"`
}

func (a Ack) expired(now time.Time) bool { return !a.ExpiresAt.IsZero() && !now.Before(a.ExpiresAt) }

// Summary is what the dashboard needs.
type Summary struct {
	CheckedAt time.Time `json:"checked_at"`
	Fail      int       `json:"fail"`
	Warn      int       `json:"warn"`
	OK        int       `json:"ok"`
	Acked     int       `json:"acked"`
}

type Report struct {
	Summary
	Checks []Check `json:"checks"`
}

// stored is the on-disk form: the unexported key has to survive a restart.
type stored struct {
	CheckedAt time.Time     `json:"checked_at"`
	Checks    []storedCheck `json:"checks"`
}

type storedCheck struct {
	Check
	Key string `json:"key"`
}

const (
	maxNote = 500
	maxDays = 730

	checkEvery = 30 * time.Minute
	firstCheck = 20 * time.Second
)

// Service runs the checks in the background and keeps the last result.
type Service struct {
	dir string
	log *slog.Logger

	// Inputs supplies what only the panel knows (pending updates, its own
	// users, backups). Set before Run.
	Inputs func(ctx context.Context) Inputs
	// OnReport is called after a run that changed the report, with the
	// previous and the current one (both with acknowledgements applied).
	OnReport func(prev, cur *Report)

	host host // how the host is read; replaced in tests

	run  sync.Mutex // one run at a time
	mu   sync.Mutex
	raw  *Report
	acks map[string]Ack
}

func New(dataDir string, log *slog.Logger) *Service {
	s := &Service{dir: filepath.Join(dataDir, "hygiene"), log: log, host: realHost{}, acks: map[string]Ack{}}
	var list []Ack
	if b, err := os.ReadFile(s.path("acks.json")); err == nil && json.Unmarshal(b, &list) == nil {
		for _, a := range list {
			s.acks[a.ID] = a
		}
	}
	var st stored
	if b, err := os.ReadFile(s.path("report.json")); err == nil && json.Unmarshal(b, &st) == nil && len(st.Checks) > 0 {
		rep := &Report{Summary: Summary{CheckedAt: st.CheckedAt}}
		for _, c := range st.Checks {
			c.Check.key = c.Key
			rep.Checks = append(rep.Checks, c.Check)
		}
		s.raw = rep
	}
	return s
}

func (s *Service) path(name string) string { return filepath.Join(s.dir, name) }

// Report returns the last result with acknowledgements applied, or nil
// before the first run.
func (s *Service) Report() *Report {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.viewLocked(time.Now())
}

func (s *Service) viewLocked(now time.Time) *Report {
	if s.raw == nil {
		return nil
	}
	rep := &Report{Summary: Summary{CheckedAt: s.raw.CheckedAt}, Checks: make([]Check, len(s.raw.Checks))}
	for i, c := range s.raw.Checks {
		c.Ack = nil
		if a, ok := s.acks[c.ID]; ok && (c.Status == StatusWarn || c.Status == StatusFail) && a.Key == c.key && !a.expired(now) {
			c.Ack = &a
		}
		switch {
		case c.Ack != nil:
			rep.Acked++
		case c.Status == StatusFail:
			rep.Fail++
		case c.Status == StatusWarn:
			rep.Warn++
		case c.Status == StatusOK:
			rep.OK++
		}
		rep.Checks[i] = c
	}
	return rep
}

// Refresh runs every check now and stores the result.
func (s *Service) Refresh(ctx context.Context) *Report {
	s.run.Lock()
	defer s.run.Unlock()
	var in Inputs
	if s.Inputs != nil {
		in = s.Inputs(ctx)
	}
	now := time.Now().UTC()
	raw := &Report{Summary: Summary{CheckedAt: now}, Checks: runChecks(ctx, s.host, in, now)}

	s.mu.Lock()
	prev := s.viewLocked(now)
	s.raw = raw
	s.pruneAcksLocked(now)
	cur := s.viewLocked(now)
	s.mu.Unlock()

	st := stored{CheckedAt: now}
	for _, c := range raw.Checks {
		st.Checks = append(st.Checks, storedCheck{Check: c, Key: c.key})
	}
	if err := s.write("report.json", st); err != nil {
		s.log.Warn("hygiene: storing the report failed", "err", err)
	}
	if s.OnReport != nil {
		s.OnReport(prev, cur)
	}
	return cur
}

// Run checks shortly after start and then every half hour.
func (s *Service) Run(ctx context.Context) {
	t := time.NewTimer(firstCheck)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.Refresh(ctx)
			t.Reset(checkEvery)
		}
	}
}

// pruneAcksLocked drops acknowledgements that no longer match anything:
// the check is fine again, the finding changed, or the term is over.
func (s *Service) pruneAcksLocked(now time.Time) {
	live := map[string]string{}
	for _, c := range s.raw.Checks {
		if c.Status == StatusWarn || c.Status == StatusFail {
			live[c.ID] = c.key
		}
	}
	changed := false
	for id, a := range s.acks {
		if key, ok := live[id]; !ok || key != a.Key || a.expired(now) {
			delete(s.acks, id)
			changed = true
		}
	}
	if changed {
		_ = s.saveAcksLocked()
	}
}

func (s *Service) saveAcksLocked() error {
	list := make([]Ack, 0, len(s.acks))
	for _, a := range s.acks {
		list = append(list, a)
	}
	return s.write("acks.json", list)
}

func (s *Service) write(name string, v any) error {
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(v, "", " ")
	tmp := s.path(name) + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path(name))
}

// Acknowledge accepts the current finding of a check. The note says why and
// is required. days > 0 makes it lapse after that many days.
func (s *Service) Acknowledge(id, note, by string, days int) error {
	note = strings.TrimSpace(note)
	if note == "" {
		return errors.New("a note saying why is required")
	}
	if len([]rune(note)) > maxNote {
		return fmt.Errorf("the note is longer than %d characters", maxNote)
	}
	if days < 0 || days > maxDays {
		return fmt.Errorf("days must be between 0 (no expiry) and %d", maxDays)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.raw == nil {
		return errors.New("the checks have not run yet")
	}
	for _, c := range s.raw.Checks {
		if c.ID != id {
			continue
		}
		if c.Status != StatusWarn && c.Status != StatusFail {
			return errors.New("there is nothing to acknowledge: this check passes")
		}
		now := time.Now().UTC()
		a := Ack{ID: id, Key: c.key, Note: note, By: by, At: now}
		if days > 0 {
			a.ExpiresAt = now.AddDate(0, 0, days)
		}
		s.acks[id] = a
		return s.saveAcksLocked()
	}
	return errors.New("no such check")
}

// Unacknowledge withdraws an acknowledgement; an unknown one is ignored.
func (s *Service) Unacknowledge(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.acks, id)
	return s.saveAcksLocked()
}

// NewFailures lists checks that fail in cur (and are not acknowledged) but
// did not in prev, for alerting.
func NewFailures(prev, cur *Report) []Check {
	failing := func(c Check) bool { return c.Status == StatusFail && c.Ack == nil }
	was := map[string]bool{}
	if prev != nil {
		for _, c := range prev.Checks {
			was[c.ID] = failing(c)
		}
	}
	var out []Check
	for _, c := range cur.Checks {
		if failing(c) && !was[c.ID] {
			out = append(out, c)
		}
	}
	return out
}
