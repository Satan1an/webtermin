package vulnscan

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Ack records that an admin looked at a CVE in a package and accepted it,
// e.g. because the vulnerable feature is switched off on this host. An
// acknowledged CVE stays in the report, marked, but no longer makes its
// package urgent and no longer alerts. It is tied to the CVE, not the
// package: a new urgent CVE in the same package shows up as usual.
type Ack struct {
	Package string    `json:"package"`
	CVE     string    `json:"cve"`
	Note    string    `json:"note"`
	By      string    `json:"by"`
	At      time.Time `json:"at"`
	// ExpiresAt, when set, is when the finding has to be looked at again:
	// from then on the acknowledgement no longer applies.
	ExpiresAt time.Time `json:"expires_at,omitzero"`
}

const (
	maxAckNote = 500
	maxAckDays = 730
)

func (a Ack) expired(now time.Time) bool { return !a.ExpiresAt.IsZero() && !now.Before(a.ExpiresAt) }

func ackKey(pkg, cve string) string { return pkg + "\x00" + cve }

func (s *Scanner) acksPath() string { return filepath.Join(s.dir, "acks.json") }

func (s *Scanner) loadAcks() {
	s.acks = map[string]Ack{}
	var list []Ack
	if b, err := os.ReadFile(s.acksPath()); err == nil && json.Unmarshal(b, &list) == nil {
		for _, a := range list {
			s.acks[ackKey(a.Package, a.CVE)] = a
		}
	}
}

// saveAcksLocked writes the acknowledgements; the caller holds s.mu.
func (s *Scanner) saveAcksLocked() error {
	list := make([]Ack, 0, len(s.acks))
	for _, a := range s.acks {
		list = append(list, a)
	}
	b, _ := json.MarshalIndent(list, "", " ")
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return err
	}
	tmp := s.acksPath() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.acksPath())
}

// withAcks returns a copy of the scan result with the acknowledgements
// applied and everything derived from them recomputed.
func withAcks(raw *Report, acks map[string]Ack) *Report {
	if raw == nil {
		return nil
	}
	now := time.Now()
	rep := *raw
	rep.Packages = make([]Package, len(raw.Packages))
	for i, p := range raw.Packages {
		p.CVEs = append([]CVE(nil), p.CVEs...)
		for j := range p.CVEs {
			p.CVEs[j].Ack = nil
			if a, ok := acks[ackKey(p.Name, p.CVEs[j].ID)]; ok && !a.expired(now) {
				p.CVEs[j].Ack = &a
			}
		}
		rep.Packages[i] = p
	}
	finalize(&rep)
	return &rep
}

// refreshViewLocked rebuilds what Report serves; the caller holds s.mu.
func (s *Scanner) refreshViewLocked() { s.view = withAcks(s.report, s.acks) }

// findCVEs checks that every id is a finding in pkg in the current report.
func (s *Scanner) findCVEs(pkg string, cves []string) error {
	if s.report == nil {
		return errors.New("this host has not been scanned yet")
	}
	if len(cves) == 0 {
		return errors.New("no CVEs given")
	}
	for _, p := range s.report.Packages {
		if p.Name != pkg {
			continue
		}
		for _, id := range cves {
			found := false
			for _, c := range p.CVEs {
				found = found || c.ID == id
			}
			if !found {
				return fmt.Errorf("%s is not a finding in %s", id, pkg)
			}
		}
		return nil
	}
	return fmt.Errorf("package %s is not in the report", pkg)
}

// Acknowledge marks CVEs of a package as accepted by an admin. The note says
// why and is required: it is what the next person reads. days > 0 makes the
// acknowledgement lapse after that many days; 0 keeps it until withdrawn.
func (s *Scanner) Acknowledge(pkg string, cves []string, note, by string, days int) error {
	if days < 0 || days > maxAckDays {
		return fmt.Errorf("days must be between 0 (no expiry) and %d", maxAckDays)
	}
	note = strings.TrimSpace(note)
	if note == "" {
		return errors.New("a note saying why is required")
	}
	if len([]rune(note)) > maxAckNote {
		return fmt.Errorf("the note is longer than %d characters", maxAckNote)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.findCVEs(pkg, cves); err != nil {
		return err
	}
	now := time.Now().UTC()
	ack := Ack{Package: pkg, Note: note, By: by, At: now}
	if days > 0 {
		ack.ExpiresAt = now.AddDate(0, 0, days)
	}
	for _, id := range cves {
		ack.CVE = id
		s.acks[ackKey(pkg, id)] = ack
	}
	s.refreshViewLocked()
	return s.saveAcksLocked()
}

// Unacknowledge withdraws acknowledgements; unknown ones are ignored.
func (s *Scanner) Unacknowledge(pkg string, cves []string) error {
	if len(cves) == 0 {
		return errors.New("no CVEs given")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, id := range cves {
		delete(s.acks, ackKey(pkg, id))
	}
	s.refreshViewLocked()
	return s.saveAcksLocked()
}

// expireAcks drops acknowledgements whose time is up and, if that changed the
// report, tells OnReport: a finding that is urgent again alerts again.
func (s *Scanner) expireAcks(now time.Time) {
	s.mu.Lock()
	changed := false
	for k, a := range s.acks {
		if a.expired(now) {
			delete(s.acks, k)
			changed = true
		}
	}
	if !changed {
		s.mu.Unlock()
		return
	}
	_ = s.saveAcksLocked()
	prev := s.view
	s.refreshViewLocked()
	cur := s.view
	s.mu.Unlock()
	if s.OnReport != nil && cur != nil {
		s.OnReport(prev, cur)
	}
}

// pruneAcksLocked drops acknowledgements whose CVE is gone from the report
// (fixed by an upgrade, or withdrawn). If the CVE ever comes back it should
// be looked at again. The caller holds s.mu.
func (s *Scanner) pruneAcksLocked() {
	if s.report == nil || len(s.acks) == 0 {
		return
	}
	live := map[string]bool{}
	for _, p := range s.report.Packages {
		for _, c := range p.CVEs {
			live[ackKey(p.Name, c.ID)] = true
		}
	}
	changed := false
	for k := range s.acks {
		if !live[k] {
			delete(s.acks, k)
			changed = true
		}
	}
	if changed {
		_ = s.saveAcksLocked()
	}
}
