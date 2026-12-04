package server

import (
	"strings"
	"testing"
	"time"

	"github.com/Satan1an/webtermin/internal/hygiene"
	"github.com/Satan1an/webtermin/internal/packages"
	"github.com/Satan1an/webtermin/internal/vulnscan"
)

func TestDigestDue(t *testing.T) {
	mon9 := time.Date(2026, 12, 7, 9, 0, 0, 0, time.Local) // a Monday
	cases := []struct {
		name      string
		now, last time.Time
		want      bool
	}{
		{"monday morning, never sent", mon9, time.Time{}, true},
		{"monday before nine", mon9.Add(-time.Minute), time.Time{}, false},
		{"monday evening, not sent yet (host was off)", mon9.Add(10 * time.Hour), mon9.AddDate(0, 0, -7), true},
		{"monday, already sent today", mon9.Add(time.Hour), mon9.Add(time.Minute), false},
		{"tuesday", mon9.AddDate(0, 0, 1), time.Time{}, false},
		{"next monday", mon9.AddDate(0, 0, 7), mon9, true},
	}
	for _, c := range cases {
		if got := digestDue(c.now, c.last); got != c.want {
			t.Errorf("%s: due = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestDigestLines(t *testing.T) {
	now := time.Date(2026, 12, 7, 9, 0, 0, 0, time.UTC)
	calm := digestFacts{
		Hygiene: &hygiene.Report{Summary: hygiene.Summary{OK: 16}},
		Vulns:   &vulnscan.Report{Summary: vulnscan.Summary{Planned: 2}},
		Updates: packages.Updates{CheckedAt: now}, Now: now,
	}
	lines, ok := digestLines(calm)
	if !ok || len(lines) != 3 || !strings.Contains(lines[0], "all 16 in order") {
		t.Fatalf("calm host: ok=%v lines=%q", ok, lines)
	}

	busy := calm
	busy.Hygiene = &hygiene.Report{Summary: hygiene.Summary{Fail: 1, Warn: 2}, Checks: []hygiene.Check{
		{Title: "SSH sign-in as root", Status: hygiene.StatusFail},
		{Title: "Host firewall", Status: hygiene.StatusWarn, Ack: &hygiene.Ack{ExpiresAt: now.AddDate(0, 0, 5)}},
		{Title: "Backup of the panel's state", Status: hygiene.StatusWarn, Ack: &hygiene.Ack{ExpiresAt: now.AddDate(0, 0, 60)}},
		{Title: "Clock synchronisation", Status: hygiene.StatusWarn, Ack: &hygiene.Ack{}}, // no term
	}}
	busy.Vulns = &vulnscan.Report{Summary: vulnscan.Summary{Urgent: 1}, Packages: []vulnscan.Package{
		{Name: "openssh", CVEs: []vulnscan.CVE{{ID: "CVE-2026-1", Ack: &vulnscan.Ack{ExpiresAt: now.AddDate(0, 0, 3)}}}},
	}}
	busy.Updates = packages.Updates{CheckedAt: now, Total: 7, Security: 3}
	busy.Reboot, busy.Approvals = true, 2
	lines, ok = digestLines(busy)
	text := strings.Join(lines, "\n")
	if ok {
		t.Error("a host with failures must not be reported as in order")
	}
	for _, want := range []string{
		"1 to fix (SSH sign-in as root)", "1 package(s) urgent", "7 waiting, 3 of them security",
		"A reboot is waiting", "2 agent request(s)", "Host firewall (2026-12-12)", "openssh CVE-2026-1 (2026-12-10)",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("digest lacks %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "Backup of the panel") || strings.Contains(text, "Clock") {
		t.Errorf("only acknowledgements ending soon belong in the digest:\n%s", text)
	}
}
