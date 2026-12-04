package server

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Satan1an/webtermin/internal/hygiene"
	"github.com/Satan1an/webtermin/internal/notify"
	"github.com/Satan1an/webtermin/internal/packages"
	"github.com/Satan1an/webtermin/internal/system"
	"github.com/Satan1an/webtermin/internal/vulnscan"
)

// The weekly digest is one Telegram message with the state of the host, sent
// on Monday morning (host time). Event alerts say what just broke; the digest
// also says "all in order", so silence is never mistaken for health.

const (
	digestWeekday = time.Monday
	digestHour    = 9
	// An acknowledgement that lapses within this window is listed, so the
	// finding coming back is not a surprise.
	digestAckWindow = 14 * 24 * time.Hour
)

// digestDue reports whether this week's digest should go out now: it is the
// day, the hour has come, and nothing was sent today yet.
func digestDue(now, last time.Time) bool {
	if now.Weekday() != digestWeekday || now.Hour() < digestHour {
		return false
	}
	y, m, d := now.Date()
	ly, lm, ld := last.In(now.Location()).Date()
	return last.IsZero() || y != ly || m != lm || d != ld
}

// digestFacts is everything the digest is written from.
type digestFacts struct {
	Hygiene   *hygiene.Report
	Vulns     *vulnscan.Report
	Updates   packages.Updates
	Reboot    bool
	Approvals int
	Now       time.Time
}

// digestLines writes the digest. ok is true when nothing needs attention.
func digestLines(f digestFacts) (lines []string, ok bool) {
	ok = true
	add := func(attention bool, format string, a ...any) {
		lines = append(lines, fmt.Sprintf(format, a...))
		ok = ok && !attention
	}

	if h := f.Hygiene; h != nil {
		switch {
		case h.Fail > 0:
			var names []string
			for _, c := range h.Checks {
				if c.Status == hygiene.StatusFail && c.Ack == nil {
					names = append(names, c.Title)
				}
			}
			add(true, "Host checks: %d to fix (%s), %d worth fixing.", h.Fail, strings.Join(names, "; "), h.Warn)
		case h.Warn > 0:
			add(true, "Host checks: nothing to fix, %d worth fixing.", h.Warn)
		default:
			add(false, "Host checks: all %d in order.", h.OK)
		}
	}

	if v := f.Vulns; v != nil {
		if v.Urgent > 0 {
			add(true, "Vulnerabilities: %d package(s) urgent, %d with a fix waiting.", v.Urgent, v.Planned)
		} else {
			add(false, "Vulnerabilities: nothing urgent, %d package(s) with a fix waiting.", v.Planned)
		}
	} else {
		add(false, "Vulnerabilities: this host has not been scanned.")
	}

	switch up := f.Updates; {
	case up.CheckedAt.IsZero():
	case up.Security > 0:
		add(true, "Updates: %d waiting, %d of them security.", up.Total, up.Security)
	case up.Total > 0:
		add(false, "Updates: %d waiting, none of them security.", up.Total)
	default:
		add(false, "Updates: none waiting.")
	}
	if f.Reboot {
		add(true, "A reboot is waiting.")
	}
	if f.Approvals > 0 {
		add(true, "%d agent request(s) wait for an answer.", f.Approvals)
	}

	// Acknowledgements about to lapse.
	var lapsing []string
	soon := func(t time.Time) bool { return !t.IsZero() && t.Sub(f.Now) < digestAckWindow }
	if f.Hygiene != nil {
		for _, c := range f.Hygiene.Checks {
			if c.Ack != nil && soon(c.Ack.ExpiresAt) {
				lapsing = append(lapsing, c.Title+" ("+c.Ack.ExpiresAt.Format("2006-01-02")+")")
			}
		}
	}
	if f.Vulns != nil {
		for _, p := range f.Vulns.Packages {
			for _, c := range p.CVEs {
				if c.Ack != nil && soon(c.Ack.ExpiresAt) {
					lapsing = append(lapsing, p.Name+" "+c.ID+" ("+c.Ack.ExpiresAt.Format("2006-01-02")+")")
				}
			}
		}
	}
	if len(lapsing) > 0 {
		shown := lapsing[:min(5, len(lapsing))]
		line := "Acknowledgements ending within 14 days: " + strings.Join(shown, "; ")
		if len(lapsing) > len(shown) {
			line += fmt.Sprintf(" and %d more", len(lapsing)-len(shown))
		}
		add(true, "%s.", line)
	}
	return lines, ok
}

func (s *Server) digestMarker() string { return filepath.Join(s.Cfg.DataDir, "digest-sent") }

// maybeSendDigest sends the weekly digest when it is due. The marker file
// keeps a restart on Monday from sending it twice.
func (s *Server) maybeSendDigest(ctx context.Context, now time.Time) {
	if !s.Notify.Wants(notify.EventDigest) {
		return
	}
	var last time.Time
	if fi, err := os.Stat(s.digestMarker()); err == nil {
		last = fi.ModTime()
	}
	if !digestDue(now, last) {
		return
	}
	f := digestFacts{
		Hygiene: s.Hygiene.Report(), Vulns: s.Vulns.Report(), Updates: packages.GetUpdates(),
		Reboot: system.GetRebootStatus(ctx).Required, Now: now,
	}
	f.Approvals, _ = s.Store.CountPendingApprovals(0)
	if f.Hygiene == nil {
		f.Hygiene = s.Hygiene.Refresh(ctx)
	}
	lines, ok := digestLines(f)
	title := "weekly digest: needs attention"
	if ok {
		title = "weekly digest: all in order"
	}
	if err := os.WriteFile(s.digestMarker(), []byte(now.Format(time.RFC3339)+"\n"), 0o600); err != nil {
		s.Log.Warn("digest: marker not written, skipping to avoid repeats", "err", err)
		return
	}
	s.Notify.Notify(notify.EventDigest, title, lines...)
}
