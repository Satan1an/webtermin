package hygiene

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"
)

// fakeHost answers from maps; anything not listed is "not installed" / absent.
type fakeHost struct {
	cmds  map[string]string // "name arg arg" -> stdout
	fail  map[string]bool   // commands that exist but fail
	files map[string]string
	certs map[string]*x509.Certificate
}

func (f fakeHost) run(_ context.Context, name string, args ...string) (string, error) {
	key := strings.TrimSpace(name + " " + strings.Join(args, " "))
	if f.fail[key] {
		return "", errors.New("exit status 1")
	}
	if out, ok := f.cmds[key]; ok {
		return out, nil
	}
	return "", errMissing
}

func (f fakeHost) read(path string) ([]byte, error) {
	if s, ok := f.files[path]; ok {
		return []byte(s), nil
	}
	return nil, errors.New("no such file")
}

func (f fakeHost) glob(string) []string { return nil }

func (f fakeHost) tlsCert(_ context.Context, addr string) (*x509.Certificate, error) {
	if c, ok := f.certs[addr]; ok {
		return c, nil
	}
	return nil, errors.New("refused")
}

var now = time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)

// tidy is a host where everything is in order.
func tidy() (fakeHost, Inputs) {
	h := fakeHost{
		cmds: map[string]string{
			"sshd -T": "port 22\npasswordauthentication no\nkbdinteractiveauthentication no\npermitrootlogin no\n",
			"apt-config dump APT::Periodic::Unattended-Upgrade": `APT::Periodic::Unattended-Upgrade "1";` + "\n",
			"unattended-upgrade --help":                         "usage",
			"ufw status":                                        "Status: active\n",
			"ss -H -ltnup": `tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))
tcp LISTEN 0 128 [::]:22 [::]:* users:(("sshd",pid=1,fd=4))
tcp LISTEN 0 128 127.0.0.1:5432 0.0.0.0:* users:(("postgres",pid=2,fd=3))
tcp LISTEN 0 128 *:8443 *:* users:(("webtermin",pid=3,fd=3))
`,
			"timedatectl show -p NTPSynchronized --value": "yes\n",
		},
		files: map[string]string{
			"/etc/shadow":     "root:!:20000::::::\nalice:$y$j9T$abc:20000:0:99999:7:::\nwww-data:*:20000::::::\n",
			"/etc/passwd":     "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n",
			"/etc/os-release": "ID=debian\nVERSION_ID=\"13\"\nVERSION_CODENAME=trixie\n",
			"/usr/share/distro-info/debian.csv": "version,codename,series,created,release,eol,eol-lts,eol-elts\n" +
				"11,Bullseye,bullseye,2019-07-06,2021-08-14,2024-08-14,2026-08-31,2031-06-30\n" +
				"13,Trixie,trixie,2023-06-10,2025-08-09,2028-08-09,2030-06-30,\n" +
				"14,Forky,forky,2025-08-09\n", // ragged, as in the real file
		},
		certs: map[string]*x509.Certificate{
			"127.0.0.1:8443": {NotAfter: now.AddDate(1, 0, 0), DNSNames: []string{"pi.lan"}},
		},
	}
	in := Inputs{
		UpdatesKnown: true, CVEScanned: true, PanelUsersKnown: true,
		BackupsKnown: true, Backups: 1, LastBackup: now.AddDate(0, 0, -3),
		DockerAvailable: true, PanelPort: 8443,
	}
	return h, in
}

func byID(t *testing.T, checks []Check) map[string]Check {
	t.Helper()
	m := map[string]Check{}
	for _, c := range checks {
		if _, dup := m[c.ID]; dup {
			t.Fatalf("duplicate check id %s", c.ID)
		}
		if c.Title == "" || c.Group == "" || c.Summary == "" {
			t.Errorf("check %s lacks a title, group or summary: %+v", c.ID, c)
		}
		if (c.Status == StatusWarn || c.Status == StatusFail) && (c.Fix == "" || c.key == "") {
			t.Errorf("check %s is %s but has no fix or key", c.ID, c.Status)
		}
		m[c.ID] = c
	}
	return m
}

func TestTidyHostPassesEverything(t *testing.T) {
	h, in := tidy()
	for id, c := range byID(t, runChecks(context.Background(), h, in, now)) {
		if c.Status != StatusOK {
			t.Errorf("%s = %s (%s), want ok", id, c.Status, c.Summary)
		}
	}
}

func TestNeglectedHost(t *testing.T) {
	h, in := tidy()
	h.cmds["sshd -T"] = "passwordauthentication yes\npermitrootlogin yes\n"
	h.cmds["apt-config dump APT::Periodic::Unattended-Upgrade"] = `APT::Periodic::Unattended-Upgrade "0";`
	delete(h.cmds, "ufw status")
	h.cmds["nft list ruleset"] = "table ip nat {\n chain DOCKER {\n }\n}\n"
	h.cmds["ss -H -ltnup"] += `tcp LISTEN 0 128 0.0.0.0:6379 0.0.0.0:* users:(("redis-server",pid=9,fd=6))
tcp LISTEN 0 128 *:2375 *:* users:(("dockerd",pid=8,fd=6))
`
	h.cmds["timedatectl show -p NTPSynchronized --value"] = "no\n"
	h.files["/etc/shadow"] += "guest::20000::::::\n"
	h.files["/etc/passwd"] += "toor:x:0:0::/root:/bin/sh\n"
	h.files["/etc/os-release"] = "ID=debian\nVERSION_ID=\"11\"\nVERSION_CODENAME=bullseye\n"
	h.certs["127.0.0.1:8443"] = &x509.Certificate{NotAfter: now.AddDate(0, 0, -1)}
	in.SecurityUpdates, in.RebootRequired, in.CVEUrgent = 4, true, 2
	in.AdminsWithout2FA = []string{"admin"}
	in.Backups = 0
	in.OldImages = []OldImage{{Container: "db", Image: "postgres:13", AgeDays: 400}}

	want := map[string]string{
		"ssh_password": StatusWarn, "ssh_root": StatusFail,
		"accounts_empty_password": StatusFail, "accounts_uid0": StatusFail, "panel_2fa": StatusWarn,
		"updates_security": StatusWarn, "updates_auto": StatusWarn, "reboot": StatusWarn,
		"os_support": StatusFail, "cve_urgent": StatusFail,
		"firewall": StatusWarn, "exposed_services": StatusFail, "certificates": StatusFail, "time_sync": StatusWarn,
		"backups": StatusWarn, "container_images": StatusWarn,
	}
	got := byID(t, runChecks(context.Background(), h, in, now))
	if len(got) != len(want) {
		t.Errorf("%d checks, want %d", len(got), len(want))
	}
	for id, status := range want {
		if got[id].Status != status {
			t.Errorf("%s = %s (%s), want %s", id, got[id].Status, got[id].Summary, status)
		}
	}
	if d := strings.Join(got["accounts_empty_password"].Details, ","); d != "guest" {
		t.Errorf("empty-password accounts = %q", d)
	}
	if d := strings.Join(got["exposed_services"].Details, "\n"); !strings.Contains(d, "6379") || !strings.Contains(d, "2375") || strings.Contains(d, "5432") {
		t.Errorf("exposed services = %q (loopback PostgreSQL must not be listed)", d)
	}
}

func TestUnknownsAreSkippedNotFailed(t *testing.T) {
	// Nothing installed, nothing readable, the panel knows nothing.
	got := byID(t, runChecks(context.Background(), fakeHost{}, Inputs{}, now))
	for _, id := range []string{"ssh_password", "ssh_root", "accounts_empty_password", "accounts_uid0", "panel_2fa",
		"updates_security", "updates_auto", "os_support", "cve_urgent", "exposed_services", "certificates",
		"time_sync", "backups", "container_images"} {
		if got[id].Status != StatusSkip {
			t.Errorf("%s = %s, want skip when it cannot be determined", id, got[id].Status)
		}
	}
	// A command that exists but fails (not root) is a skip too, not "no firewall".
	h := fakeHost{fail: map[string]bool{"nft list ruleset": true, "sshd -T": true}}
	got = byID(t, runChecks(context.Background(), h, Inputs{}, now))
	if got["firewall"].Status != StatusSkip || got["ssh_root"].Status != StatusSkip {
		t.Errorf("firewall = %s, ssh_root = %s, want skip", got["firewall"].Status, got["ssh_root"].Status)
	}
}

func TestDetails(t *testing.T) {
	if !nftFiltersInput("table inet filter {\n chain input {\n  type filter hook input priority 0; policy drop;\n }\n}") {
		t.Error("policy drop on the input hook is a firewall")
	}
	if !nftFiltersInput("table inet f {\n chain in {\n  type filter hook input priority 0; policy accept;\n  tcp dport 23 drop\n }\n}") {
		t.Error("a drop rule in the input chain is a firewall")
	}
	if nftFiltersInput("table ip filter {\n chain FORWARD {\n  type filter hook forward priority 0; policy drop;\n }\n}") {
		t.Error("filtering forwarded traffic only is not a host firewall")
	}
	h, in := tidy()
	h.cmds["sshd -T"] = "passwordauthentication no\npermitrootlogin without-password\n"
	if c := byID(t, runChecks(context.Background(), h, in, now))["ssh_root"]; c.Status != StatusOK {
		t.Errorf("key-only root sign-in = %s, want ok", c.Status)
	}
	// Support ending within 90 days is a warning.
	h.files["/usr/share/distro-info/debian.csv"] = "version,codename,series,created,release,eol,eol-lts,eol-elts\n13,Trixie,trixie,,,2026-12-20,2027-01-15,\n"
	if c := byID(t, runChecks(context.Background(), h, in, now))["os_support"]; c.Status != StatusWarn || !strings.Contains(c.Summary, "2027-01-15") {
		t.Errorf("os_support = %s %q, want a warning naming the LTS date", c.Status, c.Summary)
	}
	// Without the host's table the built-in one answers.
	delete(h.files, "/usr/share/distro-info/debian.csv")
	if c := byID(t, runChecks(context.Background(), h, in, now))["os_support"]; c.Status != StatusOK || !strings.Contains(c.Summary, "2030-06-30") {
		t.Errorf("os_support from the built-in table = %s %q", c.Status, c.Summary)
	}
	h.files["/etc/os-release"] = "ID=debian\nVERSION_ID=\"99\"\nVERSION_CODENAME=future\n"
	if c := byID(t, runChecks(context.Background(), h, in, now))["os_support"]; c.Status != StatusSkip {
		t.Errorf("os_support for an unknown release = %s, want skip", c.Status)
	}
	in.OSEndOfLife = true
	if c := byID(t, runChecks(context.Background(), h, in, now))["os_support"]; c.Status != StatusFail {
		t.Errorf("os_support with the scanner's verdict = %s, want fail", c.Status)
	}
	in.Backups, in.LastBackup = 3, now.AddDate(0, 0, -45)
	if c := checkBackups(in, now); c.Status != StatusWarn || !strings.Contains(c.Summary, "45 days") {
		t.Errorf("old backup = %s %q", c.Status, c.Summary)
	}
}

func testService(t *testing.T, h host, in *Inputs) *Service {
	t.Helper()
	s := New(t.TempDir(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	s.host = h
	s.Inputs = func(context.Context) Inputs { return *in }
	return s
}

func TestAcknowledge(t *testing.T) {
	h, in := tidy()
	in.AdminsWithout2FA = []string{"admin"}
	delete(h.cmds, "ufw status")
	h.cmds["nft list ruleset"] = ""
	s := testService(t, h, &in)
	if s.Report() != nil {
		t.Fatal("no report before the first run")
	}
	rep := s.Refresh(context.Background())
	if rep.Warn != 2 || rep.Fail != 0 || rep.Acked != 0 {
		t.Fatalf("summary = %+v", rep.Summary)
	}

	if err := s.Acknowledge("firewall", " ", "anna", 0); err == nil {
		t.Error("a note is required")
	}
	if err := s.Acknowledge("ssh_root", "why", "anna", 0); err == nil {
		t.Error("a passing check cannot be acknowledged")
	}
	if err := s.Acknowledge("nope", "why", "anna", 0); err == nil {
		t.Error("an unknown check cannot be acknowledged")
	}
	if err := s.Acknowledge("firewall", "why", "anna", maxDays+1); err == nil {
		t.Error("too long a term must be refused")
	}
	if err := s.Acknowledge("firewall", "cloud security group in front", "anna", 90); err != nil {
		t.Fatal(err)
	}
	if err := s.Acknowledge("panel_2fa", "signs in through SSO", "anna", 0); err != nil {
		t.Fatal(err)
	}
	rep = s.Report()
	if rep.Warn != 0 || rep.Acked != 2 {
		t.Fatalf("after acknowledging: %+v", rep.Summary)
	}

	// Acknowledgements survive a restart, together with the report.
	s2 := New(strings.TrimSuffix(s.dir, "/hygiene"), s.log)
	if rep := s2.Report(); rep == nil || rep.Acked != 2 {
		t.Fatalf("after restart: %+v", rep)
	}

	// The finding changes (another admin without 2FA): that acknowledgement lapses, the other holds.
	in.AdminsWithout2FA = []string{"admin", "bob"}
	rep = s.Refresh(context.Background())
	if rep.Warn != 1 || rep.Acked != 1 {
		t.Fatalf("after the finding changed: %+v", rep.Summary)
	}
	// The firewall is switched on: its acknowledgement is dropped, and stays dropped if it goes off again.
	h.cmds["ufw status"] = "Status: active\n"
	s.Refresh(context.Background())
	delete(h.cmds, "ufw status")
	if rep := s.Refresh(context.Background()); rep.Acked != 0 || rep.Warn != 2 {
		t.Fatalf("after fix and regression: %+v", rep.Summary)
	}

	_ = s.Acknowledge("firewall", "again", "anna", 30)
	if err := s.Unacknowledge("firewall"); err != nil || s.Report().Acked != 0 {
		t.Fatalf("unacknowledge: %v %+v", err, s.Report().Summary)
	}
	// A term that is over no longer applies.
	_ = s.Acknowledge("firewall", "for a month", "anna", 30)
	s.mu.Lock()
	rep = s.viewLocked(time.Now().AddDate(0, 0, 31))
	s.mu.Unlock()
	if rep.Acked != 0 {
		t.Error("an expired acknowledgement must not apply")
	}
}

func TestNewFailures(t *testing.T) {
	h, in := tidy()
	s := testService(t, h, &in)
	var alerts []string
	s.OnReport = func(prev, cur *Report) {
		for _, c := range NewFailures(prev, cur) {
			alerts = append(alerts, c.ID)
		}
	}
	s.Refresh(context.Background())
	in.CVEUrgent = 1
	s.Refresh(context.Background())
	s.Refresh(context.Background()) // still failing: no second alert
	in.SecurityUpdates = 3          // a warning does not alert
	s.Refresh(context.Background())
	if strings.Join(alerts, ",") != "cve_urgent" {
		t.Errorf("alerts = %v, want one for cve_urgent", alerts)
	}
}
