package hygiene

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/csv"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Inputs is what the panel already knows and passes in, so the checks do not
// redo its work. A false "Known"/"Scanned" flag turns the check into a skip.
type Inputs struct {
	UpdatesKnown    bool
	SecurityUpdates int
	Updates         int

	RebootRequired bool
	RebootReasons  []string

	CVEScanned  bool
	CVEUrgent   int
	OSEndOfLife bool // the CVE scanner's own verdict, when it has one

	PanelUsersKnown  bool
	AdminsWithout2FA []string

	BackupsKnown bool
	Backups      int
	LastBackup   time.Time

	DockerAvailable bool
	OldImages       []OldImage

	PanelPort int // the panel's own TLS listener
}

// OldImage is a running container whose image was built long ago.
type OldImage struct {
	Container string
	Image     string
	AgeDays   int
}

// host is how the checks read the machine.
type host interface {
	// run returns the command's stdout; err is errMissing when the binary
	// is not installed.
	run(ctx context.Context, name string, args ...string) (string, error)
	read(path string) ([]byte, error)
	glob(pattern string) []string
	// tlsCert returns the leaf certificate served on addr.
	tlsCert(ctx context.Context, addr string) (*x509.Certificate, error)
}

var errMissing = errors.New("not installed")

type realHost struct{}

func (realHost) run(ctx context.Context, name string, args ...string) (string, error) {
	path, err := exec.LookPath(name)
	if err != nil {
		// Service units often run without sbin on PATH.
		for _, dir := range []string{"/usr/sbin", "/sbin", "/usr/bin"} {
			if _, serr := os.Stat(filepath.Join(dir, name)); serr == nil {
				path, err = filepath.Join(dir, name), nil
				break
			}
		}
		if err != nil {
			return "", errMissing
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, path, args...).Output() // #nosec G204 -- fixed commands and arguments
	return string(out), err
}

func (realHost) read(path string) ([]byte, error) { return os.ReadFile(path) } // #nosec G304 -- fixed paths

func (realHost) glob(pattern string) []string {
	m, _ := filepath.Glob(pattern)
	return m
}

func (realHost) tlsCert(ctx context.Context, addr string) (*x509.Certificate, error) {
	d := &tls.Dialer{NetDialer: &net.Dialer{Timeout: 2 * time.Second}, Config: &tls.Config{MinVersion: tls.VersionTLS12}}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	conn, err := d.DialContext(ctx, "tcp", addr)
	// A local listener's certificate rarely verifies for 127.0.0.1, and it does
	// not have to: only its dates are wanted. The failed handshake hands the
	// certificate over, and no connection is made on an unverified one.
	var bad *tls.CertificateVerificationError
	if errors.As(err, &bad) && len(bad.UnverifiedCertificates) > 0 {
		return bad.UnverifiedCertificates[0], nil
	}
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	certs := conn.(*tls.Conn).ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return nil, errors.New("no certificate")
	}
	return certs[0], nil
}

func skip(c Check, why string) Check {
	c.Status, c.Summary, c.Fix, c.Details = StatusSkip, why, "", nil
	return c
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + many
}

// runChecks runs everything, in display order.
func runChecks(ctx context.Context, h host, in Inputs, now time.Time) []Check {
	sshd := sshdConfig(ctx, h)
	listeners, lerr := listListeners(ctx, h)
	return []Check{
		checkSSHPassword(sshd),
		checkSSHRoot(sshd),
		checkEmptyPasswords(h),
		checkUID0(h),
		checkPanel2FA(in),

		checkSecurityUpdates(in),
		checkAutoUpdates(ctx, h),
		checkReboot(in),
		checkOSSupport(h, in, now),
		checkCVE(in),

		checkFirewall(ctx, h),
		checkExposed(listeners, lerr),
		checkCerts(ctx, h, listeners, in.PanelPort, now),
		checkTimeSync(ctx, h),

		checkBackups(in, now),
		checkImages(in),
	}
}

// --- Access ---

// sshdConfig returns sshd's effective settings (`sshd -T`), nil when there is
// no OpenSSH server, or an error when it could not be asked.
type sshdResult struct {
	conf map[string]string
	err  error
}

func sshdConfig(ctx context.Context, h host) sshdResult {
	out, err := h.run(ctx, "sshd", "-T")
	if errors.Is(err, errMissing) {
		return sshdResult{}
	}
	if err != nil {
		return sshdResult{err: err}
	}
	return sshdResult{conf: parseSSHD(out)}
}

func parseSSHD(out string) map[string]string {
	conf := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), " ")
		k = strings.ToLower(k)
		if _, seen := conf[k]; ok && !seen {
			conf[k] = strings.ToLower(strings.TrimSpace(v))
		}
	}
	return conf
}

func sshUsable(c Check, r sshdResult) (Check, bool) {
	switch {
	case r.err != nil:
		return skip(c, "Could not read the SSH server's settings (the panel needs root for `sshd -T`)."), false
	case r.conf == nil:
		return skip(c, "No OpenSSH server on this host."), false
	}
	return c, true
}

func sshPasswords(conf map[string]string) bool {
	return conf["passwordauthentication"] == "yes" || conf["kbdinteractiveauthentication"] == "yes"
}

func checkSSHPassword(r sshdResult) Check {
	c := Check{ID: "ssh_password", Group: GroupAccess, Title: "SSH sign-in by password"}
	c, ok := sshUsable(c, r)
	if !ok {
		return c
	}
	if !sshPasswords(r.conf) {
		c.Status, c.Summary = StatusOK, "Off: SSH accepts keys only."
		return c
	}
	c.Status, c.key = StatusWarn, "on"
	c.Summary = "SSH accepts passwords, so anyone on the network can keep guessing them."
	c.Fix = "Make sure key sign-in works for you, then set `PasswordAuthentication no` and `KbdInteractiveAuthentication no` " +
		"in a file under /etc/ssh/sshd_config.d/ and reload ssh."
	return c
}

func checkSSHRoot(r sshdResult) Check {
	c := Check{ID: "ssh_root", Group: GroupAccess, Title: "SSH sign-in as root"}
	c, ok := sshUsable(c, r)
	if !ok {
		return c
	}
	switch v := r.conf["permitrootlogin"]; {
	case v == "no":
		c.Status, c.Summary = StatusOK, "Off: root cannot sign in over SSH."
	case v == "yes" && sshPasswords(r.conf):
		c.Status, c.key = StatusFail, "password"
		c.Summary = "root can sign in over SSH with a password: the one account every attacker tries, with nothing but a password in the way."
		c.Fix = "Sign in as a normal user with sudo instead. Set `PermitRootLogin no` (or `prohibit-password` to keep key sign-in) " +
			"in a file under /etc/ssh/sshd_config.d/ and reload ssh."
	default:
		c.Status, c.Summary = StatusOK, "root can sign in over SSH with a key only, not a password."
	}
	return c
}

func checkEmptyPasswords(h host) Check {
	c := Check{ID: "accounts_empty_password", Group: GroupAccess, Title: "Accounts without a password"}
	b, err := h.read("/etc/shadow")
	if err != nil {
		return skip(c, "Could not read /etc/shadow (the panel needs root for this check).")
	}
	names := emptyPasswordAccounts(string(b))
	if len(names) == 0 {
		c.Status, c.Summary = StatusOK, "Every account either has a password or cannot sign in with one."
		return c
	}
	c.Status, c.key, c.Details = StatusFail, strings.Join(names, ","), names
	c.Summary = plural(len(names), "account has", "accounts have") + " an empty password: it may be possible to sign in as them with no password at all."
	c.Fix = "Set a password (`passwd NAME`) or lock the account (`passwd -l NAME`)."
	return c
}

// emptyPasswordAccounts lists /etc/shadow entries whose password field is
// empty. "!" and "*" mean "no password sign-in" and are fine.
func emptyPasswordAccounts(shadow string) []string {
	var out []string
	for _, line := range strings.Split(shadow, "\n") {
		f := strings.Split(line, ":")
		if len(f) >= 2 && f[0] != "" && !strings.HasPrefix(f[0], "#") && f[1] == "" {
			out = append(out, f[0])
		}
	}
	sort.Strings(out)
	return out
}

func checkUID0(h host) Check {
	c := Check{ID: "accounts_uid0", Group: GroupAccess, Title: "Accounts with root's privileges"}
	b, err := h.read("/etc/passwd")
	if err != nil {
		return skip(c, "Could not read /etc/passwd.")
	}
	names := extraRootAccounts(string(b))
	if len(names) == 0 {
		c.Status, c.Summary = StatusOK, "Only root has user id 0."
		return c
	}
	c.Status, c.key, c.Details = StatusFail, strings.Join(names, ","), names
	c.Summary = plural(len(names), "other account has", "other accounts have") + " user id 0, which makes them root under another name."
	c.Fix = "Unless you created them on purpose, find out where they came from: this is a common way to keep access to a host. " +
		"Remove them with `userdel NAME` or give them an ordinary user id."
	return c
}

func extraRootAccounts(passwd string) []string {
	var out []string
	for _, line := range strings.Split(passwd, "\n") {
		f := strings.Split(line, ":")
		if len(f) >= 3 && f[2] == "0" && f[0] != "root" && !strings.HasPrefix(f[0], "#") {
			out = append(out, f[0])
		}
	}
	sort.Strings(out)
	return out
}

func checkPanel2FA(in Inputs) Check {
	c := Check{ID: "panel_2fa", Group: GroupAccess, Title: "Two-factor sign-in for panel admins"}
	if !in.PanelUsersKnown {
		return skip(c, "The panel has no users yet, or they could not be listed.")
	}
	if len(in.AdminsWithout2FA) == 0 {
		c.Status, c.Summary = StatusOK, "Every panel admin signs in with a second factor."
		return c
	}
	names := slices.Sorted(slices.Values(in.AdminsWithout2FA))
	c.Status, c.key, c.Details = StatusWarn, strings.Join(names, ","), names
	c.Summary = plural(len(names), "panel admin signs", "panel admins sign") + " in with a password alone. This panel is root on the host."
	c.Fix = "Each of them: open the account menu and enable two-factor sign-in (TOTP). Admins who sign in through SSO are covered by the identity provider; acknowledge this for them."
	return c
}

// --- Updates ---

func checkSecurityUpdates(in Inputs) Check {
	c := Check{ID: "updates_security", Group: GroupUpdates, Title: "Security updates"}
	if !in.UpdatesKnown {
		return skip(c, "Pending updates have not been checked yet.")
	}
	if in.SecurityUpdates == 0 {
		c.Status, c.Summary = StatusOK, "No security updates are waiting."
		if in.Updates > 0 {
			c.Summary += " " + plural(in.Updates, "other update is", "other updates are") + " available."
		}
		return c
	}
	c.Status, c.key = StatusWarn, "pending"
	c.Summary = plural(in.SecurityUpdates, "security update is", "security updates are") + " waiting to be installed."
	c.Fix = "Install them from the Packages page (Review & upgrade)."
	return c
}

var aptPeriodicRe = regexp.MustCompile(`APT::Periodic::Unattended-Upgrade\s+"(\d+)"`)

func checkAutoUpdates(ctx context.Context, h host) Check {
	c := Check{ID: "updates_auto", Group: GroupUpdates, Title: "Automatic security updates"}
	const why = "Security fixes are installed only when someone remembers to."
	if out, err := h.run(ctx, "apt-config", "dump", "APT::Periodic::Unattended-Upgrade"); !errors.Is(err, errMissing) {
		_, uerr := h.run(ctx, "unattended-upgrade", "--help")
		m := aptPeriodicRe.FindStringSubmatch(out)
		if err == nil && !errors.Is(uerr, errMissing) && m != nil && m[1] != "0" {
			c.Status, c.Summary = StatusOK, "On: unattended-upgrades installs security fixes by itself."
			return c
		}
		c.Status, c.key, c.Summary = StatusWarn, "off", why
		c.Fix = "Run `apt install unattended-upgrades` and `dpkg-reconfigure -plow unattended-upgrades`. " +
			"If you would rather update by hand on a schedule, acknowledge this with that as the reason."
		return c
	}
	if _, err := h.run(ctx, "dnf", "--version"); !errors.Is(err, errMissing) {
		for _, unit := range []string{"dnf-automatic.timer", "dnf-automatic-install.timer", "dnf5-automatic.timer"} {
			if out, _ := h.run(ctx, "systemctl", "is-enabled", unit); strings.TrimSpace(out) == "enabled" {
				c.Status, c.Summary = StatusOK, "On: "+unit+" is enabled."
				return c
			}
		}
		c.Status, c.key, c.Summary = StatusWarn, "off", why
		c.Fix = "Run `dnf install dnf-automatic`, set `apply_updates = yes` and `upgrade_type = security` in /etc/dnf/automatic.conf, " +
			"then `systemctl enable --now dnf-automatic.timer`."
		return c
	}
	return skip(c, "This check knows apt and dnf; neither was found.")
}

func checkReboot(in Inputs) Check {
	c := Check{ID: "reboot", Group: GroupUpdates, Title: "Pending reboot"}
	if !in.RebootRequired {
		c.Status, c.Summary = StatusOK, "The host runs what is installed: no reboot is waiting."
		return c
	}
	c.Status, c.key, c.Details = StatusWarn, "required", in.RebootReasons
	c.Summary = "A reboot is waiting: until then the old kernel or libraries, with their known holes, keep running."
	c.Fix = "Reboot at a convenient time (Dashboard → Reboot)."
	return c
}

// osRelease returns ID, VERSION_ID and VERSION_CODENAME from os-release.
func osRelease(b []byte) (id, version, codename string) {
	for _, line := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		v = strings.Trim(v, `"'`)
		switch k {
		case "ID":
			id = v
		case "VERSION_ID":
			version = v
		case "VERSION_CODENAME":
			codename = v
		}
	}
	return id, version, codename
}

// supportEnd finds when security support for a release ends in the
// distribution's own table (the distro-info-data package). For Debian that is
// the end of LTS when one is planned.
func supportEnd(table []byte, id, codename string) (time.Time, bool) {
	r := csv.NewReader(bytes.NewReader(table))
	r.FieldsPerRecord = -1 // releases still in development have fewer columns
	rows, err := r.ReadAll()
	if err != nil || len(rows) < 2 {
		return time.Time{}, false
	}
	col := map[string]int{}
	for i, name := range rows[0] {
		col[name] = i
	}
	series, ok := col["series"]
	if !ok {
		return time.Time{}, false
	}
	prefer := []string{"eol"}
	if id == "debian" {
		prefer = []string{"eol-lts", "eol"}
	}
	for _, r := range rows[1:] {
		if series >= len(r) || r[series] != codename {
			continue
		}
		for _, name := range prefer {
			if i, ok := col[name]; ok && i < len(r) && r[i] != "" {
				if t, err := time.Parse("2006-01-02", r[i]); err == nil {
					return t, true
				}
			}
		}
	}
	return time.Time{}, false
}

// builtinSupport is used on hosts without distro-info-data. Rows copied from
// that package (0.66): they only ever change for releases not listed here.
var builtinSupport = map[string]string{
	"debian": `version,codename,series,created,release,eol,eol-lts,eol-elts
11,Bullseye,bullseye,2019-07-06,2021-08-14,2024-08-14,2026-08-31,2031-06-30
12,Bookworm,bookworm,2021-08-14,2023-06-10,2026-07-11,2028-06-30,2033-06-30
13,Trixie,trixie,2023-06-10,2025-08-09,2028-08-09,2030-06-30,2035-06-30
`,
	"ubuntu": `version,codename,series,created,release,eol,eol-server,eol-esm,eol-legacy
20.04 LTS,Focal Fossa,focal,2019-10-17,2020-04-23,2025-05-29,2025-05-29,2030-04-23,2032-04-27
22.04 LTS,Jammy Jellyfish,jammy,2021-10-14,2022-04-21,2027-06-01,2027-06-01,2032-04-21,2034-04-25
24.04 LTS,Noble Numbat,noble,2023-10-12,2024-04-25,2029-05-31,2029-05-31,2034-04-25,2036-04-29
26.04 LTS,Resolute Raccoon,resolute,2025-10-09,2026-04-23,2031-05-29,2031-05-29,2036-04-23,2038-04-27
`,
}

func checkOSSupport(h host, in Inputs, now time.Time) Check {
	c := Check{ID: "os_support", Group: GroupUpdates, Title: "Operating system still supported"}
	const fix = "Plan the upgrade to the next release: once support ends, new vulnerabilities are no longer fixed."
	b, err := h.read("/etc/os-release")
	if err != nil {
		return skip(c, "Could not read /etc/os-release.")
	}
	id, version, codename := osRelease(b)
	name := strings.TrimSpace(id + " " + version)
	var end time.Time
	known := false
	if codename != "" && (id == "debian" || id == "ubuntu") {
		if table, err := h.read("/usr/share/distro-info/" + id + ".csv"); err == nil {
			end, known = supportEnd(table, id, codename)
		}
		if !known {
			end, known = supportEnd([]byte(builtinSupport[id]), id, codename)
		}
	}
	switch {
	case known && !now.Before(end):
		c.Status, c.key = StatusFail, "ended"
		c.Summary = fmt.Sprintf("Security support for %s ended on %s.", name, end.Format("2006-01-02"))
		c.Fix = fix
	case in.OSEndOfLife:
		c.Status, c.key = StatusFail, "ended"
		c.Summary = "The vulnerability scanner reports that " + name + " no longer gets security fixes."
		c.Fix = fix
	case known && end.Sub(now) < 90*24*time.Hour:
		c.Status, c.key = StatusWarn, "soon"
		c.Summary = fmt.Sprintf("Security support for %s ends on %s.", name, end.Format("2006-01-02"))
		c.Fix = fix
	case known:
		c.Status = StatusOK
		c.Summary = fmt.Sprintf("%s gets security fixes until %s.", name, end.Format("2006-01-02"))
	default:
		return skip(c, "No end-of-support date is known for "+name+". On Debian and Ubuntu, installing `distro-info-data` provides it.")
	}
	return c
}

func checkCVE(in Inputs) Check {
	c := Check{ID: "cve_urgent", Group: GroupUpdates, Title: "Known vulnerabilities"}
	if !in.CVEScanned {
		return skip(c, "This host has not been scanned for known vulnerabilities yet. Start a scan on the Security page.")
	}
	if in.CVEUrgent == 0 {
		c.Status, c.Summary = StatusOK, "The last scan found nothing urgent."
		return c
	}
	c.Status, c.key = StatusFail, "urgent"
	c.Summary = plural(in.CVEUrgent, "package has", "packages have") + " urgent vulnerabilities."
	c.Fix = "Open the Security page: upgrade the packages, or acknowledge there the findings that do not apply to this host."
	return c
}

// --- Network ---

func checkFirewall(ctx context.Context, h host) Check {
	c := Check{ID: "firewall", Group: GroupNetwork, Title: "Host firewall"}
	if out, err := h.run(ctx, "ufw", "status"); err == nil && strings.Contains(out, "Status: active") {
		c.Status, c.Summary = StatusOK, "ufw is active."
		return c
	}
	if out, _ := h.run(ctx, "systemctl", "is-active", "firewalld"); strings.TrimSpace(out) == "active" {
		c.Status, c.Summary = StatusOK, "firewalld is active."
		return c
	}
	out, err := h.run(ctx, "nft", "list", "ruleset")
	if err == nil && nftFiltersInput(out) {
		c.Status, c.Summary = StatusOK, "nftables rules filter incoming traffic."
		return c
	}
	if err != nil && !errors.Is(err, errMissing) {
		return skip(c, "Could not read the firewall rules (the panel needs root for this check).")
	}
	c.Status, c.key = StatusWarn, "none"
	c.Summary = "Nothing on this host filters incoming connections: every listening service is reachable by whoever can reach the host."
	c.Fix = "Enable ufw on the Firewall page (allow SSH and the panel's port first). " +
		"If a firewall in front of the host (cloud security group, router) already does this, acknowledge it with that as the reason."
	return c
}

// nftFiltersInput reports whether the ruleset has an input chain that drops
// or rejects something. Docker's own chains only touch forwarding.
func nftFiltersInput(ruleset string) bool {
	in := false
	for _, line := range strings.Split(ruleset, "\n") {
		l := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(l, "chain "):
			in = false
		case strings.Contains(l, "hook input"):
			in = true
			if strings.Contains(l, "policy drop") {
				return true
			}
		case in && (strings.Contains(l, " drop") || strings.Contains(l, "reject") || l == "drop"):
			return true
		}
	}
	return false
}

// listener is one socket bound to a non-loopback address.
type listener struct {
	Proto, Addr string
	Port        int
	Process     string
}

var procRe = regexp.MustCompile(`users:\(\("([^"]+)"`)

func listListeners(ctx context.Context, h host) ([]listener, error) {
	out, err := h.run(ctx, "ss", "-H", "-ltnup")
	if err != nil {
		return nil, err
	}
	return parseListeners(out), nil
}

// parseListeners reads `ss -H -ltnup`, keeping sockets reachable from
// outside the host, one per protocol and port.
func parseListeners(ss string) []listener {
	var out []listener
	seen := map[string]bool{}
	for _, line := range strings.Split(ss, "\n") {
		f := strings.Fields(line)
		if len(f) < 5 {
			continue
		}
		i := strings.LastIndex(f[4], ":")
		if i < 0 {
			continue
		}
		port, err := strconv.Atoi(f[4][i+1:])
		if err != nil {
			continue
		}
		addr := strings.Trim(f[4][:i], "[]")
		if j := strings.Index(addr, "%"); j >= 0 {
			if addr[j+1:] == "lo" {
				continue
			}
			addr = addr[:j]
		}
		if ip := net.ParseIP(addr); ip != nil && ip.IsLoopback() {
			continue
		}
		key := f[0] + "/" + strconv.Itoa(port)
		if seen[key] {
			continue
		}
		seen[key] = true
		l := listener{Proto: f[0], Addr: addr, Port: port}
		if m := procRe.FindStringSubmatch(line); m != nil {
			l.Process = m[1]
		}
		out = append(out, l)
	}
	sort.Slice(out, func(a, b int) bool {
		if out[a].Port != out[b].Port {
			return out[a].Port < out[b].Port
		}
		return out[a].Proto < out[b].Proto
	})
	return out
}

// Services that are meant for the local machine or a private network and are
// routinely found, and abused, when left open. bad marks the ones that hand
// over the host or send credentials in the clear.
var riskyPorts = map[int]struct {
	name string
	bad  bool
}{
	21:    {"FTP (passwords in the clear)", true},
	23:    {"Telnet (passwords in the clear)", true},
	111:   {"rpcbind", false},
	139:   {"SMB", false},
	445:   {"SMB", false},
	2375:  {"Docker API without TLS: root on the host for anyone who connects", true},
	2379:  {"etcd", false},
	3306:  {"MySQL/MariaDB", false},
	3389:  {"RDP", false},
	5432:  {"PostgreSQL", false},
	5900:  {"VNC", false},
	5984:  {"CouchDB", false},
	6379:  {"Redis", false},
	9200:  {"Elasticsearch", false},
	11211: {"memcached", false},
	27017: {"MongoDB", false},
}

func checkExposed(ls []listener, err error) Check {
	c := Check{ID: "exposed_services", Group: GroupNetwork, Title: "Services open to the network"}
	if err != nil {
		return skip(c, "Could not list listening sockets (`ss` is missing or failed).")
	}
	var risky, keys []string
	bad := false
	for _, l := range ls {
		line := fmt.Sprintf("%s %d", l.Proto, l.Port)
		if l.Process != "" {
			line += " (" + l.Process + ")"
		}
		if r, ok := riskyPorts[l.Port]; ok && l.Proto == "tcp" {
			risky = append(risky, line+": "+r.name)
			keys = append(keys, strconv.Itoa(l.Port))
			bad = bad || r.bad
		} else {
			c.Details = append(c.Details, line)
		}
	}
	if len(risky) == 0 {
		c.Status = StatusOK
		c.Summary = plural(len(ls), "port listens", "ports listen") + " beyond this host; none of them is a service that should stay private."
		return c
	}
	c.Status, c.key = StatusWarn, strings.Join(keys, ",")
	if bad {
		c.Status = StatusFail
	}
	c.Details = append(risky, c.Details...)
	c.Summary = plural(len(risky), "service that belongs", "services that belong") + " on a private network listens on all interfaces."
	c.Fix = "Bind it to 127.0.0.1 or a private address (for Docker: publish as `127.0.0.1:PORT:PORT`), or block the port in the firewall. " +
		"If it has to be reachable and is protected, acknowledge it with the reason."
	return c
}

// Ports that normally speak TLS from the first byte. Others are not probed:
// a TLS hello to a service that expects something else just fills its log.
var tlsPorts = []int{443, 465, 636, 853, 993, 995, 5671, 6443, 8443, 8883, 9443}

func checkCerts(ctx context.Context, h host, ls []listener, panelPort int, now time.Time) Check {
	c := Check{ID: "certificates", Group: GroupNetwork, Title: "TLS certificates"}
	type found struct {
		where string
		cert  *x509.Certificate
	}
	var certs []found
	probe := map[int]bool{}
	for _, l := range ls {
		if l.Proto == "tcp" && (slices.Contains(tlsPorts, l.Port) || l.Port == panelPort) {
			probe[l.Port] = true
		}
	}
	for _, port := range slices.Sorted(func(yield func(int) bool) {
		for p := range probe {
			if !yield(p) {
				return
			}
		}
	}) {
		if cert, err := h.tlsCert(ctx, net.JoinHostPort("127.0.0.1", strconv.Itoa(port))); err == nil {
			certs = append(certs, found{"port " + strconv.Itoa(port), cert})
		}
	}
	for _, path := range h.glob("/etc/letsencrypt/live/*/cert.pem") {
		if b, err := h.read(path); err == nil {
			if block, _ := pem.Decode(b); block != nil {
				if cert, err := x509.ParseCertificate(block.Bytes); err == nil {
					certs = append(certs, found{filepath.Base(filepath.Dir(path)) + " (Let's Encrypt)", cert})
				}
			}
		}
	}
	if len(certs) == 0 {
		return skip(c, "No TLS certificates found on this host's listeners or under /etc/letsencrypt.")
	}
	var keys []string
	worst := StatusOK
	for _, f := range certs {
		left := f.cert.NotAfter.Sub(now)
		name := f.cert.Subject.CommonName
		if len(f.cert.DNSNames) > 0 {
			name = f.cert.DNSNames[0]
		}
		line := fmt.Sprintf("%s: %s, valid until %s", f.where, name, f.cert.NotAfter.Format("2006-01-02"))
		switch {
		case left <= 0:
			worst = StatusFail
			keys = append(keys, f.where+":expired")
			line += " (EXPIRED)"
		case left < 14*24*time.Hour:
			if worst == StatusOK {
				worst = StatusWarn
			}
			keys = append(keys, f.where+":soon")
			line += fmt.Sprintf(" (%d days left)", int(left.Hours()/24))
		}
		c.Details = append(c.Details, line)
	}
	c.Status = worst
	switch worst {
	case StatusOK:
		c.Summary = plural(len(certs), "certificate", "certificates") + " found, none expires within 14 days."
	case StatusWarn:
		c.Summary = "A certificate expires within 14 days."
	default:
		c.Summary = "A certificate has expired: clients now see errors or refuse to connect."
	}
	if worst != StatusOK {
		c.key = strings.Join(keys, ",")
		c.Fix = "Renew it. For Let's Encrypt, check that the renewal timer runs (`systemctl list-timers | grep -i certbot`) and try `certbot renew --dry-run`."
	}
	return c
}

func checkTimeSync(ctx context.Context, h host) Check {
	c := Check{ID: "time_sync", Group: GroupNetwork, Title: "Clock synchronisation"}
	out, err := h.run(ctx, "timedatectl", "show", "-p", "NTPSynchronized", "--value")
	if err != nil {
		return skip(c, "Could not ask timedatectl.")
	}
	if strings.TrimSpace(out) == "yes" {
		c.Status, c.Summary = StatusOK, "The clock is synchronised."
		return c
	}
	c.Status, c.key = StatusWarn, "off"
	c.Summary = "The clock is not synchronised. A drifting clock breaks TLS, two-factor codes and makes logs hard to line up."
	c.Fix = "Run `timedatectl set-ntp true` (or install chrony)."
	return c
}

// --- Recovery ---

const backupMaxAge = 30 * 24 * time.Hour

func checkBackups(in Inputs, now time.Time) Check {
	c := Check{ID: "backups", Group: GroupRecovery, Title: "Backup of the panel's state"}
	if !in.BackupsKnown {
		return skip(c, "Could not list backups.")
	}
	const fix = "Turn on the schedule on the Backup page (or create one by hand) and copy backups off this host: one that lives only here is lost with the disk."
	switch {
	case in.Backups == 0:
		c.Status, c.key, c.Fix = StatusWarn, "none", fix
		c.Summary = "There is no backup of the panel's settings, users and stacks."
	case now.Sub(in.LastBackup) > backupMaxAge:
		c.Status, c.key, c.Fix = StatusWarn, "old", fix
		c.Summary = fmt.Sprintf("The newest backup is %d days old.", int(now.Sub(in.LastBackup).Hours()/24))
	default:
		c.Status = StatusOK
		c.Summary = "The newest backup is from " + in.LastBackup.Format("2006-01-02") + "."
	}
	return c
}

func checkImages(in Inputs) Check {
	c := Check{ID: "container_images", Group: GroupRecovery, Title: "Age of running container images"}
	if !in.DockerAvailable {
		return skip(c, "Docker is not running on this host.")
	}
	if len(in.OldImages) == 0 {
		c.Status, c.Summary = StatusOK, "Every running container uses an image built within the last 6 months."
		return c
	}
	var keys []string
	for _, o := range in.OldImages {
		c.Details = append(c.Details, fmt.Sprintf("%s: %s, built %d days ago", o.Container, o.Image, o.AgeDays))
		keys = append(keys, o.Container)
	}
	sort.Strings(keys)
	c.Status, c.key = StatusWarn, strings.Join(keys, ",")
	c.Summary = plural(len(in.OldImages), "running container uses", "running containers use") +
		" an image built more than 6 months ago. Whatever was fixed upstream since is not in it."
	c.Fix = "Pull a newer image and recreate the container (Stacks → Deploy, or `docker compose pull && docker compose up -d`). " +
		"Pinned on purpose? Acknowledge it with the reason and a date to look again."
	return c
}
