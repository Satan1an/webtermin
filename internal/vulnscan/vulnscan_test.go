package vulnscan

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func fixture(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/trivy-debian12.json")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func find(t *testing.T, r *Report, name string) Package {
	t.Helper()
	for _, p := range r.Packages {
		if p.Name == name {
			return p
		}
	}
	t.Fatalf("package %s not in report", name)
	return Package{}
}

func TestBuildReport_GroupsBySourceAndRanks(t *testing.T) {
	rep, err := buildReport(fixture(t), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rep.OS != "debian 12.4" {
		t.Errorf("OS = %q", rep.OS)
	}
	if got := rep.Urgent + rep.Planned + rep.Watch; got != len(rep.Packages) {
		t.Errorf("level counts %d != %d packages", got, len(rep.Packages))
	}

	// libc6 and libc-bin are one source package; their shared CVEs count once.
	glibc := find(t, rep, "glibc")
	if !slices.Equal(glibc.Binaries, []string{"libc-bin", "libc6"}) {
		t.Errorf("glibc binaries = %v", glibc.Binaries)
	}
	ids := map[string]bool{}
	for _, c := range glibc.CVEs {
		if ids[c.ID] {
			t.Errorf("glibc lists %s twice", c.ID)
		}
		ids[c.ID] = true
	}

	// A fixable critical is urgent wherever it is.
	if p := find(t, rep, "perl"); p.Level != LevelUrgent || p.Severity != "CRITICAL" || p.Fixed == "" {
		t.Errorf("perl = %s/%s fixed=%q, want urgent/CRITICAL with a fix", p.Level, p.Severity, p.Fixed)
	}
	// zlib's critical has no fix; only its fixable high counts, and zlib owns no listener.
	if p := find(t, rep, "zlib"); p.Level != LevelPlanned {
		t.Errorf("zlib = %s, want planned", p.Level)
	}
	// Fixable high, not network-facing: planned.
	if p := find(t, rep, "apt"); p.Level != LevelPlanned {
		t.Errorf("apt = %s, want planned", p.Level)
	}
	// Urgent packages sort first.
	if rep.Packages[0].Level != LevelUrgent {
		t.Errorf("first package is %s (%s)", rep.Packages[0].Name, rep.Packages[0].Level)
	}
}

func TestBuildReport_ExposureAndKEVRaiseLevel(t *testing.T) {
	base, _ := buildReport(fixture(t), nil, nil)
	bash := find(t, base, "bash")
	if bash.Level != LevelWatch || len(bash.CVEs) == 0 {
		t.Fatalf("fixture changed: bash = %s with %d CVEs, want an unfixed watch entry", bash.Level, len(bash.CVEs))
	}

	rep, err := buildReport(fixture(t), map[string]bool{bash.CVEs[0].ID: true}, map[string]bool{"libapt-pkg6.0": true})
	if err != nil {
		t.Fatal(err)
	}
	if p := find(t, rep, "apt"); p.Level != LevelUrgent || !p.Exposed {
		t.Errorf("exposed apt = %s exposed=%v, want urgent", p.Level, p.Exposed)
	}
	if p := find(t, rep, "bash"); p.Level != LevelUrgent || !p.KEV {
		t.Errorf("KEV bash = %s kev=%v, want urgent even without a fix", p.Level, p.KEV)
	}
	if got := NewUrgent(base, rep); len(got) != 2 {
		t.Errorf("NewUrgent = %d packages, want apt and bash", len(got))
	}
	if got := NewUrgent(rep, rep); len(got) != 0 {
		t.Errorf("an unchanged report must not alert again, got %d", len(got))
	}
	if got := NewUrgent(nil, base); len(got) != base.Urgent {
		t.Errorf("first report: NewUrgent = %d, want %d", len(got), base.Urgent)
	}
}

func TestBuildReport_UnknownOS(t *testing.T) {
	if _, err := buildReport([]byte(`{"Metadata":{"OS":{"Family":"none"}}}`), nil, nil); err == nil {
		t.Error("want an error when Trivy did not recognise the OS")
	}
}

func TestVersionLess(t *testing.T) {
	for _, c := range []struct{ a, b string }{
		{"2.6.1", "2.6.2"}, {"2.36-9+deb12u4", "2.36-9+deb12u13"}, {"1.9", "1.10"}, {"3.0.11", "3.0.11-1~deb12u2"},
	} {
		if !versionLess(c.a, c.b) || versionLess(c.b, c.a) {
			t.Errorf("want %s < %s", c.a, c.b)
		}
	}
}

func TestListeningPIDs(t *testing.T) {
	ss := `tcp   LISTEN 0 128      0.0.0.0:22       0.0.0.0:*    users:(("sshd",pid=701,fd=3))
tcp   LISTEN 0 511    127.0.0.1:6379     0.0.0.0:*    users:(("redis-server",pid=802,fd=6))
tcp   LISTEN 0 4096       [::1]:631         [::]:*    users:(("cupsd",pid=803,fd=7))
udp   UNCONN 0 0    127.0.0.53%lo:53      0.0.0.0:*    users:(("systemd-resolve",pid=804,fd=13))
tcp   LISTEN 0 511            *:443            *:*    users:(("nginx",pid=911,fd=6),("nginx",pid=910,fd=6))
tcp   LISTEN 0 128         [::]:22          [::]:*    users:(("sshd",pid=701,fd=4))
`
	if got := listeningPIDs(ss); !slices.Equal(got, []string{"701", "911", "910"}) {
		t.Errorf("pids = %v", got)
	}
}

func TestInContainer(t *testing.T) {
	const id = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	const other = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
	host := "0::/system.slice/webtermin.service"
	for cg, want := range map[string]bool{
		"0::/system.slice/docker.service":                                      false, // dockerd / docker-proxy
		"0::/system.slice/containerd.service":                                  false,
		"0::/system.slice/ssh.service":                                         false,
		"0::/system.slice/docker-" + id + ".scope":                             true,
		"12:pids:/docker/" + id:                                                true,
		"0::/kubepods.slice/kubepods-burstable.slice/cri-containerd-abc.scope": true,
		"0::/machine.slice/libpod-0123456789ab.scope":                          true,
	} {
		if inContainer(cg, host) != want {
			t.Errorf("inContainer(%q) = %v", cg, !want)
		}
	}
	// The panel itself in a container: its siblings are host processes to it,
	// containers started inside are still containers.
	self := "0::/docker/" + id + "/system.slice/webtermin.service"
	if inContainer("0::/docker/"+id+"/system.slice/ssh.service", self) {
		t.Error("sshd next to the panel in the same container was treated as a container process")
	}
	if !inContainer("0::/docker/"+id+"/docker/"+other, self) {
		t.Error("a nested container was not recognised")
	}
}

func testScanner(t *testing.T) *Scanner {
	t.Helper()
	s := New(t.TempDir(), 0, slog.New(slog.NewTextHandler(io.Discard, nil)))
	s.listen = func(context.Context) map[string]bool { return nil }
	// Nothing in a test may depend on, or talk about, the machine it runs on.
	s.osRelease, s.dpkgStatus = filepath.Join(s.dir, "no-os-release"), filepath.Join(s.dir, "no-status")
	s.osvBase, s.kevURL, s.epssURL = "http://127.0.0.1:1", "http://127.0.0.1:1", "http://127.0.0.1:1"
	return s
}

func tarball(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, body := range files {
		_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(body)), Typeflag: tar.TypeReg})
		_, _ = tw.Write([]byte(body))
	}
	_ = tw.Close()
	_ = gz.Close()
	return buf.Bytes()
}

func TestInstall_VerifiesChecksum(t *testing.T) {
	archive := tarball(t, map[string]string{"../../etc/evil": "x", "README.md": "docs", "trivy": "#!/bin/sh\n"})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(archive) }))
	defer srv.Close()

	saved := trivyAssets[archKey()]
	defer func() { trivyAssets[archKey()] = saved }()

	s := testScanner(t)
	s.relBase = srv.URL

	// Wrong checksum: nothing may be left behind.
	trivyAssets[archKey()] = struct{ name, sha256 string }{"Linux-64bit", strings.Repeat("0", 64)}
	if err := s.install(context.Background()); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Fatalf("want a checksum error, got %v", err)
	}
	if p, _ := s.trivyPath(); p == s.managedBin() {
		t.Fatal("binary installed despite a checksum mismatch")
	}

	sum := sha256.Sum256(archive)
	trivyAssets[archKey()] = struct{ name, sha256 string }{"Linux-64bit", hex.EncodeToString(sum[:])}
	if err := s.install(context.Background()); err != nil {
		t.Fatal(err)
	}
	if p, managed := s.trivyPath(); p != s.managedBin() || !managed {
		t.Fatalf("trivyPath = %q managed=%v", p, managed)
	}
	// Only the binary is unpacked, whatever else the archive names.
	entries, _ := os.ReadDir(filepath.Dir(s.managedBin()))
	if len(entries) != 1 {
		t.Errorf("bin dir has %d entries, want just trivy", len(entries))
	}
}

// fakeTrivy stands in for the real binary: it writes the fixture to --output
// and records its arguments.
func fakeTrivy(t *testing.T, s *Scanner) (argsFile string) {
	t.Helper()
	abs, _ := filepath.Abs("testdata/trivy-debian12.json")
	argsFile = filepath.Join(t.TempDir(), "args")
	script := "#!/bin/sh\necho \"$@\" >> " + argsFile + "\nwhile [ $# -gt 0 ]; do [ \"$1\" = --output ] && out=$2; shift; done\ncp " + abs + " \"$out\"\n"
	if err := os.MkdirAll(filepath.Dir(s.managedBin()), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.managedBin(), []byte(script), 0o700); err != nil { // #nosec G306
		t.Fatal(err)
	}
	return argsFile
}

func TestScan_EndToEndWithFakeTrivy(t *testing.T) {
	s := testScanner(t)
	argsFile := fakeTrivy(t, s)

	pkgdb := filepath.Join(t.TempDir(), "status")
	_ = os.WriteFile(pkgdb, []byte("Package: apt\n"), 0o600)
	saved := fragmentFiles
	fragmentFiles = []string{pkgdb}
	defer func() { fragmentFiles = saved }()

	kev := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"vulnerabilities":[{"cveID":"CVE-0000-0001"}]}`))
	}))
	defer kev.Close()
	s.kevURL = kev.URL

	var alerted int
	s.OnReport = func(prev, cur *Report) { alerted = len(NewUrgent(prev, cur)) }

	if err := s.scan(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	rep := s.Report()
	if rep == nil || len(rep.Packages) == 0 || !rep.KEV || rep.ScannedAt.IsZero() {
		t.Fatalf("report = %+v", rep)
	}
	if alerted != rep.Urgent || alerted == 0 {
		t.Errorf("OnReport saw %d new urgent packages, report has %d", alerted, rep.Urgent)
	}
	// No database yet, so the first run must let Trivy download it.
	if args, _ := os.ReadFile(argsFile); strings.Contains(string(args), "--skip-db-update") {
		t.Errorf("first scan skipped the database download: %s", args)
	}
	// The report survives a restart and the scratch directory is gone.
	if again := New(filepath.Dir(s.dir), 0, s.log); again.Report() == nil {
		t.Error("report was not persisted")
	}
	if left, _ := filepath.Glob(filepath.Join(s.dir, "scan-*")); len(left) != 0 {
		t.Errorf("scratch dirs left behind: %v", left)
	}

	// With a fresh database on disk a scheduled scan stays offline.
	dbDir := filepath.Join(s.cacheDir(), "db")
	_ = os.MkdirAll(dbDir, 0o700)
	_ = os.WriteFile(filepath.Join(dbDir, "trivy.db"), nil, 0o600)
	meta := `{"DownloadedAt":"` + time.Now().UTC().Format(time.RFC3339) + `"}`
	_ = os.WriteFile(filepath.Join(dbDir, "metadata.json"), []byte(meta), 0o600)
	if err := s.scan(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	args, _ := os.ReadFile(argsFile)
	if lines := strings.Split(strings.TrimSpace(string(args)), "\n"); !strings.Contains(lines[len(lines)-1], "--skip-db-update") {
		t.Errorf("second scan did not skip the database download: %s", lines[len(lines)-1])
	}
}

func TestStartScan_NotInstalledAndBusy(t *testing.T) {
	s := testScanner(t)
	t.Setenv("PATH", t.TempDir()) // no system trivy either
	if err := s.StartScan(true, true); err == nil {
		t.Error("want an error when the scanner is not installed")
	}
	if st := s.Status(); st.Tool.Installed || st.State != StateIdle || st.Summary != nil {
		t.Errorf("status = %+v", st)
	}
	_ = s.begin(StateScanning, "x")
	if err := s.Uninstall(); err != ErrBusy {
		t.Errorf("uninstall during a scan = %v, want ErrBusy", err)
	}
}

func TestPreflight(t *testing.T) {
	b, w := preflight("amd64", 10<<30, 4<<30)
	if len(b)+len(w) != 0 {
		t.Errorf("healthy host: blockers=%v warnings=%v", b, w)
	}
	b, w = preflight("riscv64", 1<<30, 512<<20)
	if len(b) != 2 || len(w) != 1 {
		t.Errorf("want 2 blockers (CPU, disk) and 1 warning (memory), got %v / %v", b, w)
	}
	// Unknown sizes are not a reason to refuse.
	if b, w = preflight("arm64", 0, 0); len(b)+len(w) != 0 {
		t.Errorf("unknown sizes: blockers=%v warnings=%v", b, w)
	}
}

func TestAcknowledge(t *testing.T) {
	s := testScanner(t)
	fakeTrivy(t, s)
	pkgdb := filepath.Join(t.TempDir(), "status")
	_ = os.WriteFile(pkgdb, []byte("Package: apt\n"), 0o600)
	saved := fragmentFiles
	fragmentFiles = []string{pkgdb}
	defer func() { fragmentFiles = saved }()

	var alerts []int
	s.OnReport = func(prev, cur *Report) { alerts = append(alerts, len(NewUrgent(prev, cur))) }
	if err := s.scan(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	before := s.Report()
	perl := find(t, before, "perl")
	var urgent []string
	for _, c := range perl.CVEs {
		if c.Level == LevelUrgent {
			urgent = append(urgent, c.ID)
		}
	}
	if perl.Level != LevelUrgent || len(urgent) == 0 {
		t.Fatalf("fixture changed: perl = %s with %d urgent CVEs", perl.Level, len(urgent))
	}

	if err := s.Acknowledge("perl", urgent, "  ", "admin", 0); err == nil {
		t.Error("an empty note must be refused")
	}
	if err := s.Acknowledge("perl", []string{"CVE-0000-0000"}, "why", "admin", 0); err == nil {
		t.Error("a CVE that is not a finding must be refused")
	}
	if err := s.Acknowledge("perl", urgent, " only used by apt, no untrusted input ", "admin", 0); err != nil {
		t.Fatal(err)
	}

	after := s.Report()
	p := find(t, after, "perl")
	if p.Level == LevelUrgent || p.Acked != len(urgent) || after.Urgent != before.Urgent-1 {
		t.Errorf("after ack: perl = %s acked=%d, urgent %d -> %d", p.Level, p.Acked, before.Urgent, after.Urgent)
	}
	for _, c := range p.CVEs {
		if slices.Contains(urgent, c.ID) && (c.Ack == nil || c.Ack.By != "admin" || c.Ack.Note != "only used by apt, no untrusted input") {
			t.Errorf("%s ack = %+v", c.ID, c.Ack)
		}
	}
	if st := s.Status(); st.Summary.Urgent != after.Urgent {
		t.Errorf("the dashboard summary still counts the acknowledged package: %+v", st.Summary)
	}
	// The scan result on disk is untouched: undoing an ack needs no rescan.
	if find(t, before, "perl").Level != LevelUrgent {
		t.Error("acknowledging modified the previous report in place")
	}

	// It survives a restart and a rescan, and a rescan does not alert again.
	again := New(filepath.Dir(s.dir), 0, s.log)
	if find(t, again.Report(), "perl").Acked != len(urgent) {
		t.Error("acknowledgements were not persisted")
	}
	if err := s.scan(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if find(t, s.Report(), "perl").Acked != len(urgent) || alerts[len(alerts)-1] != 0 {
		t.Errorf("after a rescan: acked=%d, new urgent alerts=%d", find(t, s.Report(), "perl").Acked, alerts[len(alerts)-1])
	}

	if err := s.Unacknowledge("perl", urgent); err != nil {
		t.Fatal(err)
	}
	if p := find(t, s.Report(), "perl"); p.Level != LevelUrgent || p.Acked != 0 {
		t.Errorf("after undo: perl = %s acked=%d", p.Level, p.Acked)
	}

	// An ack for a CVE that left the report (fixed) is dropped on the next scan.
	s.mu.Lock()
	s.acks[ackKey("perl", "CVE-1999-0001")] = Ack{Package: "perl", CVE: "CVE-1999-0001", Note: "x"}
	s.mu.Unlock()
	_ = s.Acknowledge("perl", urgent[:1], "keep", "admin", 0)
	if err := s.scan(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	n := len(s.acks)
	s.mu.Unlock()
	if n != 1 {
		t.Errorf("%d acknowledgements left, want only the live one", n)
	}
}
