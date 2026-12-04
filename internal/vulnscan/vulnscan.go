// Package vulnscan checks the host's installed OS packages against known CVEs.
//
// The matching itself is done by Trivy, run as an external tool: linking it in
// would add hundreds of modules to the panel. The panel hands Trivy only a
// small fragment (os-release + the package database), never the whole
// filesystem, and then ranks the findings: is the CVE exploited in the wild
// (CISA KEV), does the package own a network-facing process, is there a fix.
package vulnscan

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	StateIdle       = "idle"
	StateInstalling = "installing"
	StateScanning   = "scanning"

	// dbMaxAge is how old the vulnerability database may get before a
	// scheduled scan downloads it again. The download is ~90 MB and rewrites
	// ~2 GB on disk, so it is not done daily by default.
	defaultDBMaxAge = 7 * 24 * time.Hour
	rescanEvery     = 24 * time.Hour
	scanTimeout     = 30 * time.Minute
)

var ErrBusy = errors.New("another scan or install is already running")

// Tool describes the scanner binary.
type Tool struct {
	Installed bool   `json:"installed"`
	Managed   bool   `json:"managed"`   // downloaded by the panel (vs. found on PATH)
	Supported bool   `json:"supported"` // the panel can download it for this CPU
	Version   string `json:"version"`   // version the panel installs
	NeedBytes uint64 `json:"need_bytes"`
	FreeBytes uint64 `json:"free_bytes"`
	// Blockers are the reasons the panel refuses to install the scanner on
	// this host; Warnings do not stop it. Both are shown to the admin as is.
	Blockers []string `json:"blockers"`
	Warnings []string `json:"warnings"`
}

// Summary is the part of a report cheap enough for the dashboard.
type Summary struct {
	ScannedAt time.Time `json:"scanned_at"`
	OS        string    `json:"os"`
	Urgent    int       `json:"urgent"`
	Planned   int       `json:"planned"`
	Watch     int       `json:"watch"`
}

// Online describes the light engine (see osv.go).
type Online struct {
	Supported bool `json:"supported"` // this OS is covered
	// Allowed is set once an admin has started a scan by hand: from then on
	// scheduled scans may send the package list to osv.dev too.
	Allowed bool `json:"allowed"`
}

type Status struct {
	Tool    Tool     `json:"tool"`
	Online  Online   `json:"online"`
	Engine  string   `json:"engine"` // what the next scan will use: trivy, osv or ""
	State   string   `json:"state"`
	Stage   string   `json:"stage,omitempty"` // what the running job is doing
	Error   string   `json:"error,omitempty"` // why the last job failed
	Auto    bool     `json:"auto"`            // scheduled scans are on
	Summary *Summary `json:"summary,omitempty"`
}

type Scanner struct {
	dir      string
	log      *slog.Logger
	dbMaxAge time.Duration // <0: no scheduled scans
	client   *http.Client

	// OnReport is called after each successful scan with the previous report
	// (nil on the first one). Set it before Run.
	OnReport func(prev, cur *Report)

	mu      sync.Mutex
	state   string
	stage   string
	lastErr string
	report  *Report // as scanned
	view    *Report // report with acknowledgements applied: what callers see
	acks    map[string]Ack

	// Overridable in tests.
	pkgDBs  []string
	listen  func(context.Context) map[string]bool
	kevURL  string
	epssURL string
	relBase string
	osvBase string

	osRelease  string
	dpkgStatus string
}

// New keeps everything under <dataDir>/vulnscan. intervalHours is how often
// the database is refreshed by scheduled scans: 0 = weekly, <0 = manual only.
func New(dataDir string, intervalHours int, log *slog.Logger) *Scanner {
	s := &Scanner{
		dir: filepath.Join(dataDir, "vulnscan"), log: log, state: StateIdle,
		dbMaxAge: defaultDBMaxAge,
		client:   &http.Client{Timeout: 15 * time.Minute},
		pkgDBs:   []string{"/var/lib/dpkg/status", "/var/lib/rpm/rpmdb.sqlite", "/usr/lib/sysimage/rpm/rpmdb.sqlite", "/lib/apk/db/installed"},
		listen:   exposedPackages,
		kevURL:   kevURL,
		epssURL:  epssURL,
		relBase:  "https://github.com/aquasecurity/trivy/releases/download",
		osvBase:  osvAPI, osRelease: "/etc/os-release", dpkgStatus: "/var/lib/dpkg/status",
	}
	switch {
	case intervalHours < 0:
		s.dbMaxAge = -1
	case intervalHours > 0:
		s.dbMaxAge = time.Duration(intervalHours) * time.Hour
	}
	if b, err := os.ReadFile(s.reportPath()); err == nil {
		var r Report
		if json.Unmarshal(b, &r) == nil {
			s.report = &r
		}
	}
	s.loadAcks()
	s.refreshViewLocked()
	return s
}

func (s *Scanner) reportPath() string { return filepath.Join(s.dir, "report.json") }
func (s *Scanner) managedBin() string { return filepath.Join(s.dir, "bin", "trivy") }
func (s *Scanner) cacheDir() string   { return filepath.Join(s.dir, "cache") }
func (s *Scanner) allowPath() string  { return filepath.Join(s.dir, "online-allowed") }

func (s *Scanner) onlineAllowed() bool {
	_, err := os.Stat(s.allowPath())
	return err == nil
}

// engine says what a scan would use right now: the offline scanner if it is
// installed, else the online check where the OS is covered.
func (s *Scanner) engine() string {
	if p, _ := s.trivyPath(); p != "" {
		return EngineTrivy
	}
	if _, _, ok := s.onlineTarget(); ok {
		return EngineOSV
	}
	return ""
}

// trivyPath prefers the binary the panel installed (pinned and checksummed)
// over whatever is on PATH.
func (s *Scanner) trivyPath() (path string, managed bool) {
	if fi, err := os.Stat(s.managedBin()); err == nil && fi.Mode().IsRegular() {
		return s.managedBin(), true
	}
	if p, err := exec.LookPath("trivy"); err == nil {
		return p, false
	}
	return "", false
}

func (s *Scanner) Status() Status {
	path, managed := s.trivyPath()
	_, supported := trivyAssets[archKey()]
	free := freeBytes(s.dir)
	_, _, online := s.onlineTarget()
	blockers, warnings := preflight(archKey(), free, totalRAM())
	s.mu.Lock()
	defer s.mu.Unlock()
	st := Status{
		Tool: Tool{Installed: path != "", Managed: managed, Supported: supported,
			Version: TrivyVersion, NeedBytes: needBytes, FreeBytes: free,
			Blockers: blockers, Warnings: warnings},
		Online: Online{Supported: online, Allowed: s.onlineAllowed()}, Engine: s.engine(),
		State: s.state, Stage: s.stage, Error: s.lastErr, Auto: s.dbMaxAge > 0,
	}
	if s.view != nil {
		sum := s.view.Summary
		st.Summary = &sum
	}
	return st
}

// Report returns the last report with acknowledgements applied, or nil if the
// host was never scanned. Callers must not modify it.
func (s *Scanner) Report() *Report {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.view
}

func (s *Scanner) begin(state, stage string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state != StateIdle {
		return ErrBusy
	}
	s.state, s.stage, s.lastErr = state, stage, ""
	return nil
}

func (s *Scanner) setStage(stage string) {
	s.mu.Lock()
	s.stage = stage
	s.mu.Unlock()
}

func (s *Scanner) end(what string, err error) {
	s.mu.Lock()
	s.state, s.stage = StateIdle, ""
	if err != nil {
		s.lastErr = err.Error()
	}
	s.mu.Unlock()
	if err != nil {
		s.log.Warn("vulnscan: "+what+" failed", "err", err)
	}
}

// StartInstall downloads Trivy in the background and runs the first scan.
// Progress and failures are reported through Status.
func (s *Scanner) StartInstall() error {
	if blockers, _ := preflight(archKey(), freeBytes(s.dir), totalRAM()); len(blockers) > 0 {
		return errors.New(strings.Join(blockers, " "))
	}
	if err := s.begin(StateInstalling, "downloading Trivy "+TrivyVersion); err != nil {
		return err
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), scanTimeout)
		defer cancel()
		err := s.install(ctx)
		if err == nil {
			err = s.scan(ctx, true)
		}
		s.end("install", err)
	}()
	return nil
}

// StartScan runs a scan in the background. refreshDB lets Trivy update its
// database first if it is stale. byAdmin marks a scan an admin asked for: on
// a host without the offline scanner that is the consent to send the package
// list to osv.dev, and it is remembered for scheduled scans.
func (s *Scanner) StartScan(refreshDB, byAdmin bool) error {
	eng := s.engine()
	switch {
	case eng == "":
		return errors.New("no scanner for this OS: the online check covers Debian and Ubuntu, the offline scanner is not installed")
	case eng == EngineOSV && !byAdmin && !s.onlineAllowed():
		return errors.New("the online check has not been allowed yet")
	}
	if err := s.begin(StateScanning, "starting"); err != nil {
		return err
	}
	if eng == EngineOSV && byAdmin {
		if err := os.MkdirAll(s.dir, 0o700); err == nil {
			_ = os.WriteFile(s.allowPath(), nil, 0o600)
		}
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), scanTimeout)
		defer cancel()
		s.end("scan", s.scan(ctx, refreshDB))
	}()
	return nil
}

// Uninstall removes the managed binary and the database (about 2 GB). The
// last report is kept so the page still shows what was found.
func (s *Scanner) Uninstall() error {
	if err := s.begin(StateInstalling, "removing"); err != nil {
		return err
	}
	err := errors.Join(os.RemoveAll(filepath.Join(s.dir, "bin")), os.RemoveAll(s.cacheDir()))
	s.end("uninstall", err)
	return err
}

// Run schedules scans until ctx ends: once a day, and shortly after the
// package database changes (an upgrade should clear its findings without
// waiting a day). Only a stale database triggers a download.
func (s *Scanner) Run(ctx context.Context) {
	if s.dbMaxAge < 0 {
		return
	}
	t := time.NewTicker(10 * time.Minute)
	defer t.Stop()
	for {
		s.tick(time.Now())
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (s *Scanner) tick(now time.Time) {
	s.expireAcks(now)
	eng := s.engine()
	if eng == "" || (eng == EngineOSV && !s.onlineAllowed()) {
		return
	}
	rep := s.Report()
	due := rep == nil || now.Sub(rep.ScannedAt) > rescanEvery
	if !due {
		for _, p := range s.pkgDBs {
			// A minute of slack: dpkg touches its status file several times per run.
			if fi, err := os.Stat(p); err == nil && fi.ModTime().After(rep.ScannedAt) && now.Sub(fi.ModTime()) > time.Minute {
				due = true
			}
		}
	}
	if !due {
		return
	}
	dbAt := s.dbDownloadedAt()
	_ = s.StartScan(dbAt.IsZero() || now.Sub(dbAt) > s.dbMaxAge, false)
}

type dbMeta struct {
	UpdatedAt    time.Time
	DownloadedAt time.Time
}

func (s *Scanner) dbMeta() dbMeta {
	var m dbMeta
	if b, err := os.ReadFile(filepath.Join(s.cacheDir(), "db", "metadata.json")); err == nil {
		_ = json.Unmarshal(b, &m)
	}
	return m
}

func (s *Scanner) dbDownloadedAt() time.Time {
	if _, err := os.Stat(filepath.Join(s.cacheDir(), "db", "trivy.db")); err != nil {
		return time.Time{}
	}
	return s.dbMeta().DownloadedAt
}
