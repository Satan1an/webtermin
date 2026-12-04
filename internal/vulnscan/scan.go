package vulnscan

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// fragmentFiles is everything Trivy needs to identify the OS and list its
// packages. Scanning this copy instead of / takes seconds, not minutes, and
// keeps Trivy away from the rest of the filesystem.
var fragmentFiles = []string{
	"/etc/os-release", "/usr/lib/os-release", "/etc/debian_version", "/etc/lsb-release",
	"/etc/redhat-release", "/etc/centos-release", "/etc/rocky-release", "/etc/almalinux-release",
	"/etc/fedora-release", "/etc/oracle-release", "/etc/system-release", "/etc/alpine-release",
	"/var/lib/dpkg/status",
	"/var/lib/rpm/rpmdb.sqlite", "/var/lib/rpm/Packages", "/var/lib/rpm/Packages.db",
	"/usr/lib/sysimage/rpm/rpmdb.sqlite", "/usr/lib/sysimage/rpm/Packages", "/usr/lib/sysimage/rpm/Packages.db",
	"/lib/apk/db/installed",
}

const maxFragmentFile = 1 << 30

func buildFragment(dst string) error {
	copied := 0
	for _, p := range fragmentFiles {
		if err := copyFile(p, filepath.Join(dst, p)); err == nil {
			copied++
		}
	}
	if copied == 0 {
		return errors.New("no package database found on this host")
	}
	return nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src) // #nosec G304 -- fixed list of system files
	if err != nil {
		return err
	}
	defer in.Close()
	if fi, err := in.Stat(); err != nil || !fi.Mode().IsRegular() {
		return errors.New("not a regular file")
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600) // #nosec G304
	if err != nil {
		return err
	}
	_, err = io.Copy(out, io.LimitReader(in, maxFragmentFile))
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	return err
}

// scan runs whichever engine is available (the offline one wins: it sends
// nothing out) and stores the report.
func (s *Scanner) scan(ctx context.Context, refreshDB bool) error {
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return err
	}
	var rep *Report
	var err error
	if bin, _ := s.trivyPath(); bin != "" {
		rep, err = s.scanTrivy(ctx, bin, refreshDB)
	} else {
		rep, err = s.scanOSV(ctx)
	}
	if err != nil {
		return err
	}
	s.addEPSS(ctx, rep)
	b, _ := json.Marshal(rep)
	tmp := s.reportPath() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.reportPath()); err != nil {
		return err
	}
	s.mu.Lock()
	prev := s.view
	s.report = rep
	s.pruneAcksLocked()
	s.refreshViewLocked()
	cur := s.view
	s.mu.Unlock()
	if s.OnReport != nil {
		s.OnReport(prev, cur)
	}
	return nil
}

func (s *Scanner) scanTrivy(ctx context.Context, bin string, refreshDB bool) (*Report, error) {
	work, err := os.MkdirTemp(s.dir, "scan-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(work)
	frag := filepath.Join(work, "rootfs")
	if err := buildFragment(frag); err != nil {
		return nil, err
	}

	haveDB := !s.dbDownloadedAt().IsZero()
	args := []string{"rootfs", "--no-progress", "--disable-telemetry", "--skip-version-check",
		"--scanners", "vuln", "--pkg-types", "os", "--format", "json",
		"--timeout", "20m", "--cache-dir", s.cacheDir(), "--output", filepath.Join(work, "out.json")}
	if haveDB && !refreshDB {
		args = append(args, "--skip-db-update")
		s.setStage("scanning packages")
	} else {
		s.setStage("updating the vulnerability database (about 90 MB), then scanning")
	}
	cmd := exec.CommandContext(ctx, bin, append(args, frag)...) // #nosec G204 -- fixed argv, our own binary path
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("trivy: %w: %s", err, tail(stderr.String(), 400))
	}
	raw, err := os.ReadFile(filepath.Join(work, "out.json")) // #nosec G304
	if err != nil {
		return nil, err
	}

	s.setStage("ranking findings")
	kev, kevOK := s.loadKEV(ctx)
	rep, err := buildReport(raw, kev, s.listen(ctx))
	if err != nil {
		return nil, err
	}
	rep.ScannedAt = time.Now().UTC()
	rep.KEV = kevOK
	rep.DBUpdatedAt = s.dbMeta().UpdatedAt
	return rep, nil
}

func tail(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		s = "…" + s[len(s)-n:]
	}
	return s
}
