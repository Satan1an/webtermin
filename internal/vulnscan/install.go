package vulnscan

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"

	"github.com/shirou/gopsutil/v3/disk"
	"github.com/shirou/gopsutil/v3/mem"
)

// TrivyVersion is pinned together with the checksums below: the panel runs
// this binary as root, so it must be exactly the release that was reviewed,
// not "latest". Bump both when updating.
const TrivyVersion = "0.76.2"

// Checksums from trivy_<version>_checksums.txt of the GitHub release.
var trivyAssets = map[string]struct{ name, sha256 string }{
	"amd64": {"Linux-64bit", "bc0fc726e017b8927a62b2d3531d7a84ee01769daf5c99ed866dced54089fdbf"},
	"arm64": {"Linux-ARM64", "ab9d51f86e6a5fb936f605faff6b593ac51bc378fff4d3e8b9d58358b9c367c3"},
	"arm":   {"Linux-ARM", "d02eef09f9855334cfcc89f705e191ee1d9cc56d624a216f32769a3c1b23372a"},
}

const (
	// needBytes is what must be free before installing: the database is
	// ~1.9 GB unpacked, plus its ~90 MB download and the ~150 MB binary.
	needBytes = 3 << 30

	maxArchive = 200 << 20
	maxBinary  = 500 << 20
)

// lowRAM is where a scan starts to compete with the host's own services:
// Trivy maps its 1.9 GB database and needs a few hundred MB while matching.
const lowRAM = 1 << 30

func archKey() string { return runtime.GOARCH }

func totalRAM() uint64 {
	if m, err := mem.VirtualMemory(); err == nil {
		return m.Total
	}
	return 0
}

// preflight says whether this host can run the scanner and why not. A zero
// free or ram means "unknown" and is not held against the host.
func preflight(arch string, free, ram uint64) (blockers, warnings []string) {
	blockers, warnings = []string{}, []string{}
	if _, ok := trivyAssets[arch]; !ok {
		blockers = append(blockers, fmt.Sprintf(
			"There is no Trivy build for this CPU (%s). Install Trivy yourself and put it on PATH.", arch))
	}
	if free != 0 && free < needBytes {
		blockers = append(blockers, fmt.Sprintf(
			"Not enough disk space: the vulnerability database takes about 2 GB unpacked, so %d GB must be free; %.1f GB is.",
			needBytes>>30, float64(free)/(1<<30)))
	}
	if ram != 0 && ram < lowRAM {
		warnings = append(warnings, fmt.Sprintf(
			"This host has %.0f MB of memory. A scan needs a few hundred MB for a minute or two and may slow other services or be stopped by the kernel.",
			float64(ram)/(1<<20)))
	}
	return blockers, warnings
}

// freeBytes reports free space on the filesystem holding dir (or its nearest
// existing parent); 0 if it cannot be determined.
func freeBytes(dir string) uint64 {
	for d := dir; ; d = filepath.Dir(d) {
		if u, err := disk.Usage(d); err == nil {
			return u.Free
		}
		if d == filepath.Dir(d) {
			return 0
		}
	}
}

func (s *Scanner) install(ctx context.Context) error {
	asset := trivyAssets[archKey()]
	url := fmt.Sprintf("%s/v%s/trivy_%s_%s.tar.gz", s.relBase, TrivyVersion, TrivyVersion, asset.name)
	binDir := filepath.Dir(s.managedBin())
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		return err
	}

	archive, err := os.CreateTemp(binDir, "download-*")
	if err != nil {
		return err
	}
	defer os.Remove(archive.Name())
	defer archive.Close()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return fmt.Errorf("download Trivy: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download Trivy: %s", resp.Status)
	}
	sum := sha256.New()
	n, err := io.Copy(io.MultiWriter(archive, sum), io.LimitReader(resp.Body, maxArchive+1))
	if err != nil {
		return fmt.Errorf("download Trivy: %w", err)
	}
	if n > maxArchive {
		return errors.New("download Trivy: archive is larger than expected")
	}
	// Verify before unpacking anything.
	if got := hex.EncodeToString(sum.Sum(nil)); got != asset.sha256 {
		return fmt.Errorf("the Trivy download does not match the pinned checksum (got %s); nothing was installed", got)
	}

	s.setStage("unpacking")
	if _, err := archive.Seek(0, io.SeekStart); err != nil {
		return err
	}
	return extractBinary(archive, s.managedBin())
}

// extractBinary writes the "trivy" entry of a .tar.gz to dst, ignoring every
// other entry (so entry names never become paths).
func extractBinary(r io.Reader, dst string) error {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return errors.New("no trivy binary in the archive")
		}
		if err != nil {
			return err
		}
		if h.Name != "trivy" || h.Typeflag != tar.TypeReg {
			continue
		}
		tmp := dst + ".tmp"
		f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o700)
		if err != nil {
			return err
		}
		n, err := io.Copy(f, io.LimitReader(tr, maxBinary+1))
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err == nil && n > maxBinary {
			err = errors.New("trivy binary is larger than expected")
		}
		if err != nil {
			os.Remove(tmp)
			return err
		}
		return os.Rename(tmp, dst)
	}
}
