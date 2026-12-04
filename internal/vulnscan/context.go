package vulnscan

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/Satan1an/webtermin/internal/packages"
)

// CISA's Known Exploited Vulnerabilities catalogue: CVEs with confirmed
// in-the-wild exploitation. Fetching it sends nothing about this host. This
// is CISA's own mirror on GitHub; www.cisa.gov refuses automated clients.
const kevURL = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"

const kevMaxAge = 24 * time.Hour

// loadKEV returns the exploited CVE ids, from a day-old cache when possible.
// ok=false means the catalogue was never fetched; the scan still works, just
// without that signal.
func (s *Scanner) loadKEV(ctx context.Context) (ids map[string]bool, ok bool) {
	path := filepath.Join(s.dir, "kev.json")
	if fi, err := os.Stat(path); err != nil || time.Since(fi.ModTime()) > kevMaxAge {
		if b, err := s.fetchKEV(ctx); err == nil {
			_ = os.WriteFile(path, b, 0o600)
		} else {
			s.log.Warn("vulnscan: KEV catalogue not refreshed", "err", err)
		}
	}
	b, err := os.ReadFile(path) // #nosec G304
	if err != nil {
		return nil, false
	}
	ids, err = parseKEV(b)
	return ids, err == nil
}

func (s *Scanner) fetchKEV(ctx context.Context) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.kevURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "webtermin")
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, &httpError{resp.Status}
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return nil, err
	}
	if _, err := parseKEV(b); err != nil {
		return nil, err
	}
	return b, nil
}

type httpError struct{ status string }

func (e *httpError) Error() string { return "unexpected response: " + e.status }

func parseKEV(b []byte) (map[string]bool, error) {
	var doc struct {
		Vulnerabilities []struct {
			CveID string `json:"cveID"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, err
	}
	ids := make(map[string]bool, len(doc.Vulnerabilities))
	for _, v := range doc.Vulnerabilities {
		ids[v.CveID] = true
	}
	return ids, nil
}

var pidRe = regexp.MustCompile(`pid=(\d+)`)

// exposedPackages returns the packages that own a process listening on a
// non-loopback address. Container processes are skipped: their binaries come
// from an image, not from a host package.
func exposedPackages(ctx context.Context) map[string]bool {
	out, err := exec.CommandContext(ctx, "ss", "-H", "-ltnup").Output()
	if err != nil {
		return nil
	}
	pkgs := map[string]bool{}
	owner := map[string]string{} // exe -> package
	self, _ := os.ReadFile("/proc/self/cgroup")
	for _, pid := range listeningPIDs(string(out)) {
		if cg, err := os.ReadFile("/proc/" + pid + "/cgroup"); err == nil && inContainer(string(cg), string(self)) { // #nosec G304
			continue
		}
		exe, err := os.Readlink("/proc/" + pid + "/exe")
		if err != nil {
			continue
		}
		exe = strings.TrimSuffix(exe, " (deleted)")
		name, known := owner[exe]
		if !known {
			name = packages.OwnerOf(ctx, exe)
			if name == "" {
				// Merged-/usr hosts may record the file under its old path.
				name = packages.OwnerOf(ctx, strings.TrimPrefix(exe, "/usr"))
			}
			owner[exe] = name
		}
		if name != "" {
			pkgs[name] = true
		}
	}
	return pkgs
}

// listeningPIDs extracts the pids of sockets bound to non-loopback addresses
// from `ss -H -ltnup` output.
func listeningPIDs(ss string) []string {
	var pids []string
	seen := map[string]bool{}
	for _, line := range strings.Split(ss, "\n") {
		f := strings.Fields(line)
		if len(f) < 5 || isLoopback(f[4]) {
			continue
		}
		for _, m := range pidRe.FindAllStringSubmatch(line, -1) {
			if !seen[m[1]] {
				seen[m[1]] = true
				pids = append(pids, m[1])
			}
		}
	}
	return pids
}

func isLoopback(addr string) bool {
	i := strings.LastIndex(addr, ":")
	if i < 0 {
		return false
	}
	host := strings.Trim(addr[:i], "[]")
	if j := strings.Index(host, "%"); j >= 0 {
		if host[j+1:] == "lo" {
			return true
		}
		host = host[:j]
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// containerCgroup matches the cgroup of a process inside a container, but not
// the runtime's own service (docker.service runs docker-proxy on the host).
var containerCgroup = regexp.MustCompile(`docker[-/][0-9a-f]{12,}|cri-containerd[-:/][0-9a-f]+|kubepods[^:\n]*|libpod-[0-9a-f]+|/lxc/[^/\n]+|lxc\.payload\.[^/\n]+`)

// inContainer reports whether a process with this /proc/<pid>/cgroup runs in
// a container nested below the panel. self is the panel's own cgroup file: if
// the panel itself lives in a container, that container is "the host" here.
func inContainer(cgroup, self string) bool {
	if own := containerCgroup.FindString(self); own != "" {
		cgroup = strings.ReplaceAll(cgroup, own, "")
	}
	return containerCgroup.MatchString(cgroup)
}
