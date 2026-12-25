package vulnscan

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// The light engine asks OSV (https://osv.dev, an open vulnerability database
// fed by the Debian and Ubuntu security trackers) which CVEs affect the
// installed package versions. It needs no local database, but every scan
// sends the list of installed source packages and versions to osv.dev, so it
// only runs after an admin has started a scan by hand once.

const (
	EngineOSV   = "osv"
	EngineTrivy = "trivy"

	osvAPI       = "https://api.osv.dev"
	osvBatchSize = 500
	osvWorkers   = 8
)

// srcPackage is one installed source package.
type srcPackage struct {
	Name     string
	Version  string // source version: what the trackers compare against
	Binaries []string
	BinVer   string // version of the first binary, shown to the admin
}

// debianNext numbers the Debian releases that are still in development.
var debianNext = map[string]string{"forky": "14", "duke": "15"}

// osvEcosystem maps os-release to an OSV ecosystem, e.g. "Debian:12". ok is
// false when the light engine does not cover this OS.
func osvEcosystem(osRelease string) (eco, pretty string, ok bool) {
	kv := map[string]string{}
	for _, line := range strings.Split(osRelease, "\n") {
		if k, v, found := strings.Cut(strings.TrimSpace(line), "="); found {
			kv[k] = strings.Trim(v, `"'`)
		}
	}
	ver := kv["VERSION_ID"]
	switch kv["ID"] {
	case "debian":
		// "12" or "12.4"
		if major, _, _ := strings.Cut(ver, "."); major != "" {
			return "Debian:" + major, "debian " + ver, true
		}
		// Testing and unstable have no VERSION_ID and share one codename: that
		// of the next release, which OSV already tracks by number.
		if num := debianNext[kv["VERSION_CODENAME"]]; num != "" {
			return "Debian:" + num, "debian " + kv["VERSION_CODENAME"], true
		}
	case "ubuntu":
		if ver != "" {
			return "Ubuntu:" + ver, "ubuntu " + ver, true
		}
	}
	return "", "", false
}

// parseDpkgStatus lists installed packages grouped by source package.
func parseDpkgStatus(r io.Reader) []srcPackage {
	byName := map[string]*srcPackage{}
	var order []string
	var pkg, ver, src, status string
	flush := func() {
		defer func() { pkg, ver, src, status = "", "", "", "" }()
		if pkg == "" || ver == "" || !strings.HasSuffix(status, " installed") {
			return
		}
		name, srcVer := pkg, ver
		if src != "" {
			// "glibc" or "gcc-12 (12.2.0-14)"
			n, rest, hasVer := strings.Cut(src, " (")
			name = n
			if hasVer {
				srcVer = strings.TrimSuffix(rest, ")")
			}
		}
		p := byName[name]
		if p == nil {
			p = &srcPackage{Name: name, Version: srcVer, BinVer: ver}
			byName[name] = p
			order = append(order, name)
		}
		p.Binaries = append(p.Binaries, pkg)
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), 4<<20)
	for sc.Scan() {
		line := sc.Text()
		switch {
		case line == "":
			flush()
		case strings.HasPrefix(line, "Package: "):
			pkg = strings.TrimSpace(line[9:])
		case strings.HasPrefix(line, "Version: "):
			ver = strings.TrimSpace(line[9:])
		case strings.HasPrefix(line, "Source: "):
			src = strings.TrimSpace(line[8:])
		case strings.HasPrefix(line, "Status: "):
			status = strings.TrimSpace(line[8:])
		}
	}
	flush()
	out := make([]srcPackage, 0, len(order))
	for _, n := range order {
		out = append(out, *byName[n])
	}
	return out
}

// osvCacheRev is raised when reduceOSV starts to extract something new, so
// that records cached by an older version are read again.
const osvCacheRev = 1

// osvVuln is the part of an OSV record the report needs, as cached on disk.
type osvVuln struct {
	Rev      int               `json:"rev"`
	ID       string            `json:"id"`
	Modified string            `json:"modified"`
	Title    string            `json:"title"`
	Severity string            `json:"severity"`
	Score    float64           `json:"score,omitempty"`
	Fixed    map[string]string `json:"fixed"` // source package -> fixed version ("" = no fix)
	// Malicious: the package itself was tampered with (see isMalicious).
	Malicious bool `json:"malicious,omitempty"`
}

type osvRecord struct {
	ID       string `json:"id"`
	Modified string `json:"modified"`
	Summary  string `json:"summary"`
	Details  string `json:"details"`
	Severity []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
	Affected []struct {
		Package struct {
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
		} `json:"package"`
		Ranges []struct {
			Events []struct {
				Fixed string `json:"fixed"`
			} `json:"events"`
		} `json:"ranges"`
		EcosystemSpecific struct {
			Urgency string `json:"urgency"`
		} `json:"ecosystem_specific"`
	} `json:"affected"`
}

func reduceOSV(rec osvRecord, eco string) osvVuln {
	v := osvVuln{Rev: osvCacheRev, ID: rec.ID, Modified: rec.Modified, Fixed: map[string]string{}}
	v.Malicious = isMalicious(rec.Summary) || isMalicious(rec.Details)
	var v3, v4, vendor string
	for _, s := range rec.Severity {
		switch s.Type {
		case "CVSS_V3":
			v3 = s.Score
		case "CVSS_V4":
			v4 = s.Score
		case "Ubuntu":
			vendor = s.Score
		}
	}
	v.Severity, v.Score = severityFromVectors(v3, v4, vendor)
	for _, a := range rec.Affected {
		if a.Package.Ecosystem != eco {
			continue
		}
		fixed := ""
		for _, r := range a.Ranges {
			for _, e := range r.Events {
				if e.Fixed != "" {
					fixed = e.Fixed
				}
			}
		}
		v.Fixed[a.Package.Name] = fixed
		// Debian's "unimportant": not a real security issue in its packaging.
		if a.EcosystemSpecific.Urgency == "unimportant" {
			v.Severity, v.Score, v.Malicious = "LOW", 0, false
		}
	}
	v.Title = rec.Summary
	if v.Title == "" {
		v.Title = strings.Join(strings.Fields(rec.Details), " ")
	}
	if r := []rune(v.Title); len(r) > 200 {
		v.Title = string(r[:200]) + "…"
	}
	return v
}

// cveID turns a tracker record id into the CVE id; ok is false for advisory
// records (DSA, DLA, USN), which only repeat CVEs that have their own record.
func cveID(id string) (string, bool) {
	for _, p := range []string{"DEBIAN-", "UBUNTU-"} {
		if rest, found := strings.CutPrefix(id, p); found && strings.HasPrefix(rest, "CVE-") {
			return rest, true
		}
	}
	return "", false
}

func (s *Scanner) osvPost(ctx context.Context, path string, in, out any) error {
	body, _ := json.Marshal(in)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.osvBase+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	return s.osvDo(req, out)
}

func (s *Scanner) osvDo(req *http.Request, out any) error {
	req.Header.Set("User-Agent", "webtermin")
	resp, err := s.client.Do(req)
	if err != nil {
		return fmt.Errorf("osv.dev: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("osv.dev: %s", resp.Status)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 64<<20)).Decode(out)
}

type osvQuery struct {
	Package struct {
		Name      string `json:"name"`
		Ecosystem string `json:"ecosystem"`
	} `json:"package"`
	Version   string `json:"version"`
	PageToken string `json:"page_token,omitempty"`
}

type osvBatchResult struct {
	Results []struct {
		Vulns []struct {
			ID       string `json:"id"`
			Modified string `json:"modified"`
		} `json:"vulns"`
		NextPageToken string `json:"next_page_token"`
	} `json:"results"`
}

// osvMatches asks which records affect each package. The result maps the
// index into pkgs to record id -> modified time.
func (s *Scanner) osvMatches(ctx context.Context, eco string, pkgs []srcPackage) (map[int]map[string]string, error) {
	type pending struct {
		idx   int
		token string
	}
	todo := make([]pending, len(pkgs))
	for i := range pkgs {
		todo[i] = pending{idx: i}
	}
	out := map[int]map[string]string{}
	for len(todo) > 0 {
		batch := todo[:min(osvBatchSize, len(todo))]
		todo = todo[len(batch):]
		qs := make([]osvQuery, len(batch))
		for i, p := range batch {
			qs[i].Package.Name, qs[i].Package.Ecosystem = pkgs[p.idx].Name, eco
			qs[i].Version, qs[i].PageToken = pkgs[p.idx].Version, p.token
		}
		var res osvBatchResult
		if err := s.osvPost(ctx, "/v1/querybatch", map[string]any{"queries": qs}, &res); err != nil {
			return nil, err
		}
		if len(res.Results) != len(batch) {
			return nil, errors.New("osv.dev: unexpected answer")
		}
		for i, r := range res.Results {
			idx := batch[i].idx
			for _, v := range r.Vulns {
				if out[idx] == nil {
					out[idx] = map[string]string{}
				}
				out[idx][v.ID] = v.Modified
			}
			if r.NextPageToken != "" {
				todo = append(todo, pending{idx: idx, token: r.NextPageToken})
			}
		}
	}
	return out, nil
}

// osvDetails returns the reduced records for ids (id -> modified), reading
// unchanged ones from the on-disk cache and fetching the rest.
func (s *Scanner) osvDetails(ctx context.Context, eco string, ids map[string]string) (map[string]osvVuln, error) {
	dir := filepath.Join(s.dir, "osv", strings.NewReplacer(":", "-", "/", "-").Replace(eco))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	out := make(map[string]osvVuln, len(ids))
	var need []string
	for id, modified := range ids {
		var v osvVuln
		if b, err := os.ReadFile(filepath.Join(dir, filepath.Base(id)+".json")); err == nil && // #nosec G304
			json.Unmarshal(b, &v) == nil && v.Rev == osvCacheRev && v.Modified == modified && v.ID == id {
			out[id] = v
			continue
		}
		need = append(need, id)
	}

	var mu sync.Mutex
	var firstErr error
	var wg sync.WaitGroup
	jobs := make(chan string)
	for range osvWorkers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for id := range jobs {
				req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.osvBase+"/v1/vulns/"+url.PathEscape(id), nil)
				var rec osvRecord
				if err == nil {
					err = s.osvDo(req, &rec)
				}
				mu.Lock()
				if err != nil {
					if firstErr == nil {
						firstErr = err
					}
				} else {
					v := reduceOSV(rec, eco)
					v.ID, v.Modified = id, ids[id]
					out[id] = v
					if b, err := json.Marshal(v); err == nil {
						_ = os.WriteFile(filepath.Join(dir, filepath.Base(id)+".json"), b, 0o600)
					}
				}
				mu.Unlock()
			}
		}()
	}
	done := 0
	for _, id := range need {
		if ctx.Err() != nil {
			break
		}
		jobs <- id
		if done++; done%50 == 0 {
			s.setStage(fmt.Sprintf("reading advisories (%d of %d)", done, len(need)))
		}
	}
	close(jobs)
	wg.Wait()
	if firstErr == nil {
		firstErr = ctx.Err()
	}
	return out, firstErr
}

// onlineTarget reports whether the light engine covers this host.
func (s *Scanner) onlineTarget() (eco, pretty string, ok bool) {
	b, err := os.ReadFile(s.osRelease) // #nosec G304
	if err != nil {
		return "", "", false
	}
	if _, err := os.Stat(s.dpkgStatus); err != nil {
		return "", "", false
	}
	return osvEcosystem(string(b))
}

func (s *Scanner) scanOSV(ctx context.Context) (*Report, error) {
	eco, pretty, ok := s.onlineTarget()
	if !ok {
		return nil, errors.New("the online check covers Debian and Ubuntu only; install the offline scanner for this OS")
	}
	f, err := os.Open(s.dpkgStatus) // #nosec G304
	if err != nil {
		return nil, err
	}
	pkgs := parseDpkgStatus(f)
	f.Close()

	s.setStage(fmt.Sprintf("asking osv.dev about %d packages", len(pkgs)))
	matches, err := s.osvMatches(ctx, eco, pkgs)
	if err != nil {
		return nil, err
	}
	ids := map[string]string{}
	for _, m := range matches {
		for id, modified := range m {
			if _, isCVE := cveID(id); isCVE {
				ids[id] = modified
			}
		}
	}
	s.setStage(fmt.Sprintf("reading advisories (%d)", len(ids)))
	details, err := s.osvDetails(ctx, eco, ids)
	if err != nil {
		return nil, err
	}

	var fs []finding
	for idx, m := range matches {
		p := pkgs[idx]
		for id := range m {
			v, found := details[id]
			cve, isCVE := cveID(id)
			if !found || !isCVE {
				continue
			}
			c := CVE{ID: cve, Severity: v.Severity, Score: v.Score, Title: v.Title,
				Malicious: v.Malicious, Fixed: v.Fixed[p.Name], URL: "https://osv.dev/vulnerability/" + id}
			if c.Fixed == "" {
				c.Status = "affected"
			}
			fs = append(fs, finding{Src: p.Name, Binaries: p.Binaries, Installed: p.BinVer, CVE: c})
		}
	}
	kev, kevOK := s.loadKEV(ctx)
	rep := rankFindings(fs, kev, s.listen(ctx))
	rep.OS, rep.Engine, rep.KEV = pretty, EngineOSV, kevOK
	rep.ScannedAt = time.Now().UTC()
	return rep, nil
}
