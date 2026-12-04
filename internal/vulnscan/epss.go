package vulnscan

import (
	"bufio"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// EPSS (Exploit Prediction Scoring System, FIRST.org) estimates the chance
// that a CVE is exploited in the next 30 days. The whole daily file is
// fetched (about 3 MB) instead of asking per CVE, so nothing about this host
// is sent.
const epssURL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"

const (
	epssMaxAge  = 24 * time.Hour
	epssMaxSize = 32 << 20

	// epssUrgent: a fixable CVE at or above this probability is urgent. 10%
	// sits in the top few percent of all CVEs.
	epssUrgent = 0.10
)

type epssScore struct{ Score, Percentile float64 }

// loadEPSS returns the scores of the wanted CVEs, from a day-old cache when
// possible. ok=false means the file was never fetched; the scan still works,
// just without that signal.
func (s *Scanner) loadEPSS(ctx context.Context, want map[string]bool) (scores map[string]epssScore, ok bool) {
	path := filepath.Join(s.dir, "epss.csv.gz")
	if fi, err := os.Stat(path); err != nil || time.Since(fi.ModTime()) > epssMaxAge {
		if err := s.fetchEPSS(ctx, path); err != nil {
			s.log.Warn("vulnscan: EPSS scores not refreshed", "err", err)
		}
	}
	f, err := os.Open(path) // #nosec G304
	if err != nil {
		return nil, false
	}
	defer f.Close()
	scores, err = parseEPSS(f, want)
	return scores, err == nil
}

func (s *Scanner) fetchEPSS(ctx context.Context, path string) error {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.epssURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "webtermin")
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return &httpError{resp.Status}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600) // #nosec G304
	if err != nil {
		return err
	}
	n, err := io.Copy(out, io.LimitReader(resp.Body, epssMaxSize+1))
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err == nil && n > epssMaxSize {
		err = errors.New("the EPSS file is larger than expected")
	}
	if err == nil {
		// Keep the old file unless the new one reads as EPSS data.
		var f *os.File
		if f, err = os.Open(tmp); err == nil { // #nosec G304
			_, err = parseEPSS(f, nil)
			f.Close()
		}
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}

// parseEPSS reads the gzipped "cve,epss,percentile" file and keeps the rows
// in want. It fails on a file with no score rows at all.
func parseEPSS(r io.Reader, want map[string]bool) (map[string]epssScore, error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return nil, err
	}
	defer gz.Close()
	out := map[string]epssScore{}
	rows := 0
	sc := bufio.NewScanner(io.LimitReader(gz, 8*epssMaxSize))
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "CVE-") {
			continue // "#model_version…" and the column header
		}
		f := strings.Split(line, ",")
		if len(f) < 3 {
			continue
		}
		score, err1 := strconv.ParseFloat(f[1], 64)
		pct, err2 := strconv.ParseFloat(f[2], 64)
		if err1 != nil || err2 != nil || score < 0 || score > 1 {
			continue
		}
		rows++
		if want[f[0]] {
			out[f[0]] = epssScore{score, pct}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if rows == 0 {
		return nil, errors.New("no EPSS scores in the file")
	}
	return out, nil
}

// addEPSS attaches the scores to a freshly ranked report and re-ranks it.
func (s *Scanner) addEPSS(ctx context.Context, rep *Report) {
	want := map[string]bool{}
	for _, p := range rep.Packages {
		for _, c := range p.CVEs {
			want[c.ID] = true
		}
	}
	scores, ok := s.loadEPSS(ctx, want)
	rep.EPSS = ok
	if !ok {
		return
	}
	for i := range rep.Packages {
		for j := range rep.Packages[i].CVEs {
			c := &rep.Packages[i].CVEs[j]
			if e, found := scores[c.ID]; found {
				c.EPSS, c.Percentile = e.Score, e.Percentile
			}
		}
	}
	finalize(rep)
}
