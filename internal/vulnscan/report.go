package vulnscan

import (
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Levels, most pressing first.
const (
	LevelUrgent  = "urgent"  // a backdoored package, exploited in the wild, or fixable and critical / likely to be exploited / high in a network-facing package
	LevelPlanned = "planned" // a fix exists: goes away with the next upgrade
	LevelWatch   = "watch"   // no fix from the distribution yet
)

type CVE struct {
	ID       string  `json:"id"`
	Severity string  `json:"severity"`
	Score    float64 `json:"score,omitempty"`
	Title    string  `json:"title"`
	Fixed    string  `json:"fixed,omitempty"`
	Status   string  `json:"status,omitempty"`
	URL      string  `json:"url,omitempty"`
	KEV      bool    `json:"kev"`
	// Malicious marks a backdoor put into the package on purpose, as opposed
	// to a mistake in its code.
	Malicious bool `json:"malicious,omitempty"`
	// EPSS is the probability (0..1) of exploitation in the next 30 days;
	// Percentile is its rank among all CVEs. Zero when unknown.
	EPSS       float64 `json:"epss,omitempty"`
	Percentile float64 `json:"epss_percentile,omitempty"`
	Level      string  `json:"level"`
	Ack        *Ack    `json:"ack,omitempty"` // an admin accepted this finding
}

// Package is one source package with everything found in it. A CVE in glibc
// shows up once, not once per binary package built from it.
type Package struct {
	Name      string   `json:"name"`
	Binaries  []string `json:"binaries"` // installed binary packages built from it
	Installed string   `json:"installed"`
	Fixed     string   `json:"fixed,omitempty"` // version that clears every fixable CVE
	Severity  string   `json:"severity"`        // worst
	KEV       bool     `json:"kev"`
	Malicious bool     `json:"malicious,omitempty"` // has a backdoor nobody acknowledged
	EPSS      float64  `json:"epss,omitempty"`      // highest among its CVEs that are not acknowledged
	Exposed   bool     `json:"exposed"`             // owns a process listening on a non-loopback address
	Level     string   `json:"level"`
	Acked     int      `json:"acked"` // how many of the CVEs are acknowledged
	CVEs      []CVE    `json:"cves"`
}

type Report struct {
	Summary
	Engine      string         `json:"engine"`
	EOL         bool           `json:"eol"`           // the OS release no longer gets security fixes
	KEV         bool           `json:"kev"`           // the CISA KEV catalogue was available for this scan
	EPSS        bool           `json:"epss"`          // EPSS scores were available for this scan
	DBUpdatedAt time.Time      `json:"db_updated_at"` // Trivy only
	Severity    map[string]int `json:"severity"`
	Packages    []Package      `json:"packages"`
}

type trivyReport struct {
	Metadata struct {
		OS *struct {
			Family string
			Name   string
			EOSL   bool
		}
	}
	Results []struct {
		Class    string
		Packages []struct {
			Name    string
			SrcName string
		}
		Vulnerabilities []struct {
			VulnerabilityID  string
			PkgName          string
			InstalledVersion string
			FixedVersion     string
			Status           string
			PrimaryURL       string
			Title            string
			Description      string
			Severity         string
			CVSS             map[string]struct{ V3Score float64 }
		}
	}
}

var sevRank = map[string]int{"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}
var levelRank = map[string]int{LevelUrgent: 0, LevelPlanned: 1, LevelWatch: 2}

func rank(m map[string]int, k string) int {
	if r, ok := m[k]; ok {
		return r
	}
	return len(m)
}

// maliciousText recognises advisories about code planted in a package. No
// database has a field for it: the CVSS score of a backdoor describes how hard
// it is to use (xz got 10.0, anacron in 2026 only 7.0), and neither KEV nor
// EPSS list it in the first days. The patterns want the package to *have* a
// backdoor; "an attacker could install a backdoor" is an ordinary bug.
var maliciousText = regexp.MustCompile(`(?i)\bbackdoored\b` +
	`|\b(?:has|had|contains?|contained|includes?|included) an? (?:[\w-]+ ){0,5}backdoor\b` +
	`|\bmalicious code (?:was|has been|had been) (?:discovered|found|inserted|injected|embedded|added|introduced|planted) in\b`)

func isMalicious(text string) bool {
	return maliciousText.MatchString(strings.Join(strings.Fields(text), " "))
}

func level(c CVE, exposed bool) string {
	fixable := c.Fixed != ""
	switch {
	// A backdoor is urgent without a fix too: the package can be removed.
	case c.Malicious, c.KEV, fixable && c.Severity == "CRITICAL", fixable && exposed && c.Severity == "HIGH",
		fixable && c.EPSS >= epssUrgent:
		return LevelUrgent
	case fixable:
		return LevelPlanned
	}
	return LevelWatch
}

// finding is one CVE in one source package, whichever engine found it.
type finding struct {
	Src       string
	Binaries  []string
	Installed string
	CVE       CVE
}

// parseTrivy reads Trivy's JSON report.
func parseTrivy(raw []byte) (osName string, eol bool, fs []finding, err error) {
	var tr trivyReport
	if err := json.Unmarshal(raw, &tr); err != nil {
		return "", false, nil, errors.New("could not read Trivy's report: " + err.Error())
	}
	if tr.Metadata.OS == nil || tr.Metadata.OS.Family == "" || tr.Metadata.OS.Family == "none" {
		return "", false, nil, errors.New("the offline scanner does not recognise this operating system")
	}
	for _, res := range tr.Results {
		if res.Class != "os-pkgs" {
			continue
		}
		src := map[string]string{}
		for _, p := range res.Packages {
			if p.SrcName != "" {
				src[p.Name] = p.SrcName
			}
		}
		for _, v := range res.Vulnerabilities {
			name := src[v.PkgName]
			if name == "" {
				name = v.PkgName
			}
			c := CVE{ID: v.VulnerabilityID, Severity: v.Severity, Title: strings.TrimSpace(v.Title),
				Fixed: v.FixedVersion, Status: v.Status, URL: v.PrimaryURL,
				Malicious: isMalicious(v.Title) || isMalicious(v.Description)}
			for _, s := range v.CVSS {
				c.Score = max(c.Score, s.V3Score)
			}
			fs = append(fs, finding{Src: name, Binaries: []string{v.PkgName}, Installed: v.InstalledVersion, CVE: c})
		}
	}
	return strings.TrimSpace(tr.Metadata.OS.Family + " " + tr.Metadata.OS.Name), tr.Metadata.OS.EOSL, fs, nil
}

// buildReport is parseTrivy + rankFindings.
func buildReport(raw []byte, kev, exposed map[string]bool) (*Report, error) {
	osName, eol, fs, err := parseTrivy(raw)
	if err != nil {
		return nil, err
	}
	rep := rankFindings(fs, kev, exposed)
	rep.OS, rep.EOL, rep.Engine = osName, eol, EngineTrivy
	return rep, nil
}

// rankFindings groups findings by source package and ranks them. kev is the
// set of CVE ids known to be exploited; exposed is the set of binary packages
// that own a network-facing process.
func rankFindings(fs []finding, kev, exposed map[string]bool) *Report {
	rep := &Report{Packages: []Package{}}
	byName := map[string]*Package{}
	var order []string
	seen := map[string]bool{}
	for _, f := range fs {
		p := byName[f.Src]
		if p == nil {
			p = &Package{Name: f.Src, Installed: f.Installed}
			byName[f.Src] = p
			order = append(order, f.Src)
		}
		for _, b := range f.Binaries {
			if !slices.Contains(p.Binaries, b) {
				p.Binaries = append(p.Binaries, b)
			}
			p.Exposed = p.Exposed || exposed[b]
		}
		if seen[f.Src+"\x00"+f.CVE.ID] {
			continue
		}
		seen[f.Src+"\x00"+f.CVE.ID] = true
		c := f.CVE
		if _, ok := sevRank[c.Severity]; !ok {
			c.Severity = "UNKNOWN"
		}
		c.KEV = kev[c.ID]
		p.CVEs = append(p.CVEs, c)
	}
	for _, name := range order {
		slices.Sort(byName[name].Binaries)
		rep.Packages = append(rep.Packages, *byName[name])
	}
	finalize(rep)
	return rep
}

// finalize (re)computes everything derived from the CVE list: levels, the
// per-package roll-up, the counters and the order. An acknowledged CVE no
// longer raises its package: it ranks as "watch" whatever it is.
func finalize(rep *Report) {
	rep.Severity = map[string]int{}
	rep.Urgent, rep.Planned, rep.Watch = 0, 0, 0
	for i := range rep.Packages {
		p := &rep.Packages[i]
		p.Severity, p.Level, p.KEV, p.Fixed, p.Acked, p.EPSS = "UNKNOWN", LevelWatch, false, "", 0, 0
		p.Malicious = false
		for j := range p.CVEs {
			c := &p.CVEs[j]
			c.Level = level(*c, p.Exposed)
			if c.Ack != nil {
				c.Level = LevelWatch
				p.Acked++
			} else {
				p.EPSS = max(p.EPSS, c.EPSS)
				p.Malicious = p.Malicious || c.Malicious
			}
			rep.Severity[c.Severity]++
			p.KEV = p.KEV || c.KEV
			if rank(sevRank, c.Severity) < rank(sevRank, p.Severity) {
				p.Severity = c.Severity
			}
			if rank(levelRank, c.Level) < rank(levelRank, p.Level) {
				p.Level = c.Level
			}
			if c.Fixed != "" && (p.Fixed == "" || versionLess(p.Fixed, c.Fixed)) {
				p.Fixed = c.Fixed
			}
		}
		slices.SortStableFunc(p.CVEs, func(a, b CVE) int {
			if d := rank(levelRank, a.Level) - rank(levelRank, b.Level); d != 0 {
				return d
			}
			if (a.Ack != nil) != (b.Ack != nil) { // acknowledged ones lead the quiet part
				return boolLess(a.Ack != nil, b.Ack != nil)
			}
			if a.Malicious != b.Malicious {
				return boolLess(a.Malicious, b.Malicious)
			}
			if d := rank(sevRank, a.Severity) - rank(sevRank, b.Severity); d != 0 {
				return d
			}
			if a.EPSS != b.EPSS {
				return boolLess(a.EPSS > b.EPSS, false)
			}
			return strings.Compare(b.ID, a.ID) // newest first
		})
		switch p.Level {
		case LevelUrgent:
			rep.Urgent++
		case LevelPlanned:
			rep.Planned++
		default:
			rep.Watch++
		}
	}
	slices.SortStableFunc(rep.Packages, func(a, b Package) int {
		if d := rank(levelRank, a.Level) - rank(levelRank, b.Level); d != 0 {
			return d
		}
		if a.Malicious != b.Malicious {
			return boolLess(a.Malicious, b.Malicious)
		}
		if (a.Acked > 0) != (b.Acked > 0) {
			return boolLess(a.Acked > 0, b.Acked > 0)
		}
		if a.KEV != b.KEV {
			return boolLess(a.KEV, b.KEV)
		}
		if a.Exposed != b.Exposed {
			return boolLess(a.Exposed, b.Exposed)
		}
		if d := rank(sevRank, a.Severity) - rank(sevRank, b.Severity); d != 0 {
			return d
		}
		if a.EPSS != b.EPSS {
			return boolLess(a.EPSS > b.EPSS, false)
		}
		return strings.Compare(a.Name, b.Name)
	})
}

func boolLess(a, _ bool) int {
	if a {
		return -1
	}
	return 1
}

var versionChunk = regexp.MustCompile(`\d+|\D+`)

// versionLess is a natural-order comparison, good enough to pick the highest
// of several fixed versions of the same package (it is only shown, never
// passed to the package manager).
func versionLess(a, b string) bool {
	x, y := versionChunk.FindAllString(a, -1), versionChunk.FindAllString(b, -1)
	for i := 0; i < len(x) && i < len(y); i++ {
		if x[i] == y[i] {
			continue
		}
		n, errN := strconv.Atoi(x[i])
		m, errM := strconv.Atoi(y[i])
		if errN == nil && errM == nil {
			return n < m
		}
		return x[i] < y[i]
	}
	return len(x) < len(y)
}

// NewUrgent lists packages that are urgent in cur but were not in prev, for
// alerting. A backdoor is news even in a package that was urgent already. With no previous report, every urgent package is new.
func NewUrgent(prev, cur *Report) []Package {
	was, wasMalicious := map[string]bool{}, map[string]bool{}
	if prev != nil {
		for _, p := range prev.Packages {
			if p.Level == LevelUrgent {
				was[p.Name] = true
			}
			if p.Malicious {
				wasMalicious[p.Name] = true
			}
		}
	}
	var out []Package
	for _, p := range cur.Packages {
		if p.Level == LevelUrgent && (!was[p.Name] || p.Malicious && !wasMalicious[p.Name]) {
			out = append(out, p)
		}
	}
	return out
}
