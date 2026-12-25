package vulnscan

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const dpkgSample = `Package: libc6
Status: install ok installed
Source: glibc
Version: 2.36-9+deb12u3

Package: libc-bin
Status: install ok installed
Source: glibc
Version: 2.36-9+deb12u3

Package: bash
Status: install ok installed
Version: 5.2.15-2+b2
Source: bash (5.2.15-2)

Package: apt
Status: install ok installed
Version: 2.6.1

Package: nginx
Status: deinstall ok config-files
Version: 1.22.1-9
`

func TestParseDpkgStatus(t *testing.T) {
	pkgs := parseDpkgStatus(strings.NewReader(dpkgSample))
	if len(pkgs) != 3 {
		t.Fatalf("got %d source packages, want glibc, bash, apt (nginx is removed): %+v", len(pkgs), pkgs)
	}
	if g := pkgs[0]; g.Name != "glibc" || !slices.Equal(g.Binaries, []string{"libc6", "libc-bin"}) || g.Version != "2.36-9+deb12u3" {
		t.Errorf("glibc = %+v", g)
	}
	// A binNMU: trackers know the source version, the admin sees the binary one.
	if b := pkgs[1]; b.Name != "bash" || b.Version != "5.2.15-2" || b.BinVer != "5.2.15-2+b2" {
		t.Errorf("bash = %+v", b)
	}
}

func TestOSVEcosystem(t *testing.T) {
	for in, want := range map[string]string{
		"ID=debian\nVERSION_ID=\"12\"\n":                         "Debian:12",
		"PRETTY_NAME=\"Armbian 25.8\"\nID=debian\nVERSION_ID=13": "Debian:13",
		"ID=ubuntu\nVERSION_ID=\"24.04\"\n":                      "Ubuntu:24.04",
		"ID=debian\nPRETTY_NAME=\"Debian GNU/Linux trixie/sid\"": "",          // no release number
		"ID=debian\nVERSION_CODENAME=forky":                      "Debian:14", // testing and sid
		"ID=rocky\nVERSION_ID=\"9.4\"":                           "",
		"ID=raspbian\nID_LIKE=debian\nVERSION_ID=\"12\"":         "", // its own package versions
	} {
		if eco, _, _ := osvEcosystem(in); eco != want {
			t.Errorf("osvEcosystem(%q) = %q, want %q", in, eco, want)
		}
	}
}

func TestCVSS3Score(t *testing.T) {
	for vec, want := range map[string]float64{
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8,
		"CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H": 8.1,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H": 10.0,
		"CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N": 3.7,
		"CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H": 7.8,
		"CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N": 6.1,
	} {
		if got, ok := cvss3Score(vec); !ok || got != want {
			t.Errorf("%s = %v (ok=%v), want %v", vec, got, ok, want)
		}
	}
	if _, ok := cvss3Score("CVSS:3.1/AV:N"); ok {
		t.Error("an incomplete vector must not score")
	}
	if sev, _ := severityFromVectors("", "", "high"); sev != "HIGH" {
		t.Errorf("Ubuntu priority fallback = %s", sev)
	}
}

func TestCveID(t *testing.T) {
	if id, ok := cveID("DEBIAN-CVE-2026-1"); !ok || id != "CVE-2026-1" {
		t.Errorf("got %q %v", id, ok)
	}
	for _, adv := range []string{"DLA-4880-1", "DSA-5000-1", "USN-7264-1"} {
		if _, ok := cveID(adv); ok {
			t.Errorf("%s is an advisory, not a CVE record", adv)
		}
	}
}

// fakeOSV answers like api.osv.dev for the packages in dpkgSample.
func fakeOSV(t *testing.T, gets *atomic.Int32) *httptest.Server {
	t.Helper()
	vulns := map[string]string{
		// fixable, network-reachable critical in glibc
		"DEBIAN-CVE-2026-1": `{"id":"DEBIAN-CVE-2026-1","details":"glibc: remote   overflow\nin resolver","severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
			"affected":[{"package":{"name":"glibc","ecosystem":"Debian:12"},"ranges":[{"events":[{"introduced":"0"},{"fixed":"2.36-9+deb12u9"}]}]},
			            {"package":{"name":"glibc","ecosystem":"Debian:13"},"ranges":[{"events":[{"introduced":"0"},{"fixed":"9.9"}]}]}]}`,
		// no fix, and Debian calls it unimportant
		"DEBIAN-CVE-2011-2": `{"id":"DEBIAN-CVE-2011-2","details":"apt-key thing","severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
			"affected":[{"package":{"name":"apt","ecosystem":"Debian:12"},"ranges":[{"events":[{"introduced":"0"}]}],"ecosystem_specific":{"urgency":"unimportant"}}]}`,
	}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/querybatch" {
			var in struct {
				Queries []osvQuery `json:"queries"`
			}
			_ = json.NewDecoder(r.Body).Decode(&in)
			type vuln struct {
				ID       string `json:"id"`
				Modified string `json:"modified"`
			}
			type result struct {
				Vulns         []vuln `json:"vulns,omitempty"`
				NextPageToken string `json:"next_page_token,omitempty"`
			}
			var out struct {
				Results []result `json:"results"`
			}
			for _, q := range in.Queries {
				if q.Package.Ecosystem != "Debian:12" {
					t.Errorf("ecosystem = %q", q.Package.Ecosystem)
				}
				var res result
				switch {
				case q.Package.Name == "glibc" && q.PageToken == "":
					// The advisory repeats the CVE; the rest comes on a second page.
					res = result{Vulns: []vuln{{"DLA-1-1", "m1"}}, NextPageToken: "p2"}
				case q.Package.Name == "glibc":
					res = result{Vulns: []vuln{{"DEBIAN-CVE-2026-1", "m1"}}}
				case q.Package.Name == "apt":
					res = result{Vulns: []vuln{{"DEBIAN-CVE-2011-2", "m1"}}}
				case q.Package.Name == "bash" && q.Version != "5.2.15-2":
					t.Errorf("bash asked with %q, want the source version", q.Version)
				}
				out.Results = append(out.Results, res)
			}
			_ = json.NewEncoder(w).Encode(out)
			return
		}
		id := strings.TrimPrefix(r.URL.Path, "/v1/vulns/")
		body, ok := vulns[id]
		if !ok {
			http.NotFound(w, r)
			return
		}
		gets.Add(1)
		_, _ = w.Write([]byte(body))
	}))
}

func TestScanOSV_EndToEnd(t *testing.T) {
	var gets atomic.Int32
	osv := fakeOSV(t, &gets)
	defer osv.Close()

	s := testScanner(t)
	t.Setenv("PATH", t.TempDir()) // no trivy: the light engine is used
	_ = os.MkdirAll(s.dir, 0o700)
	_ = os.WriteFile(s.osRelease, []byte("ID=debian\nVERSION_ID=\"12\"\n"), 0o600)
	_ = os.WriteFile(s.dpkgStatus, []byte(dpkgSample), 0o600)
	s.osvBase = osv.URL
	s.listen = func(context.Context) map[string]bool { return map[string]bool{"libc6": true} }

	if st := s.Status(); st.Engine != EngineOSV || !st.Online.Supported || st.Online.Allowed {
		t.Fatalf("status = %+v", st)
	}
	// The package list leaves the host, so nothing runs until an admin asks.
	if err := s.StartScan(true, false); err == nil {
		t.Fatal("a scheduled scan ran before the online check was allowed")
	}
	s.tick(time.Now())
	if s.Report() != nil || gets.Load() != 0 {
		t.Fatal("the scheduler contacted osv.dev without consent")
	}

	if err := s.scan(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	rep := s.Report()
	if rep.Engine != EngineOSV || rep.OS != "debian 12" || len(rep.Packages) != 2 {
		t.Fatalf("report = %+v", rep)
	}
	g := find(t, rep, "glibc")
	if g.Level != LevelUrgent || g.Fixed != "2.36-9+deb12u9" || !g.Exposed || len(g.CVEs) != 1 {
		t.Errorf("glibc = %+v", g)
	}
	if c := g.CVEs[0]; c.ID != "CVE-2026-1" || c.Score != 9.8 || c.Title != "glibc: remote overflow in resolver" {
		t.Errorf("glibc CVE = %+v", c)
	}
	if a := find(t, rep, "apt"); a.Level != LevelWatch || a.Severity != "LOW" || a.CVEs[0].Status != "affected" {
		t.Errorf("apt = %+v", a)
	}

	// Unchanged advisories come from the cache next time.
	before := gets.Load()
	if err := s.scan(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	if gets.Load() != before {
		t.Errorf("second scan fetched %d advisories again", gets.Load()-before)
	}

	// An admin's scan is the consent; after it the scheduler may run.
	if err := s.StartScan(true, true); err != nil {
		t.Fatal(err)
	}
	for range 200 {
		if s.Status().State == StateIdle {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if st := s.Status(); !st.Online.Allowed || st.Error != "" {
		t.Errorf("after an admin scan: %+v", st)
	}
}

func TestScanOSV_UnsupportedOS(t *testing.T) {
	s := testScanner(t)
	t.Setenv("PATH", t.TempDir())
	_ = os.MkdirAll(s.dir, 0o700)
	_ = os.WriteFile(s.osRelease, []byte("ID=rocky\nVERSION_ID=\"9.4\"\n"), 0o600)
	_ = os.WriteFile(s.dpkgStatus, nil, 0o600)
	if st := s.Status(); st.Engine != "" || st.Online.Supported {
		t.Errorf("status = %+v", st)
	}
	if err := s.StartScan(true, true); err == nil {
		t.Error("want an error: nothing can scan this OS until Trivy is installed")
	}
}
