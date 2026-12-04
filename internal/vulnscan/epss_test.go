package vulnscan

import (
	"bytes"
	"compress/gzip"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func gz(t *testing.T, s string) []byte {
	t.Helper()
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	_, _ = w.Write([]byte(s))
	_ = w.Close()
	return b.Bytes()
}

const epssSample = "#model_version:v2026.06.15,score_date:2026-12-04T12:00:22Z\ncve,epss,percentile\n" +
	"CVE-2026-0001,0.42,0.99\nCVE-2026-0002,0.0004,0.12\nCVE-2026-0003,oops,0.5\n"

func TestParseEPSS(t *testing.T) {
	got, err := parseEPSS(bytes.NewReader(gz(t, epssSample)), map[string]bool{"CVE-2026-0001": true, "CVE-2026-0003": true})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got["CVE-2026-0001"] != (epssScore{0.42, 0.99}) {
		t.Errorf("got %v", got)
	}
	if _, err := parseEPSS(bytes.NewReader(gz(t, "<html>blocked</html>")), nil); err == nil {
		t.Error("a file with no scores must be refused")
	}
	if _, err := parseEPSS(bytes.NewReader([]byte("not gzip")), nil); err == nil {
		t.Error("a non-gzip body must be refused")
	}
}

func TestEPSSRanking(t *testing.T) {
	fs := []finding{
		{Src: "likely", Installed: "1", CVE: CVE{ID: "CVE-2026-0001", Severity: "MEDIUM", Fixed: "2"}},
		{Src: "unlikely", Installed: "1", CVE: CVE{ID: "CVE-2026-0002", Severity: "MEDIUM", Fixed: "2"}},
		{Src: "nofix", Installed: "1", CVE: CVE{ID: "CVE-2026-0009", Severity: "MEDIUM"}},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(gz(t, epssSample+"CVE-2026-0009,0.9,0.999\n"))
	}))
	defer srv.Close()
	s := testScanner(t)
	s.epssURL = srv.URL

	rep := rankFindings(fs, nil, nil)
	s.addEPSS(context.Background(), rep)
	if !rep.EPSS {
		t.Fatal("EPSS should be marked available")
	}
	level := map[string]Package{}
	for _, p := range rep.Packages {
		level[p.Name] = p
	}
	if p := level["likely"]; p.Level != LevelUrgent || p.EPSS != 0.42 || p.CVEs[0].Percentile != 0.99 {
		t.Errorf("fixable CVE with EPSS 42%% = %+v, want urgent", p)
	}
	if p := level["unlikely"]; p.Level != LevelPlanned {
		t.Errorf("fixable CVE with a low EPSS = %s, want planned", p.Level)
	}
	// Nothing to do about it yet: a high score alone does not make it urgent.
	if p := level["nofix"]; p.Level != LevelWatch {
		t.Errorf("unfixable CVE with a high EPSS = %s, want watch", p.Level)
	}
	if rep.Packages[0].Name != "likely" {
		t.Errorf("order = %s first", rep.Packages[0].Name)
	}

	// Unreachable source and no cache: the report stands, without the signal.
	s2 := testScanner(t)
	rep2 := rankFindings(fs, nil, nil)
	s2.addEPSS(context.Background(), rep2)
	if rep2.EPSS || rep2.Urgent != 0 {
		t.Errorf("without EPSS: epss=%v urgent=%d", rep2.EPSS, rep2.Urgent)
	}
}

func TestAckExpires(t *testing.T) {
	s := testScanner(t)
	s.report = rankFindings([]finding{
		{Src: "bash", Installed: "1", CVE: CVE{ID: "CVE-2026-0001", Severity: "CRITICAL", Fixed: "2"}},
	}, nil, nil)
	s.refreshViewLocked()
	var alerted int
	s.OnReport = func(prev, cur *Report) { alerted += len(NewUrgent(prev, cur)) }

	if err := s.Acknowledge("bash", []string{"CVE-2026-0001"}, "why", "admin", -1); err == nil {
		t.Error("negative days must be refused")
	}
	if err := s.Acknowledge("bash", []string{"CVE-2026-0001"}, "why", "admin", maxAckDays+1); err == nil {
		t.Error("too many days must be refused")
	}
	if err := s.Acknowledge("bash", []string{"CVE-2026-0001"}, "why", "admin", 30); err != nil {
		t.Fatal(err)
	}
	ack := s.Report().Packages[0].CVEs[0].Ack
	if ack == nil || ack.ExpiresAt.Sub(ack.At) != 30*24*time.Hour || s.Report().Urgent != 0 {
		t.Fatalf("ack = %+v, urgent = %d", ack, s.Report().Urgent)
	}

	s.expireAcks(time.Now().Add(29 * 24 * time.Hour))
	if s.Report().Urgent != 0 || alerted != 0 {
		t.Fatal("an acknowledgement must hold until its date")
	}
	s.expireAcks(time.Now().Add(31 * 24 * time.Hour))
	if rep := s.Report(); rep.Urgent != 1 || rep.Packages[0].CVEs[0].Ack != nil {
		t.Fatalf("after expiry: urgent=%d ack=%v", rep.Urgent, rep.Packages[0].CVEs[0].Ack)
	}
	if alerted != 1 {
		t.Errorf("an expired acknowledgement should alert once, got %d", alerted)
	}
	// It is gone from disk too.
	s.loadAcks()
	if len(s.acks) != 0 {
		t.Errorf("expired acknowledgement still stored: %v", s.acks)
	}
}
