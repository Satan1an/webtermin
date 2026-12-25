package vulnscan

import "testing"

// Wording as published for CVE-2026-159651 and CVE-2024-3094.
const (
	anacronText = "anacron 2.3-46 through 2.3-53, including 2.3-50ubuntu1 in Ubuntu 26.10\n(Stonking), has a local code-execution backdoor, exploitable by a user able to create /tmp content that matches a specific SHA-256 hash."
	xzText      = "Malicious code was discovered in the upstream tarballs of xz, starting with version 5.6.0."
)

func TestIsMalicious(t *testing.T) {
	for text, want := range map[string]bool{
		anacronText:                        true,
		xzText:                             true,
		"The package contains a backdoor.": true,
		"An attacker who has access may install a backdoor.":                   false,
		"Allows remote attackers to execute malicious code in the parser.":     false,
		"A buffer overflow has a high impact; attackers could add a backdoor.": false,
		"Fixes a flaw that lets a malicious server crash the client.":          false,
	} {
		if got := isMalicious(text); got != want {
			t.Errorf("isMalicious(%q) = %v, want %v", text, got, want)
		}
	}
}

func TestReduceOSV_Malicious(t *testing.T) {
	rec := osvRecord{ID: "DEBIAN-CVE-2026-159651", Details: anacronText}
	if v := reduceOSV(rec, "Debian:14"); !v.Malicious || v.Rev != osvCacheRev {
		t.Errorf("got %+v", v)
	}
}

func TestMaliciousRanking(t *testing.T) {
	bug := CVE{ID: "CVE-2026-1", Severity: "CRITICAL", Fixed: "2"}
	door := CVE{ID: "CVE-2026-2", Severity: "HIGH", Malicious: true} // no fix, not exposed
	rep := func(cves ...CVE) *Report {
		var fs []finding
		for _, c := range cves {
			fs = append(fs, finding{Src: "anacron", Binaries: []string{"anacron"}, CVE: c})
		}
		return rankFindings(fs, nil, nil)
	}

	before, after := rep(bug), rep(bug, door)
	p := after.Packages[0]
	if p.Level != LevelUrgent || !p.Malicious || p.CVEs[0].ID != door.ID {
		t.Errorf("package = %+v", p)
	}
	if rep(door).Urgent != 1 {
		t.Error("a backdoor without a fix must be urgent")
	}
	if len(NewUrgent(before, after)) != 1 {
		t.Error("a backdoor in an already urgent package must alert")
	}
	if len(NewUrgent(after, after)) != 0 {
		t.Error("the same backdoor must not alert twice")
	}

	acked := withAcks(after, map[string]Ack{ackKey("anacron", door.ID): {Package: "anacron", CVE: door.ID}})
	if acked.Packages[0].Malicious {
		t.Error("an acknowledged backdoor must not mark the package")
	}
}
