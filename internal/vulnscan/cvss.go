package vulnscan

import (
	"math"
	"strings"
)

// severityFromVectors picks a severity from OSV severity entries. A CVSS 3.x
// vector is scored with the standard formula. CVSS 4.0 scoring needs a large
// lookup table, so a 4.0-only record gets an estimate from the vector's
// reach and impact; it is used for ranking, not shown as a score.
func severityFromVectors(v3, v4, vendor string) (sev string, score float64) {
	if v3 != "" {
		if s, ok := cvss3Score(v3); ok {
			return severityOfScore(s), s
		}
	}
	if v4 != "" {
		return cvss4Estimate(v4), 0
	}
	switch strings.ToLower(vendor) { // Ubuntu priority
	case "critical":
		return "CRITICAL", 0
	case "high":
		return "HIGH", 0
	case "medium":
		return "MEDIUM", 0
	case "low", "negligible":
		return "LOW", 0
	}
	return "UNKNOWN", 0
}

func severityOfScore(s float64) string {
	switch {
	case s >= 9:
		return "CRITICAL"
	case s >= 7:
		return "HIGH"
	case s >= 4:
		return "MEDIUM"
	case s > 0:
		return "LOW"
	}
	return "UNKNOWN"
}

func vectorMetrics(vec string) map[string]string {
	m := map[string]string{}
	for _, part := range strings.Split(vec, "/") {
		if k, v, ok := strings.Cut(part, ":"); ok {
			m[k] = v
		}
	}
	return m
}

// cvss3Score computes the CVSS 3.0/3.1 base score.
func cvss3Score(vec string) (float64, bool) {
	m := vectorMetrics(vec)
	changed := m["S"] == "C"
	av, ok1 := map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[m["AV"]]
	ac, ok2 := map[string]float64{"L": 0.77, "H": 0.44}[m["AC"]]
	ui, ok3 := map[string]float64{"N": 0.85, "R": 0.62}[m["UI"]]
	prs := map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}
	if changed {
		prs = map[string]float64{"N": 0.85, "L": 0.68, "H": 0.5}
	}
	pr, ok4 := prs[m["PR"]]
	cia := map[string]float64{"H": 0.56, "L": 0.22, "N": 0}
	c, ok5 := cia[m["C"]]
	i, ok6 := cia[m["I"]]
	a, ok7 := cia[m["A"]]
	if !(ok1 && ok2 && ok3 && ok4 && ok5 && ok6 && ok7) || (m["S"] != "U" && m["S"] != "C") {
		return 0, false
	}
	iss := 1 - (1-c)*(1-i)*(1-a)
	impact := 6.42 * iss
	if changed {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	}
	if impact <= 0 {
		return 0, true
	}
	base := impact + 8.22*av*ac*pr*ui
	if changed {
		base *= 1.08
	}
	return math.Ceil(math.Min(base, 10)*10-1e-9) / 10, true
}

func cvss4Estimate(vec string) string {
	m := vectorMetrics(vec)
	high := m["VC"] == "H" || m["VI"] == "H" || m["VA"] == "H" || m["SC"] == "H" || m["SI"] == "H" || m["SA"] == "H"
	low := m["VC"] == "L" || m["VI"] == "L" || m["VA"] == "L" || m["SC"] == "L" || m["SI"] == "L" || m["SA"] == "L"
	remote := m["AV"] == "N"
	switch {
	case remote && high && m["AC"] == "L" && m["AT"] == "N" && m["PR"] == "N" && m["UI"] == "N" && m["VC"] == "H" && m["VI"] == "H":
		return "CRITICAL"
	case high && (remote || (m["AV"] == "L" && m["UI"] == "N" && m["PR"] != "H")):
		return "HIGH"
	case high, low && remote:
		return "MEDIUM"
	case low:
		return "LOW"
	}
	return "UNKNOWN"
}
