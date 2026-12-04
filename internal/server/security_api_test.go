package server

import (
	"net/http"
	"testing"

	"github.com/Satan1an/webtermin/internal/auth"
)

func TestSecurity_ViewerReadsButCannotInstallOrScan(t *testing.T) {
	srv, h := newTestServer(t)
	cookie, csrf := loginAs(t, srv, h, "viewer1", "viewer")
	cookies := []*http.Cookie{cookie}

	if res := doJSON(t, h, "GET", "/api/security/status", nil, nil, cookies); res.StatusCode != 200 {
		t.Fatalf("viewer status: %d", res.StatusCode)
	}
	if res := doJSON(t, h, "GET", "/api/security/report", nil, nil, cookies); res.StatusCode != 404 {
		t.Errorf("report before any scan: %d, want 404", res.StatusCode)
	}
	for _, p := range []string{"/api/security/install", "/api/security/scan", "/api/security/uninstall",
		"/api/security/ack", "/api/security/unack"} {
		res := doJSON(t, h, "POST", p, nil, map[string]string{auth.CSRFHeaderName: csrf}, cookies)
		if res.StatusCode != http.StatusForbidden {
			t.Errorf("viewer POST %s: %d, want 403", p, res.StatusCode)
		}
	}
}
