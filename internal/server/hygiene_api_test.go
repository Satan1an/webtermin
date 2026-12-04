package server

import (
	"net/http"
	"testing"

	"github.com/Satan1an/webtermin/internal/auth"
)

func TestHygieneAPI(t *testing.T) {
	srv, h := newTestServer(t)
	viewer, _ := loginAs(t, srv, h, "vera", "viewer")
	if code := doJSON(t, h, http.MethodGet, "/api/hygiene", nil, nil, []*http.Cookie{viewer}).StatusCode; code != http.StatusForbidden {
		t.Fatalf("viewer reading the report: got %d, want 403", code)
	}

	op, opCSRF := loginAs(t, srv, h, "olga", "operator")
	var rep struct {
		Checks []struct {
			ID, Status, Title, Summary string
			Ack                        *struct{ Note, By string }
		}
		Warn, Fail, Acked int
	}
	res := doJSON(t, h, http.MethodGet, "/api/hygiene", nil, nil, []*http.Cookie{op})
	if res.StatusCode != 200 {
		t.Fatalf("operator reading the report: %d", res.StatusCode)
	}
	decode(t, res, &rep)
	if len(rep.Checks) < 10 {
		t.Fatalf("report has %d checks", len(rep.Checks))
	}
	// A fresh panel has no backup and its only admins have no second factor:
	// both are findings wherever the test runs.
	status := map[string]string{}
	for _, c := range rep.Checks {
		status[c.ID] = c.Status
	}
	if status["backups"] != "warn" {
		t.Fatalf("backups = %q, want warn on a panel with no backups", status["backups"])
	}

	body := map[string]any{"id": "backups", "note": "copied off-host by restic every night", "days": 90}
	if code := doJSON(t, h, http.MethodPost, "/api/hygiene/ack", body,
		map[string]string{auth.CSRFHeaderName: opCSRF}, []*http.Cookie{op}).StatusCode; code != http.StatusForbidden {
		t.Fatalf("operator acknowledging: got %d, want 403", code)
	}
	adm, csrf := loginAs(t, srv, h, "anna", "admin")
	hdr := map[string]string{auth.CSRFHeaderName: csrf}
	if code := doJSON(t, h, http.MethodPost, "/api/hygiene/ack", map[string]any{"id": "backups", "note": ""}, hdr, []*http.Cookie{adm}).StatusCode; code != 400 {
		t.Fatalf("acknowledging without a note: got %d, want 400", code)
	}
	res = doJSON(t, h, http.MethodPost, "/api/hygiene/ack", body, hdr, []*http.Cookie{adm})
	if res.StatusCode != 200 {
		t.Fatalf("admin acknowledging: %d", res.StatusCode)
	}
	decode(t, res, &rep)
	found := false
	for _, c := range rep.Checks {
		if c.ID == "backups" {
			found = c.Ack != nil && c.Ack.By == "anna"
		}
	}
	if !found || rep.Acked != 1 {
		t.Fatalf("after acknowledging: acked=%d, backups ack found=%v", rep.Acked, found)
	}
	entries, _ := srv.Store.ListAudit(5)
	if len(entries) == 0 || entries[0].Action != "hygiene.ack" || entries[0].Target != "backups" {
		t.Errorf("last audit entry = %+v", entries)
	}

	// The dashboard counters are for everyone.
	var st struct {
		Hygiene *struct{ Warn, Fail, Acked int } `json:"hygiene"`
	}
	decode(t, doJSON(t, h, http.MethodGet, "/api/system/status", nil, nil, []*http.Cookie{viewer}), &st)
	if st.Hygiene == nil || st.Hygiene.Acked != 1 {
		t.Errorf("status summary = %+v", st.Hygiene)
	}
}
