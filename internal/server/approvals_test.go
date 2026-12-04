package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Satan1an/webtermin/internal/auth"
	"github.com/Satan1an/webtermin/internal/store"
)

// fakeExec stands in for systemd/Docker/apt and records what ran.
type fakeExec struct {
	mu  sync.Mutex
	ran []string
}

func (f *fakeExec) install(srv *Server) {
	srv.approvalExec = func(_ context.Context, a *store.Approval) (string, string, string, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.ran = append(f.ran, a.Summary)
		return "systemd.restart", "nginx.service", "ok", nil
	}
}

func (f *fakeExec) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.ran)
}

// mcpTool calls a tool and returns its structured result, or the error text.
func mcpTool(t *testing.T, h http.Handler, token, name string, args map[string]any) (map[string]any, string) {
	t.Helper()
	code, env := mcpCall(t, h, token, nil, "tools/call", map[string]any{"name": name, "arguments": args})
	if code != 200 {
		t.Fatalf("%s: HTTP %d %v", name, code, env)
	}
	if e, ok := env["error"].(map[string]any); ok {
		return nil, fmt.Sprint(e["message"])
	}
	res, _ := env["result"].(map[string]any)
	if res["isError"] == true {
		b, _ := json.Marshal(res["content"])
		return nil, string(b)
	}
	out, _ := res["structuredContent"].(map[string]any)
	return out, ""
}

func fileRestart(t *testing.T, h http.Handler, token string) int64 {
	t.Helper()
	out, errText := mcpTool(t, h, token, "request_service_action",
		map[string]any{"unit": "nginx.service", "action": "restart", "reason": "config changed"})
	if errText != "" {
		t.Fatalf("request_service_action: %s", errText)
	}
	if out["status"] != store.ApprovalPending {
		t.Fatalf("new request must be pending, got %v", out)
	}
	return int64(out["request_id"].(float64))
}

func answer(t *testing.T, h http.Handler, id int64, verb string, cookie *http.Cookie, csrf, bearer string) int {
	t.Helper()
	hdr := map[string]string{}
	var cookies []*http.Cookie
	if bearer != "" {
		hdr["Authorization"] = "Bearer " + bearer
	} else {
		hdr[auth.CSRFHeaderName] = csrf
		cookies = []*http.Cookie{cookie}
	}
	return doJSON(t, h, http.MethodPost, fmt.Sprintf("/api/approvals/%d/%s", id, verb), map[string]any{}, hdr, cookies).StatusCode
}

func waitStatus(t *testing.T, srv *Server, id int64, want string) *store.Approval {
	t.Helper()
	for range 200 {
		a, err := srv.Store.GetApproval(id)
		if err != nil {
			t.Fatal(err)
		}
		if a.Status == want {
			return a
		}
		time.Sleep(10 * time.Millisecond)
	}
	a, _ := srv.Store.GetApproval(id)
	t.Fatalf("request #%d: status %q, want %q", id, a.Status, want)
	return nil
}

func TestApprovals_ToolsFollowTokenRole(t *testing.T) {
	srv, h := newTestServer(t)
	cases := []struct {
		role      string
		must, not []string
	}{
		{"viewer", nil, []string{"request_service_action", "request_container_action", "request_package_change", "request_status"}},
		{"operator", []string{"request_service_action", "request_container_action", "request_status"}, []string{"request_package_change"}},
		{"admin", []string{"request_service_action", "request_package_change", "request_status"}, nil},
	}
	for _, c := range cases {
		_, env := mcpCall(t, h, newToken(t, srv, h, c.role), nil, "tools/list", map[string]any{})
		names := mcpToolNames(t, env)
		for _, n := range c.must {
			if !slices.Contains(names, n) {
				t.Errorf("%s token should see %s", c.role, n)
			}
		}
		for _, n := range c.not {
			if slices.Contains(names, n) {
				t.Errorf("%s token must not see %s", c.role, n)
			}
		}
	}
}

func TestApprovals_NothingRunsUntilAPersonApproves(t *testing.T) {
	srv, h := newTestServer(t)
	var exec fakeExec
	exec.install(srv)
	token := newToken(t, srv, h, "operator")
	id := fileRestart(t, h, token)

	if exec.count() != 0 {
		t.Fatal("filing a request must not run anything")
	}
	// The agent's own token cannot answer, whatever its role.
	if code := answer(t, h, id, "approve", nil, "", token); code != http.StatusForbidden {
		t.Fatalf("approve with the requesting token: got %d, want 403", code)
	}
	if code := answer(t, h, id, "approve", nil, "", newToken(t, srv, h, "admin")); code != http.StatusForbidden {
		t.Fatalf("approve with an admin token: got %d, want 403", code)
	}
	viewer, vcsrf := loginAs(t, srv, h, "vera", "viewer")
	if code := answer(t, h, id, "approve", viewer, vcsrf, ""); code != http.StatusForbidden {
		t.Fatalf("approve as viewer: got %d, want 403", code)
	}
	if a, _ := srv.Store.GetApproval(id); a.Status != store.ApprovalPending || exec.count() != 0 {
		t.Fatalf("refused answers must change nothing: status %s, ran %d", a.Status, exec.count())
	}

	op, csrf := loginAs(t, srv, h, "olga", "operator")
	if code := answer(t, h, id, "approve", op, csrf, ""); code != 200 {
		t.Fatalf("approve as operator: got %d", code)
	}
	a := waitStatus(t, srv, id, store.ApprovalDone)
	if a.DecidedBy != "olga" || a.Result != "ok" || exec.count() != 1 {
		t.Fatalf("after approval: %+v, ran %d", a, exec.count())
	}
	if code := answer(t, h, id, "approve", op, csrf, ""); code != http.StatusConflict {
		t.Fatalf("second approval: got %d, want 409", code)
	}
	if exec.count() != 1 {
		t.Fatal("a request must run once")
	}

	// The action is audited under the person who approved it.
	entries, _ := srv.Store.ListAudit(20)
	found := false
	for _, e := range entries {
		if e.Action == "systemd.restart" && e.Username == "olga" && strings.Contains(e.Detail, fmt.Sprintf("request #%d", id)) {
			found = true
		}
	}
	if !found {
		t.Errorf("no audit entry for the approved action: %+v", entries)
	}

	out, errText := mcpTool(t, h, token, "request_status", map[string]any{"request_id": id})
	if errText != "" || out["status"] != store.ApprovalDone || out["decided_by"] != "olga" {
		t.Errorf("request_status = %v %s", out, errText)
	}
	// Another token cannot read it.
	if _, errText := mcpTool(t, h, newToken(t, srv, h, "viewer"), "request_status", map[string]any{"request_id": id}); errText == "" {
		t.Error("request_status must be hidden from a viewer token")
	}
}

func TestApprovals_DenyAndExpire(t *testing.T) {
	srv, h := newTestServer(t)
	var exec fakeExec
	exec.install(srv)
	token := newToken(t, srv, h, "operator")
	op, csrf := loginAs(t, srv, h, "olga", "operator")

	id := fileRestart(t, h, token)
	if code := answer(t, h, id, "deny", op, csrf, ""); code != 200 {
		t.Fatalf("deny: got %d", code)
	}
	if a, _ := srv.Store.GetApproval(id); a.Status != store.ApprovalDenied {
		t.Fatalf("status after deny = %s", a.Status)
	}
	if code := answer(t, h, id, "approve", op, csrf, ""); code != http.StatusConflict {
		t.Fatalf("approve after deny: got %d, want 409", code)
	}

	// An unanswered request stops being approvable.
	old, err := srv.Store.CreateApproval(&store.Approval{
		CreatedAt: time.Now().Add(-time.Hour), ExpiresAt: time.Now().Add(-time.Minute),
		TokenID: 1, TokenName: "t", Requester: "u", Kind: approvalService,
		Summary: "restart nginx.service", Reason: "r", Params: json.RawMessage(`{"unit":"nginx.service","action":"restart"}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	if old.Status != store.ApprovalExpired {
		t.Fatalf("overdue request: status %s, want expired", old.Status)
	}
	if code := answer(t, h, old.ID, "approve", op, csrf, ""); code != http.StatusConflict {
		t.Fatalf("approve an expired request: got %d, want 409", code)
	}
	if exec.count() != 0 {
		t.Fatal("denied and expired requests must not run")
	}
}

func TestApprovals_PackageRequestNeedsAdmin(t *testing.T) {
	srv, h := newTestServer(t)
	var exec fakeExec
	exec.install(srv)
	a, err := srv.Store.CreateApproval(&store.Approval{
		CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Minute),
		TokenID: 1, TokenName: "t", Requester: "u", Kind: approvalPackage,
		Summary: "install htop", Reason: "r", Params: json.RawMessage(`{"op":"install","names":["htop"]}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	op, csrf := loginAs(t, srv, h, "olga", "operator")
	if code := answer(t, h, a.ID, "approve", op, csrf, ""); code != http.StatusForbidden {
		t.Fatalf("operator approving a package change: got %d, want 403", code)
	}
	adm, acsrf := loginAs(t, srv, h, "anna", "admin")
	if code := answer(t, h, a.ID, "approve", adm, acsrf, ""); code != 200 {
		t.Fatalf("admin approving a package change: got %d", code)
	}
	waitStatus(t, srv, a.ID, store.ApprovalDone)
}

func TestApprovals_RequestValidation(t *testing.T) {
	srv, h := newTestServer(t)
	token := newToken(t, srv, h, "operator")
	bad := []map[string]any{
		{"unit": "nginx.service", "action": "restart"},                          // no reason
		{"unit": "nginx.service", "action": "restart", "reason": "   "},         // blank reason
		{"unit": "nginx.service; rm -rf /", "action": "restart", "reason": "x"}, // not a unit name
		{"unit": "nginx.service", "action": "mask", "reason": "x"},              // unknown action
		{"unit": "nginx.service", "action": "restart", "reason": strings.Repeat("a", approvalMaxReason+1)},
	}
	for _, args := range bad {
		if out, errText := mcpTool(t, h, token, "request_service_action", args); errText == "" {
			t.Errorf("request %v must be refused, got %v", args, out)
		}
	}
	if n, _ := srv.Store.CountPendingApprovals(0); n != 0 {
		t.Fatalf("refused requests must not be queued, %d pending", n)
	}

	for range approvalMaxPending {
		fileRestart(t, h, token)
	}
	if _, errText := mcpTool(t, h, token, "request_service_action",
		map[string]any{"unit": "nginx.service", "action": "restart", "reason": "again"}); errText == "" {
		t.Error("a token must not queue more than approvalMaxPending requests")
	}
}

func TestApprovals_ListShowsPending(t *testing.T) {
	srv, h := newTestServer(t)
	token := newToken(t, srv, h, "operator")
	id := fileRestart(t, h, token)
	op, _ := loginAs(t, srv, h, "olga", "operator")
	res := doJSON(t, h, http.MethodGet, "/api/approvals", nil, nil, []*http.Cookie{op})
	var out struct {
		Pending int `json:"pending"`
		Items   []struct {
			ID      int64  `json:"id"`
			Summary string `json:"summary"`
			Reason  string `json:"reason"`
			Token   string `json:"token"`
			MinRole string `json:"min_role"`
		} `json:"items"`
	}
	decode(t, res, &out)
	if out.Pending != 1 || len(out.Items) != 1 || out.Items[0].ID != id ||
		out.Items[0].Summary != "restart nginx.service" || out.Items[0].Token != "agent-operator" || out.Items[0].MinRole != "operator" {
		t.Fatalf("list = %+v", out)
	}
	viewer, _ := loginAs(t, srv, h, "vera", "viewer")
	if code := doJSON(t, h, http.MethodGet, "/api/approvals", nil, nil, []*http.Cookie{viewer}).StatusCode; code != http.StatusForbidden {
		t.Fatalf("viewer listing approvals: got %d, want 403", code)
	}
}
