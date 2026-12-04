package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Satan1an/webtermin/internal/audit"
	"github.com/Satan1an/webtermin/internal/auth"
	"github.com/Satan1an/webtermin/internal/docker"
	"github.com/Satan1an/webtermin/internal/notify"
	"github.com/Satan1an/webtermin/internal/packages"
	"github.com/Satan1an/webtermin/internal/store"
	"github.com/Satan1an/webtermin/internal/systemd"
)

// The approval queue is how an AI agent changes the host. Its MCP tools only
// file a request; nothing runs until a person signed in to the panel says
// yes. The answer is refused from any API token, so an agent — or text that
// talked an agent into something — cannot approve its own request.

const (
	approvalTTL        = 30 * time.Minute
	approvalMaxPending = 5 // per token: a looping agent can't bury the queue
	approvalMaxReason  = 300
	approvalMaxResult  = 4000
)

const (
	approvalService   = "service"
	approvalContainer = "container"
	approvalPackage   = "package"
)

// approvalParams is what will run, validated when the request is filed.
type approvalParams struct {
	Unit      string   `json:"unit,omitempty"`
	Container string   `json:"container,omitempty"` // id
	Name      string   `json:"name,omitempty"`      // container name, for display
	Action    string   `json:"action,omitempty"`
	Op        string   `json:"op,omitempty"`
	Names     []string `json:"names,omitempty"`
}

// approvalMinRole is the role needed both to ask for and to answer a request
// of this kind; it mirrors the REST routes for the same action.
func approvalMinRole(kind string) auth.Role {
	if kind == approvalPackage {
		return auth.RoleAdmin
	}
	return auth.RoleOperator
}

// --- MCP side: filing and following requests ---

type requestOut struct {
	RequestID int64     `json:"request_id"`
	Status    string    `json:"status"`
	Summary   string    `json:"summary"`
	ExpiresAt time.Time `json:"expires_at,omitzero"`
	DecidedBy string    `json:"decided_by,omitempty"`
	Result    string    `json:"result,omitempty"`
	Message   string    `json:"message,omitempty"`
}

type requestServiceIn struct {
	Unit   string `json:"unit" jsonschema:"systemd unit name, e.g. nginx.service"`
	Action string `json:"action" jsonschema:"start, stop, restart, reload, enable or disable"`
	Reason string `json:"reason" jsonschema:"why this is needed, in one or two sentences; shown to the person who answers"`
}

type requestContainerIn struct {
	Container string `json:"container" jsonschema:"container name or id"`
	Action    string `json:"action" jsonschema:"start, stop, restart, pause, unpause or kill"`
	Reason    string `json:"reason" jsonschema:"why this is needed, in one or two sentences; shown to the person who answers"`
}

type requestPackageIn struct {
	Op     string   `json:"op" jsonschema:"install, remove or upgrade"`
	Names  []string `json:"names,omitempty" jsonschema:"package names; empty with op=upgrade means upgrade all"`
	Reason string   `json:"reason" jsonschema:"why this is needed, in one or two sentences; shown to the person who answers"`
}

type requestStatusIn struct {
	RequestID int64 `json:"request_id"`
}

func (c *mcpCaller) file(kind, summary, reason string, p approvalParams, plan *packages.Plan) (requestOut, error) {
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return requestOut{}, errors.New("reason is required: the person who answers needs to know why")
	}
	if len(reason) > approvalMaxReason {
		return requestOut{}, fmt.Errorf("reason is too long (max %d characters)", approvalMaxReason)
	}
	n, err := c.s.Store.CountPendingApprovals(c.token.ID)
	if err != nil {
		return requestOut{}, err
	}
	if n >= approvalMaxPending {
		return requestOut{}, fmt.Errorf("%d requests from this token are already waiting for an answer; wait for them first", n)
	}
	params, _ := json.Marshal(p)
	now := time.Now()
	a := &store.Approval{
		CreatedAt: now, ExpiresAt: now.Add(approvalTTL),
		TokenID: c.token.ID, TokenName: c.token.Name, Requester: c.user.Username,
		Kind: kind, Summary: summary, Reason: reason, Params: params,
	}
	if plan != nil {
		a.Plan, _ = json.Marshal(plan)
	}
	a, err = c.s.Store.CreateApproval(a)
	if err != nil {
		return requestOut{}, err
	}
	c.s.Notify.Notify(notify.EventApproval, "an agent asks to "+summary,
		"Token: "+c.token.Name, "Reason: "+reason,
		fmt.Sprintf("Answer in the panel under Approvals within %d minutes.", int(approvalTTL.Minutes())))
	return requestOut{
		RequestID: a.ID, Status: a.Status, Summary: a.Summary, ExpiresAt: a.ExpiresAt,
		Message: "Nothing has changed yet. A person has to approve this in the panel; it cannot be approved over MCP. " +
			"Check request_status for the outcome.",
	}, nil
}

func (c *mcpCaller) requestStatus(in requestStatusIn) (requestOut, error) {
	a, err := c.s.Store.GetApproval(in.RequestID)
	if err != nil {
		return requestOut{}, err
	}
	// Another token's requests are none of this agent's business.
	if a == nil || a.TokenID != c.token.ID {
		return requestOut{}, errors.New("no such request")
	}
	out := requestOut{RequestID: a.ID, Status: a.Status, Summary: a.Summary, DecidedBy: a.DecidedBy, Result: a.Result}
	if a.Status == store.ApprovalPending {
		out.ExpiresAt = a.ExpiresAt
	}
	return out, nil
}

// resolveContainer turns a name or id into a validated id plus a display name.
func resolveContainer(ctx context.Context, d *docker.Client, ref string) (id, name string, err error) {
	list, err := d.ListContainers(ctx)
	if err != nil {
		return "", "", err
	}
	for _, c := range list {
		cname := ""
		if len(c.Names) > 0 {
			cname = strings.TrimPrefix(c.Names[0], "/")
		}
		if cname == ref || (docker.ValidContainerID(ref) && strings.HasPrefix(c.ID, ref)) {
			return c.ID, cname, nil
		}
	}
	return "", "", fmt.Errorf("no container named %q", ref)
}

func (s *Server) addApprovalTools(srv *mcp.Server, c *mcpCaller) {
	// Filing a request changes nothing by itself, hence not destructive; it is
	// not read-only either, since an approval will change the host.
	ann := func() *mcp.ToolAnnotations {
		return &mcp.ToolAnnotations{DestructiveHint: ptr(false), OpenWorldHint: ptr(false)}
	}
	const tail = " Nothing runs until a person approves the request in the panel; the call returns a request_id to follow with request_status."

	mcpAdd(srv, c, auth.RoleOperator, &mcp.Tool{Name: "request_service_action", Annotations: ann(),
		Description: "Ask to start, stop, restart, reload, enable or disable a systemd unit." + tail},
		func(in requestServiceIn) string { return in.Action + " " + in.Unit },
		func(_ context.Context, in requestServiceIn) (requestOut, error) {
			if !systemd.ValidUnitName(in.Unit) {
				return requestOut{}, errors.New("invalid unit name")
			}
			if !systemd.ValidAction(in.Action) {
				return requestOut{}, errors.New("action must be start, stop, restart, reload, enable or disable")
			}
			return c.file(approvalService, in.Action+" "+in.Unit, in.Reason,
				approvalParams{Unit: in.Unit, Action: in.Action}, nil)
		})

	mcpAdd(srv, c, auth.RoleOperator, &mcp.Tool{Name: "request_container_action", Annotations: ann(),
		Description: "Ask to start, stop, restart, pause, unpause or kill a Docker container (name or id)." + tail},
		func(in requestContainerIn) string { return in.Action + " " + in.Container },
		func(ctx context.Context, in requestContainerIn) (requestOut, error) {
			if !docker.ValidAction(in.Action) {
				return requestOut{}, errors.New("action must be start, stop, restart, pause, unpause or kill")
			}
			d, err := docker.New()
			if err != nil {
				return requestOut{}, err
			}
			id, name, err := resolveContainer(ctx, d, in.Container)
			if err != nil {
				return requestOut{}, err
			}
			shown := name
			if shown == "" {
				shown = id[:min(12, len(id))]
			}
			return c.file(approvalContainer, in.Action+" container "+shown, in.Reason,
				approvalParams{Container: id, Name: name, Action: in.Action}, nil)
		})

	mcpAdd(srv, c, auth.RoleAdmin, &mcp.Tool{Name: "request_package_change", Annotations: ann(),
		Description: "Ask to install, remove or upgrade packages (empty names with upgrade = upgrade all). " +
			"The dry-run plan is attached for the person who answers; a plan the safety checks block is refused right away." + tail},
		func(in requestPackageIn) string { return in.Op + " " + strings.Join(in.Names, ",") },
		func(ctx context.Context, in requestPackageIn) (requestOut, error) {
			if in.Op != "install" && in.Op != "remove" && in.Op != "upgrade" {
				return requestOut{}, errors.New("op must be install, remove or upgrade")
			}
			if in.Op != "upgrade" && len(in.Names) == 0 {
				return requestOut{}, errors.New("names required")
			}
			for _, n := range in.Names {
				if !packages.ValidName(n) {
					return requestOut{}, errors.New("invalid package name: " + n)
				}
			}
			p, err := packages.MakePlan(ctx, in.Op, in.Names...)
			if err != nil {
				return requestOut{}, err
			}
			if len(p.Blocked) > 0 {
				b := p.Blocked[0]
				return requestOut{}, fmt.Errorf("%w: %s", packages.ErrBlocked, strings.TrimPrefix(b.Name+": "+b.Reason, ": "))
			}
			if len(p.Install)+len(p.Upgrade)+len(p.Remove) == 0 {
				return requestOut{}, errors.New("nothing to do: the plan is empty")
			}
			what := strings.Join(in.Names, ", ")
			if what == "" {
				what = "all packages"
			}
			return c.file(approvalPackage, in.Op+" "+what, in.Reason,
				approvalParams{Op: in.Op, Names: in.Names}, p)
		})

	// Following a request needs the role that could have filed one.
	t := &mcp.Tool{Name: "request_status",
		Description: "Outcome of a request filed by this token: pending, running, done, failed, denied or expired, with the result text."}
	mcpAdd(srv, c, auth.RoleOperator, t,
		func(in requestStatusIn) string { return "#" + strconv.FormatInt(in.RequestID, 10) },
		func(_ context.Context, in requestStatusIn) (requestOut, error) { return c.requestStatus(in) })
}

// --- panel side: answering ---

type approvalOut struct {
	*store.Approval
	MinRole string `json:"min_role"`
}

func (s *Server) handleApprovalsList(w http.ResponseWriter, r *http.Request) {
	list, err := s.Store.ListApprovals(100)
	if err != nil {
		writeJSONError(w, 500, err.Error())
		return
	}
	out := struct {
		Pending int           `json:"pending"`
		Items   []approvalOut `json:"items"`
	}{Items: make([]approvalOut, 0, len(list))}
	for _, a := range list {
		if a.Status == store.ApprovalPending {
			out.Pending++
		}
		out.Items = append(out.Items, approvalOut{a, string(approvalMinRole(a.Kind))})
	}
	writeJSON(w, 200, out)
}

func (s *Server) handleApprovalApprove(w http.ResponseWriter, r *http.Request) {
	s.decideApproval(w, r, true)
}

func (s *Server) handleApprovalDeny(w http.ResponseWriter, r *http.Request) {
	s.decideApproval(w, r, false)
}

func (s *Server) decideApproval(w http.ResponseWriter, r *http.Request, approve bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeJSONError(w, 400, "invalid request id")
		return
	}
	a, err := s.Store.GetApproval(id)
	if err != nil {
		writeJSONError(w, 500, err.Error())
		return
	}
	if a == nil {
		writeJSONError(w, 404, "no such request")
		return
	}
	u := UserFrom(r)
	uid := u.ID
	ev := audit.Event{UserID: &uid, Username: u.Username, IP: auth.ClientIP(r),
		Action: "approval.deny", Target: fmt.Sprintf("#%d %s", a.ID, a.Summary),
		Outcome: audit.OutcomeOK, Detail: "token=" + a.TokenName}
	if approve {
		ev.Action = "approval.approve"
	}
	refuse := func(status int, msg string) {
		ev.Outcome, ev.Detail = audit.OutcomeDenied, msg
		s.Audit.Write(ev)
		writeJSONError(w, status, msg)
	}
	// The whole point of the queue: the answer comes from a person in the
	// panel, never from a token an agent could be holding.
	if APITokenFrom(r) != nil {
		refuse(403, "requests are answered by a person signed in to the panel, not by an API token")
		return
	}
	if !auth.AtLeast(auth.Role(u.Role), approvalMinRole(a.Kind)) {
		refuse(403, "insufficient role to answer this request")
		return
	}

	status, note := store.ApprovalRunning, ""
	if !approve {
		var body struct {
			Note string `json:"note"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		status, note = store.ApprovalDenied, strings.TrimSpace(body.Note)
		if len(note) > approvalMaxReason {
			note = note[:approvalMaxReason]
		}
	}
	ok, err := s.Store.DecideApproval(id, status, u.Username, note)
	if err != nil {
		writeJSONError(w, 500, err.Error())
		return
	}
	if !ok {
		writeJSONError(w, 409, "this request was already answered or has expired")
		return
	}
	s.Audit.Write(ev)
	if approve {
		go s.runApproval(a, u, auth.ClientIP(r))
	}
	a, _ = s.Store.GetApproval(id)
	writeJSON(w, 200, approvalOut{a, string(approvalMinRole(a.Kind))})
}

// runApproval executes an approved request and records how it ended. It is
// detached from the HTTP request: a package run must not die with the tab.
func (s *Server) runApproval(a *store.Approval, by *store.User, ip string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	action, target, result, err := s.approvalExec(ctx, a)

	status, outcome := store.ApprovalDone, audit.OutcomeOK
	if err != nil {
		status, outcome = store.ApprovalFailed, audit.OutcomeError
		result = strings.TrimSpace(err.Error() + "\n" + result)
	}
	if len(result) > approvalMaxResult {
		result = result[:approvalMaxResult] + "…"
	}
	if ferr := s.Store.FinishApproval(a.ID, status, result); ferr != nil {
		s.Log.Error("approval: recording the result failed", "id", a.ID, "err", ferr)
	}
	uid := by.ID
	detail := fmt.Sprintf("approved request #%d from token %s", a.ID, a.TokenName)
	if err != nil {
		detail += ": " + err.Error()
	}
	s.Audit.Write(audit.Event{UserID: &uid, Username: by.Username, IP: ip,
		Action: action, Target: target, Outcome: outcome, Detail: detail})
}

// execApproval runs the stored, already validated action. It returns the
// audit action and target the same operation has when a person does it.
func (s *Server) execApproval(ctx context.Context, a *store.Approval) (action, target, result string, err error) {
	var p approvalParams
	if err := json.Unmarshal(a.Params, &p); err != nil {
		return "approval.run", a.Summary, "", err
	}
	switch a.Kind {
	case approvalService:
		action, target = "systemd."+p.Action, p.Unit
		if !systemd.ValidUnitName(p.Unit) || !systemd.ValidAction(p.Action) {
			return action, target, "", errors.New("invalid stored request")
		}
		result, err = systemd.Do(ctx, p.Unit, systemd.Action(p.Action))
		return action, target, result, err

	case approvalContainer:
		action, target = "docker."+p.Action, p.Container
		d, derr := docker.New()
		if derr != nil {
			return action, target, "", derr
		}
		return action, target, "", d.DoAction(ctx, p.Container, docker.Action(p.Action))

	case approvalPackage:
		action, target = "pkg."+p.Op, strings.Join(p.Names, ",")
		// The person approved the removals in the stored plan and nothing
		// more: if the plan now removes anything else, Execute refuses.
		var seen packages.Plan
		_ = json.Unmarshal(a.Plan, &seen)
		done, perr := packages.Execute(ctx, p.Op, p.Names, seen.Remove)
		if errors.Is(perr, packages.ErrNeedsConfirm) {
			perr = errors.New("the plan changed since the request was filed: it would now remove packages nobody approved; ask again")
		}
		if done != nil {
			result = planText(done)
		}
		return action, target, result, perr
	}
	return "approval.run", a.Summary, "", errors.New("unknown request kind")
}

func planText(p *packages.Plan) string {
	var parts []string
	for _, g := range []struct {
		label string
		names []string
	}{{"installed", p.Install}, {"upgraded", p.Upgrade}, {"removed", p.Remove}} {
		if len(g.names) > 0 {
			parts = append(parts, g.label+": "+strings.Join(g.names, ", "))
		}
	}
	return strings.Join(parts, "; ")
}
