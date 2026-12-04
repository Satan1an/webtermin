package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/Satan1an/webtermin/internal/audit"
	"github.com/Satan1an/webtermin/internal/auth"
	"github.com/Satan1an/webtermin/internal/vulnscan"
)

func (s *Server) handleSecurityStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.Vulns.Status())
}

func (s *Server) handleSecurityReport(w http.ResponseWriter, r *http.Request) {
	rep := s.Vulns.Report()
	if rep == nil {
		writeJSONError(w, 404, "this host has not been scanned yet")
		return
	}
	writeJSON(w, 200, rep)
}

func (s *Server) handleSecurityInstall(w http.ResponseWriter, r *http.Request) {
	s.securityJob(w, r, "security.install", "trivy "+vulnscan.TrivyVersion, s.Vulns.StartInstall())
}

func (s *Server) handleSecurityScan(w http.ResponseWriter, r *http.Request) {
	// A scan asked for by hand may refresh the database; ?refresh=0 (used right
	// after an upgrade) rescans against the one on disk.
	s.securityJob(w, r, "security.scan", "", s.Vulns.StartScan(r.URL.Query().Get("refresh") != "0", true))
}

func (s *Server) handleSecurityUninstall(w http.ResponseWriter, r *http.Request) {
	s.securityJob(w, r, "security.uninstall", "", s.Vulns.Uninstall())
}

// securityJob audits a scanner action and answers 202: the work itself runs
// in the background and is followed through /api/security/status.
func (s *Server) securityJob(w http.ResponseWriter, r *http.Request, action, target string, err error) {
	u := UserFrom(r)
	uid := u.ID
	ev := audit.Event{UserID: &uid, Username: u.Username, IP: auth.ClientIP(r),
		Action: action, Target: target, Outcome: audit.OutcomeOK}
	if err != nil {
		ev.Outcome, ev.Detail = audit.OutcomeError, err.Error()
		s.Audit.Write(ev)
		status := 400
		if errors.Is(err, vulnscan.ErrBusy) {
			status = 409
		}
		writeJSONError(w, status, err.Error())
		return
	}
	s.Audit.Write(ev)
	writeJSON(w, 202, s.Vulns.Status())
}

type ackReq struct {
	Package string   `json:"package"`
	CVEs    []string `json:"cves"`
	Note    string   `json:"note"`
	Days    int      `json:"days"` // 0 = until withdrawn
}

// handleSecurityAck records that an admin accepts some findings (with the
// reason), so they stop counting as urgent and stop alerting.
func (s *Server) handleSecurityAck(w http.ResponseWriter, r *http.Request) {
	s.securityAck(w, r, true)
}

func (s *Server) handleSecurityUnack(w http.ResponseWriter, r *http.Request) {
	s.securityAck(w, r, false)
}

func (s *Server) securityAck(w http.ResponseWriter, r *http.Request, ack bool) {
	var req ackReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeJSONError(w, 400, "bad request")
		return
	}
	u := UserFrom(r)
	uid := u.ID
	ev := audit.Event{UserID: &uid, Username: u.Username, IP: auth.ClientIP(r),
		Action: "security.unack", Target: req.Package + " " + strings.Join(req.CVEs, ","), Outcome: audit.OutcomeOK}
	var err error
	if ack {
		ev.Action, ev.Detail = "security.ack", strings.TrimSpace(req.Note)
		if req.Days > 0 {
			ev.Detail += " (for " + strconv.Itoa(req.Days) + " days)"
		}
		err = s.Vulns.Acknowledge(req.Package, req.CVEs, req.Note, u.Username, req.Days)
	} else {
		err = s.Vulns.Unacknowledge(req.Package, req.CVEs)
	}
	if err != nil {
		ev.Outcome, ev.Detail = audit.OutcomeError, err.Error()
		s.Audit.Write(ev)
		writeJSONError(w, 400, err.Error())
		return
	}
	s.Audit.Write(ev)
	writeJSON(w, 200, s.Vulns.Report())
}
