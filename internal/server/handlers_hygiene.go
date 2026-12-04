package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Satan1an/webtermin/internal/audit"
	"github.com/Satan1an/webtermin/internal/auth"
	"github.com/Satan1an/webtermin/internal/docker"
	"github.com/Satan1an/webtermin/internal/hygiene"
	"github.com/Satan1an/webtermin/internal/notify"
	"github.com/Satan1an/webtermin/internal/packages"
	"github.com/Satan1an/webtermin/internal/system"
)

// imageMaxAge is when a running container's image counts as stale.
const imageMaxAge = 180 * 24 * time.Hour

// hygieneInputs hands the checks what the panel already knows.
func (s *Server) hygieneInputs(ctx context.Context) hygiene.Inputs {
	var in hygiene.Inputs
	if up := packages.GetUpdates(); !up.CheckedAt.IsZero() && up.Error == "" {
		in.UpdatesKnown, in.SecurityUpdates, in.Updates = true, up.Security, up.Total
	}
	rb := system.GetRebootStatus(ctx)
	in.RebootRequired, in.RebootReasons = rb.Required, rb.Reasons

	if rep := s.Vulns.Report(); rep != nil {
		in.CVEScanned, in.CVEUrgent, in.OSEndOfLife = true, rep.Urgent, rep.EOL
	}
	// Before first-run setup there is nobody to judge: no verdict, not "ok".
	if users, err := s.Store.ListUsers(); err == nil && len(users) > 0 {
		in.PanelUsersKnown = true
		for _, u := range users {
			if u.Role == string(auth.RoleAdmin) && u.TOTPSecret == "" {
				in.AdminsWithout2FA = append(in.AdminsWithout2FA, u.Username)
			}
		}
	}
	if list, err := s.Store.ListBackups(); err == nil {
		in.BackupsKnown, in.Backups = true, len(list)
		for _, b := range list {
			if b.CreatedAt.After(in.LastBackup) {
				in.LastBackup = b.CreatedAt
			}
		}
	}
	if _, port, err := net.SplitHostPort(s.Cfg.Server.Listen); err == nil {
		in.PanelPort, _ = strconv.Atoi(port)
	}
	if d, err := docker.New(); err == nil {
		containers, cerr := d.ListContainers(ctx)
		images, ierr := d.ListImages(ctx)
		if cerr == nil && ierr == nil {
			in.DockerAvailable = true
			built := map[string]int64{}
			for _, img := range images {
				built[img.ID] = img.Created
			}
			for _, c := range containers {
				created, ok := built[c.ImageID]
				if c.State != "running" || !ok || created <= 0 {
					continue
				}
				if age := time.Since(time.Unix(created, 0)); age > imageMaxAge {
					name := c.ID[:min(12, len(c.ID))]
					if len(c.Names) > 0 {
						name = strings.TrimPrefix(c.Names[0], "/")
					}
					in.OldImages = append(in.OldImages, hygiene.OldImage{Container: name, Image: c.Image, AgeDays: int(age.Hours() / 24)})
				}
			}
		}
	}
	return in
}

// alertOnHygiene reports checks that started failing since the last run.
func (s *Server) alertOnHygiene(prev, cur *hygiene.Report) {
	fresh := hygiene.NewFailures(prev, cur)
	if len(fresh) == 0 {
		return
	}
	var lines []string
	for _, c := range fresh {
		lines = append(lines, c.Title+": "+c.Summary)
	}
	lines = append(lines, "Details on the Hygiene page.")
	s.Notify.Notify(notify.EventHygiene, fmt.Sprintf("%d host check(s) started failing", len(fresh)), lines...)
}

func (s *Server) handleHygieneReport(w http.ResponseWriter, r *http.Request) {
	rep := s.Hygiene.Report()
	if rep == nil {
		rep = s.Hygiene.Refresh(r.Context())
	}
	writeJSON(w, 200, rep)
}

// handleHygieneCheck runs the checks now. They only read the host.
func (s *Server) handleHygieneCheck(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.Hygiene.Refresh(r.Context()))
}

type hygieneAckReq struct {
	ID   string `json:"id"`
	Note string `json:"note"`
	Days int    `json:"days"` // 0 = until withdrawn
}

func (s *Server) handleHygieneAck(w http.ResponseWriter, r *http.Request) {
	s.hygieneAck(w, r, true)
}

func (s *Server) handleHygieneUnack(w http.ResponseWriter, r *http.Request) {
	s.hygieneAck(w, r, false)
}

func (s *Server) hygieneAck(w http.ResponseWriter, r *http.Request, ack bool) {
	var req hygieneAckReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeJSONError(w, 400, "bad request")
		return
	}
	u := UserFrom(r)
	uid := u.ID
	ev := audit.Event{UserID: &uid, Username: u.Username, IP: auth.ClientIP(r),
		Action: "hygiene.unack", Target: req.ID, Outcome: audit.OutcomeOK}
	var err error
	if ack {
		ev.Action, ev.Detail = "hygiene.ack", strings.TrimSpace(req.Note)
		if req.Days > 0 {
			ev.Detail += " (for " + strconv.Itoa(req.Days) + " days)"
		}
		err = s.Hygiene.Acknowledge(req.ID, req.Note, u.Username, req.Days)
	} else {
		err = s.Hygiene.Unacknowledge(req.ID)
	}
	if err != nil {
		ev.Outcome, ev.Detail = audit.OutcomeError, err.Error()
		s.Audit.Write(ev)
		writeJSONError(w, 400, err.Error())
		return
	}
	s.Audit.Write(ev)
	writeJSON(w, 200, s.Hygiene.Report())
}
