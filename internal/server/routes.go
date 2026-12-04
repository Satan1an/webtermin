package server

import (
	"io/fs"
	"net/http"
	"strings"

	"github.com/Satan1an/webtermin/internal/auth"
)

func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()

	// Public endpoints — no session required.
	mux.HandleFunc("GET /api/auth/status", s.handleAuthStatus)
	mux.HandleFunc("POST /api/auth/login", s.handleLogin)
	mux.HandleFunc("POST /api/auth/setup", s.handleFirstRunSetup)

	// OIDC SSO is public by definition — start kicks off the redirect dance,
	// callback verifies and issues a session cookie.
	mux.HandleFunc("GET /api/auth/oidc/status", s.handleOIDCStatus)
	mux.HandleFunc("GET /api/auth/oidc/start", s.handleOIDCStart)
	mux.HandleFunc("GET /api/auth/oidc/callback", s.handleOIDCCallback)

	// Everything below requires a valid session + CSRF token. Per-endpoint
	// role policy: viewer is the floor, operator can perform write actions
	// (start/stop services, manage files, open terminals), admin can manage
	// panel users + Linux system users and read the audit log.
	authed := http.NewServeMux()

	// Session basics — any authed user.
	authed.HandleFunc("POST /api/auth/logout", s.handleLogout)
	authed.HandleFunc("GET /api/auth/me", s.handleMe)

	// 2FA enrollment manages own account — any authed user.
	authed.HandleFunc("POST /api/auth/2fa/enroll", s.handle2FAEnroll)
	authed.HandleFunc("POST /api/auth/2fa/verify", s.handle2FAVerify)
	authed.HandleFunc("POST /api/auth/2fa/disable", s.handle2FADisable)

	// Audit log is sensitive — admin-only.
	authed.HandleFunc("GET /api/auth/audit", s.protected(auth.RoleAdmin, s.handleAuditList))

	// Panel-user management (this is the RBAC self-management surface).
	authed.HandleFunc("GET /api/panel/users", s.protected(auth.RoleAdmin, s.handlePanelUsersList))
	authed.HandleFunc("POST /api/panel/users", s.protected(auth.RoleAdmin, s.handlePanelUserCreate))
	authed.HandleFunc("DELETE /api/panel/users/{id}", s.protected(auth.RoleAdmin, s.handlePanelUserDelete))
	authed.HandleFunc("POST /api/panel/users/{id}/role", s.protected(auth.RoleAdmin, s.handlePanelUserSetRole))
	authed.HandleFunc("POST /api/panel/users/{id}/password", s.protected(auth.RoleAdmin, s.handlePanelUserSetPassword))

	// API tokens — any authed user manages their own; admins see/revoke all.
	// The role-cap is enforced in the handler, not at the route, because we
	// need to know the caller's role to decide.
	authed.HandleFunc("GET /api/panel/tokens", s.handleAPITokensList)
	authed.HandleFunc("POST /api/panel/tokens", s.handleAPITokenCreate)
	authed.HandleFunc("DELETE /api/panel/tokens/{id}", s.handleAPITokenDelete)

	// Read-only system metrics — viewer is enough.
	authed.HandleFunc("GET /api/system/info", s.handleSystemInfo)
	authed.HandleFunc("GET /api/system/metrics", s.handleSystemMetrics)
	authed.HandleFunc("GET /api/system/metrics/stream", s.handleSystemMetricsStream)
	authed.HandleFunc("GET /api/system/status", s.handleSystemStatus)
	authed.HandleFunc("POST /api/system/reboot", s.protected(auth.RoleAdmin, s.handleSystemReboot))
	authed.HandleFunc("GET /api/notify/status", s.protected(auth.RoleAdmin, s.handleNotifyStatus))
	authed.HandleFunc("POST /api/notify/test", s.protected(auth.RoleAdmin, s.handleNotifyTest))

	// systemd — list/journal anyone authed; start/stop is an Operator action.
	authed.HandleFunc("GET /api/services", s.handleServicesList)
	// Journals routinely contain secrets — operator+.
	authed.HandleFunc("GET /api/services/{name}/journal/stream", s.protected(auth.RoleOperator, s.handleServiceJournalStream))
	authed.HandleFunc("POST /api/services/{name}/action", s.protected(auth.RoleOperator, s.handleServiceAction))

	// Linux system users — listing is operator+; mutating is admin-only because
	// adding/removing Linux accounts has system-wide blast radius.
	authed.HandleFunc("GET /api/linux/users", s.protected(auth.RoleOperator, s.handleLinuxUsersList))
	authed.HandleFunc("POST /api/linux/users", s.protected(auth.RoleAdmin, s.handleLinuxUserCreate))
	authed.HandleFunc("DELETE /api/linux/users/{name}", s.protected(auth.RoleAdmin, s.handleLinuxUserDelete))
	authed.HandleFunc("POST /api/linux/users/{name}/password", s.protected(auth.RoleAdmin, s.handleLinuxUserPassword))
	authed.HandleFunc("GET /api/linux/users/{name}/keys", s.protected(auth.RoleOperator, s.handleLinuxUserKeysList))
	authed.HandleFunc("POST /api/linux/users/{name}/keys", s.protected(auth.RoleAdmin, s.handleLinuxUserKeyAdd))
	authed.HandleFunc("DELETE /api/linux/users/{name}/keys/{fp}", s.protected(auth.RoleAdmin, s.handleLinuxUserKeyDelete))

	// Files — admin only. The panel runs as root and paths are unrestricted, so
	// reading means /etc/shadow and private keys, and writing means
	// /etc/sudoers or root's authorized_keys: both are root-equivalent.
	authed.HandleFunc("GET /api/files/list", s.protected(auth.RoleAdmin, s.handleFilesList))
	authed.HandleFunc("GET /api/files/read", s.protected(auth.RoleAdmin, s.handleFileRead))
	authed.HandleFunc("GET /api/files/download", s.protected(auth.RoleAdmin, s.handleFileDownload))
	authed.HandleFunc("POST /api/files/write", s.protected(auth.RoleAdmin, s.handleFileWrite))
	authed.HandleFunc("POST /api/files/upload", s.protected(auth.RoleAdmin, s.handleFileUpload))
	authed.HandleFunc("POST /api/files/mkdir", s.protected(auth.RoleAdmin, s.handleFileMkdir))
	authed.HandleFunc("DELETE /api/files/delete", s.protected(auth.RoleAdmin, s.handleFileDelete))
	authed.HandleFunc("POST /api/files/chmod", s.protected(auth.RoleAdmin, s.handleFileChmod))

	// Terminal — operator+. Non-admins get only their own same-named, non-root
	// Linux account (see terminalAccount).
	authed.HandleFunc("GET /api/terminal/ws", s.protected(auth.RoleOperator, s.handleTerminalWS))

	// Cron — operator+, own non-root crontab only; other users' crontabs are
	// admin (see denyForeignCrontab). Entries may embed secrets, so no viewer.
	authed.HandleFunc("GET /api/cron/{user}", s.protected(auth.RoleOperator, s.handleCronList))
	authed.HandleFunc("POST /api/cron/{user}", s.protected(auth.RoleOperator, s.handleCronAdd))
	authed.HandleFunc("DELETE /api/cron/{user}/{line}", s.protected(auth.RoleOperator, s.handleCronDelete))

	// Firewall — admin-only. A bad rule can lock the panel itself out.
	authed.HandleFunc("GET /api/firewall/status", s.protected(auth.RoleAdmin, s.handleFirewallStatus))
	authed.HandleFunc("POST /api/firewall/rules", s.protected(auth.RoleAdmin, s.handleFirewallAdd))
	authed.HandleFunc("DELETE /api/firewall/rules/{number}", s.protected(auth.RoleAdmin, s.handleFirewallDelete))
	authed.HandleFunc("POST /api/firewall/toggle", s.protected(auth.RoleAdmin, s.handleFirewallToggle))

	// Docker — lists for anyone authed; inspect/logs (env vars and logs hold
	// secrets) and lifecycle / create / remove / exec are operator. Settings
	// that hand over the host are admin-only (see denyHostEscape).
	authed.HandleFunc("GET /api/docker/containers", s.handleDockerContainers)
	authed.HandleFunc("GET /api/docker/images", s.handleDockerImages)
	authed.HandleFunc("GET /api/docker/containers/{id}", s.protected(auth.RoleOperator, s.handleDockerInspect))
	authed.HandleFunc("POST /api/docker/containers", s.protected(auth.RoleOperator, s.handleDockerContainerCreate))
	authed.HandleFunc("DELETE /api/docker/containers/{id}", s.protected(auth.RoleOperator, s.handleDockerContainerRemove))
	authed.HandleFunc("POST /api/docker/containers/{id}/action", s.protected(auth.RoleOperator, s.handleDockerAction))
	authed.HandleFunc("GET /api/docker/containers/{id}/logs/stream", s.protected(auth.RoleOperator, s.handleDockerLogsStream))
	authed.HandleFunc("GET /api/docker/containers/{id}/stats/stream", s.handleDockerStatsStream)
	authed.HandleFunc("GET /api/docker/containers/{id}/exec/ws", s.protected(auth.RoleOperator, s.handleDockerExecWS))

	authed.HandleFunc("GET /api/docker/images/pull", s.protected(auth.RoleOperator, s.handleDockerImagePull))
	authed.HandleFunc("POST /api/docker/images/build", s.protected(auth.RoleOperator, s.handleDockerImageBuild))
	authed.HandleFunc("DELETE /api/docker/images/{ref}", s.protected(auth.RoleOperator, s.handleDockerImageRemove))

	authed.HandleFunc("GET /api/docker/networks", s.handleDockerNetworksList)
	authed.HandleFunc("POST /api/docker/networks", s.protected(auth.RoleOperator, s.handleDockerNetworkCreate))
	authed.HandleFunc("DELETE /api/docker/networks/{id}", s.protected(auth.RoleOperator, s.handleDockerNetworkRemove))

	authed.HandleFunc("GET /api/docker/volumes", s.handleDockerVolumesList)
	authed.HandleFunc("POST /api/docker/volumes", s.protected(auth.RoleOperator, s.handleDockerVolumeCreate))
	authed.HandleFunc("DELETE /api/docker/volumes/{name}", s.protected(auth.RoleOperator, s.handleDockerVolumeRemove))

	authed.HandleFunc("GET /api/docker/info", s.handleDockerInfo)
	authed.HandleFunc("GET /api/docker/df", s.handleDockerDiskUsage)
	authed.HandleFunc("POST /api/docker/prune", s.protected(auth.RoleAdmin, s.handleDockerPrune))

	// Compose stacks — list viewer (compose text redacted), full stack and
	// writes operator. A stack is just a labelled
	// group of containers + their networks/volumes; deploys reuse the existing
	// docker engine client so RBAC and audit-log semantics carry over.
	authed.HandleFunc("GET /api/stacks", s.handleStacksList)
	authed.HandleFunc("GET /api/stacks/{id}", s.protected(auth.RoleOperator, s.handleStackGet))
	authed.HandleFunc("POST /api/stacks", s.protected(auth.RoleOperator, s.handleStackCreate))
	authed.HandleFunc("PUT /api/stacks/{id}", s.protected(auth.RoleOperator, s.handleStackUpdate))
	authed.HandleFunc("POST /api/stacks/{id}/start", s.protected(auth.RoleOperator, s.handleStackStart))
	authed.HandleFunc("POST /api/stacks/{id}/stop", s.protected(auth.RoleOperator, s.handleStackStop))
	authed.HandleFunc("DELETE /api/stacks/{id}", s.protected(auth.RoleOperator, s.handleStackDelete))

	// Network — admin only (a bad change can lock you out of the host).
	authed.HandleFunc("GET /api/network/interfaces", s.protected(auth.RoleAdmin, s.handleNetworkList))
	authed.HandleFunc("GET /api/network/hostname", s.protected(auth.RoleAdmin, s.handleNetworkHostname))
	authed.HandleFunc("POST /api/network/hostname", s.protected(auth.RoleAdmin, s.handleNetworkSetHostname))
	authed.HandleFunc("POST /api/network/interfaces/{name}/static", s.protected(auth.RoleAdmin, s.handleNetworkSetStatic))
	authed.HandleFunc("POST /api/network/interfaces/{name}/dhcp", s.protected(auth.RoleAdmin, s.handleNetworkSetDHCP))
	authed.HandleFunc("POST /api/network/interfaces/{name}/dns", s.protected(auth.RoleAdmin, s.handleNetworkSetDNS))

	// WireGuard — admin only (peer changes route real traffic).
	authed.HandleFunc("GET /api/wireguard/status", s.protected(auth.RoleAdmin, s.handleWGStatus))
	authed.HandleFunc("POST /api/wireguard/peers", s.protected(auth.RoleAdmin, s.handleWGAddPeer))
	authed.HandleFunc("POST /api/wireguard/peers/remove", s.protected(auth.RoleAdmin, s.handleWGRemovePeer))

	// Package management — read viewer+, mutations admin (a bad install can
	// brick a host).
	authed.HandleFunc("GET /api/packages/status", s.handlePackagesStatus)
	authed.HandleFunc("GET /api/packages/search", s.handlePackagesSearch)
	authed.HandleFunc("GET /api/packages/installed", s.protected(auth.RoleOperator, s.handlePackagesInstalled))
	authed.HandleFunc("GET /api/packages/updates", s.handlePackagesUpdates)
	authed.HandleFunc("GET /api/packages/progress", s.protected(auth.RoleAdmin, s.handlePackagesProgress))
	authed.HandleFunc("POST /api/packages/plan", s.protected(auth.RoleAdmin, s.handlePackagesPlan))
	authed.HandleFunc("POST /api/packages/install", s.protected(auth.RoleAdmin, s.handlePackagesInstall))
	authed.HandleFunc("POST /api/packages/remove", s.protected(auth.RoleAdmin, s.handlePackagesRemove))
	authed.HandleFunc("POST /api/packages/upgrade", s.protected(auth.RoleAdmin, s.handlePackagesUpgrade))

	// CVE scan of installed packages — the report is viewer+ (package names
	// and versions, same as pending updates); installing the scanner (the panel
	// downloads and runs a binary) and starting scans are admin.
	authed.HandleFunc("GET /api/security/status", s.handleSecurityStatus)
	authed.HandleFunc("GET /api/security/report", s.handleSecurityReport)
	authed.HandleFunc("POST /api/security/install", s.protected(auth.RoleAdmin, s.handleSecurityInstall))
	authed.HandleFunc("POST /api/security/scan", s.protected(auth.RoleAdmin, s.handleSecurityScan))
	authed.HandleFunc("POST /api/security/uninstall", s.protected(auth.RoleAdmin, s.handleSecurityUninstall))
	authed.HandleFunc("POST /api/security/ack", s.protected(auth.RoleAdmin, s.handleSecurityAck))
	authed.HandleFunc("POST /api/security/unack", s.protected(auth.RoleAdmin, s.handleSecurityUnack))

	// Host hygiene checks. The report names accounts and open ports, so it is
	// operator+ (viewers get the counters through /api/system/status);
	// accepting a finding is admin.
	authed.HandleFunc("GET /api/hygiene", s.protected(auth.RoleOperator, s.handleHygieneReport))
	authed.HandleFunc("POST /api/hygiene/check", s.protected(auth.RoleOperator, s.handleHygieneCheck))
	authed.HandleFunc("POST /api/hygiene/ack", s.protected(auth.RoleAdmin, s.handleHygieneAck))
	authed.HandleFunc("POST /api/hygiene/unack", s.protected(auth.RoleAdmin, s.handleHygieneUnack))

	// Backups — list is operator+; download/create/delete is admin (the
	// archive itself contains the panel's whole state).
	authed.HandleFunc("GET /api/backups", s.protected(auth.RoleOperator, s.handleBackupsList))
	authed.HandleFunc("POST /api/backups", s.protected(auth.RoleAdmin, s.handleBackupCreate))
	authed.HandleFunc("GET /api/backups/schedule", s.protected(auth.RoleOperator, s.handleBackupScheduleGet))
	authed.HandleFunc("PUT /api/backups/schedule", s.protected(auth.RoleAdmin, s.handleBackupSchedulePut))
	authed.HandleFunc("POST /api/backups/schedule/run", s.protected(auth.RoleAdmin, s.handleBackupScheduleRun))
	authed.HandleFunc("GET /api/backups/{id}/download", s.protected(auth.RoleAdmin, s.handleBackupDownload))
	authed.HandleFunc("DELETE /api/backups/{id}", s.protected(auth.RoleAdmin, s.handleBackupDelete))

	// Requests filed by AI agents over MCP. Answering is session-only and
	// needs the role of the action itself (checked in the handler).
	authed.HandleFunc("GET /api/approvals", s.protected(auth.RoleOperator, s.handleApprovalsList))
	authed.HandleFunc("POST /api/approvals/{id}/approve", s.protected(auth.RoleOperator, s.handleApprovalApprove))
	authed.HandleFunc("POST /api/approvals/{id}/deny", s.protected(auth.RoleOperator, s.handleApprovalDeny))

	// MCP for AI agents: API tokens only, tools filtered by the token's role.
	authed.Handle("/api/mcp", s.mcpHandler())

	mux.Handle("/api/auth/logout", s.requireAuth(s.requireCSRF(authed)))
	mux.Handle("/api/", s.requireAuth(s.requireCSRF(authed)))

	if s.WebFS != nil {
		mux.Handle("/", s.spaHandler())
	} else {
		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "frontend not embedded — run `make web` then rebuild", http.StatusNotImplemented)
		})
	}

	return mux
}

// spaHandler serves static assets from the embedded FS and falls back to
// index.html for any non-asset path (client-side router).
func (s *Server) spaHandler() http.Handler {
	staticServer := http.FileServer(http.FS(s.WebFS))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Never serve SPA for /api/* — those should already have matched.
		if strings.HasPrefix(r.URL.Path, "/api/") {
			http.NotFound(w, r)
			return
		}
		clean := strings.TrimPrefix(r.URL.Path, "/")
		if clean == "" {
			clean = "index.html"
		}
		if _, err := fs.Stat(s.WebFS, clean); err == nil {
			staticServer.ServeHTTP(w, r)
			return
		}
		r2 := r.Clone(r.Context())
		r2.URL.Path = "/"
		staticServer.ServeHTTP(w, r2)
	})
}
