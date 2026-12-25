# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Security page: **backdoored packages**. An advisory that says the package itself carries planted code (xz in 2024, anacron in 2026) is now always **urgent**, whatever its CVSS score and even without a fix, is marked `backdoor`, and raises the Telegram alert `cve` even if the package was urgent already. The mark is read from the wording of the advisory.
- The online CVE check covers **Debian testing and unstable**.

## [0.16.0] — 2026-12-04

### Added
- **Hygiene page**: is this host looked after? Sixteen read-only checks on how the server is set up, each with a verdict, why it matters and what to do:
  - *Access*: SSH sign-in by password, SSH sign-in as root, accounts with an empty password, extra accounts with user id 0, panel admins without two-factor sign-in.
  - *Updates*: pending security updates, automatic security updates (unattended-upgrades / dnf-automatic), pending reboot, end of the OS release's security support, urgent CVEs.
  - *Network*: host firewall (ufw, firewalld or nftables), services that belong on a private network listening on all interfaces (databases, Redis, the Docker API…), TLS certificates that expired or expire within 14 days, clock synchronisation.
  - *Recovery*: age of the newest panel backup, running containers on images older than six months.
- A finding can be **acknowledged** with a reason and a term, like a CVE; the acknowledgement lapses by itself when what is found changes. A check that cannot be determined (no root, tool not installed) says so instead of passing or failing.
- **Weekly digest** in Telegram (event `digest`, Monday 09:00 host time): host checks, vulnerabilities, pending updates and reboot, agent requests waiting, and acknowledgements that end within 14 days — or one line saying all is in order.
- **Scheduled backups** with retention that follows the disk. On the Backup page: every day or every week at a chosen hour (a host that was off catches up once), keep the newest backup of each of the last N days, weeks and months, and two disk limits — the share of the filesystem scheduled backups may take, and the free space that must stay. When a limit is crossed the oldest go first; the newest always stays; a backup that would not fit is skipped and reported instead of filling the disk. Backups made by hand are never deleted by the schedule. Telegram alert `backup` when a run fails or is skipped; `GET`/`PUT /api/backups/schedule`, `POST /api/backups/schedule/run`.
- Every backup is **read back** to the end after writing and marked verified.
- The dashboard shows a card when a check fails; Telegram alert `hygiene` when one starts failing; MCP tool `host_hygiene`; `GET /api/hygiene`, `POST /api/hygiene/{check,ack,unack}`.

### Fixed
- A backup of `/var/lib/webtermin` no longer contains the earlier backups (each archive used to hold all the previous ones) or the scanners' downloaded databases, and no longer fails when a file changes size while it is being read.

## [0.15.0] — 2026-12-04

### Added
- Security page: **EPSS**. Each CVE shows FIRST.org's estimate of how likely it is to be exploited in the next 30 days, and a fixable CVE at 10% or more is now **urgent** whatever its severity. The daily score file is downloaded whole (about 3 MB), so nothing about the host is sent; without it the scan works as before and says the scores were unavailable.
- Security page: an acknowledgement can have a **term** — 30 days, 90 days (the default in the dialog), 6 months, 1 year or until withdrawn. When it lapses the finding counts and alerts again. `POST /api/security/ack` takes `days`; existing acknowledgements keep no term.

## [0.14.0] — 2026-12-04

### Added
- **Approval queue for AI agents.** MCP gains `request_service_action`, `request_container_action`, `request_package_change` and `request_status`: an agent can now ask for a change, and nothing runs until a person signed in to the panel approves it on the new **Approvals** page. API tokens cannot answer a request, the role of the action is required both to ask and to answer, package requests carry their dry-run plan and fail instead of running if the plan grew removals, requests expire after 30 minutes. Telegram alert `approval`; `GET /api/approvals`, `POST /api/approvals/{id}/approve`, `POST /api/approvals/{id}/deny`. See [docs/mcp.md](docs/mcp.md#changes-the-approval-queue).

## [0.13.2] — 2026-12-04

### Fixed
- Package maintainer and the security contact pointed at an address that does not belong to the project; both are now alfxxx2@gmail.com.

## [0.13.1] — 2026-12-04

### Added
- Security page: **Acknowledge** an urgent finding that does not apply to the host (e.g. a password-authentication bug where sshd accepts keys only). It needs a reason, is tied to the CVE rather than the package, stays visible in the report with who accepted it and why, stops counting as urgent and stops alerting, and can be undone. Audited as `security.ack` / `security.unack`; `POST /api/security/ack`, `POST /api/security/unack`. An acknowledgement is dropped when its CVE leaves the report.

### Security
- dompurify 3.5.1 (CVE-2026-144292), pulled in by the Monaco editor.

## [0.13.0] — 2026-12-03

### Added
- **Security page**: known CVEs in the host's installed packages, grouped by source package and ranked — *urgent* (exploited in the wild per CISA KEV, a fixable critical, or a fixable high in a package that listens on the network), *planned* (a fix exists) and *watch* (no fix yet). Fixable rows have a reviewed-upgrade button; the dashboard shows a card when something is urgent. Two engines:
  - **online check** (default on Debian and Ubuntu, nothing to install): asks [osv.dev](https://osv.dev) about the installed package versions. The package list leaves the host, so nothing is sent until an admin starts the first scan.
  - **offline scanner**: one click installs Trivy 0.76.2 (pinned, sha256-verified) under the data directory; it then replaces the online check and sends nothing out. Needs ~3 GB of disk — the page says so up front and refuses with the reason when the host lacks the space or a supported CPU, and warns on low memory.
- Scans repeat daily and after package changes; `vulnscan.interval_hours` sets how often the offline database is re-downloaded (weekly by default, negative = manual scans only).
- Telegram alert `cve` when a package becomes urgent; MCP tool `list_vulnerabilities`; `GET /api/security/status`, `GET /api/security/report`, `POST /api/security/{scan,install,uninstall}`.

### Changed
- Dependencies: xterm.js 6, recharts 3, zustand 5, TypeScript 7, Monaco 0.58, modernc sqlite 1.63, gorilla/websocket (GO-2026-6278).

## [0.12.0] — 2026-11-08

### Added
- MCP endpoint for AI agents (`/api/mcp`, streamable HTTP, API tokens only): read-only tools for host status, services, containers, logs, network, pending updates, package dry runs and the audit log. The token's role decides which tools the agent sees; every call is audited as `mcp.<tool>`. Setup in [docs/mcp.md](docs/mcp.md); the token dialog shows the `claude mcp add` command.

## [0.11.0] — 2026-11-08

### Added
- Network, Firewall and WireGuard pages offer a one-click install of the missing tool (`network-manager`, `ufw`, `wireguard-tools`) for admins; no restart needed.
- Package operations show a dry-run plan (install/upgrade/remove) before running; `POST /api/packages/plan`.
- Dashboard "needs attention" row: reboot required (Debian flag, newer kernel in `/boot`, `needs-restarting`) with an admin Reboot button, and pending updates with security fixes flagged and a one-click reviewed upgrade; `GET /api/system/status`, `POST /api/system/reboot`, `GET /api/packages/updates`.
- Live apt/dnf output in the package dialog while an operation runs; `GET /api/packages/progress`.
- Network page shows a read-only view (from `ip`) on hosts managed by systemd-networkd, netplan or ifupdown instead of asking to install NetworkManager.
- Telegram alerts (`notify.telegram` in config): sign-in from a new IP, lockout, refused actions, reboot, failed/recovered systemd units, disk over threshold, new security updates. Test button on the Audit page; `GET /api/notify/status`, `POST /api/notify/test`.
- Services page: Active / Failed / Inactive / All tabs, failed units first.
- Signed APT repository on GitHub Pages, built by the release workflow ([docs/apt-repo.md](docs/apt-repo.md)).
- End-to-end tests (Playwright against a real systemd + Docker stand) in CI; `e2e/run.sh` runs them locally.

### Changed
- Frontend: pages are lazy-loaded (entry chunk 1.26 MB → 398 kB), React Router 7, Vite 8. Inter font is bundled instead of loaded from rsms.me.

### Security
- Package safety checks, enforced server-side: never remove core/essential packages, the running kernel, webtermin itself, bootloader/board packages or the active network stack; refuse installs with < 500 MB free; removals must be explicitly confirmed; installs run with `--no-remove`; warn before NetworkManager takes over a networkd/ifupdown/netplan host.
- Package operations are serialised, wait for the dpkg lock, keep existing config files (`--force-confold`) and are detached from the HTTP request so a closed tab cannot kill dpkg mid-install.

### Fixed
- The code editor in Files and Stacks never loaded: Monaco came from cdn.jsdelivr.net, which the panel's own CSP blocks. It is now bundled (lazy, JSON + syntax highlighting for the languages the file manager detects).
- Stack deploy pulls missing images first, and does so before removing the running containers, so a bad tag no longer fails with "No such image" or takes the old stack down.
- Docker container list no longer shows each published port twice (IPv4 + IPv6 bindings).
- Audit entries for blocked package operations now record the reason.

### Docs
- README: fresh 0.10 screenshots, architecture / roles / package-safety diagrams, setup-token step, install snippet picks the latest release.

## [0.10.0] — 2026-11-08

### Security

- Viewers could read and download any host file as root — including the
  panel database, where sessions were stored in plaintext, allowing an
  admin-session takeover. The files module is now admin-only and sessions
  are stored as SHA-256 hashes. **All users must log in again after upgrading.**
- The terminal fell back to a root shell when a panel user had no same-named
  Linux account. It now fails closed for non-admins and never gives a
  non-admin a uid-0 account.
- Operators could gain root through privileged / host-network / host-bind
  containers and stacks, `exec` into such containers, and root's crontab.
  These are now admin-only; operators manage only their own crontab.
- Container inspect and logs, service journals, cron, full stack compose text
  and backup downloads are no longer readable by viewers.
- First-run setup now requires a one-time token printed to the service log
  (`journalctl -u webtermin | grep setup_token`).
- TOTP codes can no longer be replayed within their validity window.
- Go toolchain raised to ≥ 1.26 (1.25 is out of support) and dependencies
  updated, clearing 16 of 17 known module CVEs (none reachable from our code);
  CI builds with the newest stable Go and runs weekly.
- Frontend dependencies updated; DOMPurify (bundled by Monaco, which still
  pins a vulnerable 3.4.15) is overridden to 3.4.17 — fixes several XSS
  advisories. Remaining: React Router 6 open-redirect advisory, not reachable
  (the app only navigates to fixed paths); the v7 migration is tracked
  separately.

See the 2026-11-08 review in [SECURITY.md](SECURITY.md).

### Removed

- Docker image and `docker-compose.yml` install. A host-management panel
  in a container needs `privileged` + host PID + the host filesystem, so it
  isolated nothing — and half the modules acted on the container instead of
  the host (terminal, `apt`, cron, ufw, nmcli, WireGuard, file manager). Use
  the `.deb` / `.rpm` / `.apk` packages. Existing `ghcr.io/satan1an/webtermin`
  images are no longer updated.

### Changed

- CI and release actions moved to their Node 24 majors (Node 20 has been
  removed from GitHub-hosted runners).

## [0.9.1] — 2026-05-17

### Fixed

- Release pipeline now ships the Docker image. v0.9.0's release run
  failed at the docker-build stage because `config.example.yaml` wasn't
  in the goreleaser-prepared build context; the `.deb`/`.rpm`/`.apk`
  packages were built but never uploaded since the workflow exited.
- Added `extra_files: [config.example.yaml]` to both docker stanzas
  so the file is staged into goreleaser's tmp build dir alongside the
  binary.

No application-level changes — v0.9.0 + v0.9.1 are functionally
identical, v0.9.1 just gets through the release pipeline cleanly.

## [0.9.0] — 2026-05-17

### Added — Network module (`/network`, admin-only)

- `internal/network` wraps NetworkManager's `nmcli`. On hosts without
  it (minimal containers, systemd-networkd-only setups) the module
  reports `available: false` and the UI shows an install hint instead
  of erroring out.
- Interface list with state badge, MAC, IPv4 addresses + gateway,
  IPv6 addresses, DNS servers, and IPv4 method (auto / manual).
  Loopback is filtered out — it's noise.
- Per-interface edit dialog: toggle Automatic (DHCP) vs Static. For
  static mode: address (x.x.x.x/yy), gateway, comma- or
  space-separated DNS list. Settings are applied immediately via
  `nmcli con up` AND persisted via `nmcli con mod`, so they survive
  reboot.
- Hostname read via `hostname` and changed via
  `hostnamectl --static set-hostname` (works on every systemd distro).
- All inputs go through tight regexes before exec — interface name
  follows IFNAMSIZ, IPv4 must include CIDR for static, hostnames are
  RFC 1123. Each command runs via argv slices, never shell strings.
- Confirmation dialog with explicit warning ("don't edit the
  interface you're connected through") because a wrong gateway is
  the easiest way to lock yourself out of a remote host.
- Audited as `network.{static,dhcp,dns,hostname}`.

### Tests

- `network.ValidIface` (kernel IFNAMSIZ rules)
- `network.ValidIPv4WithCIDR` (rejects bare IPs and IPv6)
- `network.ValidIP` (accepts v4 and v6)
- `network.ValidHostname` (RFC 1123)
- `splitNmcliFields` handles `\:` escapes inside CONNECTION names

## [0.8.0] — 2026-05-17

The three big remaining roadmap items, shipped together.

### Added — Package management (`/packages`)

- `internal/packages` auto-detects `apt-get` (Debian/Ubuntu) or `dnf`
  (Fedora/RHEL/Alma) at process start.
- Endpoints: `/api/packages/status` (public manager detection),
  `/search`, `/installed`, plus admin-only `/install`, `/remove`,
  `/upgrade`.
- Frontend `/packages` page with search + installed tabs and per-row
  install/remove action buttons.
- Strict name validator `^[a-z0-9][a-z0-9.+~_:-]*$` blocks anything that
  could escape argv. Run commands always pass `DEBIAN_FRONTEND=noninteractive`
  and `-y`.

### Added — WireGuard (`/wireguard`, admin-only)

- `internal/wireguard` wraps the `wg` CLI for status/dump parsing and
  for `wg set` peer add/remove. Generates Curve25519 keypairs in-process
  via `golang.org/x/crypto/curve25519` — no shelling out for crypto.
- Live status: per-peer endpoint, allowed-IPs, RX/TX byte counters and
  last-handshake age badges.
- "Add peer" dialog with optional Comment / Endpoint and Public-key
  field. Leave the key empty and the server generates a keypair, returns
  the private key exactly once for the user to paste into the client.
- Persists changes to `/etc/wireguard/<iface>.conf` so they survive
  reboot, and to the live interface via `wg set` so they apply immediately.
- 6 unit tests including key-generation uniqueness, CIDR-list validation,
  endpoint validation, dump parser, and peer-block removal in the config.

### Added — OIDC SSO

- `internal/auth/oidc.go` integrates `github.com/coreos/go-oidc/v3` for
  the standard code-flow with PKCE-equivalent state cookie.
- Config block:
    oidc:
      issuer: https://auth.example.com/realms/main
      client_id: webtermin
      client_secret: ...
      redirect_url: https://webtermin.example.com/api/auth/oidc/callback
      default_role: viewer
- Login page reads `/api/auth/oidc/status` and renders a "Sign in with
  SSO" button when configured. The button hits `/api/auth/oidc/start`,
  which 302s the browser to the IdP; the IdP returns to
  `/api/auth/oidc/callback` where we verify the ID token and issue a
  webtermin session cookie.
- First-time sign-ins create a local account keyed on the IdP's `sub`
  (with `preferred_username` or sanitised subject as the username).
  Existing accounts keep their already-stored role; new accounts get
  `oidc.default_role` (falls back to `viewer`).
- Audited as `auth.login.oidc` with `issuer=` detail. Local password
  login keeps working in parallel so the admin can recover if the IdP
  is unreachable.
- New top-level dependencies: `github.com/coreos/go-oidc/v3`,
  `golang.org/x/oauth2`, `github.com/go-jose/go-jose/v4` (transitive).

### Tests

- `packages.ValidName` accept/reject matrix.
- `wireguard`: ValidIface, GenerateKeypair uniqueness, validCIDRList,
  validEndpoint, parseDump on a 2-peer fixture, dropPeerBlock on a
  multi-peer conf, ClientConfig render snapshot.

## [0.7.0] — 2026-05-17

### Added — distribution

- `.rpm` and `.apk` packages alongside `.deb` — webtermin now installs
  cleanly on Fedora/RHEL/Alma and Alpine in addition to Debian/Ubuntu.
- Multi-arch container image published to `ghcr.io/satan1an/webtermin`
  (`latest` + `v<version>` tags, `linux/amd64` + `linux/arm64`).
- Release workflow logs into ghcr.io via the built-in `GITHUB_TOKEN` and
  uses `docker buildx` so cross-arch images come straight from the same
  CI run as the `.deb`/`.rpm`/`.apk` artefacts.

### Added — Backup module

- `/backup` page (admin-only) — create on-demand tar.gz snapshots of
  `/etc/webtermin`, `/var/lib/webtermin`, and any extra absolute paths
  you list. Download via signed `?` link, delete to free disk.
- Backups land in `${data_dir}/backups/` with names like
  `pre-upgrade-20260517-090530.tar.gz`. Restore is just
  `sudo tar xzf <file> -C /` from any shell.
- Backend (`internal/backup`) with path-safety validators (no traversal,
  no globs, no relative paths, no `/`). Sockets, devices, FIFOs are
  skipped — they're not meaningful on restore anyway.
- 5 unit tests covering the validators and a round-trip create-then-read.

### Added — non-root mode

- `packaging/sudoers.webtermin` template — drop into `/etc/sudoers.d/`,
  switch the systemd unit to `User=webtermin`, and the panel runs without
  root. Comments mark which capabilities are optional vs required.
- Comments in `packaging/webtermin.service` explain the trade-off and
  point at SECURITY.md for the full discussion.
- `.deb`/`.rpm`/`.apk` packages now ship the sudoers template at
  `/usr/share/doc/webtermin/sudoers.webtermin` so it's discoverable.

### Added — Docker image build

- `POST /api/docker/images/build` (operator) — multipart upload of a
  Dockerfile, builds it via the engine's `/build` endpoint, streams the
  layer-by-layer progress over WebSocket. Audited as
  `docker.image.build`.
- `internal/docker/build.go` adds `Client.Build(ctx, tarball, tag,
  dockerfile)`. Multi-file build contexts (with COPY of supporting
  files) are accepted by passing a pre-built tarball — the multipart
  endpoint currently wraps a single-file Dockerfile, the API supports
  the full case.

## [0.6.0] — 2026-05-17

### Added — Docker Compose stacks

webtermin can now deploy multi-container applications from a single
`docker-compose.yml`. Paste YAML, give the stack a name, click Deploy —
networks and volumes get created with `<stack>_<name>` prefixes,
containers come up in `depends_on` topological order, and everything is
labelled so the standard `docker compose` CLI keeps working too.

**Stacks page** (`/stacks`)
- List view with per-stack status (running / partial / stopped / empty),
  service count, container count, last-updated.
- Detail view shows the YAML in a Monaco editor (live syntax check, full
  themed editor) and groups live containers under their compose service.
- "Save & redeploy" button performs an idempotent redeploy — old
  containers are torn down, the new compose file becomes the source of
  truth, networks and volumes that already exist are reused.
- Start / Stop / Remove on the list view.
- Two-step confirm for Remove with explicit choice of "delete volumes
  (data gone)" vs "keep volumes" — losing a database volume by accident
  was the most-common Portainer complaint, so we made it harder.

### Added — backend

- `internal/compose` — yaml.v3 parser that supports both short-form and
  long-form for ports, volumes, env vars, labels, command and depends_on.
  `StringMapOrSeq` and `StringList` helpers absorb compose's "this field
  can be a map or a list" inconsistency.
- `compose.Manager` — orchestrates `docker.Client` to materialise stacks.
  Topo-sort honours `depends_on` (and detects cycles), declared networks
  & volumes are auto-created with stack-name prefix.
- New SQLite table `stacks(id, name, compose, created_at, updated_at)`
  with full CRUD in `store.stacks.go`. The compose YAML is persisted
  as-is — engine state stays authoritative for what's actually running.
- New endpoints under `/api/stacks` — list/get (viewer), create/update/
  start/stop/delete (operator). All mutations write audit-log entries
  with action prefix `stacks.*`.

### Added — tests

- `compose.Parse` round-trip on a representative multi-service stack
  including both map-form and list-form environment, short and long
  port specs, list-form command, depends_on ordering.
- `compose.ParsePort` / `compose.ParseVolume` validators against
  realistic inputs and metacharacter-laden adversarial ones.
- `compose.ToSpec` produces the right `CreateContainerSpec` (labels,
  network mode, restart policy, auto-start).
- `topoSort` honours depends_on, detects cycles, tolerates dangling deps.
- `ValidStackName` rejects upper-case, leading dash, too-long, etc.

### Notes

- Compose features deliberately out of scope for v0.6: build, healthcheck,
  deploy.resources, secrets, configs, profiles, extension fields.
- Multi-network attach for a single service is mapped to the first
  declared network (engine API quirk) — v0.7 follow-up will issue a
  follow-up `network connect` for the rest.
- Stack containers carry both `webtermin.stack` and standard
  `com.docker.compose.{project,service}` labels, so running
  `docker compose ls` on the host shows webtermin-deployed stacks too.

## [0.5.0] — 2026-05-17

### Added — Portainer-grade Docker management

The Docker page is now a full container-management workspace: containers,
images, networks, volumes, and engine system info — all reachable as tabs
without leaving the page.

**Containers**
- `Create container` form: image / name / restart policy / port bindings /
  env vars / bind+volume mounts / auto-start checkbox. Image is pulled
  automatically if not present on the host.
- `Remove container` with confirm and automatic `force=1` for running
  containers.
- `Live stats` dialog over WebSocket — CPU %, memory used/limit, network
  RX/TX, computed from the engine's `/containers/{id}/stats?stream=1`
  feed using the standard CPU-delta formula.
- `Console (exec)` — `docker exec -it <c> /bin/sh` right in the browser.
  Implemented as a hijacked HTTP/1.1 upgrade over the Unix socket (no
  HTTP-client abstraction is involved because Go's net/http doesn't
  expose hijack on response bodies), bridged to xterm.js over WebSocket.
  TTY resize events propagate to the container.

**Images**
- `Pull image` with live progress stream (engine's JSON event log over WS).
- `Remove image` with force flag.

**Networks** (new tab)
- List / inspect / create (driver, optional subnet) / remove.
- Built-in networks `host`, `bridge`, `none` are protected from
  accidental removal both in the UI and backend.

**Volumes** (new tab)
- List / create / remove (with force). Driver defaults to `local`.

**System** (new tab)
- Engine info card: version, storage driver, kernel, OS, arch, CPUs,
  memory, root dir.
- Disk-usage panel with per-kind size breakdown and admin-only `Prune`
  buttons for containers / images / volumes / networks.

### Added — backend

- `internal/docker` grew five files: `exec.go` (hijack-based PTY),
  `networks.go`, `volumes.go`, `images.go` (pull stream + remove),
  `system.go` (info / df / prune).
- New validators with unit tests: `ValidImageRef`, `ValidContainerName`,
  `ValidNetworkName`, `ValidVolumeName`, `ValidRestartPolicy`,
  `ValidPruneTarget`, plus the `splitImageRef` parser.
- New endpoints under `/api/docker`:
  - `POST /containers` create (operator)
  - `DELETE /containers/{id}` remove (operator)
  - `GET /containers/{id}/stats/stream` (viewer)
  - `GET /containers/{id}/exec/ws` (operator)
  - `GET /images/pull` over WS (operator)
  - `DELETE /images/{ref}` (operator)
  - `GET|POST|DELETE /networks` (read viewer, write operator)
  - `GET|POST|DELETE /volumes` (same)
  - `GET /info`, `GET /df` (viewer)
  - `POST /prune` (admin)

### Notes

- We deliberately did **not** pull in `github.com/docker/docker/client`
  even with this much new functionality — the hand-rolled HTTP-over-unix
  client now sits at ~600 LOC across the package. The official client
  would have been ~50 MB of transitive dependencies for what we use.
- Compose/stacks, image build from Dockerfile, registry auth, events
  stream, and volume content browser are intentionally deferred to v0.6+.

## [0.4.0] — 2026-05-17

### Added — three new modules

- **Cron** (`/cron`) — list, add and delete entries per Linux user via the
  standard `crontab -u` shadow utility. Schedule validator accepts the
  classic 5-field syntax (`0 3 * * *`) and documented aliases
  (`@reboot`, `@daily`, …); shell metacharacters in either schedule or
  command are rejected before exec. Backend writes the whole crontab at
  once over stdin, never assembling a shell string. Common-schedule
  presets in the UI.
- **Firewall** (`/firewall`, admin-only) — manages `ufw` rules:
  status (active/default in/out/forward/logging), rules list with
  numbered delete, add allow/deny rules, enable/disable the firewall.
  Spec validator allowlist: bare ports (`22`), port/proto pairs
  (`443/tcp`, `53/udp`), port ranges (`8000:8010/tcp`), named services
  (`ssh`, `http`), and `from <CIDR> [to any port N proto P]` clauses —
  anything outside this is rejected before reaching ufw. UI gracefully
  shows an "install ufw" prompt on hosts without it.
- **Docker** (`/docker`) — list containers and images, start / stop /
  restart / pause / unpause / kill containers, stream container logs
  over WebSocket with frame-header demultiplexing. Lifecycle actions are
  operator+; listings/inspect/logs are open to any authed user (it's the
  same surface area `docker ps` already gives).
  Implemented as a hand-rolled HTTP client over `/var/run/docker.sock`
  — no `github.com/docker/docker/client` dependency (which alone would
  have ~3× the binary size). Returns 503 with a clear message on hosts
  without Docker.

### Added — backend

- `internal/cron`, `internal/firewall`, `internal/docker` — three new
  packages with strict allowlist input validation and full unit tests
  for the validators / parsers.
- Server handler bundles: `handlers_cron.go`, `handlers_firewall.go`,
  `handlers_docker.go`. Every mutating action writes an audit-log entry.

### Added — tests

- `cron.ValidSchedule` / `ValidCommand` / `parseCrontab` / `splitEntry`
  (rejects shell substitution in the schedule field).
- `firewall.ValidSpec` / `parseRules` / `parseStatusHeader`.
- `docker.ValidContainerID` / `ValidAction` (rejects uppercase hex,
  oversized ids, names like `nginx`, traversal).

## [0.3.0] — 2026-05-17

### Added

- **API tokens for programmatic access**. Issue `wt_<32-byte-base64url>` tokens
  scoped to a specific role; use with `Authorization: Bearer wt_…`.
  - Tokens are 256-bit uniform random; only a SHA-256 hash is stored.
  - Plaintext is shown exactly once at creation — never recoverable.
  - The token's role *clamps* its owner's effective role for the request:
    a viewer token stays viewer even if its owner is later promoted to admin.
  - Token auth bypasses CSRF (no cookie to ride) but is otherwise treated
    identically to a session — including all RBAC checks and audit logging.
  - Role-cap on issue: a user cannot mint a token with privileges higher
    than their own.
  - Optional expiry in days (1–1825). Last-used timestamp is recorded.
  - Owner can revoke their own tokens; admins can revoke any.
- **`/api-tokens` page**: list, create (with role picker capped at the
  current role), one-time reveal dialog with copy-to-clipboard and an
  example curl command, revoke. Accessible to all authed roles —
  everyone sees their own tokens; admins see them all.

### Changed

- `requireSession` middleware renamed to `requireAuth` and now accepts
  either a session cookie or a bearer API token.
- `/api/auth/me` returns an empty `csrf_token` for token-authed requests
  (those clients don't need it).

### Tests

- 6 new server tests cover token creation, role-cap enforcement, scope
  clamping (viewer token can't perform operator actions), revocation,
  rejection of unknown tokens, and the non-owner-non-admin revoke guard.

## [0.2.0] — 2026-05-16

### Added

- **Role-based access control (RBAC)**. Three hierarchical roles:
  - `viewer` — read-only dashboard / services / files / Linux users / audit-less
  - `operator` — viewer + start/stop services, modify files, open web terminal
  - `admin` — operator + create/delete Linux users, manage panel users,
    read the audit log
  Existing v0.1 admin accounts migrate to `role = 'admin'` automatically.
- **Panel-users page** (admin-only) — list, create, change role, reset
  password, delete. Guard prevents removing or downgrading the last admin
  so the system stays recoverable.
- Frontend role badges in the user dropdown and disabled mutating buttons
  when the current user lacks the required role.
- `webtermin -version` flag now prints version, commit, and build date.
- Russian-language README (`README.ru.md`) and SECURITY policy
  (`SECURITY.ru.md`) with a language toggle from the English originals.

### Added — testing

- `go test ./...` now covers ~60 cases across `auth`, `files`, `users`,
  `systemd`, and `server`. Race detector enabled. Highlights:
  - End-to-end auth flow via `httptest` (setup → login → CSRF guard →
    logout → re-auth-rejected).
  - RBAC matrix: viewer can't mutate, operator can't manage users, admin
    can; last-admin guard blocks self-demotion.
  - Argon2id roundtrip + salt uniqueness, TOTP code validation, login
    lockout, per-IP isolation, expired session rejection.
  - `files.SafePath` traversal/sibling-prefix attacks; `parseKeyLine` no
    longer accepts empty blobs.
  - `systemd.ValidUnitName` against shell-metachar adversaries.
- CI gains a `go test -race -count=1 ./...` step.

### Changed

- `store.CreateUser` now takes a `role` argument. Callers updated.
- `gosec` strict gate excludes the noisy taint-analysis siblings G703
  (the new G304-equivalent) on top of the existing G104/G301/G302/G304.

### Fixed

- `parseKeyLine("   ")` previously returned a "valid" key with an empty
  blob and a fingerprint of the empty string. Now requires non-empty type,
  blob, and decoded raw bytes. Discovered by the new test suite.

## [0.1.0] — 2026-05-16

### Security

- Pre-release security audit performed: manual review of auth/CSRF/CSP, plus
  `govulncheck`, argv-exec, SQL-parameterization and path-safety sweeps. Full
  summary in [SECURITY.md](SECURITY.md#pre-release-audit-v010-2026-05-16).
- Bumped Go toolchain directive to `go 1.25.10` — fixes 14 stdlib CVEs in
  `crypto/tls`, `crypto/x509`, `net`, `net/http`, `net/url`, `os`.
- PTY shell is now allowlisted against `/etc/shells` before exec, so a
  tampered config can't launch arbitrary binaries through the terminal endpoint.
- `Retry-After` header returned on `429 Too Many Requests` from login lockout.
- WebSocket `CheckOrigin` now hard-refuses missing/foreign Origin (was previously
  permissive on missing Origin).
- CI pipeline gains four security checks that block merges:
  - `gofmt` formatting
  - `staticcheck` (full Go linter set)
  - `gosec` at HIGH severity (Go SAST)
  - `govulncheck` (Go stdlib + dependency CVE scan)
  - `gitleaks` (commit/history secret scanner)
- Dependabot configured for `gomod`, `npm`, GitHub Actions, and Docker — weekly
  grouped PRs.

### Added

- `webtermin -version` flag — prints version, commit, and build date (populated
  at build time via `-ldflags`).

### Added
- Initial public release.
- HTTPS server with self-signed cert auto-generation on first run.
- First-run admin setup wizard.
- Argon2id password hashing; session cookies (HttpOnly/Secure/SameSite=Strict); CSRF tokens; optional TOTP 2FA.
- Per-IP rate-limit and lockout on failed logins.
- Audit log in SQLite — every mutating action recorded with user, IP, target, outcome.
- **Dashboard** module — live CPU/memory/network/disk metrics via WebSocket, system info, uptime.
- **Services** module — list/start/stop/restart/enable systemd units via D-Bus; live `journalctl` tail.
- **Users** module — create/delete Linux users, set passwords, manage `~/.ssh/authorized_keys`.
- **Files** module — browse with safe-path enforcement, upload/download, Monaco editor, chmod, mkdir, delete.
- **Terminal** module — in-browser PTY via xterm.js bridged over WebSocket.
- React 18 + Tailwind + shadcn-style UI with dark theme, framer-motion transitions, recharts.
- Single static Go binary with embedded SPA via `go:embed`.
- Docker multi-stage Dockerfile and `docker-compose.yml` (privileged host control).
- `.deb` packaging for `linux/amd64` and `linux/arm64` via GoReleaser + nfpm.
- GitHub Actions: CI on PR/push (build + cross-build + go vet) and Release on tag (full GoReleaser flow).

[Unreleased]: https://github.com/Satan1an/webtermin/compare/v0.16.0...HEAD
[0.16.0]: https://github.com/Satan1an/webtermin/releases/tag/v0.16.0
[0.15.0]: https://github.com/Satan1an/webtermin/releases/tag/v0.15.0
[0.14.0]: https://github.com/Satan1an/webtermin/releases/tag/v0.14.0
[0.13.2]: https://github.com/Satan1an/webtermin/releases/tag/v0.13.2
