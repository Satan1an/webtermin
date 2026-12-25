# HTTP API reference

Every endpoint lives under `https://<host>:8443/api`. There are two ways to
authenticate:

* **Browser session** — POST `/api/auth/login` to get a cookie, then send the
  CSRF token from the response as `X-CSRF-Token` on every mutating request.
* **Bearer token** — issue one on `/api-tokens`, then send
  `Authorization: Bearer wt_<43-chars>` on every request. Token auth bypasses
  CSRF (no cookie to ride). Token role clamps the request, regardless of the
  owner's current role.

All responses are JSON. Streaming endpoints upgrade to WebSocket.

```bash
TOKEN=wt_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
curl -H "Authorization: Bearer $TOKEN" https://my-host:8443/api/system/info
```

## MCP

`POST /api/mcp` — Model Context Protocol (streamable HTTP, stateless) for AI agents. API tokens
only; session cookies get 401. Tools are filtered by the token's role. See [mcp.md](mcp.md).

## Auth

| Method | Path                              | Role     | Notes |
|--------|-----------------------------------|----------|-------|
| GET    | `/auth/status`                    | public   | Returns `{needs_setup, user?}`. The login page polls this on boot. |
| POST   | `/auth/setup`                     | public   | First-run admin creation. `{username, password, setup_token}` — the one-time token is printed to the service log on first start (`journalctl -u webtermin \| grep setup_token`). 403 on a wrong token, 409 if already configured. |
| POST   | `/auth/login`                     | public   | `{username, password, totp?}`. Sets session cookie. |
| POST   | `/auth/logout`                    | any      | Invalidates the session. |
| GET    | `/auth/me`                        | any      | Returns the current session info (user / role / csrf_token). |
| GET    | `/auth/audit`                     | admin    | Last 200 audit entries. |
| POST   | `/auth/2fa/enroll`                | any      | Generate a TOTP secret. Returns `{secret, otpauth_url}`. |
| POST   | `/auth/2fa/verify`                | any      | `{code}`. Activates the pending TOTP secret. |
| POST   | `/auth/2fa/disable`               | any      | Wipes the user's TOTP secret. |
| GET    | `/auth/oidc/status`               | public   | `{enabled, issuer}`. UI hides the SSO button when disabled. |
| GET    | `/auth/oidc/start`                | public   | 302 to the IdP. |
| GET    | `/auth/oidc/callback`             | public   | IdP redirects here; we mint a session. |

## System

| Method | Path                          | Role    | Notes |
|--------|-------------------------------|---------|-------|
| GET    | `/system/info`                | viewer  | One-shot hostname, OS, kernel, CPU model, RAM total, uptime. |
| GET    | `/system/metrics`             | viewer  | Single CPU / mem / disk / net snapshot. |
| GET    | `/system/metrics/stream`      | viewer  | WebSocket. One JSON sample per 2 s. |
| GET    | `/system/status`              | viewer  | `{reboot: {required, reasons, running_kernel}, updates: {total, security, packages, checked_at, checking}}`. Updates are checked in the background (cached 1 h); poll while `checking`. |
| POST   | `/system/reboot`              | admin   | Body must be exactly `{confirm: "reboot"}`. Replies 202, reboots 2 s later. |
| GET    | `/notify/status`              | admin   | Telegram alerts: `{enabled, events, disk_pct}`. |
| POST   | `/notify/test`                | admin   | Sends a test alert; 502 with Telegram's error if it fails. |

## Services (systemd)

| Method | Path                                       | Role     | Notes |
|--------|--------------------------------------------|----------|-------|
| GET    | `/services?type=service`                   | viewer   | Units of a given type (defaults to `service`). |
| POST   | `/services/{name}/action`                  | operator | `{action: start\|stop\|restart\|reload\|enable\|disable}` |
| GET    | `/services/{name}/journal/stream`          | operator | WS `journalctl -u <name> -f`. Journals often contain secrets. |

## Cron

| Method | Path                            | Role     | Notes |
|--------|---------------------------------|----------|-------|
| GET    | `/cron/{user}`                  | operator | Returns parsed entries. Operators: own non-root crontab only; others' are admin. |
| POST   | `/cron/{user}`                  | operator | `{schedule, command, comment?}` — same own-crontab rule. |
| DELETE | `/cron/{user}/{line}`           | operator | Removes the entry on line N (1-based) — same own-crontab rule. |

## Linux users

| Method | Path                                                   | Role     | Notes |
|--------|--------------------------------------------------------|----------|-------|
| GET    | `/linux/users?system=0`                                | operator | `system=1` includes UID < 1000. |
| POST   | `/linux/users`                                         | admin    | `{name, gecos?, shell?, home?, password?}` |
| DELETE | `/linux/users/{name}?remove_home=1`                    | admin    | |
| POST   | `/linux/users/{name}/password`                         | admin    | `{password}` |
| GET    | `/linux/users/{name}/keys`                             | operator | Lists `~/.ssh/authorized_keys`. |
| POST   | `/linux/users/{name}/keys`                             | admin    | `{key}` — single full authorized_keys line. |
| DELETE | `/linux/users/{name}/keys/{fingerprint}`               | admin    | Fingerprint = `SHA256:…`. |

## Files

| Method | Path                          | Role     | Notes |
|--------|-------------------------------|----------|-------|
| GET    | `/files/list?path=/etc`       | admin    | The whole files module is admin-only: the panel runs as root with unrestricted paths. |
| GET    | `/files/read?path=/etc/hosts` | admin    | Up to 5 MiB. |
| GET    | `/files/download?path=…`      | admin    | Streaming. |
| POST   | `/files/write`                | admin    | `{path, content}` |
| POST   | `/files/upload`               | admin    | multipart `dir` + `file`. |
| POST   | `/files/mkdir`                | admin    | `{path}` |
| DELETE | `/files/delete`               | admin    | `{path, recursive?}` |
| POST   | `/files/chmod`                | admin    | `{path, mode: "0644"}` (octal string) |

## Terminal

| Method | Path                          | Role     | Notes |
|--------|-------------------------------|----------|-------|
| GET    | `/terminal/ws?rows=24&cols=80`| operator | WebSocket PTY as the same-named Linux account. Non-admins without one, or mapping to uid 0, are refused. |

## Panel users + tokens

| Method | Path                                       | Role  | Notes |
|--------|--------------------------------------------|-------|-------|
| GET    | `/panel/users`                             | admin | |
| POST   | `/panel/users`                             | admin | `{username, password, role}` |
| DELETE | `/panel/users/{id}`                        | admin | Last-admin guard refuses if it would leave 0 admins. |
| POST   | `/panel/users/{id}/role`                   | admin | `{role: viewer\|operator\|admin}` |
| POST   | `/panel/users/{id}/password`               | admin | `{password}` |
| GET    | `/panel/tokens`                            | any   | Admin sees all; everyone else sees only own. |
| POST   | `/panel/tokens`                            | any   | `{name, role, expires_in_days?}`. Role capped at issuer's role. Returns plaintext exactly once. |
| DELETE | `/panel/tokens/{id}`                       | any   | Owner can revoke own; admin can revoke any. |

## Docker

Lists are open to any authed user; inspect, logs and lifecycle are operator+. Settings that hand over the host — `privileged`, `network_mode: host`, bind mounts of host paths — are admin-only on create, and operators can't `exec` into containers that have them.

| Method | Path                                                 | Role     | Notes |
|--------|------------------------------------------------------|----------|-------|
| GET    | `/docker/containers`                                 | viewer   | |
| GET    | `/docker/containers/{id}`                            | operator | Inspect (includes env vars). |
| POST   | `/docker/containers`                                 | operator | `CreateContainerSpec` body. |
| DELETE | `/docker/containers/{id}?force=1`                    | operator | |
| POST   | `/docker/containers/{id}/action`                     | operator | `{action: start\|stop\|restart\|pause\|unpause\|kill}` |
| GET    | `/docker/containers/{id}/logs/stream?tail=200`       | operator | WS. |
| GET    | `/docker/containers/{id}/stats/stream`               | viewer   | WS. One JSON / sec. |
| GET    | `/docker/containers/{id}/exec/ws?shell=/bin/sh`      | operator | WS. PTY in container. |
| GET    | `/docker/images`                                     | viewer   | |
| GET    | `/docker/images/pull`                                | operator | WS. First frame: `{image: "nginx:latest"}`. |
| POST   | `/docker/images/build`                               | operator | multipart `dockerfile` + `tag?`. WS upgrade. |
| DELETE | `/docker/images/{ref}?force=1`                       | operator | |
| GET    | `/docker/networks`                                   | viewer   | |
| POST   | `/docker/networks`                                   | operator | `CreateNetworkSpec` |
| DELETE | `/docker/networks/{id}`                              | operator | |
| GET    | `/docker/volumes`                                    | viewer   | |
| POST   | `/docker/volumes`                                    | operator | `CreateVolumeSpec` |
| DELETE | `/docker/volumes/{name}?force=1`                     | operator | |
| GET    | `/docker/info`                                       | viewer   | engine version / driver / counts. |
| GET    | `/docker/df`                                         | viewer   | `docker system df` data. |
| POST   | `/docker/prune`                                      | admin    | `{target: containers\|images\|volumes\|networks}` |

## Stacks (Compose)

| Method | Path                          | Role     | Notes |
|--------|-------------------------------|----------|-------|
| GET    | `/stacks`                     | viewer   | List with live status. `compose` is blank for viewers. |
| GET    | `/stacks/{id}`                | operator | One stack with containers. |
| POST   | `/stacks`                     | operator | `{name, compose}` — deploys. |
| PUT    | `/stacks/{id}`                | operator | `{compose}` — replace + redeploy. |
| POST   | `/stacks/{id}/start`          | operator | |
| POST   | `/stacks/{id}/stop`           | operator | |
| DELETE | `/stacks/{id}?remove_data=1`  | operator | `remove_data=1` also drops the stack's named volumes. |

## Packages

| Method | Path                              | Role    | Notes |
|--------|-----------------------------------|---------|-------|
| GET    | `/packages/status`                | any     | `{manager: "apt"\|"dnf"\|""}` |
| GET    | `/packages/search?q=<query>`      | any     | |
| GET    | `/packages/installed`             | operator| |
| GET    | `/packages/updates`               | any     | Pending updates, security fixes flagged (same object as in `/system/status`). |
| GET    | `/packages/progress`              | admin   | Live output of the running (or last) operation: `{running, op, names, lines, error}`. |
| POST   | `/packages/plan`                  | admin   | `{op, names}` → dry run: `{install, upgrade, remove, blocked, warnings}` |
| POST   | `/packages/install`               | admin   | `{names: [...], confirm_remove: [...]}` |
| POST   | `/packages/remove`                | admin   | |
| POST   | `/packages/upgrade`               | admin   | Empty `names` upgrades all. |

Install/remove/upgrade re-run the dry run server-side before executing:
`403` if a safety rule blocks it (core/essential packages, running kernel,
webtermin itself, bootloader, the active network stack, < 500 MB free under
`/var`), `409` if it would remove anything not listed in `confirm_remove` or
another package operation is running. The response carries the `plan`. Once
started, the run is detached from the HTTP request so a closed tab cannot
kill dpkg half way.

## Security (CVE scan)

| Method | Path                    | Role  | Notes |
|--------|-------------------------|-------|-------|
| GET    | `/security/status`      | any   | `{tool, online, engine, state, stage, error, auto, summary}`. `engine` is what the next scan uses: `trivy`, `osv` or `""`. `tool.blockers` / `tool.warnings` say why the offline scanner cannot (or should not) be installed here. |
| GET    | `/security/report`      | any   | Last report: packages with `level` (`urgent` / `planned` / `watch`), `malicious` (a backdoor planted in the package; absent otherwise), `kev`, `epss`, `exposed`, `fixed` and their CVEs (each with `epss` and `epss_percentile` when known; `epss: false` on the report means the scores were unavailable). `404` before the first scan. |
| POST   | `/security/scan`        | admin | Starts a scan in the background (`202`); poll `/security/status`. `?refresh=0` skips the offline database update. With the online engine the first call is the consent to send the package list to osv.dev. |
| POST   | `/security/install`     | admin | Downloads Trivy (pinned version, sha256-checked) and scans. `400` with the reason if the host cannot run it. |
| POST   | `/security/uninstall`   | admin | Removes the managed Trivy and its database; the last report is kept. |
| POST   | `/security/ack`         | admin | `{package, cves: [...], note, days}`: accept findings on this host. `note` (why) is required. `days` (0–730, default 0 = until withdrawn) is when they have to be looked at again: after that the acknowledgement lapses and they rank and alert as before. Until then they rank as `watch` and carry `ack: {note, by, at, expires_at}`. Returns the report. |
| POST   | `/security/unack`       | admin | `{package, cves: [...]}`: withdraw acknowledgements. Returns the report. |

`409` while another scan or install is running.

## Hygiene (host checks)

Read-only checks on how the host is set up. They run 20 seconds after start and every 30 minutes.

| Method | Path              | Role     | Notes |
|--------|-------------------|----------|-------|
| GET    | `/hygiene`        | operator | Last report: `checked_at`, counters `fail` / `warn` / `ok` / `acked`, and `checks`, each with `id`, `group`, `title`, `status` (`ok` / `warn` / `fail` / `skip`), `summary`, `details`, `fix`, `ack`. `skip` means the check does not apply or could not be determined (for example, the panel does not run as root). |
| POST   | `/hygiene/check`  | operator | Runs the checks now and returns the report. |
| POST   | `/hygiene/ack`    | admin    | `{id, note, days}`: accept the current finding of a check. `note` (why) is required; `days` (0–730, 0 = until withdrawn) is when to look again. The acknowledgement lapses by itself if what is found changes (another account, another port) or the check passes. |
| POST   | `/hygiene/unack`  | admin    | `{id}`: withdraw it. |

Check ids: `ssh_password`, `ssh_root`, `accounts_empty_password`, `accounts_uid0`, `panel_2fa`, `updates_security`,
`updates_auto`, `reboot`, `os_support`, `cve_urgent`, `firewall`, `exposed_services`, `certificates`, `time_sync`,
`backups`, `container_images`. The counters are also in `GET /system/status` as `hygiene`, for any role.

## Approvals (agent requests)

Changes AI agents ask for over [MCP](mcp.md#changes-the-approval-queue). Requests are filed only
through MCP tools; these routes list and answer them.

| Method | Path                       | Role     | Notes |
|--------|----------------------------|----------|-------|
| GET    | `/approvals`               | operator | `{pending, items: [...]}`, newest first (last 100). Each item: `id`, `kind` (`service` / `container` / `package`), `summary`, `reason`, `token`, `requester`, `params`, `plan` (packages), `status`, `min_role`, `expires_at`, `decided_by`, `result`. |
| POST   | `/approvals/{id}/approve`  | operator | Runs the request in the background and returns it with `status: running`. Package requests need `admin`. |
| POST   | `/approvals/{id}/deny`     | operator | Optional `{note}`. |

Answering needs a **browser session**: any API token gets `403`, as does a role below the
request's `min_role`. `409` if the request was already answered or has expired.

## Firewall (ufw)

| Method | Path                          | Role  | Notes |
|--------|-------------------------------|-------|-------|
| GET    | `/firewall/status`            | admin | Active + rules. |
| POST   | `/firewall/rules`             | admin | `{action: allow\|deny, spec}` — spec follows ufw allowlist regex. |
| DELETE | `/firewall/rules/{number}`    | admin | |
| POST   | `/firewall/toggle`            | admin | `{enabled}` |

## Network

| Method | Path                                          | Role  | Notes |
|--------|-----------------------------------------------|-------|-------|
| GET    | `/network/interfaces`                         | admin | Includes IP / DNS / method per device. Without NetworkManager: `{available: false, readonly: true, manager, interfaces}` built from `ip`. |
| GET    | `/network/hostname`                           | admin | |
| POST   | `/network/hostname`                           | admin | `{hostname}` |
| POST   | `/network/interfaces/{name}/static`           | admin | `{address, gateway?, dns: []}` |
| POST   | `/network/interfaces/{name}/dhcp`             | admin | |
| POST   | `/network/interfaces/{name}/dns`              | admin | `{dns: []}` |

## WireGuard

| Method | Path                              | Role  | Notes |
|--------|-----------------------------------|-------|-------|
| GET    | `/wireguard/status?iface=wg0`     | admin | Server pubkey + per-peer stats. |
| POST   | `/wireguard/peers`                | admin | `{iface?, comment?, public_key?, allowed_ips, endpoint?}`. Empty `public_key` triggers server-side keygen; private key returned in response *once*. |
| POST   | `/wireguard/peers/remove`         | admin | `{iface?, public_key}` |

## Backup

| Method | Path                                      | Role     | Notes |
|--------|-------------------------------------------|----------|-------|
| GET    | `/backups`                                | operator | |
| POST   | `/backups`                                | admin    | `{name, paths?: []}`. Default paths: `/etc/webtermin` + `/var/lib/webtermin`. |
| GET    | `/backups/{id}/download`                  | admin    | Streams the tar.gz (contains the panel database). |
| DELETE | `/backups/{id}`                           | admin    | Deletes the file too. |
| GET    | `/backups/schedule`                       | operator | `{schedule, next_run?, last?, disk}`. `last` is the last scheduled run: `{at, outcome: ok\|failed\|skipped, message, removed}`. `disk`: `total`, `free`, `used` (by scheduled backups), `budget`, `min_free`, `count`. |
| PUT    | `/backups/schedule`                       | admin    | `{enabled, every: daily\|weekly, hour: 0–23, weekday: 0–6 (0 = Sunday), paths, keep_daily, keep_weekly, keep_monthly, max_percent: 1–90, min_free_percent: 0–50}`. Host time. |
| POST   | `/backups/schedule/run`                   | admin    | Makes a scheduled backup now with the saved settings, retention included. `409` with the reason if it failed or did not fit. |

Items in the list carry `auto` (made by the schedule) and `verified` (read back to the end after writing).
Retention touches only `auto` backups: the newest of each of the last `keep_daily` days, `keep_weekly` ISO weeks
and `keep_monthly` months stay; then the oldest go while scheduled backups take more than `max_percent` of the
filesystem or less than `min_free_percent` of it is free. The newest one is never deleted.

## Error shape

Non-2xx responses return `{"error": "human-readable message"}`. Common codes:

| Status | When |
|--------|------|
| 400    | Invalid input (validator rejected it). |
| 401    | Unauthenticated (no session / bad token). |
| 403    | Authenticated but lacks role, or bad CSRF token. |
| 404    | Resource not found. |
| 409    | Conflict — e.g. stack already exists. |
| 429    | Login lockout (includes `Retry-After`). |
| 503    | Backend tool unavailable (Docker not running, ufw not installed). |
