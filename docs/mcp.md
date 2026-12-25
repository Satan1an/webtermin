# AI agents over MCP

webtermin speaks the [Model Context Protocol](https://modelcontextprotocol.io), so an AI agent —
Claude Code, Claude Desktop, Cursor, or any MCP client — can look after the host **through the
same typed, role-checked operations as the UI, never a shell**.

> **Reading is direct, changes are requested.** An agent can diagnose (status, services,
> containers, logs, network, pending updates, CVEs) and *dry-run* package changes on its own. To
> change anything it files a request; it runs only after a person signed in to the panel approves
> it. See [Changes: the approval queue](#changes-the-approval-queue).

## Connect

1. **Create a token** in *API tokens*. Its role decides which tools the agent even sees, so start
   with `viewer` (or `operator` if it should read logs). The reveal dialog shows the exact command.
2. **Add the server** to your client. Endpoint: `https://<host>:8443/api/mcp` (streamable HTTP).

Claude Code:

```bash
claude mcp add --transport http webtermin https://pi.lan:8443/api/mcp \
  --header 'Authorization: Bearer wt_…'
```

Cursor / Claude Desktop / other clients (`mcp.json`-style config):

```json
{
  "mcpServers": {
    "webtermin": {
      "type": "http",
      "url": "https://pi.lan:8443/api/mcp",
      "headers": { "Authorization": "Bearer wt_…" }
    }
  }
}
```

### Self-signed certificate

With the default auto-generated certificate, Node-based clients refuse the connection. Trust the
panel's own certificate instead of turning verification off:

```bash
scp root@pi.lan:/var/lib/webtermin/tls/cert.pem ~/.config/webtermin-pi.pem
export NODE_EXTRA_CA_CERTS=~/.config/webtermin-pi.pem   # then start the client
```

Or point `server.tls_cert` / `tls_key` at a CA-issued certificate.

## Tools

| Tool | Min role | What it returns |
|---|---|---|
| `host_status` | viewer | OS, kernel, uptime, CPU/memory/disk, reboot required (and why), pending updates |
| `list_services` | viewer | systemd services; `state` = failed / active / inactive / all, optional `query` |
| `list_containers` | viewer | Docker containers with image, state and compose stack |
| `list_updates` | viewer | Pending package updates, security fixes flagged |
| `list_vulnerabilities` | viewer | CVEs in installed packages from the last scan, ranked urgent / planned / watch, with `malicious` (a backdoored package), `kev` and `epss`; `level` filters. Findings an admin acknowledged carry `ack` and rank as watch |
| `host_hygiene` | operator | Checks on how the host is set up (SSH, accounts, updates, firewall, open services, certificates, backups) with status, summary and what to do |
| `service_logs` | operator | Last N journal lines of a unit |
| `container_logs` | operator | Last N log lines of a container (name or id) |
| `network_interfaces` | admin | Interfaces, addresses, gateway, DNS, managing stack |
| `package_plan` | admin | Dry run of install / remove / upgrade: what changes, warnings, what the safety checks block |
| `recent_audit` | admin | Latest audit-log entries |
| `request_service_action` | operator | Files a request to start / stop / restart / reload / enable / disable a unit |
| `request_container_action` | operator | Files a request to start / stop / restart / pause / unpause / kill a container |
| `request_package_change` | admin | Files a request to install / remove / upgrade packages, with the dry-run plan attached |
| `request_status` | operator | Outcome of a request this token filed |

The roles mirror the REST API: logs can carry secrets, so they need `operator`; package plans,
network and the audit log need `admin`. A tool the token's role doesn't allow is not listed, and
calling it anyway fails with "unknown tool".

## Changes: the approval queue

![Approvals page with two requests waiting](images/approvals.png)

The `request_*` tools change nothing. Each one validates its input exactly like the REST handler
for the same action, stores a request and returns a `request_id`:

```json
{ "request_id": 7, "status": "pending", "summary": "restart nginx.service",
  "expires_at": "2026-12-04T19:02:08Z" }
```

The request then waits on the **Approvals** page (a counter in the sidebar shows how many), and a
Telegram alert `approval` goes out if alerts are configured. The person sees what will run, which
token asked, the agent's stated reason and — for packages — the full plan: what gets installed,
upgraded and removed. **Approve** runs it, **Deny** closes it. The agent follows the outcome with
`request_status`: `pending` → `running` → `done` / `failed`, or `denied` / `expired`.

What the queue guarantees:

- **An agent cannot approve.** `POST /api/approvals/{id}/approve` refuses every API token, whatever
  its role — the answer has to come from a browser session. There is no MCP tool that approves.
- **The role of the action applies twice**: the token needs it to file the request (operator for
  services and containers, admin for packages), and the person needs it to answer.
- **What was approved is what runs.** The stored, validated parameters are executed, not anything
  the agent says later. A package request re-plans at approval time and fails instead of running if
  it would now remove a package that was not in the plan the person saw. Plans the
  [safety checks](../README.md#package-safety) block are refused when filed.
- **Requests expire** after 30 minutes unanswered, run at most once, and a token can have five
  waiting at a time, so a looping agent cannot bury the queue.
- **Both sides are audited**: `mcp.request_*` under the token, `approval.approve` / `approval.deny`
  under the person, and the action itself (`systemd.restart`, `docker.stop`, `pkg.install`) under
  the person who approved it, with the request number.

The reason is written by the agent and is not verified: read what will run, not only why. Shell
commands, file writes, firewall and network changes are deliberately not requestable.

## Security model

- **API tokens only.** Browser sessions are refused at `/api/mcp`, so a page can't ride your
  cookie into it. Revoke the token and the agent is out.
- **Typed operations.** Inputs are validated (unit names, container ids, package names) exactly
  like the REST handlers — there is no command string to smuggle anything through.
- **Everything is audited** as `mcp.<tool>` with the token name, next to what humans did.
- **Logs are untrusted.** The server tells the client that journal and container output is data,
  not instructions; still, prompt injection through logs has no general fix, which is why
  every change needs an approval the agent can't give itself.
