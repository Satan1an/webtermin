import { test, expect } from "@playwright/test";
import { ADMIN, DOCKER_FIXTURE, apiLogin, uiLogin } from "./helpers";

test.beforeEach(async ({ page }) => {
  await uiLogin(page, ADMIN);
});

test("login lands on a rendered dashboard", async ({ page }) => {
  await expect(page.getByRole("heading", { name: "Dashboard" })).toBeVisible();
  // Metric cards are filled from /api/system/metrics.
  await expect(page.getByText("CPU", { exact: true }).first()).toBeVisible();
  await expect(page.getByText("Memory", { exact: true }).first()).toBeVisible();
});

test("services page lists webtermin.service", async ({ page }) => {
  await page.goto("/services");
  await expect(page.getByRole("heading", { name: "Services" })).toBeVisible();
  await page.getByPlaceholder("Filter units…").fill("webtermin");
  await expect(page.getByText("webtermin.service", { exact: true })).toBeVisible();
});

test("docker page lists the container started inside the stand", async ({ page }) => {
  await page.goto("/docker");
  await expect(page.getByRole("heading", { name: "Docker" })).toBeVisible();
  await expect(page.getByText(DOCKER_FIXTURE, { exact: true }).first()).toBeVisible();
});

test("stack editor (Monaco) loads from the panel itself, with no CSP violations", async ({ page }) => {
  // Regression: Monaco used to come from a CDN that the panel's CSP blocks,
  // so the editor never rendered.
  const errors: string[] = [];
  page.on("console", (m) => m.type() === "error" && errors.push(m.text()));
  await page.goto("/stacks");
  await page.getByRole("button", { name: /Deploy stack/ }).click();
  await expect(page.locator(".monaco-editor").first()).toBeVisible({ timeout: 20_000 });
  expect(errors.filter((e) => e.includes("Content Security Policy"))).toEqual([]);
});

test("network page falls back to a read-only view without NetworkManager", async ({ page }) => {
  await page.goto("/network");
  await expect(page.getByText(/shown read-only from/)).toBeVisible();
  await expect(page.getByRole("button", { name: /Install network-manager/ })).toBeVisible();
});

test("security page explains both scanners before anything is sent or installed", async ({ page }) => {
  await page.goto("/security");
  await expect(page.getByRole("heading", { name: "Security" })).toBeVisible();
  // Online check: says what leaves the host and waits for the admin.
  await expect(page.getByText(/sends the names and versions of the installed packages/)).toBeVisible();
  await expect(page.getByRole("button", { name: /Allow and scan now/ })).toBeVisible();
  // Offline scanner: disk cost stated up front; the stand has room, so nothing blocks it.
  await expect(page.getByText(/It needs about 3\.0 GB of disk/)).toBeVisible();
  await expect(page.getByText("This host cannot run the scanner:")).toHaveCount(0);
  await expect(page.getByRole("button", { name: /Install offline scanner and scan/ })).toBeEnabled();
});

// Keep this last: it allows the online check, which the test above expects to be untouched.
test("online CVE scan of the stand produces a ranked report", async ({ page }) => {
  test.setTimeout(300_000);
  await page.goto("/security");
  await page.getByRole("button", { name: /Allow and scan now/ }).click();
  // Real request to osv.dev for the stand's Debian packages.
  await expect(page.getByText(/online check \(osv\.dev\)/)).toBeVisible({ timeout: 240_000 });
  await expect(page.getByText("The last run failed.")).toHaveCount(0);
  await expect(page.getByText(/^debian \d+/).first()).toBeVisible();
  await page.getByRole("button", { name: /^Watch/ }).click();
  // A stock Debian always carries unfixed low-severity CVEs (glibc, coreutils, …).
  await expect(page.locator(".font-mono", { hasText: /^glibc$/ })).toBeVisible();
});

test("a finding can be acknowledged with a reason and the acknowledgement withdrawn", async ({ request }) => {
  const headers = await apiLogin(request, ADMIN);
  const report = await (await request.get("/api/security/report")).json();
  const pkg = report.packages[0];
  const cve = pkg.cves.find((c: { ack?: unknown }) => !c.ack).id;

  const noNote = await request.post("/api/security/ack", { headers, data: { package: pkg.name, cves: [cve], note: " " } });
  expect(noNote.status()).toBe(400);

  // The scan fetched EPSS scores, and at least one finding carries one.
  expect(report.epss).toBe(true);
  expect(report.packages.some((p: { cves: { epss?: number }[] }) => p.cves.some((c) => (c.epss ?? 0) > 0))).toBe(true);

  const tooLong = await request.post("/api/security/ack", { headers, data: { package: pkg.name, cves: [cve], note: "x", days: 5000 } });
  expect(tooLong.status()).toBe(400);

  const res = await request.post("/api/security/ack", { headers, data: { package: pkg.name, cves: [cve], note: "not reachable in the stand", days: 30 } });
  expect(res.status(), await res.text()).toBe(200);
  const acked = (await res.json()).packages.find((p: { name: string }) => p.name === pkg.name);
  expect(acked.acked).toBe(pkg.acked + 1);
  const ack = acked.cves.find((c: { id: string }) => c.id === cve).ack;
  expect(ack).toMatchObject({ by: ADMIN.username, note: "not reachable in the stand" });
  // 30 days from now, give or take the clock.
  const term = (new Date(ack.expires_at).getTime() - new Date(ack.at).getTime()) / 86_400_000;
  expect(Math.round(term)).toBe(30);

  // Who accepted what, and why, is in the audit log.
  const audit: { action: string; outcome: string; target: string; detail: string }[] =
    await (await request.get("/api/auth/audit")).json();
  const entry = audit.find((e) => e.action === "security.ack" && e.outcome === "ok");
  expect(entry?.target).toContain(cve);
  expect(entry?.detail).toContain("not reachable in the stand");

  const undo = await request.post("/api/security/unack", { headers, data: { package: pkg.name, cves: [cve] } });
  expect(undo.status()).toBe(200);
  expect((await undo.json()).packages.find((p: { name: string }) => p.name === pkg.name).acked).toBe(pkg.acked);
});

test("an agent's request runs only after a person approves it in the panel", async ({ page, request, playwright }) => {
  const headers = await apiLogin(request, ADMIN);
  const created = await request.post("/api/panel/tokens", { headers, data: { name: `agent-${Date.now()}`, role: "operator" } });
  expect(created.status(), await created.text()).toBe(200);
  const bearer = { Authorization: `Bearer ${(await created.json()).plaintext}` };

  // The agent: no browser session, only its token.
  const agent = await playwright.request.newContext({ baseURL: new URL(page.url()).origin, ignoreHTTPSErrors: true });
  const call = async (name: string, args: unknown) => {
    const res = await agent.post("/api/mcp", {
      headers: { ...bearer, Accept: "application/json, text/event-stream" },
      data: { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } },
    });
    expect(res.status(), await res.text()).toBe(200);
    return (await res.json()).result;
  };
  const filed = await call("request_container_action", { container: DOCKER_FIXTURE, action: "start", reason: "e2e: start the fixture again" });
  expect(filed.isError, JSON.stringify(filed)).toBeFalsy();
  const id: number = filed.structuredContent.request_id;
  expect(filed.structuredContent.status).toBe("pending");

  // Its token cannot answer the request it filed.
  expect((await agent.post(`/api/approvals/${id}/approve`, { headers: bearer, data: {} })).status()).toBe(403);

  await page.goto("/approvals");
  await expect(page.getByRole("heading", { name: "Approvals" })).toBeVisible();
  const card = page.getByTestId("approval-pending").filter({ hasText: `Request #${id} ` });
  await expect(card).toContainText(`start container ${DOCKER_FIXTURE}`);
  await expect(card).toContainText("e2e: start the fixture again");
  await expect(page.getByTestId("approvals-waiting")).toBeVisible();
  await card.getByRole("button", { name: "Approve" }).click();

  const row = page.getByTestId("approval-history").filter({ hasText: `#${id} ` });
  await expect(row).toContainText("done", { timeout: 20_000 });
  await expect(row).toContainText(`approved by ${ADMIN.username}`);
  expect((await call("request_status", { request_id: id })).structuredContent).toMatchObject({ status: "done", decided_by: ADMIN.username });

  // The start itself is in the audit log under the person who approved it.
  const audit: { action: string; username: string; detail: string }[] = await (await request.get("/api/auth/audit")).json();
  expect(audit.find((e) => e.action === "docker.start" && e.detail.includes(`request #${id} `))?.username).toBe(ADMIN.username);
  await agent.dispose();
});

test("hygiene page checks the host and a finding can be acknowledged with a reason", async ({ page }) => {
  await page.goto("/hygiene");
  await expect(page.getByRole("heading", { name: "Hygiene" })).toBeVisible();

  // The first run may predate the setup spec's admin; look at the stand as it is now.
  await page.getByRole("button", { name: "Check now" }).click();
  await expect(page.getByText(/Last checked/)).toBeVisible();

  // The stand is a fresh install: no backup of the panel yet, and its admin has no second factor.
  const backups = page.getByTestId("check-backups");
  await expect(backups).toHaveAttribute("data-status", "warn", { timeout: 20_000 });
  await expect(page.getByTestId("check-panel_2fa")).toHaveAttribute("data-status", "warn");
  // Checks that need root and real system files produce a verdict, not a skip.
  for (const id of ["accounts_empty_password", "accounts_uid0", "exposed_services", "os_support"]) {
    await expect(page.getByTestId(`check-${id}`)).not.toHaveAttribute("data-status", "skip");
  }

  await backups.getByText("Backup of the panel's state").click();
  await expect(backups).toContainText("What to do");

  const worth = Number(await page.getByTestId("hygiene-Worth fixing").textContent());
  await backups.getByRole("button", { name: "Acknowledge" }).click();
  await page.getByPlaceholder(/Why is this acceptable here/).fill("the stand is thrown away after the run");
  await page.getByRole("dialog").getByRole("button", { name: "Acknowledge" }).click();
  await expect(backups).toHaveAttribute("data-status", "acked");
  await expect(backups).toContainText("the stand is thrown away after the run");
  await expect(page.getByTestId("hygiene-Worth fixing")).toHaveText(String(worth - 1));

  await backups.getByRole("button", { name: "Undo" }).click();
  await expect(backups).toHaveAttribute("data-status", "warn");

  await page.getByRole("button", { name: "Check now" }).click();
  await expect(page.getByText(/Last checked/)).toBeVisible();
});

test("backups run on a schedule's settings, are verified and leave earlier archives out", async ({ page }) => {
  await page.goto("/backup");
  const card = page.getByTestId("backup-schedule");
  await expect(card).toContainText("off");

  // Keep one daily backup only, then make two: retention removes the first.
  await card.getByLabel("Daily backups to keep").fill("1");
  await card.getByLabel("Weekly backups to keep").fill("0");
  await card.getByLabel("Monthly backups to keep").fill("0");
  await card.getByRole("checkbox").check();
  await card.getByRole("button", { name: "Save schedule" }).click();
  await expect(card).toContainText("next:");

  await card.getByRole("button", { name: "Run now" }).click();
  await expect(page.getByTestId("backup-last")).toContainText("last run: ok", { timeout: 30_000 });
  const rows = page.getByTestId("backup-row").filter({ hasText: "scheduled" });
  await expect(rows).toHaveCount(1);
  await expect(rows.first()).toContainText("verified");
  const first = await page.getByTestId("backup-last").textContent();

  await page.waitForTimeout(1100); // archive names carry the second they were made in
  await card.getByRole("button", { name: "Run now" }).click();
  await expect(page.getByTestId("backup-last")).not.toHaveText(first ?? "", { timeout: 30_000 });
  await expect(page.getByTestId("backup-last")).toContainText("1 old removed");
  await expect(rows).toHaveCount(1);
  await expect(page.getByTestId("backup-disk")).toContainText("1 scheduled backup takes");

  // Leave the stand as it was: the schedule off.
  await card.getByRole("checkbox").uncheck();
  await card.getByRole("button", { name: "Save schedule" }).click();
  await expect(card.getByText("off", { exact: true })).toBeVisible();
});
