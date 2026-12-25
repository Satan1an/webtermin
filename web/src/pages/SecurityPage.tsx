import { useCallback, useEffect, useState } from "react";
import { Check, ChevronDown, ChevronRight, Download, Flame, Globe, Loader2, RefreshCw, ShieldAlert, ShieldCheck, Trash2 } from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { api, ApiError } from "@/lib/api";
import { toast } from "@/components/ui/toast";
import { useIsAdmin } from "@/store/auth";
import { cn, formatBytes } from "@/lib/utils";
import { usePackageOp } from "@/components/PackageOpDialog";

type Level = "urgent" | "planned" | "watch";

interface Status {
  tool: { installed: boolean; managed: boolean; supported: boolean; version: string; need_bytes: number; free_bytes: number; blockers: string[] | null; warnings: string[] | null };
  online: { supported: boolean; allowed: boolean };
  engine: "trivy" | "osv" | "";
  state: "idle" | "installing" | "scanning";
  stage?: string;
  error?: string;
  auto: boolean;
  summary?: { scanned_at: string; os: string; urgent: number; planned: number; watch: number };
}

interface CVE {
  id: string;
  severity: string;
  score?: number;
  title: string;
  fixed?: string;
  status?: string;
  url?: string;
  kev: boolean;
  malicious?: boolean;
  epss?: number;
  epss_percentile?: number;
  level: Level;
  ack?: { note: string; by: string; at: string; expires_at?: string };
}

interface Pkg {
  name: string;
  binaries: string[];
  installed: string;
  fixed?: string;
  severity: string;
  kev: boolean;
  malicious?: boolean;
  epss?: number;
  exposed: boolean;
  level: Level;
  acked: number;
  cves: CVE[];
}

interface Report {
  scanned_at: string;
  os: string;
  urgent: number;
  planned: number;
  watch: number;
  engine: "trivy" | "osv";
  eol: boolean;
  kev: boolean;
  epss?: boolean;
  db_updated_at: string;
  severity: Record<string, number>;
  packages: Pkg[] | null;
}

const LEVELS: { id: Level; label: string; hint: string }[] = [
  { id: "urgent", label: "Urgent", hint: "A backdoor in the package, exploited in the wild, or fixable and critical, likely to be exploited soon, or high in a package that listens on the network" },
  { id: "planned", label: "Planned", hint: "A fix is available: goes away with the next upgrade" },
  { id: "watch", label: "Watch", hint: "No fix from the distribution yet" },
];

const NO_FIX: Record<string, string> = {
  affected: "no fix yet",
  fix_deferred: "fix deferred",
  will_not_fix: "will not be fixed",
  end_of_life: "package unsupported",
};

function sevVariant(sev: string) {
  if (sev === "CRITICAL" || sev === "HIGH") return "destructive" as const;
  if (sev === "MEDIUM") return "warning" as const;
  return "muted" as const;
}

// A fixable CVE at or above this EPSS probability is urgent (mirrors epssUrgent on the server).
const EPSS_LIKELY = 0.1;

const EPSS_HINT = "EPSS (FIRST.org): estimated chance this CVE is exploited somewhere in the next 30 days";

function pct(p: number) {
  return p >= 0.1 ? `${Math.round(p * 100)}%` : `${(p * 100).toFixed(p >= 0.01 ? 1 : 2)}%`;
}

// How long an acknowledgement holds before the finding has to be looked at again.
const ACK_TERMS = [
  { days: 30, label: "30 days" },
  { days: 90, label: "90 days" },
  { days: 180, label: "6 months" },
  { days: 365, label: "1 year" },
  { days: 0, label: "Until withdrawn" },
];

function when(iso: string) {
  return iso && !iso.startsWith("0001") ? new Date(iso).toLocaleString() : "never";
}

export function SecurityPage() {
  const isAdmin = useIsAdmin();
  const [st, setSt] = useState<Status | null>(null);
  const [report, setReport] = useState<Report | null>(null);
  const [tab, setTab] = useState<Level>("urgent");
  const [open, setOpen] = useState<Record<string, boolean>>({});
  const pkgOp = usePackageOp();
  const [acking, setAcking] = useState<Pkg | null>(null);
  const [note, setNote] = useState("");
  const [days, setDays] = useState(90);

  // What "Acknowledge" on a package covers: the CVEs that make it urgent.
  const urgentOf = (p: Pkg) => p.cves.filter((c) => c.level === "urgent" && !c.ack);

  const ack = async () => {
    if (!acking) return;
    try {
      setReport(await api.post<Report>("/api/security/ack", { package: acking.name, cves: urgentOf(acking).map((c) => c.id), note, days }));
      toast.success("Acknowledged", acking.name);
      setAcking(null);
      setNote("");
      void load();
    } catch (e) {
      if (e instanceof ApiError) toast.error("Failed", e.message);
    }
  };

  const unack = async (p: Pkg, c: CVE) => {
    try {
      setReport(await api.post<Report>("/api/security/unack", { package: p.name, cves: [c.id] }));
      toast.success("Acknowledgement withdrawn", c.id);
      void load();
    } catch (e) {
      if (e instanceof ApiError) toast.error("Failed", e.message);
    }
  };

  const load = useCallback(async () => {
    try {
      const s = await api.get<Status>("/api/security/status");
      setSt(s);
      if (s.summary) setReport(await api.get<Report>("/api/security/report"));
    } catch (e) {
      if (e instanceof ApiError && e.status !== 404) toast.error("Failed", e.message);
    }
  }, []);

  const busy = !!st && st.state !== "idle";
  // Poll while a job runs; the report is re-read when it finishes.
  useEffect(() => {
    void load();
    if (!busy) return;
    const id = setInterval(() => void load(), 3000);
    return () => clearInterval(id);
  }, [busy, load]);

  const act = async (path: string, okTitle: string) => {
    try {
      setSt(await api.post<Status>(path));
      toast.success(okTitle);
    } catch (e) {
      if (e instanceof ApiError) toast.error("Failed", e.message);
    }
  };

  const uninstall = () => {
    if (!confirm("Remove the scanner and its database (about 2 GB)? The last report stays visible.")) return;
    void act("/api/security/uninstall", "Scanner removed");
  };

  if (!st) return null;
  const pkgs = report?.packages ?? [];
  const shown = pkgs.filter((p) => p.level === tab);
  const count = { urgent: report?.urgent ?? 0, planned: report?.planned ?? 0, watch: report?.watch ?? 0 };

  return (
    <div className="space-y-6">
      <div className="flex items-end justify-between gap-4 flex-wrap">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Security</h1>
          <p className="text-sm text-muted-foreground">
            Known vulnerabilities (CVEs) in this host's installed packages, ranked by what needs attention first.
          </p>
        </div>
        {isAdmin && (st.engine === "trivy" || (st.engine === "osv" && st.online.allowed)) && (
          <div className="flex gap-2">
            {st.tool.managed && (
              <Button variant="ghost" disabled={busy} onClick={uninstall}>
                <Trash2 className="h-4 w-4" /> Remove scanner
              </Button>
            )}
            <Button disabled={busy} onClick={() => void act("/api/security/scan", "Scan started")}>
              <RefreshCw className={cn("h-4 w-4", busy && "animate-spin")} /> Scan now
            </Button>
          </div>
        )}
      </div>

      {busy && (
        <Card>
          <CardContent className="p-5 flex items-center gap-3 text-sm">
            <Loader2 className="h-4 w-4 animate-spin text-primary" />
            <span>
              {st.state === "installing" ? "Installing the scanner" : "Scanning"}
              {st.stage ? `: ${st.stage}` : ""}…
            </span>
          </CardContent>
        </Card>
      )}

      {st.error && !busy && (
        <Card className="border-destructive/40">
          <CardContent className="p-5 text-sm">
            <strong className="text-destructive">The last run failed.</strong>
            <p className="mt-1 text-muted-foreground break-words">{st.error}</p>
          </CardContent>
        </Card>
      )}

      {st.engine === "osv" && !st.online.allowed && !busy && (
        <Card>
          <CardContent className="p-6 text-sm">
            <Globe className="h-6 w-6 text-muted-foreground mb-3" />
            <strong>Check this host online</strong>
            <p className="mt-2 text-muted-foreground max-w-2xl">
              Nothing to install. The panel sends the names and versions of the installed packages to{" "}
              <a className="text-primary hover:underline" href="https://osv.dev" target="_blank" rel="noreferrer noopener">osv.dev</a>,
              an open vulnerability database fed by the Debian and Ubuntu security trackers, and gets back the CVEs that affect them.
              No hostname, address or other data is sent. After the first scan it repeats once a day and after package changes.
              If the package list must not leave this host, use the offline scanner below instead.
            </p>
            {isAdmin ? (
              <Button className="mt-4" onClick={() => void act("/api/security/scan", "Scan started")}>
                <RefreshCw className="h-4 w-4" /> Allow and scan now
              </Button>
            ) : (
              <p className="mt-2 text-muted-foreground">Ask an admin to start the first scan.</p>
            )}
          </CardContent>
        </Card>
      )}

      {report && (
        <>
          {report.eol && (
            <Card className="border-destructive/40">
              <CardContent className="p-5 text-sm">
                <strong className="text-destructive">{report.os} is past its end of life.</strong>
                <p className="mt-1 text-muted-foreground">
                  It no longer receives security fixes, so the list below is incomplete and will only grow. Plan an upgrade to a supported release.
                </p>
              </CardContent>
            </Card>
          )}

          <div className="grid gap-4 sm:grid-cols-3">
            {LEVELS.map((l) => (
              <button key={l.id} type="button" onClick={() => setTab(l.id)} className="text-left" title={l.hint}>
                <Card className={cn("transition-colors", tab === l.id && "border-primary/60", l.id === "urgent" && count.urgent > 0 && "border-destructive/50")}>
                  <CardContent className="p-5">
                    <div className="text-xs uppercase tracking-wider text-muted-foreground">{l.label}</div>
                    <div className={cn("mt-1 text-3xl font-semibold tabular-nums", l.id === "urgent" && count.urgent > 0 && "text-destructive")}>
                      {count[l.id]}
                    </div>
                    <div className="mt-1 text-xs text-muted-foreground">{l.hint}</div>
                  </CardContent>
                </Card>
              </button>
            ))}
          </div>

          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2 flex-wrap">
                {tab === "urgent" && count.urgent === 0 ? <ShieldCheck className="h-4 w-4 text-success" /> : <ShieldAlert className="h-4 w-4 text-primary" />}
                {LEVELS.find((l) => l.id === tab)?.label} · {shown.length} package{shown.length === 1 ? "" : "s"}
                <span className="ml-auto text-xs font-normal text-muted-foreground">
                  {report.os} · scanned {when(report.scanned_at)} ·{" "}
                  {report.engine === "osv" ? "online check (osv.dev)" : `Trivy, database of ${when(report.db_updated_at)}`}
                  {!report.kev && " · exploited-in-the-wild list unavailable"}
                  {report.epss === false && " · EPSS scores unavailable"}
                  {!st.auto && " · scheduled scans off"}
                </span>
              </CardTitle>
            </CardHeader>
            <CardContent className="p-0">
              <div className="divide-y divide-border">
                {shown.map((p) => (
                  <div key={p.name}>
                    <div
                      className="grid grid-cols-12 gap-3 items-center px-5 py-3 hover:bg-accent/30 transition-colors cursor-pointer"
                      onClick={() => setOpen((o) => ({ ...o, [p.name]: !o[p.name] }))}
                    >
                      <div className="col-span-4 flex items-center gap-2 min-w-0">
                        {open[p.name] ? <ChevronDown className="h-4 w-4 shrink-0" /> : <ChevronRight className="h-4 w-4 shrink-0" />}
                        <span className="font-medium font-mono truncate" title={p.binaries.join(", ")}>{p.name}</span>
                      </div>
                      <div className="col-span-3 text-xs font-mono text-muted-foreground truncate" title={`${p.installed} → ${p.fixed ?? "no fix"}`}>
                        {p.installed}
                        {p.fixed && <span className="text-foreground"> → {p.fixed}</span>}
                      </div>
                      <div className="col-span-3 flex items-center gap-1 flex-wrap">
                        <Badge variant={sevVariant(p.severity)}>{p.severity.toLowerCase()}</Badge>
                        {p.malicious && (
                          <Badge variant="destructive" title="Malicious code was planted in this package. Upgrade or remove it, then check the host for signs of use">backdoor</Badge>
                        )}
                        {p.kev && (
                          <Badge variant="destructive" title="Listed in CISA's Known Exploited Vulnerabilities catalogue">
                            <Flame className="mr-1 h-3 w-3" /> exploited
                          </Badge>
                        )}
                        {(p.epss ?? 0) >= EPSS_LIKELY && (
                          <Badge variant="warning" title={EPSS_HINT}>EPSS {pct(p.epss!)}</Badge>
                        )}
                        {p.exposed && (
                          <Badge variant="warning" title="A process from this package listens on a non-loopback address">
                            <Globe className="mr-1 h-3 w-3" /> network
                          </Badge>
                        )}
                        {p.acked > 0 && <Badge variant="muted" title="Findings an admin has accepted">{p.acked} acknowledged</Badge>}
                        <span className="text-xs text-muted-foreground">{p.cves.length} CVE{p.cves.length === 1 ? "" : "s"}</span>
                      </div>
                      <div className="col-span-2 flex justify-end gap-1">
                        {isAdmin && p.level === "urgent" && (
                          <Button
                            size="sm"
                            variant="outline"
                            title="Acknowledge: accept these findings on this host, with a reason"
                            onClick={(e) => {
                              e.stopPropagation();
                              setNote("");
                              setAcking(p);
                            }}
                          >
                            <Check className="h-4 w-4" /> Acknowledge
                          </Button>
                        )}
                        {isAdmin && p.fixed && (
                          <Button
                            size="sm"
                            variant="outline"
                            disabled={!!pkgOp.busy || busy}
                            title="Dry run first, then upgrade"
                            onClick={(e) => {
                              e.stopPropagation();
                              void pkgOp.start("upgrade", p.binaries, {
                                onDone: () => act("/api/security/scan?refresh=0", "Rescanning"),
                              });
                            }}
                          >
                            <Download className="h-4 w-4" />
                          </Button>
                        )}
                      </div>
                    </div>
                    {open[p.name] && (
                      <div className="bg-muted/30 px-5 py-3 space-y-1.5">
                        <div className="text-xs text-muted-foreground">Installed packages: <span className="font-mono">{p.binaries.join(", ")}</span></div>
                        {p.cves.map((c) => (
                          <div key={c.id}>
                          <div className="flex items-baseline gap-2 text-sm">
                            <a href={c.url} target="_blank" rel="noreferrer noopener" className="font-mono text-xs text-primary hover:underline shrink-0">{c.id}</a>
                            <Badge variant={sevVariant(c.severity)} className="shrink-0">
                              {c.severity.toLowerCase()}{c.score ? ` ${c.score.toFixed(1)}` : ""}
                            </Badge>
                            {c.malicious && <Badge variant="destructive" className="shrink-0">backdoor</Badge>}
                            {c.kev && <Badge variant="destructive" className="shrink-0">exploited</Badge>}
                            {c.epss !== undefined && (
                              <Badge
                                variant={c.epss >= EPSS_LIKELY ? "warning" : "muted"}
                                className="shrink-0"
                                title={`${EPSS_HINT}. Higher than ${Math.floor((c.epss_percentile ?? 0) * 100)}% of all CVEs.`}
                              >
                                EPSS {pct(c.epss)}
                              </Badge>
                            )}
                            <span className="min-w-0 flex-1 truncate text-muted-foreground" title={c.title}>{c.title || "—"}</span>
                            <span className="shrink-0 text-xs font-mono text-muted-foreground">
                              {c.fixed ? `fixed in ${c.fixed}` : (NO_FIX[c.status ?? ""] ?? "no fix yet")}
                            </span>
                          </div>
                          {c.ack && (
                            <div className="mb-1 ml-1 flex items-baseline gap-2 border-l-2 border-border pl-3 text-xs text-muted-foreground">
                              <Check className="h-3 w-3 shrink-0 self-center text-success" />
                              <span className="min-w-0 flex-1">
                                Acknowledged by <strong>{c.ack.by}</strong> on {new Date(c.ack.at).toLocaleDateString()}
                                {c.ack.expires_at ? `, until ${new Date(c.ack.expires_at).toLocaleDateString()}` : ""}: {c.ack.note}
                              </span>
                              {isAdmin && (
                                <button type="button" className="shrink-0 text-primary hover:underline" onClick={() => void unack(p, c)}>
                                  Undo
                                </button>
                              )}
                            </div>
                          )}
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                ))}
                {shown.length === 0 && (
                  <div className="p-8 text-center text-sm text-muted-foreground">
                    {tab === "urgent" ? "Nothing urgent." : "Nothing here."}
                  </div>
                )}
              </div>
            </CardContent>
          </Card>
        </>
      )}
      {!st.tool.installed && !busy && (
        <InstallCard st={st} isAdmin={isAdmin} onInstall={() => void act("/api/security/install", "Installing the scanner")} />
      )}
      {pkgOp.dialog}

      <Dialog open={!!acking} onOpenChange={(o) => !o && setAcking(null)}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Acknowledge findings in {acking?.name}</DialogTitle>
            <DialogDescription>
              Use this when you have checked that a vulnerability does not apply to this host (the feature is off, the service is not
              reachable). The findings stay in the report, marked, but stop counting as urgent and stop alerting. A new urgent CVE in
              the same package will show up as usual.
            </DialogDescription>
          </DialogHeader>
          <ul className="max-h-40 space-y-1 overflow-y-auto text-sm">
            {acking && urgentOf(acking).map((c) => (
              <li key={c.id} className="flex items-baseline gap-2">
                <span className="shrink-0 font-mono text-xs">{c.id}</span>
                <span className="min-w-0 truncate text-muted-foreground" title={c.title}>{c.title}</span>
              </li>
            ))}
          </ul>
          <textarea
            value={note}
            onChange={(e) => setNote(e.target.value)}
            maxLength={500}
            placeholder="Why is this acceptable here? e.g. password sign-in is disabled in sshd, keys only"
            className="h-24 w-full rounded-md border bg-background p-2 text-sm"
          />
          <label className="flex items-center gap-2 text-sm">
            <span className="text-muted-foreground">Look at it again in</span>
            <select
              value={days}
              onChange={(e) => setDays(Number(e.target.value))}
              className="rounded-md border bg-background px-2 py-1 text-sm"
              aria-label="How long the acknowledgement holds"
            >
              {ACK_TERMS.map((t) => (
                <option key={t.days} value={t.days}>{t.label}</option>
              ))}
            </select>
            <span className="text-xs text-muted-foreground">
              {days > 0 ? "then it counts and alerts again" : "it never comes back by itself"}
            </span>
          </label>
          <DialogFooter>
            <Button variant="ghost" onClick={() => setAcking(null)}>Cancel</Button>
            <Button disabled={!note.trim()} onClick={() => void ack()}>
              <Check className="h-4 w-4" /> Acknowledge
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}

function InstallCard({ st, isAdmin, onInstall }: { st: Status; isAdmin: boolean; onInstall: () => void }) {
  const blockers = st.tool.blockers ?? [];
  const warnings = st.tool.warnings ?? [];
  return (
    <Card>
      <CardContent className="p-6 text-sm">
        <ShieldAlert className="h-6 w-6 text-muted-foreground mb-3" />
        <strong>Offline scanner (optional)</strong>
        <p className="mt-2 text-muted-foreground max-w-2xl">
          {st.online.supported
            ? "For hosts whose package list must not leave the machine, or that have no route to osv.dev. Once installed it replaces the online check. "
            : "The online check covers Debian and Ubuntu only, so this host needs the offline scanner. "}
          It uses <a className="text-primary hover:underline" href="https://trivy.dev" target="_blank" rel="noreferrer noopener">Trivy</a>.
          The panel downloads release {st.tool.version} from GitHub, checks it against a checksum built into webtermin, and keeps it
          with its vulnerability database under the data directory. It needs about {formatBytes(st.tool.need_bytes)} of disk
          {st.tool.free_bytes > 0 && <> ({formatBytes(st.tool.free_bytes)} free)</>}. Only the package list is scanned, and nothing about
          this host is sent anywhere.
        </p>
        {blockers.length > 0 && (
          <div className="mt-3 rounded-md border border-destructive/40 p-3">
            <strong className="text-destructive">This host cannot run the scanner:</strong>
            <ul className="mt-1 list-disc pl-5 text-muted-foreground">
              {blockers.map((b) => <li key={b}>{b}</li>)}
            </ul>
          </div>
        )}
        {warnings.length > 0 && (
          <ul className="mt-3 list-disc pl-5 text-warning">
            {warnings.map((w) => <li key={w}>{w}</li>)}
          </ul>
        )}
        {isAdmin ? (
          <Button className="mt-4" onClick={onInstall} disabled={blockers.length > 0}>
            <Download className="h-4 w-4" /> Install offline scanner and scan
          </Button>
        ) : (
          <p className="mt-2 text-muted-foreground">Ask an admin to install it.</p>
        )}
      </CardContent>
    </Card>
  );
}
