import { useCallback, useEffect, useState } from "react";
import { AlertTriangle, Check, CheckCircle2, ChevronDown, ChevronRight, CircleSlash, ListChecks, Loader2, RefreshCw, XCircle } from "lucide-react";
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
import { cn } from "@/lib/utils";

type Status = "ok" | "warn" | "fail" | "skip";

interface HCheck {
  id: string;
  group: string;
  title: string;
  status: Status;
  summary: string;
  details?: string[];
  fix?: string;
  ack?: { note: string; by: string; at: string; expires_at?: string };
}

interface Report {
  checked_at: string;
  fail: number;
  warn: number;
  ok: number;
  acked: number;
  checks: HCheck[];
}

// How long an acknowledgement holds before the finding has to be looked at again.
const ACK_TERMS = [
  { days: 30, label: "30 days" },
  { days: 90, label: "90 days" },
  { days: 180, label: "6 months" },
  { days: 365, label: "1 year" },
  { days: 0, label: "Until withdrawn" },
];

function StatusIcon({ c }: { c: HCheck }) {
  if (c.ack) return <Check className="h-4 w-4 shrink-0 text-muted-foreground" />;
  if (c.status === "fail") return <XCircle className="h-4 w-4 shrink-0 text-destructive" />;
  if (c.status === "warn") return <AlertTriangle className="h-4 w-4 shrink-0 text-warning" />;
  if (c.status === "ok") return <CheckCircle2 className="h-4 w-4 shrink-0 text-success" />;
  return <CircleSlash className="h-4 w-4 shrink-0 text-muted-foreground" />;
}

// Backticks in the server's texts mark commands and file names.
function Prose({ text }: { text: string }) {
  return (
    <>
      {text.split("`").map((part, i) =>
        i % 2 ? <code key={i} className="rounded bg-muted px-1 py-0.5 font-mono text-xs">{part}</code> : <span key={i}>{part}</span>,
      )}
    </>
  );
}

export function HygienePage() {
  const isAdmin = useIsAdmin();
  const [rep, setRep] = useState<Report | null>(null);
  const [busy, setBusy] = useState(false);
  const [open, setOpen] = useState<Record<string, boolean>>({});
  const [acking, setAcking] = useState<HCheck | null>(null);
  const [note, setNote] = useState("");
  const [days, setDays] = useState(90);

  const load = useCallback(async () => {
    try {
      setRep(await api.get<Report>("/api/hygiene"));
    } catch (e) {
      if (e instanceof ApiError) toast.error("Failed to load the checks", e.message);
    }
  }, []);
  useEffect(() => { void load(); }, [load]);

  const recheck = async () => {
    setBusy(true);
    try {
      setRep(await api.post<Report>("/api/hygiene/check"));
    } catch (e) {
      if (e instanceof ApiError) toast.error("Check failed", e.message);
    } finally {
      setBusy(false);
    }
  };

  const ack = async () => {
    if (!acking) return;
    try {
      setRep(await api.post<Report>("/api/hygiene/ack", { id: acking.id, note, days }));
      toast.success("Acknowledged", acking.title);
      setAcking(null);
      setNote("");
    } catch (e) {
      if (e instanceof ApiError) toast.error("Not acknowledged", e.message);
    }
  };

  const unack = async (c: HCheck) => {
    try {
      setRep(await api.post<Report>("/api/hygiene/unack", { id: c.id }));
      toast.success("Acknowledgement withdrawn", c.title);
    } catch (e) {
      if (e instanceof ApiError) toast.error("Failed", e.message);
    }
  };

  const groups: string[] = [];
  for (const c of rep?.checks ?? []) if (!groups.includes(c.group)) groups.push(c.group);
  const cards: { label: string; n: number; tone: string; hint: string }[] = rep
    ? [
        { label: "Fix", n: rep.fail, tone: rep.fail > 0 ? "text-destructive" : "", hint: "Leaves the host open or unrecoverable" },
        { label: "Worth fixing", n: rep.warn, tone: rep.warn > 0 ? "text-warning" : "", hint: "Good practice that is not in place" },
        { label: "In order", n: rep.ok, tone: "text-success", hint: "Checked and fine" },
        { label: "Accepted", n: rep.acked, tone: "", hint: "Findings an admin accepted, with a reason" },
      ]
    : [];

  return (
    <div className="space-y-6">
      <div className="flex items-end justify-between gap-4 flex-wrap">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Hygiene</h1>
          <p className="text-sm text-muted-foreground">
            Is this host looked after? Checks on how it is set up: who can get in, whether fixes arrive, what is open to the
            network and whether it could be recovered. Nothing here changes the host.
          </p>
        </div>
        <Button onClick={() => void recheck()} disabled={busy}>
          {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <RefreshCw className="h-4 w-4" />} Check now
        </Button>
      </div>

      {!rep && <div className="text-sm text-muted-foreground">Running the checks…</div>}

      {rep && (
        <>
          <div className="grid grid-cols-2 gap-4 md:grid-cols-4">
            {cards.map((c) => (
              <Card key={c.label}>
                <CardContent className="p-5">
                  <div className="text-xs uppercase tracking-wider text-muted-foreground">{c.label}</div>
                  <div className={cn("text-3xl font-semibold tabular-nums", c.tone)} data-testid={`hygiene-${c.label}`}>{c.n}</div>
                  <div className="text-xs text-muted-foreground">{c.hint}</div>
                </CardContent>
              </Card>
            ))}
          </div>

          {groups.map((g) => (
            <Card key={g}>
              <CardHeader>
                <CardTitle className="flex items-center gap-2">
                  <ListChecks className="h-4 w-4 text-primary" /> {g}
                </CardTitle>
              </CardHeader>
              <CardContent className="p-0">
                <div className="divide-y divide-border">
                  {rep.checks.filter((c) => c.group === g).map((c) => {
                    const more = (c.details?.length ?? 0) > 0 || !!c.fix;
                    const isOpen = open[c.id] ?? (c.status === "fail" && !c.ack);
                    return (
                      <div key={c.id} data-testid={`check-${c.id}`} data-status={c.ack ? "acked" : c.status}>
                        <div
                          className={cn("flex items-start gap-3 px-5 py-3", more && "cursor-pointer hover:bg-accent/30")}
                          onClick={() => more && setOpen((o) => ({ ...o, [c.id]: !isOpen }))}
                        >
                          <div className="pt-0.5"><StatusIcon c={c} /></div>
                          <div className="min-w-0 flex-1">
                            <div className="flex items-center gap-2 flex-wrap">
                              <span className="font-medium">{c.title}</span>
                              {c.ack && <Badge variant="muted">accepted</Badge>}
                              {c.status === "skip" && <Badge variant="muted">not checked</Badge>}
                            </div>
                            <div className={cn("text-sm", c.status === "skip" || c.ack ? "text-muted-foreground" : "")}>
                              <Prose text={c.summary} />
                            </div>
                          </div>
                          {isAdmin && !c.ack && (c.status === "warn" || c.status === "fail") && (
                            <Button
                              size="sm"
                              variant="outline"
                              title="Accept this finding on this host, with a reason"
                              onClick={(e) => {
                                e.stopPropagation();
                                setAcking(c);
                              }}
                            >
                              <Check className="h-4 w-4" /> Acknowledge
                            </Button>
                          )}
                          {more && (isOpen ? <ChevronDown className="mt-1 h-4 w-4 shrink-0" /> : <ChevronRight className="mt-1 h-4 w-4 shrink-0" />)}
                        </div>
                        {c.ack && (
                          <div className="mx-5 mb-3 ml-12 flex items-baseline gap-2 border-l-2 border-border pl-3 text-xs text-muted-foreground">
                            <span className="min-w-0 flex-1">
                              Acknowledged by <strong>{c.ack.by}</strong> on {new Date(c.ack.at).toLocaleDateString()}
                              {c.ack.expires_at ? `, until ${new Date(c.ack.expires_at).toLocaleDateString()}` : ""}: {c.ack.note}
                            </span>
                            {isAdmin && (
                              <button type="button" className="shrink-0 text-primary hover:underline" onClick={() => void unack(c)}>
                                Undo
                              </button>
                            )}
                          </div>
                        )}
                        {more && isOpen && (
                          <div className="space-y-2 px-5 pb-4 pl-12 text-sm">
                            {c.details && c.details.length > 0 && (
                              <ul className="space-y-0.5 font-mono text-xs text-muted-foreground">
                                {c.details.map((d) => <li key={d} className="break-words">{d}</li>)}
                              </ul>
                            )}
                            {c.fix && (
                              <div className="rounded-md bg-muted/50 p-3">
                                <div className="mb-1 text-xs uppercase tracking-wider text-muted-foreground">What to do</div>
                                <Prose text={c.fix} />
                              </div>
                            )}
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              </CardContent>
            </Card>
          ))}
          <p className="text-xs text-muted-foreground">
            Last checked {new Date(rep.checked_at).toLocaleString()}. The checks repeat every 30 minutes.
          </p>
        </>
      )}

      <Dialog open={!!acking} onOpenChange={(o) => !o && setAcking(null)}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Acknowledge: {acking?.title}</DialogTitle>
            <DialogDescription>
              Use this when the finding is covered some other way or is a deliberate choice on this host. It stays on the page,
              marked, but stops counting and stops alerting. If what is found changes, it has to be looked at again.
            </DialogDescription>
          </DialogHeader>
          <textarea
            value={note}
            onChange={(e) => setNote(e.target.value)}
            maxLength={500}
            placeholder="Why is this acceptable here? e.g. the cloud firewall in front of the host allows only 22 and 443"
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
