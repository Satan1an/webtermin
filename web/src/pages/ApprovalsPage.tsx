import { useCallback, useEffect, useState } from "react";
import { Bot, Check, Clock, Loader2, X } from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Badge, type BadgeProps } from "@/components/ui/badge";
import { api, ApiError } from "@/lib/api";
import { toast } from "@/components/ui/toast";
import { atLeast, useAuth, type Role } from "@/store/auth";

interface Plan {
  install: string[] | null;
  upgrade: string[] | null;
  remove: string[] | null;
  warnings: string[] | null;
}

interface Approval {
  id: number;
  created_at: string;
  expires_at: string;
  token: string;
  requester: string;
  kind: "service" | "container" | "package";
  summary: string;
  reason: string;
  plan?: Plan;
  status: "pending" | "running" | "done" | "failed" | "denied" | "expired";
  decided_by?: string;
  decided_at?: string;
  result?: string;
  min_role: Role;
}

interface ApprovalList {
  pending: number;
  items: Approval[];
}

const statusVariant: Record<Approval["status"], BadgeProps["variant"]> = {
  pending: "warning",
  running: "default",
  done: "success",
  failed: "destructive",
  denied: "muted",
  expired: "muted",
};

export function ApprovalsPage() {
  const role = useAuth((s) => s.role);
  const [list, setList] = useState<ApprovalList | null>(null);
  const [busy, setBusy] = useState<number | null>(null);

  const load = useCallback(async () => {
    try {
      setList(await api.get<ApprovalList>("/api/approvals"));
    } catch (e) {
      if (e instanceof ApiError) toast.error("Failed to load requests", e.message);
    }
  }, []);

  const active = !!list?.items.some((a) => a.status === "pending" || a.status === "running");
  useEffect(() => {
    void load();
    const t = setInterval(() => void load(), active ? 3000 : 15000);
    return () => clearInterval(t);
  }, [load, active]);

  const answer = async (a: Approval, verb: "approve" | "deny") => {
    setBusy(a.id);
    try {
      await api.post(`/api/approvals/${a.id}/${verb}`, {});
      toast.success(verb === "approve" ? "Approved" : "Denied", a.summary);
    } catch (e) {
      if (e instanceof ApiError) toast.error("Not answered", e.message);
    } finally {
      setBusy(null);
      await load();
    }
  };

  const waiting = list?.items.filter((a) => a.status === "pending") ?? [];
  const history = list?.items.filter((a) => a.status !== "pending") ?? [];

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">Approvals</h1>
        <p className="text-sm text-muted-foreground">
          Changes that AI agents asked for over MCP. Nothing runs until someone signed in here approves it;
          an API token cannot answer. Unanswered requests expire after 30 minutes.
        </p>
      </div>

      {waiting.length === 0 && (
        <Card>
          <CardContent className="p-8 text-center text-sm text-muted-foreground">
            No requests are waiting.
          </CardContent>
        </Card>
      )}

      {waiting.map((a) => {
        const allowed = atLeast(role, a.min_role);
        return (
          <Card key={a.id} className="border-warning/40" data-testid="approval-pending">
            <CardContent className="p-5 space-y-3">
              <div className="flex items-start justify-between gap-4 flex-wrap">
                <div className="space-y-1 min-w-0">
                  <div className="flex items-center gap-2 font-medium">
                    <Bot className="h-4 w-4 text-warning shrink-0" />
                    <span className="font-mono break-all">{a.summary}</span>
                  </div>
                  <div className="text-xs text-muted-foreground">
                    Request #{a.id} from token <span className="font-mono">{a.token}</span> ({a.requester}) ·{" "}
                    <Clock className="inline h-3 w-3" /> expires {new Date(a.expires_at).toLocaleTimeString()}
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  {!allowed && <Badge variant="muted">needs {a.min_role}</Badge>}
                  <Button size="sm" variant="outline" disabled={!allowed || busy === a.id} onClick={() => void answer(a, "deny")}>
                    <X className="h-4 w-4" /> Deny
                  </Button>
                  <Button size="sm" disabled={!allowed || busy === a.id} onClick={() => void answer(a, "approve")}>
                    {busy === a.id ? <Loader2 className="h-4 w-4 animate-spin" /> : <Check className="h-4 w-4" />} Approve
                  </Button>
                </div>
              </div>
              <div className="rounded-md bg-muted/50 p-3 text-sm">
                <div className="text-xs uppercase tracking-wider text-muted-foreground mb-1">
                  The agent's reason (written by the agent, not verified)
                </div>
                <div className="whitespace-pre-wrap break-words">{a.reason}</div>
              </div>
              {a.plan && <PlanView plan={a.plan} />}
            </CardContent>
          </Card>
        );
      })}

      {history.length > 0 && (
        <Card>
          <CardHeader>
            <CardTitle>History</CardTitle>
          </CardHeader>
          <CardContent className="p-0">
            <div className="divide-y divide-border">
              {history.map((a) => (
                <div key={a.id} className="px-5 py-3 space-y-1" data-testid="approval-history">
                  <div className="flex items-center gap-3 flex-wrap">
                    <Badge variant={statusVariant[a.status]}>{a.status}</Badge>
                    <span className="font-mono text-sm break-all">{a.summary}</span>
                    <span className="ml-auto text-xs text-muted-foreground">
                      #{a.id} · {a.token}
                      {a.decided_by && <> · {a.status === "denied" ? "denied" : "approved"} by {a.decided_by}</>}
                      {" · "}
                      {new Date(a.decided_at ?? a.created_at).toLocaleString()}
                    </span>
                  </div>
                  <div className="text-xs text-muted-foreground break-words">Reason: {a.reason}</div>
                  {a.result && (
                    <pre className="text-xs font-mono whitespace-pre-wrap break-words text-muted-foreground">{a.result}</pre>
                  )}
                </div>
              ))}
            </div>
          </CardContent>
        </Card>
      )}
    </div>
  );
}

function PlanView({ plan }: { plan: Plan }) {
  const groups: [string, string[] | null, BadgeProps["variant"]][] = [
    ["Install", plan.install, "default"],
    ["Upgrade", plan.upgrade, "muted"],
    ["Remove", plan.remove, "destructive"],
  ];
  return (
    <div className="space-y-2 text-sm">
      {groups.map(([label, names, variant]) =>
        names && names.length > 0 ? (
          <div key={label} className="flex gap-2">
            <div className="w-16 shrink-0 text-xs uppercase tracking-wider text-muted-foreground pt-0.5">{label}</div>
            <div className="flex flex-wrap gap-1 max-h-32 overflow-y-auto">
              {names.map((n) => (
                <Badge key={n} variant={variant} className="font-mono">{n}</Badge>
              ))}
            </div>
          </div>
        ) : null,
      )}
      {(plan.warnings ?? []).map((w) => (
        <p key={w} className="text-xs text-warning">{w}</p>
      ))}
    </div>
  );
}
