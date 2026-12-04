import { useEffect, useState, type FormEvent } from "react";
import { Archive, CalendarClock, Download, Play, Plus, Trash2 } from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Badge } from "@/components/ui/badge";
import { Progress } from "@/components/ui/progress";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { api, ApiError } from "@/lib/api";
import { toast } from "@/components/ui/toast";
import { useIsAdmin } from "@/store/auth";
import { formatBytes } from "@/lib/utils";

interface Backup {
  id: number;
  name: string;
  path: string;
  size_bytes: number;
  paths: string[];
  created_at: string;
  auto: boolean;
  verified: boolean;
}

interface Schedule {
  enabled: boolean;
  every: "daily" | "weekly";
  hour: number;
  weekday: number;
  paths: string[];
  keep_daily: number;
  keep_weekly: number;
  keep_monthly: number;
  max_percent: number;
  min_free_percent: number;
}

interface ScheduleView {
  schedule: Schedule;
  next_run?: string;
  last?: { at: string; outcome: "ok" | "failed" | "skipped"; message: string; removed?: number };
  disk: { total: number; free: number; used: number; budget: number; min_free: number; count: number };
}

const WEEKDAYS = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];

const DEFAULT_PATHS = ["/etc/webtermin", "/var/lib/webtermin"];

export function BackupPage() {
  const isAdmin = useIsAdmin();
  const [items, setItems] = useState<Backup[]>([]);
  const [open, setOpen] = useState(false);
  const [sched, setSched] = useState<ScheduleView | null>(null);

  const load = async () => {
    try {
      setItems((await api.get<Backup[]>("/api/backups")) ?? []);
      setSched(await api.get<ScheduleView>("/api/backups/schedule"));
    } catch (e) {
      if (e instanceof ApiError) toast.error("Failed", e.message);
    }
  };
  useEffect(() => { void load(); }, []);

  const remove = async (b: Backup) => {
    if (!confirm(`Delete backup "${b.name}"? The .tar.gz file is removed too.`)) return;
    try {
      await api.del(`/api/backups/${b.id}`);
      toast.success("Removed", b.name);
      await load();
    } catch (e) {
      if (e instanceof ApiError) toast.error("Remove failed", e.message);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex items-end justify-between gap-4 flex-wrap">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Backups</h1>
          <p className="text-sm text-muted-foreground">
            Tar.gz snapshots of <code>/etc/webtermin</code>, <code>/var/lib/webtermin</code>,
            and any extra paths you list, made by hand or on a schedule. Download them, copy
            off-box, restore with <code> sudo tar xzf &lt;file&gt; -C /</code>.
          </p>
        </div>
        {isAdmin && (
          <Button onClick={() => setOpen(true)}>
            <Plus className="h-4 w-4" /> Create backup
          </Button>
        )}
      </div>

      {sched && <ScheduleCard view={sched} isAdmin={isAdmin} onChanged={load} />}

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Archive className="h-4 w-4 text-primary" /> Snapshots
          </CardTitle>
        </CardHeader>
        <CardContent className="p-0">
          <div className="divide-y divide-border">
            <div className="grid grid-cols-12 gap-3 px-5 py-2.5 text-xs uppercase tracking-wider text-muted-foreground">
              <div className="col-span-3">Name</div>
              <div className="col-span-5">Paths</div>
              <div className="col-span-2 text-right">Size</div>
              <div className="col-span-1">Created</div>
              <div className="col-span-1 text-right">Actions</div>
            </div>
            {items.map((b) => (
              <div key={b.id} data-testid="backup-row" className="grid grid-cols-12 gap-3 items-center px-5 py-3 hover:bg-accent/30 transition-colors">
                <div className="col-span-3 font-medium truncate flex items-center gap-2">
                  <span className="truncate">{b.name}</span>
                  {b.auto && <Badge variant="muted">scheduled</Badge>}
                  {b.verified && <Badge variant="success" title="Read back to the end after writing">verified</Badge>}
                </div>
                <div className="col-span-5 text-xs text-muted-foreground font-mono truncate">
                  {b.paths.join(", ")}
                </div>
                <div className="col-span-2 text-right tabular-nums text-sm">
                  {formatBytes(b.size_bytes)}
                </div>
                <div className="col-span-1 text-xs text-muted-foreground">
                  {new Date(b.created_at).toLocaleDateString()}
                </div>
                <div className="col-span-1 flex justify-end gap-1">
                  <a
                    href={`/api/backups/${b.id}/download`}
                    title="Download"
                    className="inline-grid h-9 w-9 place-items-center rounded-md hover:bg-accent"
                  >
                    <Download className="h-4 w-4" />
                  </a>
                  {isAdmin && (
                    <Button variant="ghost" size="icon" onClick={() => remove(b)}>
                      <Trash2 className="h-4 w-4 text-destructive" />
                    </Button>
                  )}
                </div>
              </div>
            ))}
            {items.length === 0 && (
              <div className="p-8 text-center text-sm text-muted-foreground">
                No backups yet.
              </div>
            )}
          </div>
        </CardContent>
      </Card>

      <CreateDialog open={open} onClose={() => setOpen(false)} onCreated={load} />
    </div>
  );
}

function CreateDialog({ open, onClose, onCreated }: { open: boolean; onClose: () => void; onCreated: () => Promise<void> }) {
  const [name, setName] = useState("pre-upgrade");
  const [paths, setPaths] = useState(DEFAULT_PATHS.join("\n"));
  const [busy, setBusy] = useState(false);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      const list = paths.split("\n").map((s) => s.trim()).filter(Boolean);
      await api.post("/api/backups", { name, paths: list });
      toast.success("Backup created", name);
      onClose();
      await onCreated();
    } catch (err) {
      if (err instanceof ApiError) toast.error("Failed", err.message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={(o) => !o && onClose()}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Create backup</DialogTitle>
          <DialogDescription>One absolute path per line. Defaults cover the panel state.</DialogDescription>
        </DialogHeader>
        <form onSubmit={submit} className="space-y-3">
          <div className="space-y-1.5">
            <Label>Name</Label>
            <Input value={name} onChange={(e) => setName(e.target.value)} required pattern="[a-zA-Z0-9][a-zA-Z0-9._-]*" maxLength={64} />
          </div>
          <div className="space-y-1.5">
            <Label>Paths</Label>
            <textarea
              value={paths}
              onChange={(e) => setPaths(e.target.value)}
              className="w-full h-32 rounded-md border bg-background p-2 text-xs font-mono"
            />
          </div>
          <div className="flex justify-end gap-2">
            <Button type="button" variant="ghost" onClick={onClose}>Cancel</Button>
            <Button type="submit" disabled={busy}>{busy ? "Archiving…" : "Create"}</Button>
          </div>
        </form>
      </DialogContent>
    </Dialog>
  );
}

function ScheduleCard({ view, isAdmin, onChanged }: { view: ScheduleView; isAdmin: boolean; onChanged: () => Promise<void> }) {
  const [form, setForm] = useState<Schedule>(view.schedule);
  const [paths, setPaths] = useState(view.schedule.paths.join("\n"));
  const [busy, setBusy] = useState<"save" | "run" | null>(null);
  useEffect(() => {
    setForm(view.schedule);
    setPaths(view.schedule.paths.join("\n"));
  }, [view.schedule]);

  const set = (patch: Partial<Schedule>) => setForm((f) => ({ ...f, ...patch }));
  const num = (key: keyof Schedule, min: number, max: number) => ({
    type: "number" as const,
    min,
    max,
    disabled: !isAdmin,
    value: form[key] as number,
    onChange: (e: React.ChangeEvent<HTMLInputElement>) => set({ [key]: Number(e.target.value) } as Partial<Schedule>),
    className: "w-20",
  });

  const save = async (e: FormEvent) => {
    e.preventDefault();
    setBusy("save");
    try {
      await api.put("/api/backups/schedule", { ...form, paths: paths.split("\n").map((s) => s.trim()).filter(Boolean) });
      toast.success("Schedule saved", form.enabled ? "Backups will be made by themselves." : "The schedule is off.");
      await onChanged();
    } catch (err) {
      if (err instanceof ApiError) toast.error("Not saved", err.message);
    } finally {
      setBusy(null);
    }
  };

  const runNow = async () => {
    setBusy("run");
    try {
      await api.post("/api/backups/schedule/run", {});
      toast.success("Backup made", "With the saved schedule settings.");
    } catch (err) {
      if (err instanceof ApiError) toast.error("No backup made", err.message);
    } finally {
      setBusy(null);
      await onChanged();
    }
  };

  const { disk, last, next_run } = view;
  const select = "rounded-md border bg-background px-2 py-1.5 text-sm disabled:opacity-60";
  return (
    <Card data-testid="backup-schedule">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 flex-wrap">
          <CalendarClock className="h-4 w-4 text-primary" /> Schedule
          <Badge variant={view.schedule.enabled ? "success" : "muted"}>{view.schedule.enabled ? "on" : "off"}</Badge>
          {next_run && (
            <span className="text-xs font-normal text-muted-foreground">next: {new Date(next_run).toLocaleString()}</span>
          )}
        </CardTitle>
      </CardHeader>
      <CardContent>
        <form onSubmit={save} className="space-y-4">
          <div className="flex items-center gap-3 flex-wrap text-sm">
            <label className="flex items-center gap-2">
              <input type="checkbox" checked={form.enabled} disabled={!isAdmin} onChange={(e) => set({ enabled: e.target.checked })} />
              Make a backup
            </label>
            <select className={select} value={form.every} disabled={!isAdmin} aria-label="How often"
              onChange={(e) => set({ every: e.target.value as Schedule["every"] })}>
              <option value="daily">every day</option>
              <option value="weekly">every week</option>
            </select>
            {form.every === "weekly" && (
              <select className={select} value={form.weekday} disabled={!isAdmin} aria-label="Day of the week"
                onChange={(e) => set({ weekday: Number(e.target.value) })}>
                {WEEKDAYS.map((d, i) => <option key={d} value={i}>on {d}</option>)}
              </select>
            )}
            <span>at</span>
            <select className={select} value={form.hour} disabled={!isAdmin} aria-label="Hour"
              onChange={(e) => set({ hour: Number(e.target.value) })}>
              {Array.from({ length: 24 }, (_, h) => <option key={h} value={h}>{String(h).padStart(2, "0")}:00</option>)}
            </select>
            <span className="text-muted-foreground">host time</span>
          </div>

          <div className="grid gap-4 md:grid-cols-2">
            <div className="space-y-2">
              <Label>Keep</Label>
              <div className="flex items-center gap-2 flex-wrap text-sm">
                <Input aria-label="Daily backups to keep" {...num("keep_daily", 0, 366)} /> daily
                <Input aria-label="Weekly backups to keep" {...num("keep_weekly", 0, 520)} /> weekly
                <Input aria-label="Monthly backups to keep" {...num("keep_monthly", 0, 240)} /> monthly
              </div>
              <p className="text-xs text-muted-foreground">
                The newest backup of each of the last days, weeks and months stays; the rest are deleted.
                Only scheduled backups are deleted, never the ones made by hand.
              </p>
            </div>
            <div className="space-y-2">
              <Label>Disk</Label>
              <div className="flex items-center gap-2 flex-wrap text-sm">
                at most <Input aria-label="Share of the disk for backups, percent" {...num("max_percent", 1, 90)} /> % of the disk,
                keep <Input aria-label="Free space to keep, percent" {...num("min_free_percent", 0, 50)} /> % free
              </div>
              <p className="text-xs text-muted-foreground">
                When either limit is crossed the oldest backups go first, even inside the counts above.
                The newest one always stays; a backup that would not fit is skipped and reported.
              </p>
            </div>
          </div>

          {disk.total > 0 && (
            <div className="space-y-1.5" data-testid="backup-disk">
              <Progress value={disk.used} max={Math.max(disk.budget, 1)} tone={disk.used > disk.budget ? "danger" : "default"} />
              <div className="text-xs text-muted-foreground">
                {disk.count} scheduled {disk.count === 1 ? "backup takes" : "backups take"} {formatBytes(disk.used)} of
                the {formatBytes(disk.budget)} allowed · disk {formatBytes(disk.total)}, {formatBytes(disk.free)} free
                {disk.free < disk.min_free && <span className="text-warning"> (below the {formatBytes(disk.min_free)} to keep free)</span>}
              </div>
            </div>
          )}

          <div className="space-y-1.5">
            <Label>Paths</Label>
            <textarea
              value={paths}
              disabled={!isAdmin}
              onChange={(e) => setPaths(e.target.value)}
              aria-label="Paths to back up"
              className="w-full h-20 rounded-md border bg-background p-2 text-xs font-mono disabled:opacity-60"
            />
            <p className="text-xs text-muted-foreground">
              Earlier backups and the scanners' downloaded databases are left out of every archive.
            </p>
          </div>

          {last && (
            <div className="text-sm" data-testid="backup-last">
              <Badge variant={last.outcome === "ok" ? "success" : last.outcome === "skipped" ? "warning" : "destructive"}>
                last run: {last.outcome}
              </Badge>{" "}
              <span className="text-muted-foreground">
                {new Date(last.at).toLocaleString()} · {last.message}
                {last.removed ? ` · ${last.removed} old removed` : ""}
              </span>
            </div>
          )}

          {isAdmin && (
            <div className="flex justify-end gap-2">
              <Button type="button" variant="outline" disabled={busy !== null} onClick={() => void runNow()}>
                <Play className="h-4 w-4" /> {busy === "run" ? "Archiving…" : "Run now"}
              </Button>
              <Button type="submit" disabled={busy !== null}>{busy === "save" ? "Saving…" : "Save schedule"}</Button>
            </div>
          )}
        </form>
      </CardContent>
    </Card>
  );
}
