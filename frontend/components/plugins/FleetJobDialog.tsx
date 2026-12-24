"use client";

// Install, remove, lock or unlock a plugin on one or many firewalls (1.47, B-4 / A-14): choose the firewalls, look at the preview (what each would get, what blocks, what
// must be confirmed), then start the job or ask for an approval. The draft is made only when the person starts: a preview writes nothing, not even a draft.
// The server decides every call again; this dialog only shows what it said. The partner of a chosen firewall is always taken along (one pair is one unit).
import { useApproval } from "@/components/ApprovalRequestDialog";
import { useLanguage } from "@/components/LanguageProvider";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { FieldGroup, Input } from "@/components/ui/Field";
import { Modal } from "@/components/ui/Modal";
import { useToast } from "@/components/ui/Toast";
import { api } from "@/lib/api";
import { groupFindings, groupLabel } from "@/lib/findings";
import { riskParams } from "@/lib/networkPreview";
import {
  JOB_KIND_OF_ACTION, PluginHost, PluginJob, PluginJobAction, PluginJobPreview, PluginJobPreviewRow, PluginJobRisk, PluginJobSpec, partnerOf, withPartners,
} from "@/lib/plugins";
import { AlertTriangle } from "lucide-react";
import { useMemo, useState } from "react";

type Step = "choose" | "review";

/** The text of a block, risk or warning; a few parameters are codes the interface writes out (what holds the firewall, why a read failed). */
export function pluginRiskText(t: (key: string, params?: Record<string, string>) => string, section: "blocks" | "risks" | "warnings", item: PluginJobRisk): string {
  const params = riskParams(t, item);
  for (const name of ["what", "reason"] as const) {
    const value = params[name];
    if (typeof value === "string") {
      const key = `plugins.jobs.${name}.${value}`;
      const text = t(key);
      params[name] = text === key ? value : text;
    }
  }
  return t(`network.${section}.${item.code}`, params);
}

function versionText(row: PluginJobPreviewRow, t: (key: string) => string): string {
  if (row.read_status !== "ok") return t("plugins.jobs.unreadable");
  if (row.action === "install") return row.installed ? (row.version_before ?? "✓") : (row.version_new ?? "?");
  if (row.action === "remove") return row.installed ? (row.version_before ?? "✓") : t("plugins.jobs.notInstalled");
  return row.installed ? (row.version_before ?? "✓") : t("plugins.jobs.notInstalled");
}

export function PreviewTable({ preview }: { preview: PluginJobPreview }) {
  const { t } = useLanguage();
  const blocked = new Set(preview.blocks.map((b) => b.params?.host).filter(Boolean));
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-left text-sm" data-testid="plugin-job-preview">
        <caption className="sr-only">{t("plugins.jobs.previewTable")}</caption>
        <thead className="text-xs uppercase text-slate-500">
          <tr>
            <th scope="col" className="py-1 pr-3">{t("plugins.jobs.col.host")}</th>
            <th scope="col" className="py-1 pr-3">{t("plugins.jobs.col.wave")}</th>
            <th scope="col" className="py-1 pr-3">{t("plugins.jobs.col.now")}</th>
            <th scope="col" className="py-1">{t("plugins.jobs.col.result")}</th>
          </tr>
        </thead>
        <tbody>
          {preview.rows.map((row) => (
            <tr key={row.host_id} className="border-t border-slate-100">
              <td className="py-1 pr-3">
                {row.host_name}
                {row.role && <Badge tone="neutral" className="ml-2">{row.role === "MASTER" ? t("plugins.jobs.master") : t("plugins.jobs.backup")}</Badge>}
              </td>
              <td className="py-1 pr-3 tabular-nums">{row.wave + 1}</td>
              <td className="py-1 pr-3 font-mono text-xs text-slate-600">{versionText(row, t)}</td>
              <td className="py-1">
                {blocked.has(row.host_name) ? <Badge tone="danger">{t("plugins.jobs.blocked")}</Badge>
                  : row.change === null ? <Badge tone="warning">{t("plugins.jobs.unreadable")}</Badge>
                  : row.change ? <Badge tone="info">{t(`plugins.jobs.will.${row.action}`, { version: row.version_new ?? "" })}</Badge>
                    : <Badge tone="neutral">{t("plugins.jobs.noChange")}</Badge>}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/** Blocks, risks (each to be confirmed) and warnings of a preview. ``confirmed``: the codes ticked so far. */
export function PreviewNotes({ preview, confirmed, onToggle }: { preview: PluginJobPreview; confirmed?: string[]; onToggle?: (code: string, on: boolean) => void }) {
  const { t } = useLanguage();
  const codes = [...new Set(preview.risks.map((r) => r.code))];
  return (
    <div className="space-y-3">
      {groupFindings(preview.blocks, (b) => pluginRiskText(t, "blocks", b)).map((g, i) => (
        <p key={`${g.items[0].code}:${i}`} role="alert" className="rounded-lg border border-red-300 bg-red-50 p-3 text-sm text-red-800">{groupLabel(g)}</p>
      ))}
      {codes.length > 0 && (
        <div className="rounded-lg border border-amber-300 bg-amber-50 p-3 text-sm text-amber-900" data-testid="plugin-job-risks">
          <p className="mb-1 flex items-center gap-2 font-medium"><AlertTriangle size={16} aria-hidden="true" /> {t("plugins.jobs.riskTitle")}</p>
          <ul className="space-y-2">
            {codes.map((code) => (
              <li key={code}>
                <label className="flex items-start gap-2">
                  {onToggle && <input type="checkbox" className="mt-1" checked={confirmed?.includes(code) ?? false} onChange={(e) => onToggle(code, e.target.checked)} data-testid={`plugin-job-ack-${code}`} />}
                  <span>
                    {groupFindings(preview.risks.filter((r) => r.code === code), (r) => pluginRiskText(t, "risks", r)).map((g, i) => <span key={i} className="block">{groupLabel(g)}</span>)}
                  </span>
                </label>
              </li>
            ))}
          </ul>
        </div>
      )}
      {preview.warnings.length > 0 && (
        <ul className="list-disc space-y-1 pl-5 text-sm text-slate-600">
          {groupFindings(preview.warnings, (w) => pluginRiskText(t, "warnings", w)).map((g, i) => <li key={`${g.items[0].code}:${i}`}>{groupLabel(g)}</li>)}
        </ul>
      )}
    </div>
  );
}

export interface FleetJobDialogProps {
  plugin: string;
  action: PluginJobAction;
  /** every firewall the page knows (the ones that can be chosen) */
  hosts: Pick<PluginHost, "host_id" | "host_name" | "cluster_name" | "status">[];
  /** the firewalls chosen at the start: only where the person picked them (a named pair partner, a plugin chosen for given firewalls); from a matrix row nothing is ticked */
  initialHostIds: string[];
  /** the firewalls the action would change: offered as one click ("Choose the n firewalls it applies to"), never ticked by themselves */
  suggestedHostIds?: string[];
  onClose: () => void;
  /** the job was started (the job) or a request for its approval was sent (null) */
  onDone: (job: PluginJob | null) => void;
}

export function FleetJobDialog({ plugin, action, hosts, initialHostIds, suggestedHostIds = [], onClose, onDone }: FleetJobDialogProps) {
  const { t, errorMessage } = useLanguage();
  const approval = useApproval();
  const toast = useToast();
  const readable = useMemo(() => hosts.filter((h) => h.status === "ok"), [hosts]);
  const [chosen, setChosen] = useState<string[]>(() => withPartners(readable, initialHostIds.filter((id) => readable.some((h) => h.host_id === id))));
  const [canary, setCanary] = useState("");
  const [waveSize, setWaveSize] = useState("");
  const [pauseAfterWave, setPauseAfterWave] = useState(false);
  const [step, setStep] = useState<Step>("choose");
  const [preview, setPreview] = useState<PluginJobPreview | null>(null);
  const [confirmed, setConfirmed] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const nameOf = (id: string) => hosts.find((h) => h.host_id === id)?.host_name ?? id;
  const suggested = useMemo(() => suggestedHostIds.filter((id) => readable.some((h) => h.host_id === id)), [suggestedHostIds, readable]);

  function spec(): PluginJobSpec {
    const size = Number.parseInt(waveSize, 10);
    return {
      kind: JOB_KIND_OF_ACTION[action], plugin, host_ids: chosen,
      options: { canary_host_id: canary && chosen.includes(canary) ? canary : null, wave_size: Number.isFinite(size) && size > 0 ? size : null, pause_after_wave: pauseAfterWave },
    };
  }

  function toggleHost(id: string, on: boolean) {
    setError(null);
    if (!on) {
      // the partner leaves with it: a pair is one unit
      const partner = partnerOf(readable, id);
      setChosen((c) => c.filter((x) => x !== id && x !== partner));
      return;
    }
    const partner = partnerOf(readable, id);
    setChosen((c) => withPartners(readable, c.includes(id) ? c : [...c, id]));
    setNotice(partner && !chosen.includes(partner) ? t("plugins.jobs.partnerAdded", { partner: nameOf(partner) }) : null);
  }

  async function toPreview() {
    setBusy(true);
    setError(null);
    try {
      const next = await api.previewPluginJob(spec());
      setNotice(null);                        // "<partner> was added" belongs to the moment the box was ticked: the preview shows the firewalls as they are
      setPreview(next);
      setConfirmed((c) => c.filter((code) => next.acknowledge.includes(code)));
      setStep("review");
    } catch (e) {
      setError(errorMessage(e, "plugins.jobs.previewFailed"));
    } finally {
      setBusy(false);
    }
  }

  const allConfirmed = !!preview && preview.acknowledge.every((code) => confirmed.includes(code));
  const canStart = !!preview && preview.can_execute && allConfirmed && !busy;
  const requestsApproval = approval.requires(chosen, "plugins");

  async function start() {
    if (!preview) return;
    setBusy(true);
    setError(null);
    let draftId: string | null = null;
    try {
      const draft = await api.createPluginJob(spec());
      draftId = draft.id;
      // the saved draft is what the server runs: its own preview decides (its token, its risks). A different one is shown again, never started unseen.
      const saved = await api.getPluginJobPreview(draft.id);
      if (saved.token !== preview.token || saved.acknowledge.join(",") !== [...preview.acknowledge].sort().join(",")) {
        setPreview(saved);
        setConfirmed([]);
        setNotice(t("plugins.jobs.changed"));
        await api.deletePluginJob(draft.id).catch(() => undefined);
        return;
      }
      const out = await approval.guard(() => api.startPluginJob(draft.id, { preview_token: saved.token, acknowledged_risks: saved.acknowledge }));
      if (out.pending) {
        draftId = null;                                      // the request refers to the draft: it stays
        toast?.show(t("plugins.jobs.requested"), "success");
        onDone(null);
        return;
      }
      draftId = null;
      toast?.show(t("plugins.jobs.started"), "success");
      onDone(out.value);
    } catch (e) {
      setError(errorMessage(e, "plugins.jobs.startFailed"));
      if (draftId) await api.deletePluginJob(draftId).catch(() => undefined);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal title={t(`plugins.jobs.title.${action}`, { plugin })} onClose={() => { if (!busy) onClose(); }} wide>
      <div className="max-h-[70vh] space-y-4 overflow-y-auto pr-1" data-testid="plugin-job-dialog">
        {error && <p role="alert" className="text-sm text-red-600">{error}</p>}
        {notice && <p role="status" className="text-sm text-slate-600">{notice}</p>}
        {busy && step === "review" && <p role="status" className="rounded-lg bg-sky-50 p-3 text-sm text-sky-800" data-testid="plugin-job-starting">{t("plugins.jobs.starting")}</p>}

        {step === "choose" && (
          <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); void toPreview(); }}>
            <fieldset className="space-y-1">
              <legend className="mb-1 text-sm font-medium text-slate-700">{t("plugins.jobs.targets")}</legend>
              {suggested.length > 0 && chosen.length === 0 && (
                <div className="mb-1" data-testid="plugin-job-suggest">
                  <Button type="button" variant="ghost" onClick={() => { setError(null); setChosen(withPartners(readable, suggested)); }}>{t("plugins.jobs.chooseSuggested", { count: suggested.length })}</Button>
                </div>
              )}
              {readable.map((h) => (
                <label key={h.host_id} className="flex items-center gap-2 text-sm">
                  <input type="checkbox" checked={chosen.includes(h.host_id)} onChange={(e) => toggleHost(h.host_id, e.target.checked)} data-testid={`plugin-job-host-${h.host_id}`} />
                  <span>{h.host_name}</span>
                  {h.cluster_name && <span className="text-xs text-slate-500">{h.cluster_name}</span>}
                </label>
              ))}
              {readable.length === 0 && <p className="text-sm text-slate-500">{t("plugins.jobs.noTargets")}</p>}
            </fieldset>
            {chosen.length > 1 && (
              <details className="rounded-lg border border-slate-200 p-3 text-sm">
                <summary className="cursor-pointer font-medium text-slate-700">{t("plugins.jobs.options")}</summary>
                <div className="mt-3 space-y-3">
                  <FieldGroup label={t("plugins.jobs.canary")}>
                    <select className="w-full rounded-lg border border-slate-300 bg-transparent px-3 py-2 text-sm" value={canary} onChange={(e) => setCanary(e.target.value)}>
                      <option value="">{t("plugins.jobs.canaryNone")}</option>
                      {chosen.map((id) => <option key={id} value={id}>{nameOf(id)}</option>)}
                    </select>
                  </FieldGroup>
                  <FieldGroup label={t("plugins.jobs.waveSize")} hint={t("plugins.jobs.waveSizeInfo")}>
                    <Input type="number" min={1} max={100} value={waveSize} onChange={(e) => setWaveSize(e.target.value)} placeholder={t("plugins.jobs.waveSizeAll")} />
                  </FieldGroup>
                  <label className="flex items-center gap-2">
                    <input type="checkbox" checked={pauseAfterWave} onChange={(e) => setPauseAfterWave(e.target.checked)} />
                    {t("plugins.jobs.pauseAfterWave")}
                  </label>
                </div>
              </details>
            )}
            <div className="flex justify-end gap-2">
              <Button type="button" variant="ghost" onClick={onClose}>{t("common.cancel")}</Button>
              <Button type="submit" disabled={chosen.length === 0 || busy} loading={busy}>{t("plugins.jobs.toPreview")}</Button>
            </div>
          </form>
        )}

        {step === "review" && preview && (
          <div className="space-y-4">
            <PreviewTable preview={preview} />
            <PreviewNotes preview={preview} confirmed={confirmed} onToggle={(code, on) => setConfirmed((c) => (on ? [...c, code] : c.filter((x) => x !== code)))} />
            {!preview.can_execute && preview.blocks.length === 0 && <p className="text-sm text-slate-600">{t("plugins.jobs.nothingToDo")}</p>}
            <p className="text-xs text-slate-500">{t("plugins.jobs.noRestartNote")}</p>
            <div className="flex justify-end gap-2">
              <Button type="button" variant="ghost" onClick={() => { setStep("choose"); setNotice(null); }}>{t("plugins.jobs.back")}</Button>
              <Button type="button" variant="ghost" onClick={onClose}>{t("common.cancel")}</Button>
              <Button type="button" onClick={() => void start()} disabled={!canStart} loading={busy}>{requestsApproval ? t("approvals.requestButton") : t("plugins.jobs.start")}</Button>
            </div>
          </div>
        )}
      </div>
    </Modal>
  );
}
