"use client";

// The firewall header: can Guarded Change work here (plugin, version, self-test) and its open alarms - blocking ones always
// visible, mere notices folded into one line.
import { useEffect, useState } from "react";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { FieldGroup, Input } from "@/components/ui/Field";
import { Loading } from "@/components/ui/Loading";
import { useLanguage } from "@/components/LanguageProvider";
import { api, GuardedChangeAlert, GuardedChangeCapability } from "@/lib/api";
import { tOr } from "./common";
import { AlertsView } from "./OperationDetail";

export function CapabilityView({ cap, hostId, ifaces, readOnly, onRetest }: { cap: GuardedChangeCapability | null; hostId: string; ifaces: string[]; readOnly: boolean; onRetest: () => void }) {
  const { t, ts, errorMessage } = useLanguage();
  const [iface, setIface] = useState("");
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<string | null>(null);
  useEffect(() => { setIface(ifaces[0] ?? ""); setResult(null); }, [hostId, ifaces.join()]);
  if (!cap) return <Loading className="py-1">{t("guarded_change.capChecking")}</Loading>;
  const info = cap.info ?? {};
  const canSelftest = !cap.supported && cap.reachable && (info.reasons as string[] | undefined)?.some(r => r.includes("a self-test can admit it"));
  async function selftest() {
    setBusy(true); setResult(null);
    try {
      const r = await api.guardedChangeSelftest(hostId, iface);
      const st = r.selftest;
      setResult(st ? t(st.passed ? "guarded_change.selftestPassed" : "guarded_change.selftestFailed", { ok: String(st.forms_ok), all: String(st.forms) })
                   : String(r.detail ?? r.code ?? "?"));
      onRetest();
    } catch (e) { setResult(errorMessage(e, "guarded_change.selftestFailedGeneric")); } finally { setBusy(false); }
  }
  return <div className="space-y-1 text-sm">
    <p className="flex flex-wrap items-center gap-2">{cap.supported ? <Badge tone="success">{t("guarded_change.capSupported")}</Badge> : <Badge tone="danger">{t("guarded_change.capUnsupported")}</Badge>}
      {info.support === "selftest" && <Badge tone="warning">{t("guarded_change.supportSelftest")}</Badge>}
      {info.plugin_version && <span className="text-slate-600">{t("guarded_change.ui.capShort", { plugin: String(info.plugin_version), opnsense: String(info.opnsense_version) })}</span>}
      {info.lab_mode && <Badge tone="warning">{t("guarded_change.labMode")}</Badge>}</p>
    {info.support === "selftest" && <p className="text-amber-800">{t("guarded_change.ui.rulesOnly", { version: String(info.opnsense_version ?? "?") })}</p>}
    {cap.problems.map(p => <p key={p} className="text-red-700">{ts(p)}</p>)}
    {/* plugin 0.1.46: computed by the firewall when asked - on a full disk it can write no alarm */}
    {Array.from(new Set((info.live_alarms ?? []).map(a => a.alert))).map(a => <p key={a} role="alert" className="font-medium text-red-700">{tOr(t, `guarded_change.liveAlarm.${a}`, a)}</p>)}
    {canSelftest && !readOnly && <div className="mt-2 rounded-md border border-slate-200 bg-slate-50 p-3">
      <p className="mb-2 text-slate-700">{t("guarded_change.selftestHint")}</p>
      <div className="flex flex-wrap items-end gap-2">
        <FieldGroup label={t("guarded_change.selftestIface")}><Input value={iface} onChange={e => setIface(e.target.value)} placeholder="vtnet1_vlan10" /></FieldGroup>
        <Button onClick={selftest} loading={busy} disabled={!iface}>{t("guarded_change.selftestRun")}</Button>
      </div>
      {result && <p className="mt-2 text-slate-700">{result}</p>}
    </div>}
  </div>;
}

/** r7 (review R6R-09): every open alarm of the firewall - also those of no operation of this OPNexus (they hold the
 *  write lock just the same and are cleared only by a firewall verification). Notices that do not lock are folded. */
export function FirewallAlerts({ hostId, readOnly, refreshKey }: { hostId: string; readOnly: boolean; refreshKey: string | number }) {
  const { t } = useLanguage();
  const [alerts, setAlerts] = useState<GuardedChangeAlert[]>([]);
  const [open, setOpen] = useState(false);
  async function load() {
    try { setAlerts((await api.guardedChangeAlerts({ host_id: hostId, open_only: true })).filter(a => a.phase !== "during_operation")); } catch { setAlerts([]); }
  }
  useEffect(() => { setOpen(false); }, [hostId]);
  useEffect(() => { load(); const id = setInterval(load, 30000); return () => clearInterval(id); }, [hostId, refreshKey]);
  const blocking = alerts.filter(a => a.blocks && !a.cleared_at);
  const notices = alerts.filter(a => !(a.blocks && !a.cleared_at));
  const newNotices = notices.filter(a => !a.acknowledged_at);
  if (!alerts.length) return null;
  return <div className="space-y-3">
    {blocking.length > 0 && <div className="rounded-lg border border-red-300 bg-red-50 p-3" data-testid="gc-blocking-alerts">
      <p className="mb-2 text-sm font-semibold text-red-800">{t("guarded_change.ui.blockingTitle", { n: String(blocking.length) })}</p>
      <p className="mb-2 text-sm text-red-700">{t("guarded_change.firewallAlertsLocked")}</p>
      <AlertsView alerts={blocking} readOnly={readOnly} onChanged={load} />
    </div>}
    {notices.length > 0 && <div className="rounded-lg border border-slate-200 p-3">
      <button type="button" className="flex w-full items-center justify-between text-left text-sm" onClick={() => setOpen(!open)} aria-expanded={open}>
        <span><span className="font-medium text-slate-700">{t("guarded_change.ui.noticesTitle", { n: String(notices.length) })}</span>
          {newNotices.length > 0 && <Badge tone="warning" className="ml-2">{t("guarded_change.ui.noticesNew", { n: String(newNotices.length) })}</Badge>}
          <span className="ml-2 text-slate-500">{t("guarded_change.ui.noticesHint")}</span></span>
        <span className="text-sky-700">{open ? t("guarded_change.ui.hide") : t("guarded_change.ui.show")}</span>
      </button>
      {open && <div className="mt-3"><AlertsView alerts={notices} readOnly={readOnly} onChanged={load} /></div>}
    </div>}
  </div>;
}
