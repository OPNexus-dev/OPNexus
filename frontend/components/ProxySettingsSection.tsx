"use client";

import { Button } from "@/components/ui/Button";
import { FieldGroup, Input, Select } from "@/components/ui/Field";
import { Modal } from "@/components/ui/Modal";
import { useToast } from "@/components/ui/Toast";
import { InfoTip } from "@/components/ui/Tooltip";
import { useLanguage } from "@/components/LanguageProvider";
import { api } from "@/lib/api";
import { bare, commandLine, validAddress, validPort, ProxyChange, ProxyPlan, ProxyState, ProxyValues } from "@/lib/proxy";
import { useCan } from "@/lib/usePermissions";
import { AlertTriangle, CheckCircle2, Loader2, X } from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";

const POLL_MS = 2000;
const GIVE_UP_MS = 150_000;   // after the deadline: the proxy is recreated twice at most (apply, revert)

type Form = { sites: string[]; sni: string; mode: "auto" | "internal" | "custom"; https: string; http: string; bind: string; redirect: boolean };
type Watch = { id: string; klass: "A" | "B"; url: string; oldUrl: string; until: number };

const formOf = (v: ProxyValues): Form => ({
  sites: v.sites, sni: v.default_sni, mode: v.cert_mode, https: String(v.https_port ?? ""), http: String(v.http_port ?? ""), bind: v.bind, redirect: v.http_redirect,
});

/** Only what differs from the values the server runs with. */
export function changeFrom(form: Form, values: ProxyValues): ProxyChange {
  const change: ProxyChange = {};
  if (form.sites.join(",") !== values.sites.join(",")) change.sites = form.sites;
  if (bare(form.sni) !== bare(values.default_sni)) change.default_sni = bare(form.sni);
  if (form.mode !== values.cert_mode && form.mode !== "custom") change.cert_mode = form.mode;
  if (form.https !== String(values.https_port ?? "") && validPort(form.https)) change.https_port = Number(form.https);
  if (form.http !== String(values.http_port ?? "") && validPort(form.http)) change.http_port = Number(form.http);
  if (form.bind !== values.bind) change.bind = form.bind;
  if (form.redirect !== values.http_redirect) change.http_redirect = form.redirect;
  return change;
}

function Note({ children }: { children: React.ReactNode }) {
  return (
    <div role="status" className="flex items-start gap-2 rounded-lg border border-[rgb(var(--tone-warning-border))] bg-[rgb(var(--tone-warning-bg))] p-3 text-sm text-[rgb(var(--tone-warning-text))]">
      <AlertTriangle size={16} className="mt-0.5 shrink-0" aria-hidden />
      <div>{children}</div>
    </div>
  );
}

function AddressList({ sites, disabled, onChange }: { sites: string[]; disabled: boolean; onChange: (next: string[]) => void }) {
  const { t } = useLanguage();
  const [entry, setEntry] = useState("");
  const [bad, setBad] = useState(false);
  function add() {
    const value = entry.trim();
    if (!value) return;
    if (!validAddress(value)) { setBad(true); return; }
    if (!sites.some((s) => s.toLowerCase() === value.toLowerCase())) onChange([...sites, value.toLowerCase()]);
    setEntry(""); setBad(false);
  }
  return (
    <FieldGroup label={t("proxy.addresses")} hint={t("proxy.addressesHint")}>
      <ul className="mb-2 flex flex-wrap gap-2">
        {sites.map((site) => (
          <li key={site} className="flex items-center gap-1 rounded-lg border border-slate-200 px-2 py-1 font-mono text-sm">
            {site}
            {!disabled && sites.length > 1 && (
              <button type="button" className="rounded p-0.5 hover:bg-black/5" aria-label={t("proxy.removeAddress", { address: site })} onClick={() => onChange(sites.filter((s) => s !== site))}>
                <X size={14} aria-hidden />
              </button>
            )}
          </li>
        ))}
      </ul>
      {!disabled && (
        <div className="flex gap-2">
          <Input value={entry} aria-label={t("proxy.newAddress")} placeholder={t("proxy.newAddress")} autoComplete="off" spellCheck={false}
                 onChange={(e) => { setEntry(e.target.value); setBad(false); }} onKeyDown={(e) => { if (e.key === "Enter") { e.preventDefault(); add(); } }} />
          <Button variant="outline" onClick={add} disabled={!entry.trim()}>{t("proxy.add")}</Button>
        </div>
      )}
      {bad && <p role="alert" className="mt-1 text-sm text-red-600">{t("proxy.invalidAddress")}</p>}
    </FieldGroup>
  );
}

/** The command for the console, when there is no updater (or for reading along). */
function CommandBuilder({ reason }: { reason?: string }) {
  const { t } = useLanguage();
  const [sites, setSites] = useState<string[]>([]);
  const [sni, setSni] = useState("");
  const [https, setHttps] = useState("");
  const [http, setHttp] = useState("");
  useEffect(() => { const host = window.location.hostname; setSites([host]); setSni(host); }, []);
  const change: ProxyChange = {
    sites: sites.length ? sites : undefined, default_sni: sni ? bare(sni) : undefined,
    https_port: validPort(https) ? Number(https) : undefined, http_port: validPort(http) ? Number(http) : undefined,
  };
  return (
    <div className="space-y-3">
      <p className="text-sm text-slate-600">{t("proxy.unavailable")}{reason ? ` (${reason})` : ""}</p>
      <AddressList sites={sites} disabled={false} onChange={(next) => { setSites(next); if (!next.map(bare).includes(bare(sni))) setSni(next[0] ?? ""); }} />
      <div className="grid gap-3 sm:grid-cols-3">
        <FieldGroup label={t("proxy.defaultAddress")}>
          <Select value={sni} onChange={(e) => setSni(e.target.value)}>{sites.map((s) => <option key={s} value={s}>{s}</option>)}</Select>
        </FieldGroup>
        <FieldGroup label={t("proxy.httpsPort")}><Input inputMode="numeric" value={https} placeholder="443" onChange={(e) => setHttps(e.target.value)} /></FieldGroup>
        <FieldGroup label={t("proxy.httpPort")}><Input inputMode="numeric" value={http} placeholder="80" onChange={(e) => setHttp(e.target.value)} /></FieldGroup>
      </div>
      <p className="text-xs text-slate-500">{t("proxy.commandHint")}</p>
      <pre className="overflow-auto rounded bg-slate-50 p-2 text-xs" data-testid="proxy-command">{commandLine(change)}</pre>
    </div>
  );
}

function PlanDialog({ plan, busy, onApply, onClose }: { plan: ProxyPlan; busy: boolean; onApply: () => void; onClose: () => void }) {
  const { t } = useLanguage();
  const describe = (group: "errors" | "warnings", item: { code: string; value: string; message?: string }) => {
    const key = `proxy.${group}.${item.code}`;
    const text = t(key, { value: item.value });
    return text === key ? item.message ?? item.code : text;
  };
  return (
    <Modal title={t("proxy.planTitle")} onClose={onClose} wide confirmDiscard={false}>
      <div className="space-y-4 text-sm">
        {plan.errors.map((e, i) => <p key={i} role="alert" className="text-red-600">{describe("errors", e)}</p>)}
        {plan.diff.length > 0 && (
          <dl className="grid gap-x-4 gap-y-1 sm:grid-cols-[auto_1fr]">
            {plan.diff.map((d) => (
              <div key={d.key} className="contents">
                <dt className="text-slate-500">{t(`proxy.keys.${d.key}`)}</dt>
                <dd className="break-all font-mono text-xs">{d.old || t("proxy.defaultValue")} → {d.new || t("proxy.defaultValue")}</dd>
              </div>
            ))}
          </dl>
        )}
        {plan.ok && plan.warnings.map((w, i) => <Note key={i}>{describe("warnings", w)}</Note>)}
        {plan.ok && plan.class === "B" && (
          <div className="space-y-2 rounded-lg border border-slate-200 p-3">
            <p className="font-medium">{t("proxy.confirmNeeded")}</p>
            <p className="break-all text-lg font-semibold">{plan.urls[0]}</p>
            <p>{t("proxy.confirmExplain")}</p>
          </div>
        )}
        {plan.ok && <p className="text-xs text-slate-500">{t("proxy.restartNote")}</p>}
        <div className="flex flex-wrap justify-end gap-2">
          <Button variant="ghost" onClick={onClose}>{t("common.cancel")}</Button>
          {plan.ok && <Button onClick={onApply} loading={busy} disabled={busy}>{t("proxy.apply")}</Button>}
        </div>
      </div>
    </Modal>
  );
}

/** Addresses, ports and certificate mode of OPNexus. Renders nothing without the right to see the system state. */
export function ProxySettingsSection() {
  const { t, errorMessage, locale } = useLanguage();
  const toast = useToast();
  const mayChange = useCan("system.update");
  const [state, setState] = useState<ProxyState | null>(null);
  const [hidden, setHidden] = useState(false);
  const [form, setForm] = useState<Form | null>(null);
  const [plan, setPlan] = useState<{ plan: ProxyPlan; change: ProxyChange } | null>(null);
  const [busy, setBusy] = useState<"plan" | "apply" | null>(null);
  const [error, setError] = useState("");
  const [watch, setWatch] = useState<Watch | null>(null);
  const [outcome, setOutcome] = useState<{ ok: boolean; text: string } | null>(null);
  const [lost, setLost] = useState(false);
  const formValues = useRef<string>("");

  const load = useCallback(async () => {
    const next = await api.proxyState();
    setState(next);
    // Only a change of the server's values resets what somebody is typing.
    const values = next.status ? JSON.stringify(next.status) : "";
    if (next.status && values !== formValues.current) {
      formValues.current = values;
      setForm(formOf(next.status));
    }
    return next;
  }, []);

  useEffect(() => { load().catch(() => setHidden(true)); }, [load]);

  // While a change runs the connection breaks (or, with a new port, stays broken): failures are expected and ignored.
  useEffect(() => {
    if (!watch) return;
    const timer = setInterval(async () => {
      try {
        const view = await api.proxyPending();
        const job = view.job;
        const finished = view.last?.id === watch.id && !view.pending;
        const waiting = view.pending?.id === watch.id && view.pending.phase === "pending_confirm";
        if (job?.id === watch.id && job.verb === "apply" && job.state === "failed" && !view.pending && !finished) {
          setOutcome({ ok: false, text: job.error ?? t("proxy.failed") });
          setWatch(null);
        } else if (finished) {
          const result = view.last!.outcome;
          setOutcome({ ok: result === "done" || result === "confirmed", text: t(`proxy.outcome.${result}`) });
          if (result === "done" || result === "confirmed") toast.show(t(`proxy.outcome.${result}`), "success");
          setWatch(null);
          await load();
        } else if (waiting) {
          await load().catch(() => undefined);
        }
      } catch {
        if (Date.now() > watch.until + GIVE_UP_MS) { setWatch(null); setLost(true); }
      }
    }, POLL_MS);
    return () => clearInterval(timer);
  }, [watch, load, toast, t]);

  if (hidden) return null;
  const values = state?.status ?? null;
  const change = values && form ? changeFrom(form, values) : {};
  const standby = values?.ha_role === "standby";
  const inPair = !!values?.ha_role;
  const fixed = (key: string) => values?.fixed_by_server.includes(key) ?? false;
  const nodeLocked = inPair || !mayChange;
  const pending = state?.pending ?? null;
  const locked = !!pending || watch !== null || busy !== null || standby || !mayChange;
  const portsValid = !form || (validPort(form.https) && validPort(form.http));
  const set = (patch: Partial<Form>) => setForm((f) => (f ? { ...f, ...patch } : f));

  async function preview() {
    setBusy("plan"); setError(""); setOutcome(null); setLost(false);
    try {
      const { plan: next } = await api.proxyPlan(change);
      setPlan({ plan: next, change });
    } catch (e) {
      setError(errorMessage(e, "common.requestFailed"));
    } finally {
      setBusy(null);
    }
  }

  async function apply() {
    if (!plan) return;
    setBusy("apply"); setError("");
    try {
      const { job } = await api.proxyApply(plan.change, plan.plan.plan_id);
      const urls = plan.plan.urls;
      const url = urls.find((u) => values && u.includes(`//${plan.change.default_sni ?? values.default_sni}`)) ?? urls[0] ?? window.location.origin;
      const wait = plan.plan.class === "B" ? 300_000 : 60_000;
      setWatch({ id: job.id, klass: plan.plan.class, url, oldUrl: window.location.origin, until: Date.now() + wait });
      setPlan(null);
    } catch (e) {
      setError(errorMessage(e, "common.requestFailed"));
      setPlan(null);
    } finally {
      setBusy(null);
    }
  }

  return (
    <section id="proxy" className="scroll-mt-4 space-y-4 rounded-xl border border-slate-200 bg-white p-5">
      <h2 className="flex items-center gap-2 text-lg font-medium">{t("proxy.title")}<InfoTip text={t("proxy.intro")} /></h2>
      {!state && <p className="text-sm text-slate-500">{t("proxy.loading")}</p>}
      {state && !state.available && <CommandBuilder reason={state.reason} />}
      {state?.available && state.error && <p role="alert" className="text-sm text-red-600">{t("proxy.statusError", { reason: state.error })}</p>}

      {values && form && (
        <>
          {standby && <Note>{t("proxy.haStandby")}</Note>}
          {inPair && !standby && <Note>{t("proxy.haPair")}</Note>}
          {values.fixed_by_server.length > 0 && <Note>{t("proxy.fixedByServer", { keys: values.fixed_by_server.map((k) => t(`proxy.keys.${k}`)).join(", ") })}</Note>}

          <AddressList sites={form.sites} disabled={locked || nodeLocked || fixed("OPNEXUS_SITES")}
                       onChange={(sites) => set({ sites, sni: sites.map(bare).includes(bare(form.sni)) ? form.sni : bare(sites[0] ?? "") })} />
          <FieldGroup label={t("proxy.defaultAddress")} hint={t("proxy.defaultHint")}>
            <Select value={bare(form.sni)} disabled={locked || nodeLocked || fixed("OPNEXUS_DEFAULT_SNI")} onChange={(e) => set({ sni: e.target.value })}>
              {form.sites.map((s) => <option key={s} value={bare(s)}>{s}</option>)}
            </Select>
          </FieldGroup>
          <fieldset className="space-y-1 text-sm" disabled={locked || fixed("OPNEXUS_WEB_CERT") || values.cert_mode === "custom"}>
            <legend className="mb-1 font-medium text-slate-700">{t("proxy.certMode")}</legend>
            {(["auto", "internal"] as const).map((mode) => (
              <label key={mode} className="flex items-center gap-2"><input type="radio" name="proxy-cert-mode" checked={form.mode === mode} onChange={() => set({ mode })} />{t(`proxy.mode.${mode}`)}</label>
            ))}
            {values.cert_mode === "custom" && <p className="text-xs text-slate-500">{t("proxy.mode.custom")}</p>}
          </fieldset>
          <div className="grid gap-3 sm:grid-cols-2">
            <FieldGroup label={t("proxy.httpsPort")}>
              <Input inputMode="numeric" value={form.https} disabled={locked || nodeLocked || fixed("PROXY_HTTPS_PORT")} onChange={(e) => set({ https: e.target.value })} />
            </FieldGroup>
            <FieldGroup label={t("proxy.httpPort")}>
              <Input inputMode="numeric" value={form.http} disabled={locked || nodeLocked || fixed("PROXY_HTTP_PORT")} onChange={(e) => set({ http: e.target.value })} />
            </FieldGroup>
          </div>
          {!portsValid && <p role="alert" className="text-sm text-red-600">{t("proxy.invalidPort")}</p>}
          <FieldGroup label={t("proxy.bind")} hint={t("proxy.bindHint")}>
            <Select value={form.bind} disabled={locked || nodeLocked || fixed("PROXY_BIND_ADDRESS")} onChange={(e) => set({ bind: e.target.value })}>
              <option value="0.0.0.0">{t("proxy.bindAll")}</option>
              <option value="127.0.0.1">{t("proxy.bindLocal")}</option>
              {[...values.host_addresses, ...(["0.0.0.0", "127.0.0.1", ...values.host_addresses].includes(values.bind) ? [] : [values.bind])].map((a) => <option key={a} value={a}>{a}</option>)}
            </Select>
          </FieldGroup>
          <label className="flex items-center gap-2 text-sm">
            <input type="checkbox" checked={form.redirect} disabled={locked || nodeLocked || fixed("PROXY_HTTP_BIND_ADDRESS")} onChange={(e) => set({ redirect: e.target.checked })} />
            {t("proxy.redirect")}
          </label>
          <div className="flex flex-wrap gap-2">
            <Button onClick={() => void preview()} loading={busy === "plan"} disabled={locked || !portsValid || Object.keys(change).length === 0}>{t("proxy.preview")}</Button>
            <Button variant="ghost" onClick={() => setForm(formOf(values))} disabled={locked || Object.keys(change).length === 0}>{t("proxy.reset")}</Button>
          </div>
          <p className="text-xs text-slate-500">{t("proxy.consoleHint")}</p>
        </>
      )}

      {pending && !watch && <Note>{t("proxy.openChange")}</Note>}
      {watch && (
        <div role="status" className="space-y-2 rounded-lg border border-slate-200 p-3 text-sm">
          <p className="flex items-center gap-2 font-medium"><Loader2 size={16} className="animate-spin" aria-hidden />{t("proxy.running")}</p>
          {watch.klass === "B" && (
            <>
              <p>{t("proxy.continueAt")} <a className="break-all font-semibold underline" href={watch.url}>{watch.url}</a></p>
              <p>{t("proxy.revertAt", { time: new Date(watch.until).toLocaleTimeString(locale), url: watch.oldUrl })}</p>
            </>
          )}
        </div>
      )}
      {lost && <Note>{t("proxy.lost")}</Note>}
      {outcome && (
        <p role="status" className={outcome.ok ? "flex items-center gap-2 text-sm font-medium text-[rgb(var(--tone-success-text))]" : "flex items-center gap-2 text-sm font-medium text-red-600"}>
          {outcome.ok ? <CheckCircle2 size={16} aria-hidden /> : <AlertTriangle size={16} aria-hidden />}{outcome.text}
        </p>
      )}
      {error && <p role="alert" className="text-sm text-red-600">{error}</p>}
      {plan && <PlanDialog plan={plan.plan} busy={busy === "apply"} onApply={() => void apply()} onClose={() => setPlan(null)} />}
    </section>
  );
}
