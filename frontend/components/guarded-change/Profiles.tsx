"use client";

// Test profiles: the editor in three steps (interface, targets, trial; on its own pages or in a dialog) and the list of one
// firewall's profiles.
import { useEffect, useMemo, useState } from "react";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { FieldGroup, Input, Select } from "@/components/ui/Field";
import { Modal } from "@/components/ui/Modal";
import { Stepper } from "@/components/ui/Stepper";
import { useConfirm } from "@/components/ui/Confirm";
import { useLanguage } from "@/components/LanguageProvider";
import { api, GuardedChangeIface, GuardedChangePreflight, GuardedChangeProbe, GuardedChangeProfile, GuardedChangeProfileWrite } from "@/lib/api";
import { autoProbeId, emptyProbe, PreflightView, probeWarnings, tOr } from "./common";

const PROBE_COLS = "grid-cols-2 lg:grid-cols-[5rem_6.5rem_minmax(7rem,1fr)_5rem_7.5rem_8rem_9rem_2.5rem]";

export const PROFILE_STEPS = ["interface", "targets", "trial"] as const;
export type ProfileStep = (typeof PROFILE_STEPS)[number];

/** The editor in three steps. `step` and `onStep` come from the address on the test pages; without them the form keeps the
 *  step itself (in the dialog). */
export function ProfileForm({ hostId, profile, copy, readOnly, onClose, onSaved, step, onStep }: {
  hostId: string; profile: GuardedChangeProfile | null; copy?: boolean; readOnly: boolean; onClose: () => void; onSaved: (p: GuardedChangeProfile) => void;
  step?: ProfileStep; onStep?: (step: ProfileStep) => void;
}) {
  const { t, errorMessage } = useLanguage();
  const [ownStep, setOwnStep] = useState<ProfileStep>("interface");
  const current = step ?? ownStep;
  const at = PROFILE_STEPS.indexOf(current);
  const go = (s: ProfileStep) => (onStep ? onStep(s) : setOwnStep(s));
  const editing = profile && !copy ? profile.id : null;
  const [form, setForm] = useState<GuardedChangeProfileWrite>(profile
    ? { name: copy ? `${profile.name} (2)` : profile.name, host_id: profile.host_id, source_iface: profile.source_iface, test_ip: profile.test_ip, window_seconds: profile.window_seconds, probes: profile.probes }
    : { name: "", host_id: hostId, source_iface: "", test_ip: "", window_seconds: 300, probes: [emptyProbe()] });
  const [pf, setPf] = useState<GuardedChangePreflight | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [ipHint, setIpHint] = useState<string | null>(null);
  const [ipBusy, setIpBusy] = useState(false);
  // plugin 0.1.39: the firewall lists its interfaces; an older plugin (or no answer) keeps the text field
  const [ifaces, setIfaces] = useState<GuardedChangeIface[] | null>(null);
  useEffect(() => { api.guardedChangeInterfaces(hostId).then(r => setIfaces(r.supported ? r.interfaces ?? [] : null)).catch(() => setIfaces(null)); }, [hostId]);
  const ifaceLabel = (i: GuardedChangeIface) => `${i.descr || i.name.toUpperCase()} (${i.device})${i.inet ? ` · ${i.inet}` : ""}${i.inet6 ? ` · ${i.inet6}` : ""}`;
  // a probe keeps the name it got from what it checks until a person types their own; names stay unique in the profile
  function setProbe(i: number, patch: Partial<GuardedChangeProbe>) {
    setForm(f => ({ ...f, probes: f.probes.map((p, j) => {
      if (j !== i) return p;
      const next = { ...p, ...patch };
      if (!("id" in patch) && (p.id === autoProbeId(p) || /^p\d+$/.test(p.id) || /^(tcp|udp|ping|dns)-.*-\d+$/.test(p.id))) {
        const taken = new Set(f.probes.filter((_, k) => k !== i).map(x => x.id));
        let id = autoProbeId(next), n = 2;
        while (taken.has(id)) id = `${autoProbeId(next)}-${n++}`.slice(0, 40);
        next.id = id;
      }
      return next;
    }) }));
  }
  async function save() {
    setBusy(true); setMsg(null);
    try {
      const saved = editing ? await api.guardedChangeUpdateProfile(editing, form) : await api.guardedChangeCreateProfile(form);
      onSaved(saved);
    } catch (e) { setMsg(errorMessage(e, "common.saveFailed")); } finally { setBusy(false); }
  }
  async function suggestIp(family: "inet" | "inet6" = "inet") {
    setIpBusy(true); setIpHint(null);
    try {
      const r = await api.guardedChangeTestipSuggest(hostId, form.source_iface, family);
      if (r.ok && r.candidates.length) {
        setForm({ ...form, test_ip: r.candidates[0].ip });
        setIpHint(t("guarded_change.testIpSuggested", { ip: r.candidates[0].ip, net: r.network ?? "", checks: r.candidates[0].checks.join(" · "),
          more: r.candidates.slice(1).map(c => c.ip).join(", ") || "–" }));
      } else setIpHint(t("guarded_change.testIpNone", { why: r.why ?? "" }));
    } catch (e) { setIpHint(errorMessage(e, "guarded_change.testIpNone")); } finally { setIpBusy(false); }
  }
  async function check() {
    setBusy(true); setPf(null);
    try { setPf(await api.guardedChangePreflight(hostId, { source_iface: form.source_iface, test_ip: form.test_ip })); }
    catch (e) { setMsg(errorMessage(e, "guarded_change.preflightFailed")); } finally { setBusy(false); }
  }
  const head = (k: string) => <span className="hidden text-xs font-medium text-slate-500 lg:block">{t(k)}</span>;
  const firstDone = !!form.name.trim() && !!form.source_iface && !!form.test_ip;
  return <div className="space-y-4">
    <Stepper label={t("guarded_change.basic.testSteps")} step={at} onGo={i => go(PROFILE_STEPS[i])}
      steps={PROFILE_STEPS.map((x, i) => ({ key: x, label: t(`guarded_change.basic.testStep.${x}`), disabled: i > 0 && !editing && !firstDone }))} />
    <fieldset disabled={readOnly || busy} className="min-w-0 space-y-4">
      {current === "interface" && <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <FieldGroup label={t("guarded_change.profileName")}><Input value={form.name} onChange={e => setForm({ ...form, name: e.target.value })} /></FieldGroup>
        <FieldGroup label={t("guarded_change.window")} hint={t("guarded_change.ui.windowHint")}><Input type="number" min={120} max={1800} value={form.window_seconds} onChange={e => setForm({ ...form, window_seconds: Number(e.target.value) })} /></FieldGroup>
        <FieldGroup label={t("guarded_change.sourceIface")} hint={t("guarded_change.ui.sourceIfaceHint")}>{ifaces && ifaces.length
          ? <Select value={form.source_iface} onChange={e => setForm({ ...form, source_iface: e.target.value })}>
              <option value="">{t("guarded_change.ui.chooseIface")}</option>
              {form.source_iface && !ifaces.some(i => i.device === form.source_iface) && <option value={form.source_iface}>{form.source_iface}</option>}
              {ifaces.map(i => <option key={i.device} value={i.device} disabled={!i.usable}>{ifaceLabel(i)}{i.why ? ` – ${tOr(t, `guarded_change.ui.ifaceWhy.${i.why}`, i.why)}` : ""}</option>)}</Select>
          : <Input value={form.source_iface} placeholder="vtnet1_vlan10" onChange={e => setForm({ ...form, source_iface: e.target.value })} />}</FieldGroup>
        <FieldGroup label={t("guarded_change.testIp")} hint={t("guarded_change.testIpHint")}><div className="flex flex-wrap gap-2">
          <Input className="min-w-40 flex-1" value={form.test_ip} placeholder="198.18.102.199" onChange={e => setForm({ ...form, test_ip: e.target.value })} />
          <Button variant="outline" onClick={() => suggestIp("inet")} loading={ipBusy} disabled={!form.source_iface}>{t("guarded_change.testIpSuggest")}</Button>
          <Button variant="outline" onClick={() => suggestIp("inet6")} loading={ipBusy} disabled={!form.source_iface}>{t("guarded_change.testIpSuggest6")}</Button></div></FieldGroup>
      </div>}
      {current === "interface" && ipHint && <p className="text-xs text-slate-600">{ipHint}</p>}
      {current === "targets" && <div>
        <h3 className="mb-1 text-sm font-semibold text-slate-800">{t("guarded_change.ui.probesTitle")}</h3>
        <p className="mb-2 text-xs text-slate-500">{t("guarded_change.ui.probesHint")}</p>
        <div className={`grid gap-2 px-2 ${PROBE_COLS}`}>{head("guarded_change.ui.probeId")}{head("guarded_change.kind")}{head("guarded_change.dst")}{head("guarded_change.ui.probePort")}{head("guarded_change.mode")}{head("guarded_change.expect")}{head("guarded_change.expectRule")}<span /></div>
        <div className="space-y-2">{form.probes.map((p, i) => <div key={i} className={`grid gap-2 rounded-lg bg-slate-50 p-2 text-sm ${PROBE_COLS}`}>
          <Input aria-label={t("guarded_change.ui.probeId")} value={p.id} onChange={e => setProbe(i, { id: e.target.value })} />
          <Select aria-label={t("guarded_change.kind")} value={p.kind} onChange={e => { const k = e.target.value as GuardedChangeProbe["kind"]; setProbe(i, { kind: k, ...(k === "icmp" ? { port: undefined } : {}), ...(k === "udp" ? { mode: "gc_echo" } : k === "tcp" ? { mode: "connect" } : {}) }); }}><option value="tcp">TCP</option><option value="udp">UDP</option><option value="icmp">ICMP (ping)</option><option value="dns">DNS</option></Select>
          <Input aria-label={t("guarded_change.dst")} placeholder={t("guarded_change.dst")} value={p.dst} onChange={e => setProbe(i, { dst: e.target.value })} />
          {p.kind === "icmp"
            ? <span className="col-span-2 self-center text-xs text-slate-500">{t("guarded_change.icmpHint")}</span>
            : p.kind === "udp"
            ? <><Input aria-label={t("guarded_change.ui.probePort")} type="number" value={p.port ?? ""} onChange={e => setProbe(i, { port: Number(e.target.value) })} />
              <Select aria-label={t("guarded_change.mode")} value={p.mode ?? "gc_echo"} onChange={e => setProbe(i, { mode: e.target.value as GuardedChangeProbe["mode"] })}><option value="gc_echo">lab echo</option><option value="any">{t("guarded_change.udpAny")}</option></Select></>
            : p.kind === "tcp"
            ? <><Input aria-label={t("guarded_change.ui.probePort")} type="number" value={p.port ?? ""} onChange={e => setProbe(i, { port: Number(e.target.value) })} />
              <Select aria-label={t("guarded_change.mode")} value={p.mode ?? "connect"} onChange={e => setProbe(i, { mode: e.target.value as GuardedChangeProbe["mode"] })}><option value="connect">connect</option><option value="http">HTTP HEAD</option><option value="gc_echo">lab echo</option></Select></>
            : <><Input aria-label={t("guarded_change.dnsName")} placeholder={t("guarded_change.dnsName")} value={p.name ?? ""} onChange={e => setProbe(i, { name: e.target.value })} />
              <label className="flex items-center gap-1"><input type="checkbox" checked={!!p.dns_tcp} onChange={e => setProbe(i, { dns_tcp: e.target.checked })} />TCP</label></>}
          <Select aria-label={t("guarded_change.expect")} value={p.expect} onChange={e => setProbe(i, { expect: e.target.value as GuardedChangeProbe["expect"] })}>
            {["answered", "drop", "reject", "blocked"].map(x => <option key={x} value={x}>{t(`guarded_change.expectLabel.${x}`)}</option>)}</Select>
          <Select aria-label={t("guarded_change.expectRule")} value={p.expect_rule ?? ""} onChange={e => setProbe(i, { expect_rule: e.target.value || null })}>
            <option value="">{t("guarded_change.anyRule")}</option><option value="$CHANGED">{t("guarded_change.changedRule")}</option></Select>
          <Button variant="ghost" aria-label={t("guarded_change.remove")} title={t("guarded_change.remove")} onClick={() => setForm(f => ({ ...f, probes: f.probes.filter((_, j) => j !== i) }))}>✕</Button>
        </div>)}</div>
        {probeWarnings(form.probes).map(w => <p key={w.key + w.probe} role="note" className="mt-2 rounded-lg border border-amber-300 bg-amber-50 px-3 py-2 text-xs text-amber-900">{t(`guarded_change.ui.${w.key}`, { probe: w.probe })}</p>)}
        <Button className="mt-2" variant="outline" onClick={() => setForm(f => { const taken = new Set(f.probes.map(x => x.id)); const p = emptyProbe(); let n = 2; while (taken.has(p.id)) p.id = `tcp-443-${n++}`; return { ...f, probes: [...f.probes, p] }; })}>{t("guarded_change.addProbe")}</Button>
      </div>}
      {current === "trial" && <div className="space-y-3">
        <p className="text-sm text-slate-600">{t("guarded_change.profilesHint")}</p>
        <Button variant="outline" onClick={check} disabled={!form.source_iface || !form.test_ip} loading={busy}>{t("guarded_change.checkCoverage")}</Button>
        {pf && <PreflightView pf={pf} />}
      </div>}
      {msg && <p role="alert" className="text-sm text-red-600">{msg}</p>}
      <div className="flex flex-wrap justify-end gap-2 border-t border-slate-200 pt-3">
        <Button variant="ghost" onClick={onClose}>{t("common.cancel")}</Button>
        {at > 0 && <Button variant="outline" onClick={() => go(PROFILE_STEPS[at - 1])}>{t("guarded_change.basic.back")}</Button>}
        {at < 2 && <Button variant={editing ? "outline" : "primary"} disabled={current === "interface" && !firstDone} onClick={() => go(PROFILE_STEPS[at + 1])}>{t("guarded_change.basic.next")}</Button>}
        {(editing || at === 2) && <Button onClick={save} loading={busy} disabled={!firstDone}>{editing ? t("guarded_change.saveProfile") : t("guarded_change.createProfile")}</Button>}
      </div>
    </fieldset>
  </div>;
}

export function ProfileModal(props: {
  hostId: string; profile: GuardedChangeProfile | null; copy?: boolean; readOnly: boolean; onClose: () => void; onSaved: (p: GuardedChangeProfile) => void;
}) {
  const { t } = useLanguage();
  return <Modal title={props.profile && !props.copy ? t("guarded_change.ui.editProfile") : t("guarded_change.newProfile")} onClose={props.onClose} extraWide>
    <ProfileForm {...props} />
  </Modal>;
}

/** With `onNew` and `onEdit` the list leads to the test pages; without them it opens the dialog. */
export function ProfilesTab({ hostId, profiles, readOnly, onChanged, onNew, onEdit }: {
  hostId: string; profiles: GuardedChangeProfile[]; readOnly: boolean; onChanged: () => void;
  onNew?: () => void; onEdit?: (profile: GuardedChangeProfile, copy: boolean) => void;
}) {
  const { t, locale, errorMessage } = useLanguage();
  const confirmAction = useConfirm();
  const [q, setQ] = useState("");
  const [open, setOpen] = useState<{ profile: GuardedChangeProfile | null; copy?: boolean } | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const shown = useMemo(() => {
    const s = q.trim().toLowerCase();
    return [...profiles].filter(p => !s || p.name.toLowerCase().includes(s) || p.test_ip.includes(s) || p.source_iface.includes(s))
      .sort((a, b) => b.updated_at.localeCompare(a.updated_at));
  }, [profiles, q]);
  async function makeDefault(p: GuardedChangeProfile) {
    setMsg(null);
    const { id: _id, created_by: _c, created_at: _a, updated_at: _u, ...rest } = p;
    try { await api.guardedChangeUpdateProfile(p.id, { ...rest, is_default: true }); onChanged(); } catch (e) { setMsg(errorMessage(e, "common.saveFailed")); }
  }
  async function remove(p: GuardedChangeProfile) {
    if (!(await confirmAction(t("guarded_change.ui.deleteProfileConfirm", { name: p.name }), { danger: true }))) return;
    setMsg(null);
    try { await api.guardedChangeDeleteProfile(p.id); onChanged(); } catch (e) { setMsg(errorMessage(e, "common.deleteFailed")); }
  }
  return <div className="space-y-3">
    <div className="flex flex-wrap items-center justify-between gap-2">
      <Input className="max-w-xs" value={q} onChange={e => setQ(e.target.value)} placeholder={t("guarded_change.ui.searchProfiles")} aria-label={t("guarded_change.ui.searchProfiles")} />
      {!readOnly && <Button onClick={() => (onNew ? onNew() : setOpen({ profile: null }))}>{t("guarded_change.newProfile")}</Button>}
    </div>
    <p className="text-sm text-slate-500">{t("guarded_change.profilesHint")}</p>
    {msg && <p role="alert" className="text-sm text-red-600">{msg}</p>}
    {shown.length === 0 ? <p className="text-sm text-slate-500">{t("guarded_change.ui.noProfiles")}</p>
      : <div className="overflow-x-auto"><table className="w-full text-left text-sm [&_th]:pr-3 [&_td]:pr-3 [&_th]:font-medium [&_td]:align-top">
        <thead><tr className="border-b border-slate-200 text-xs text-slate-500"><th className="py-2">{t("guarded_change.profileName")}</th><th className="hidden md:table-cell">{t("guarded_change.sourceIface")}</th><th className="hidden md:table-cell">{t("guarded_change.testIp")}</th><th className="hidden md:table-cell">{t("guarded_change.ui.probesTitle")}</th><th className="hidden md:table-cell">{t("guarded_change.window")}</th><th className="hidden lg:table-cell">{t("guarded_change.ui.updated")}</th><th /></tr></thead>
        <tbody>{shown.map(p => <tr key={p.id} className="border-b border-slate-100">
          <td className="py-2 font-medium text-slate-800">{p.name}{p.is_default && <span className="ml-2 align-middle"><Badge tone="info">{t("guarded_change.ui.defaultProfile")}</Badge></span>}</td><td className="hidden font-mono text-xs md:table-cell">{p.source_iface}</td><td className="hidden font-mono text-xs md:table-cell">{p.test_ip}</td>
          <td className="hidden md:table-cell">{p.probes.length}</td><td className="hidden md:table-cell">{p.window_seconds} s</td><td className="hidden text-xs text-slate-500 lg:table-cell">{new Date(p.updated_at).toLocaleString(locale)}</td>
          <td className="text-right sm:whitespace-nowrap">{!readOnly && <>
            {!p.is_default && <Button variant="ghost" onClick={() => makeDefault(p)} title={t("guarded_change.ui.makeDefaultHint")}>{t("guarded_change.ui.makeDefault")}</Button>}
            <Button variant="ghost" onClick={() => (onEdit ? onEdit(p, false) : setOpen({ profile: p }))}>{t("guarded_change.ui.edit")}</Button>
            <Button variant="ghost" onClick={() => (onEdit ? onEdit(p, true) : setOpen({ profile: p, copy: true }))}>{t("guarded_change.ui.copy")}</Button>
            <Button variant="ghost" onClick={() => remove(p)}>{t("common.delete")}</Button></>}</td>
        </tr>)}</tbody></table></div>}
    {open && <ProfileModal hostId={hostId} profile={open.profile} copy={open.copy} readOnly={readOnly} onClose={() => setOpen(null)} onSaved={() => { setOpen(null); onChanged(); }} />}
  </div>;
}
