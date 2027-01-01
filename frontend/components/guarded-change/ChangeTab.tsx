"use client";

// "New change": protection (basic, or with a test profile), the change (a form per type, in words), impact preview and the
// guarded start. With `step` only that step of the assistant is shown (/guarded-change/new/...), without it all at once.
import Link from "next/link";
import { ReactNode, useEffect, useMemo, useRef, useState } from "react";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { FieldGroup, Input, Select } from "@/components/ui/Field";
import { useLanguage } from "@/components/LanguageProvider";
import { useApproval } from "@/components/ApprovalRequestDialog";
import {
  AliasOption, api, Host, HostNetwork, GuardedChangeChange, GuardedChangeLiveRule, GuardedChangeOperation, GuardedChangePreview, GuardedChangeProbe,
  GuardedChangeIface, GuardedChangeLevel, GuardedChangeProfile, GuardedChangeProtection, GuardedChangeRollout, GuardedChangeSingle, GuardedChangeWireguard,
} from "@/lib/api";
import { changeLabel, defaultLevel, fieldLabel, LevelChoice, newKey, partTypeLabel, tOr, YesNo } from "./common";
import { ProfileModal } from "./Profiles";
import { areaOfGuardedChange } from "@/lib/approvalAreas";
import { StartNotes } from "./StartNotes";
import { useGuardedChangeNav } from "@/lib/guardedChangeNav";

const PKG_MAX = 6;   // plugin 0.1.26: at most six parts per change set
type Kind = "add" | "set" | "delete" | "alias" | "route" | "wireguard" | "interface" | "gateway" | "vip" | "vlan";
/** The type of the change the form of each kind builds (for the label under the four-eyes duty). */
const KIND_TYPE: Record<Kind, string> = { add: "rule", set: "rule", delete: "rule", alias: "alias", route: "route", wireguard: "wireguard_peer", interface: "interface_ip", gateway: "gateway", vip: "vip", vlan: "vlan_interface" };
const KIND_GROUPS: { group: string; kinds: Kind[] }[] = [
  { group: "rules", kinds: ["add", "set", "delete"] },
  { group: "objects", kinds: ["alias"] },
  { group: "routing", kinds: ["route", "gateway"] },
  { group: "interfaces", kinds: ["interface", "vlan", "vip"] },
  { group: "vpn", kinds: ["wireguard"] },
];
// outside the normal beta: offered only while the "experimental" switch is on (the server refuses them otherwise)
const EXPERIMENTAL_KINDS = new Set<Kind>(["gateway", "interface", "vlan", "vip", "wireguard"]);
const KIND_LABEL: Record<Kind, string> = {
  add: "guarded_change.kindRuleNew", set: "guarded_change.kindRuleSet", delete: "guarded_change.kindRuleDelete", alias: "guarded_change.opAlias", route: "guarded_change.opRoute",
  wireguard: "guarded_change.opWireguard", interface: "guarded_change.opInterface", gateway: "guarded_change.opGateway", vip: "guarded_change.opVip", vlan: "guarded_change.kindVlan",
};
const FLOAT_ALL = "__floating_all", FLOAT_MULTI = "__floating_multi";
const RULE_DEFAULTS = { action: "block", interface: "lan", direction: "in", ipprotocol: "inet", protocol: "TCP", quick: "1", enabled: "1", statetype: "keep", log: "1" };

export const CHANGE_STEPS = ["type", "details", "test", "review"] as const;
export type ChangeStep = (typeof CHANGE_STEPS)[number];
/** How long a basic protection waits for "keep" (seconds); the server accepts 120 to 1800. */
export const BASIC_WINDOWS = [120, 180, 300, 600, 900];

function Step({ n, title, children, done }: { n: number; title: string; children: ReactNode; done?: boolean }) {
  return <section className="rounded-xl border border-slate-200 p-4" aria-labelledby={`gc-step-${n}`}>
    <h3 id={`gc-step-${n}`} className="mb-3 flex items-center gap-2 text-base font-semibold text-slate-800">
      <span className={`inline-flex h-6 w-6 items-center justify-center rounded-full text-xs ${done ? "bg-emerald-600 text-white" : "bg-sky-600 text-white"}`}>{n}</span>{title}</h3>
    {children}
  </section>;
}

export function ChangeTab({ hostId, profiles, disabled, readOnlyProfiles, onStarted, onProfilesChanged, step, onGo, protection }: {
  hostId: string; profiles: GuardedChangeProfile[]; disabled: boolean; readOnlyProfiles: boolean;
  onStarted: (op: GuardedChangeOperation) => void; onProfilesChanged: () => void;
  step?: ChangeStep; onGo?: (step: ChangeStep) => void; protection?: GuardedChangeProtection | null;
}) {
  const { t, errorMessage } = useLanguage();
  const [chosenLevel, setChosenLevel] = useState<GuardedChangeLevel | null>(null);
  const [windowSeconds, setWindowSeconds] = useState(180);
  const level = chosenLevel ?? defaultLevel(protection, profiles.length > 0);
  const basic = level === "basic";
  const [profileId, setProfileId] = useState("");
  const [profileQuery, setProfileQuery] = useState("");
  const [profileDialog, setProfileDialog] = useState<{ profile: GuardedChangeProfile | null } | null>(null);
  const [kind, setKind] = useState<Kind>("add");
  const { experimental } = useGuardedChangeNav();
  // an OPNsense version admitted by the self-test: the firewall takes single rules only, so nothing else is offered
  const rulesOnly = protection?.rules_only === true;
  const offered = (k: Kind) => (experimental || !EXPERIMENTAL_KINDS.has(k)) && (!rulesOnly || KIND_TYPE[k] === "rule");
  useEffect(() => { if (!offered(kind)) { setKind("add"); setFields(RULE_DEFAULTS); } }, [experimental, rulesOnly]);
  const kindGroups = KIND_GROUPS.map(g => ({ ...g, kinds: g.kinds.filter(offered) })).filter(g => g.kinds.length);
  const [gwOp, setGwOp] = useState<"add" | "set" | "delete">("set");
  const [gwUuid, setGwUuid] = useState("");
  const [gw, setGw] = useState<Record<string, string>>({});
  const [vlan, setVlan] = useState<Record<string, string>>({ parent: "vtnet1", tag: "", ipaddr: "", descr: "" });
  const [vipOp, setVipOp] = useState<"add" | "set" | "delete">("add");
  const [vipUuid, setVipUuid] = useState("");
  const [vip, setVip] = useState<Record<string, string>>({ mode: "carp", interface: "lan", subnet: "", subnet_bits: "24", vhid: "", advskew: "0" });
  const [ifName, setIfName] = useState("");
  const [ifOp, setIfOp] = useState<"set" | "remove">("set");                 // plugin 0.1.43: remove
  const [vlanOp, setVlanOp] = useState<"add" | "delete">("add");
  const [vlanIf, setVlanIf] = useState("");
  const [ifAddr, setIfAddr] = useState("");
  const [wgOp, setWgOp] = useState<"add" | "set" | "delete">("add");
  const [wg, setWg] = useState<GuardedChangeWireguard | null>(null);
  const [wgUuid, setWgUuid] = useState("");
  const [peer, setPeer] = useState<Record<string, string>>({ instance: "", name: "", pubkey: "", tunneladdress: "", serveraddress: "", serverport: "", keepalive: "", enabled: "1" });
  const [routeOp, setRouteOp] = useState<"add" | "set" | "delete">("add");
  const [net, setNet] = useState<HostNetwork | null>(null);
  const [routeUuid, setRouteUuid] = useState("");
  const [route, setRoute] = useState<Record<string, string>>({ network: "", gateway: "", descr: "", enabled: "1" });
  const [aliases, setAliases] = useState<AliasOption[]>([]);
  const [aliasName, setAliasName] = useState("");
  const [aliasContent, setAliasContent] = useState("");
  const [rules, setRules] = useState<GuardedChangeLiveRule[]>([]);
  const [ruleUuid, setRuleUuid] = useState("");
  const [fields, setFields] = useState<Record<string, string>>(RULE_DEFAULTS);
  // plugin 0.1.41: floating rules - FLOAT_ALL = no interface (every interface), FLOAT_MULTI = the interfaces in multiIf
  const [multiIf, setMultiIf] = useState<string[]>([]);
  const [msg, setMsg] = useState<string | null>(null);
  const [okMsg, setOkMsg] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [mgmtAck, setMgmtAck] = useState(false);
  const approval = useApproval();
  const key = useRef(newKey());
  const sorted = useMemo(() => [...profiles].sort((a, b) => b.updated_at.localeCompare(a.updated_at)), [profiles]);
  const filtered = useMemo(() => { const s = profileQuery.trim().toLowerCase(); return sorted.filter(p => !s || p.name.toLowerCase().includes(s)); }, [sorted, profileQuery]);
  const profile = profiles.find(p => p.id === profileId);
  useEffect(() => { if (!profiles.some(p => p.id === profileId)) setProfileId(sorted[0]?.id ?? ""); }, [profiles.map(p => p.id).join()]);
  useEffect(() => { if (kind === "set" || kind === "delete") api.guardedChangeRules(hostId).then(r => setRules(r.rows)).catch(() => setRules([])); }, [kind, hostId]);
  useEffect(() => { if (kind === "wireguard") api.guardedChangeWireguard(hostId).then(setWg).catch(() => setWg(null)); }, [kind, hostId]);
  useEffect(() => { api.getHostNetwork(hostId).then(setNet).catch(() => setNet(null)); }, [hostId]);
  useEffect(() => { if (kind === "alias") api.getHostAliases(hostId).then(a => setAliases(a.filter(x => x.type === "host" || x.type === "network"))).catch(() => setAliases([])); }, [kind, hostId]);
  const [pkg, setPkg] = useState<GuardedChangeSingle[]>([]);
  const [preview, setPreview] = useState<GuardedChangePreview | null>(null);
  const [pvBusy, setPvBusy] = useState(false);
  const ifaceOptions = (net?.interfaces ?? []).filter(i => /^(wan|lan|opt\d+)$/.test(i.identifier ?? ""));
  // the choice for rule and VIP interfaces: OPNexus' network view, else (no right for it) the plugin's own list (0.1.39)
  const [scIfaces, setScIfaces] = useState<GuardedChangeIface[]>([]);
  useEffect(() => { api.guardedChangeInterfaces(hostId).then(r => setScIfaces(r.interfaces ?? [])).catch(() => setScIfaces([])); }, [hostId]);
  const ifaceChoices: [string, string][] = ifaceOptions.length
    ? ifaceOptions.map(i => [i.identifier ?? "", `${i.description || i.identifier} (${i.identifier})`])
    : scIfaces.map(i => [i.name, `${i.descr || i.name.toUpperCase()} (${i.name}, ${i.device})`]);
  async function showPreview() {
    setPvBusy(true); setMsg(null);
    try { setPreview(await api.guardedChangePreview(hostId, { profile_id: profileId, change: build() })); }
    catch (e) { setMsg(errorMessage(e, "guarded_change.previewFailed")); setPreview(null); } finally { setPvBusy(false); }
  }
  async function adoptProbe(p: GuardedChangeProbe) {
    const prof = profiles.find(x => x.id === profileId);
    if (!prof) return;
    const { id: _id, created_by: _c, created_at: _a, updated_at: _u, ...rest } = prof;
    try {
      await api.guardedChangeUpdateProfile(prof.id, { ...rest, probes: [...prof.probes.filter(x => x.id !== p.id), p] });
      setOkMsg(t("guarded_change.previewProbeAdded", { id: p.id })); onProfilesChanged();
    } catch (e) { setMsg(errorMessage(e, "guarded_change.previewFailed")); }
  }
  useEffect(() => { setPreview(null); }, [kind, ruleUuid, hostId, profileId]);
  useEffect(() => { setPkg([]); }, [hostId, rulesOnly]);
  function build(): GuardedChangeSingle {
    const rule: Record<string, string> = Object.fromEntries(Object.entries(fields).filter(([, v]) => v !== ""));
    if (fields.interface === FLOAT_ALL) rule.interface = "";
    else if (fields.interface === FLOAT_MULTI) rule.interface = multiIf.join(",");
    return kind === "add" ? { op: "add", rule } : kind === "set" ? { op: "set", uuid: ruleUuid, rule }
      : kind === "delete" ? { op: "delete", uuid: ruleUuid, rule: {} }
      : kind === "route" ? (routeOp === "add" ? { type: "route", op: "add", route: Object.fromEntries(Object.entries(route).filter(([, v]) => v !== "")) }
        : routeOp === "set" ? { type: "route", op: "set", uuid: routeUuid, route: Object.fromEntries(Object.entries(route).filter(([, v]) => v !== "")) }
        : { type: "route", op: "delete", uuid: routeUuid, route: {} })
      : kind === "vlan" && vlanOp === "delete" ? { type: "vlan_interface", op: "delete", interface: vlanIf }
      : kind === "vlan" ? { type: "vlan_interface", op: "add", parent: vlan.parent ?? "", tag: vlan.tag ?? "", ipaddr: (vlan.ipaddr ?? "").split("/")[0]?.trim() ?? "", subnet: (vlan.ipaddr ?? "").split("/")[1]?.trim() ?? "", descr: vlan.descr ?? "" }
      : kind === "vip" ? (vipOp === "delete" ? { type: "vip", op: "delete", uuid: vipUuid, vip: {} }
        : { type: "vip", op: vipOp, ...(vipOp === "set" ? { uuid: vipUuid } : {}), vip: Object.fromEntries(Object.entries(vip).filter(([k, v]) => v !== "" && (vipOp === "add" ? !(vip.mode === "ipalias" && ["vhid", "advskew"].includes(k)) : ["subnet", "subnet_bits", "advbase", "advskew", "descr"].includes(k)))) })
      : kind === "gateway" ? (gwOp === "delete" ? { type: "gateway", op: "delete", uuid: gwUuid, gateway: {} }
        : { type: "gateway", op: gwOp, ...(gwOp === "set" ? { uuid: gwUuid } : {}), gateway: Object.fromEntries(Object.entries(gw).filter(([, v]) => v !== "")) })
      : kind === "interface" && ifOp === "remove" ? { type: "interface_ip", op: "remove", interface: ifName }
      : kind === "interface" ? { type: "interface_ip", op: "set", interface: ifName, ipaddr: ifAddr.split("/")[0]?.trim() ?? "", subnet: ifAddr.split("/")[1]?.trim() ?? "" }
      : kind === "wireguard" ? (wgOp === "delete" ? { type: "wireguard_peer", op: "delete", uuid: wgUuid, peer: {} }
        : { type: "wireguard_peer", op: wgOp, ...(wgOp === "set" ? { uuid: wgUuid } : {}),
            peer: Object.fromEntries(Object.entries(peer).filter(([k, v]) => v !== "" && !(wgOp === "set" && k === "instance"))) })
      : { type: "alias", op: "set", name: aliasName, content: aliasContent.split(/[\s,]+/).filter(Boolean) };
  }
  function pickKind(k: Kind) { setKind(k); setRuleUuid(""); setAliasName(""); setFields(k === "add" ? RULE_DEFAULTS : {}); }
  // B5.3: the form fills one change; "add to package" collects it, "start package" starts them all as ONE operation
  function addToPkg() {
    setPkg([...pkg, build()]); setMsg(null); setOkMsg(null); key.current = newKey();
    if (step) {   // the assistant goes back to the kind: the form starts empty for the next part
      pickKind("add"); setRouteUuid(""); setRoute({ network: "", gateway: "", descr: "", enabled: "1" }); setIfName(""); setIfAddr("");
      setWgUuid(""); setGwUuid(""); setVipUuid(""); setVlanIf(""); onGo?.("type");
    }
  }
  async function start(asPackage = false, parts: GuardedChangeSingle[] = pkg) {
    setBusy(true); setMsg(null); setOkMsg(null);
    const change: GuardedChangeChange = asPackage ? { type: "changeset", op: "apply", parts } : step ? parts[0] : build();
    const sent: GuardedChangeChange = mgmtAck ? { ...change, management_path: "ack" } : change;
    try {
      // Under the four-eyes duty (B5.2) a refused start opens the request dialog; the approver later starts the very same change.
      const protect = basic ? { level: "basic" as const, window_seconds: windowSeconds } : { profile_id: profileId };
      const out = await approval.guard(() => api.guardedChangeStart(hostId, { ...protect, change: sent, request_key: key.current }));
      key.current = newKey();
      if (out.pending) { if (out.request) setOkMsg(t("guarded_change.approvalRequested")); return; }
      if (asPackage) setPkg([]);
      onStarted(out.value);
    }
    catch (e) { setMsg(errorMessage(e, "guarded_change.startFailed")); } finally { setBusy(false); }
  }
  const incomplete = ((kind === "set" || kind === "delete") && !ruleUuid) || (kind === "alias" && (!aliasName || !aliasContent.trim()))
    || kind === "add"
    || (kind === "set" && fields.interface === FLOAT_MULTI && multiIf.length < 2)
    || (kind === "route" && (routeOp === "add" ? (!route.network || !route.gateway) : !routeUuid))
    || (kind === "interface" && (!ifName || (ifOp === "set" && !/^\d+\.\d+\.\d+\.\d+\/\d+$/.test(ifAddr.trim()))))
    || (kind === "wireguard" && (wgOp === "add" ? (!peer.instance || !peer.name || !peer.pubkey || !peer.tunneladdress) : !wgUuid))
    || (kind === "vlan" && vlanOp === "delete" && !vlanIf)
    || (kind === "vlan" && vlanOp === "add" && (!vlan.parent || !/^\d+$/.test(vlan.tag ?? "") || !/^\d+\.\d+\.\d+\.\d+\/\d+$/.test((vlan.ipaddr ?? "").trim())))
    || (kind === "vip" && (vipOp === "add" ? (!vip.subnet || !vip.interface || (vip.mode === "carp" && !vip.vhid)) : !vipUuid || (vipOp === "set" && !Object.values(vip).some(v => v !== ""))))
    || (kind === "gateway" && (gwOp === "add" ? (!gw.name || !gw.interface || !gw.gateway) : !gwUuid || (gwOp === "set" && !Object.values(gw).some(v => v !== ""))));
  const changing = kind === "set";
  const opSelect = (value: string, onChange: (v: string) => void, opts: [string, string][]) =>
    <FieldGroup label={t("guarded_change.routeOp")}><Select value={value} onChange={e => onChange(e.target.value)}>{opts.map(([v, k]) => <option key={v} value={v}>{t(k)}</option>)}</Select></FieldGroup>;
  const text = (label: string, value: string | undefined, onChange: (v: string) => void, placeholder = "", type = "text") =>
    <FieldGroup key={label} label={label}><Input type={type} value={value ?? ""} placeholder={placeholder} onChange={e => onChange(e.target.value)} /></FieldGroup>;
  const ruleSel = (f: string, opts: [string, string][], label = fieldLabel(t, f)) =>
    <FieldGroup key={f} label={label}><Select value={fields[f] ?? ""} onChange={e => setFields({ ...fields, [f]: e.target.value })}>
      {changing && <option value="">{t("guarded_change.unchanged")}</option>}{opts.map(([v, k]) => <option key={v} value={v}>{k.startsWith("guarded_change.") ? t(k) : k}</option>)}</Select></FieldGroup>;
  const ruleText = (f: string, placeholder = "") => text(fieldLabel(t, f), fields[f], v => setFields({ ...fields, [f]: v }), changing ? t("guarded_change.unchanged") : placeholder);
  const portless = !["TCP", "UDP", "TCP/UDP", ""].includes(fields.protocol ?? "");
  // hints before the firewall refuses: the resulting rule (for set: current rule + changed fields)
  const ruleWarnings: string[] = [];
  if (kind === "add" || kind === "set") {
    const cur = kind === "set" ? rules.find(r => r.uuid === ruleUuid) : undefined;
    const dir = fields.direction || cur?.direction || "in";
    const ifRaw = fields.interface === FLOAT_ALL ? "" : fields.interface === FLOAT_MULTI ? multiIf.join(",") : (fields.interface || cur?.interface || "");
    const names = ifRaw.split(",").filter(Boolean);
    const devOf = (n: string) => scIfaces.find(i => i.name === n)?.device ?? (net?.interfaces ?? []).find(i => i.identifier === n)?.device;
    const srcDev = basic ? undefined : profile?.source_iface;
    if (dir === "in" && names.length && srcDev && names.every(n => devOf(n) !== undefined) && !names.some(n => devOf(n) === srcDev))
      ruleWarnings.push(t("guarded_change.ui.ruleInboundElsewhere", { iface: srcDev }));
    const srcNet = fields.source_net || cur?.source_net || "any";
    if (dir !== "in" && srcNet !== "any" && names.includes("wan")) ruleWarnings.push(t("guarded_change.ui.ruleOutboundNat"));
  }

  const ready = basic ? protection?.basic.possible !== false : !!profileId;
  // the assistant starts one list: the parts collected before and the change in the form
  const parts = step && !incomplete ? [...pkg, build()] : pkg;
  const rulesOnlyHint = rulesOnly && <p className="rounded bg-amber-50 p-2 text-sm text-amber-900">{t("guarded_change.ui.rulesOnly", { version: protection?.opnsense_version ?? "?" })}</p>;
  const moreKindsHint = !experimental && !rulesOnly && <p className="text-xs text-slate-500">{t("guarded_change.ui.moreKindsOff")} <Link href="/settings/guarded-change" className="underline">{t("guarded_change.ui.moreKindsLink")}</Link></p>;
  const blockers = protection && protection.plugin === "ready" ? protection[level].blockers : [];

  const protectionBody = <div className="space-y-3">
    <LevelChoice value={level} onChange={setChosenLevel} />
    {blockers.length > 0 && <p className="rounded bg-amber-50 p-2 text-sm text-amber-900">{blockers.map(b => tOr(t, `guarded_change.blocker.${b}`, b)).join(" ")}</p>}
    {basic
      ? <FieldGroup label={t("guarded_change.basic.window")}><Select className="max-w-40" value={String(windowSeconds)} onChange={e => setWindowSeconds(Number(e.target.value))}>
          {BASIC_WINDOWS.map(w => <option key={w} value={w}>{t("guarded_change.basic.minutes", { n: String(w / 60) })}</option>)}</Select></FieldGroup>
      : profiles.length === 0
        ? <div className="flex flex-wrap items-center gap-3"><p className="text-sm text-slate-600">{t("guarded_change.ui.noProfilesYet")}</p>
            {!readOnlyProfiles && <Button onClick={() => setProfileDialog({ profile: null })}>{t("guarded_change.newProfile")}</Button>}</div>
        : <div className="space-y-2">
          <div className="flex flex-wrap items-end gap-2">
            {profiles.length > 8 && <Input className="w-48" value={profileQuery} onChange={e => setProfileQuery(e.target.value)} placeholder={t("guarded_change.ui.searchProfiles")} aria-label={t("guarded_change.ui.searchProfiles")} />}
            <div className="min-w-64 flex-1"><Select aria-label={t("guarded_change.profile")} value={profileId} onChange={e => setProfileId(e.target.value)}>
              {filtered.map(p => <option key={p.id} value={p.id}>{p.name}</option>)}
              {profile && !filtered.includes(profile) && <option value={profile.id}>{profile.name}</option>}</Select></div>
            {!readOnlyProfiles && profile && <Button variant="outline" onClick={() => setProfileDialog({ profile })}>{t("guarded_change.ui.edit")}</Button>}
            {!readOnlyProfiles && <Button variant="outline" onClick={() => setProfileDialog({ profile: null })}>{t("guarded_change.newProfile")}</Button>}
          </div>
          {profile && <p className="text-sm text-slate-600">{t("guarded_change.ui.profileSummary", { iface: profile.source_iface, ip: profile.test_ip, n: String(profile.probes.length), w: String(profile.window_seconds) })}
            <span className="ml-1 text-slate-400">· {profile.probes.map(p => `${p.kind.toUpperCase()} ${p.dst}${p.port ? `:${p.port}` : ""} → ${t(`guarded_change.expectLabel.${p.expect}`)}`).join(" · ")}</span></p>}
        </div>}
  </div>;

  const changeBody = <fieldset disabled={disabled || busy} className="space-y-3">
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
          {!step && <FieldGroup label={t("guarded_change.ui.changeType")}><Select value={kind} onChange={e => pickKind(e.target.value as Kind)}>
            {kindGroups.map(g => <optgroup key={g.group} label={t(`guarded_change.ui.kindGroup.${g.group}`)}>{g.kinds.map(k => <option key={k} value={k}>{t(KIND_LABEL[k])}{EXPERIMENTAL_KINDS.has(k) ? ` (${t("guarded_change.ui.experimental")})` : ""}</option>)}</optgroup>)}</Select></FieldGroup>}
          {kind === "vip" && opSelect(vipOp, v => { setVipOp(v as "add" | "set" | "delete"); setVipUuid(""); setVip(v === "add" ? { mode: "carp", interface: "lan", subnet: "", subnet_bits: "24", vhid: "", advskew: "0" } : {}); },
            [["add", "guarded_change.vipAdd"], ["set", "guarded_change.vipSet"], ["delete", "guarded_change.vipDelete"]])}
          {kind === "vip" && vipOp !== "add" && <FieldGroup label={t("guarded_change.vipToChange")}><Select value={vipUuid} onChange={e => setVipUuid(e.target.value)}>
            <option value="">–</option>{(net?.vips ?? []).filter(v => v.mode === "ipalias" || v.mode === "carp").map(v => <option key={v.uuid} value={v.uuid}>{v.address} ({v.mode}{v.vhid ? ` VHID ${v.vhid}` : ""}, {v.interface}){v.description ? ` – ${v.description}` : ""}</option>)}</Select></FieldGroup>}
          {kind === "gateway" && opSelect(gwOp, v => { setGwOp(v as "add" | "set" | "delete"); setGwUuid(""); setGw(v === "add" ? { name: "", interface: "wan", gateway: "", descr: "" } : {}); },
            [["set", "guarded_change.gwSet"], ["add", "guarded_change.gwAdd"], ["delete", "guarded_change.gwDelete"]])}
          {kind === "gateway" && gwOp !== "add" && <FieldGroup label={t("guarded_change.gwToChange")}><Select value={gwUuid} onChange={e => setGwUuid(e.target.value)}>
            <option value="">–</option>{(net?.gateways ?? []).filter(g => g.uuid).map(g => <option key={g.uuid} value={g.uuid}>{g.name} ({g.address}, {g.interface}){g.is_default ? ` – ${t("guarded_change.gwDefault")}` : ""}</option>)}</Select></FieldGroup>}
          {kind === "interface" && opSelect(ifOp, v => setIfOp(v as "set" | "remove"), [["set", "guarded_change.ifSet"], ["remove", "guarded_change.ifRemove"]])}
          {kind === "vlan" && opSelect(vlanOp, v => { setVlanOp(v as "add" | "delete"); setVlanIf(""); }, [["add", "guarded_change.vlanAdd"], ["delete", "guarded_change.vlanDelete"]])}
          {kind === "vlan" && vlanOp === "delete" && <FieldGroup label={t("guarded_change.vlanToDelete")}><Select value={vlanIf} onChange={e => setVlanIf(e.target.value)}>
            <option value="">–</option>{(ifaceOptions.length ? ifaceOptions.filter(i => i.vlan_tag && /^opt\d+$/.test(i.identifier ?? "")).map(i => [i.identifier ?? "", `${i.identifier} (${i.device}${i.description ? `, ${i.description}` : ""})`])
              : scIfaces.filter(i => /_vlan\d+$/.test(i.device) && /^opt\d+$/.test(i.name)).map(i => [i.name, `${i.name} (${i.device}${i.descr ? `, ${i.descr}` : ""})`])).map(([v, l]) => <option key={v} value={v}>{l}</option>)}</Select></FieldGroup>}
          {kind === "interface" && <FieldGroup label={t("guarded_change.ifToChange")}><Select value={ifName} onChange={e => setIfName(e.target.value)}>
            <option value="">–</option>{ifaceOptions.length ? ifaceOptions.map(i => <option key={i.identifier} value={i.identifier ?? ""}>{i.identifier} ({i.device}{i.description ? `, ${i.description}` : ""}){i.addresses.length ? ` – ${i.addresses.map(a => a.address).filter(Boolean).join(", ")}` : ` – ${t("guarded_change.ifNoAddress")}`}</option>)
              : scIfaces.map(i => <option key={i.name} value={i.name}>{i.name} ({i.device}{i.descr ? `, ${i.descr}` : ""}){i.inet ? ` – ${i.inet}` : ` – ${t("guarded_change.ifNoAddress")}`}</option>)}</Select></FieldGroup>}
          {kind === "wireguard" && opSelect(wgOp, v => { setWgOp(v as "add" | "set" | "delete"); setWgUuid(""); setPeer(v === "add" ? { instance: "", name: "", pubkey: "", tunneladdress: "", serveraddress: "", serverport: "", keepalive: "", enabled: "1" } : {}); },
            [["add", "guarded_change.wgAdd"], ["set", "guarded_change.wgSet"], ["delete", "guarded_change.wgDelete"]])}
          {kind === "wireguard" && wgOp === "add" && <FieldGroup label={t("guarded_change.wgInstance")}><Select value={peer.instance ?? ""} onChange={e => setPeer({ ...peer, instance: e.target.value })}>
            <option value="">–</option>{Object.entries(wg?.instances ?? {}).map(([u, i]) => <option key={u} value={u} disabled={i.enabled !== "1" || !i.device_up}>{i.name} ({i.device}, {i.tunneladdress}){i.enabled !== "1" || !i.device_up ? ` – ${t("guarded_change.wgInstanceDown")}` : ""}</option>)}</Select></FieldGroup>}
          {kind === "wireguard" && wgOp !== "add" && <FieldGroup label={t("guarded_change.wgPeer")}><Select value={wgUuid} onChange={e => setWgUuid(e.target.value)}>
            <option value="">–</option>{Object.entries(wg?.peers ?? {}).map(([u, p]) => <option key={u} value={u} disabled={wgOp === "delete" && p.psk_set === "1"}>{p.name} ({wg?.instances[p.instance]?.name ?? "?"}, {p.tunneladdress}){p.enabled !== "1" ? ` (${t("guarded_change.ui.off")})` : ""}{wgOp === "delete" && p.psk_set === "1" ? ` – ${t("guarded_change.wgPskNoDelete")}` : ""}</option>)}</Select></FieldGroup>}
          {kind === "route" && opSelect(routeOp, v => { setRouteOp(v as "add" | "set" | "delete"); setRouteUuid(""); setRoute(v === "add" ? { network: "", gateway: "", descr: "", enabled: "1" } : {}); },
            [["add", "guarded_change.routeAdd"], ["set", "guarded_change.routeSet"], ["delete", "guarded_change.routeDelete"]])}
          {kind === "route" && routeOp !== "add" && <FieldGroup label={t("guarded_change.routeToChange")}><Select value={routeUuid} onChange={e => setRouteUuid(e.target.value)}>
            <option value="">–</option>{(net?.routes ?? []).map(r => <option key={r.uuid} value={r.uuid}>{r.network} → {r.gateway}{r.description ? ` – ${r.description}` : ""}{r.disabled ? ` (${t("guarded_change.ui.off")})` : ""}</option>)}</Select></FieldGroup>}
          {kind === "alias" && <FieldGroup label={t("guarded_change.aliasToChange")}><Select value={aliasName} onChange={e => { setAliasName(e.target.value); setAliasContent((aliases.find(a => a.name === e.target.value)?.content ?? "").split(/[\s,]+/).filter(Boolean).join("\n")); }}>
            <option value="">–</option>{aliases.map(a => <option key={a.name} value={a.name} disabled={!!a.managed}>{a.name} ({a.type}){a.description ? ` – ${a.description}` : ""}{a.managed ? ` – ${t("guarded_change.ui.managedAlias")}` : ""}</option>)}</Select></FieldGroup>}
          {(kind === "set" || kind === "delete") && <FieldGroup label={t(kind === "delete" ? "guarded_change.ruleToDelete" : "guarded_change.ruleToChange")}><Select value={ruleUuid} onChange={e => { setRuleUuid(e.target.value); if (kind === "set") setFields({}); }}>
            <option value="">–</option>{rules.map(r => <option key={r.uuid} value={r.uuid} disabled={!!r.managed_rule_id}>{r.description || r.uuid} ({r.action} {r.interface || "Floating"}{r.direction && r.direction !== "in" ? ` ${r.direction}` : ""} {r.destination_port}){r.managed_rule_id ? ` – ${t("guarded_change.ui.managedRule")}` : ""}</option>)}</Select></FieldGroup>}
        </div>

        {!step && moreKindsHint}
        {!step && rulesOnlyHint}

        {kind === "add" && <div className="rounded-lg border border-sky-200 bg-sky-50 p-4 text-sm text-slate-700" data-testid="gc-rules-on-rules-page">
          <p className="font-medium text-slate-800">{t("guarded_change.ui.rulesOnRulesPage")}</p>
          <p className="mt-1">{t("guarded_change.ui.rulesOnRulesPageHint")}</p>
          <Link href="/rules" className="mt-3 inline-flex items-center rounded-lg bg-sky-700 px-3 py-2 text-sm font-medium text-white hover:bg-sky-800">{t("guarded_change.ui.openRulesPage")}</Link>
        </div>}
        {kind === "set" && ruleUuid && <>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
            {ruleSel("action", [["block", "guarded_change.ui.action.block"], ["reject", "guarded_change.ui.action.reject"], ["pass", "guarded_change.ui.action.pass"]])}
            {ifaceChoices.length ? ruleSel("interface", [...ifaceChoices, [FLOAT_ALL, "guarded_change.ui.ifaceFloatingAll"], [FLOAT_MULTI, "guarded_change.ui.ifaceFloatingMulti"]]) : ruleText("interface", "lan")}
            {ruleSel("direction", [["in", "guarded_change.ui.dir.in"], ["out", "guarded_change.ui.dir.out"], ["any", "guarded_change.ui.dir.any"]])}
            {ruleSel("ipprotocol", [["inet", "IPv4"], ["inet6", "IPv6"]])}
            {ruleSel("protocol", [["any", "guarded_change.ui.anyProto"], ["TCP", "TCP"], ["UDP", "UDP"], ["TCP/UDP", "TCP/UDP"], ["ICMP", "ICMP"]])}
            {ruleText("source_net", "any · 198.18.102.0/24")}
            {ruleText("destination_net", "198.18.110.61")}
            {!portless && ruleText("destination_port", "443")}
            <div className="sm:col-span-2">{ruleText("description", t("guarded_change.ui.descriptionPlaceholder"))}</div>
            <YesNo label={fieldLabel(t, "enabled")} value={fields.enabled} changing={changing} onChange={v => setFields({ ...fields, enabled: v })} />
            <YesNo label={fieldLabel(t, "log")} value={fields.log} changing={changing} onChange={v => setFields({ ...fields, log: v })} />
          </div>
          <details className="text-sm"><summary className="cursor-pointer text-slate-600">{t("guarded_change.ui.advanced")}</summary>
            <div className="mt-2 grid grid-cols-1 gap-3 sm:grid-cols-3">
              <YesNo label={fieldLabel(t, "quick")} value={fields.quick} changing={changing} onChange={v => setFields({ ...fields, quick: v })} hint={t("guarded_change.ui.quickHint")} />
              {ruleSel("statetype", [["keep", "keep state"], ["sloppy", "sloppy state"], ["modulate", "modulate state"], ["synproxy", "synproxy state"], ["none", "none"]])}
              {ruleText("sequence", "")}
            </div></details>
          {fields.interface === FLOAT_MULTI && <fieldset className="rounded-lg border border-slate-200 p-2" data-testid="gc-floating-ifaces">
            <legend className="px-1 text-sm text-slate-600">{t("guarded_change.ui.ifaceFloatingPick")}</legend>
            <div className="flex flex-wrap gap-3">{ifaceChoices.map(([v, l]) => <label key={v} className="flex items-center gap-1 text-sm">
              <input type="checkbox" checked={multiIf.includes(v)} onChange={e => setMultiIf(e.target.checked ? [...multiIf, v] : multiIf.filter(x => x !== v))} />{l}</label>)}</div>
          </fieldset>}
          {ruleWarnings.map(w => <p key={w} className="rounded bg-amber-50 p-2 text-sm text-amber-900">{w}</p>)}
          <p className="text-xs text-slate-500">{t("guarded_change.ui.ruleScopeHint")}</p>
        </>}
        {kind === "delete" && <p className="text-sm text-slate-600">{t("guarded_change.deleteHint")}</p>}
        {kind === "alias" && aliasName && <FieldGroup label={t("guarded_change.aliasContent")} hint={t("guarded_change.aliasHint")}><textarea className="w-full rounded-md border border-slate-300 p-2 font-mono text-sm" rows={5} value={aliasContent} onChange={e => setAliasContent(e.target.value)} /></FieldGroup>}
        {kind === "route" && (routeOp === "delete" ? <p className="text-sm text-slate-600">{t("guarded_change.routeDeleteHint")}</p>
          : (routeOp === "add" || routeUuid) && <div className="grid grid-cols-1 gap-3 sm:grid-cols-4">
            {text(fieldLabel(t, "network"), route.network, v => setRoute({ ...route, network: v }), routeOp === "set" ? t("guarded_change.unchanged") : "198.51.100.0/24 · 2001:db8:1::/64")}
            <FieldGroup label={fieldLabel(t, "gateway")}><Select value={route.gateway ?? ""} onChange={e => setRoute({ ...route, gateway: e.target.value })}><option value="">{routeOp === "set" ? t("guarded_change.unchanged") : "–"}</option>{(net?.gateways ?? []).filter(g => !g.disabled && (!route.network ? true : route.network.includes(":") ? g.ip_protocol === "inet6" : g.ip_protocol !== "inet6")).map(g => <option key={g.name} value={g.name}>{g.name} ({g.address})</option>)}</Select></FieldGroup>
            {text(fieldLabel(t, "descr"), route.descr, v => setRoute({ ...route, descr: v }), routeOp === "set" ? t("guarded_change.unchanged") : "")}
            <YesNo label={fieldLabel(t, "enabled")} value={route.enabled} changing={routeOp === "set"} onChange={v => setRoute({ ...route, enabled: v })} />
          </div>)}
        {kind === "gateway" && (gwOp === "delete" ? <p className="text-sm text-slate-600">{t("guarded_change.gwDeleteHint")}</p>
          : (gwOp === "add" || gwUuid) && <><div className="grid grid-cols-1 gap-3 sm:grid-cols-4">
            {(gwOp === "add" ? ["name", "interface", "gateway", "descr", "priority"] : ["gateway", "descr", "priority"]).map(f =>
              text(fieldLabel(t, f === "gateway" ? "gateway_address" : f), gw[f], v => setGw({ ...gw, [f]: v }), gwOp === "set" ? t("guarded_change.unchanged") : f === "gateway" ? "198.18.110.1" : ""))}
            <YesNo label={fieldLabel(t, "defaultgw")} value={gw.defaultgw} changing={gwOp === "set"} onChange={v => setGw({ ...gw, defaultgw: v })} />
            <YesNo label={fieldLabel(t, "disabled")} value={gw.disabled} changing={gwOp === "set"} onChange={v => setGw({ ...gw, disabled: v })} />
          </div><p className="text-xs text-slate-500">{t("guarded_change.gwHint")}</p></>)}
        {kind === "interface" && ifName && ifOp === "remove" && <p className="text-sm text-slate-600">{t("guarded_change.ifRemoveHint")}</p>}
        {kind === "vlan" && vlanOp === "delete" && <p className="text-sm text-slate-600">{t("guarded_change.vlanDeleteHint")}</p>}
        {kind === "interface" && ifName && ifOp === "set" && <><FieldGroup label={t("guarded_change.ifNewAddress")}><Input value={ifAddr} placeholder="198.18.30.1/24" onChange={e => setIfAddr(e.target.value)} /></FieldGroup>
          <p className="text-xs text-slate-500">{t("guarded_change.ifHint")}</p></>}
        {kind === "vlan" && vlanOp === "add" && <><div className="grid grid-cols-1 gap-3 sm:grid-cols-4">
          {(["parent", "tag", "ipaddr", "descr"] as const).map(f => text(f === "ipaddr" ? t("guarded_change.ifNewAddress") : fieldLabel(t, f === "parent" ? "vlan_parent" : f === "tag" ? "vlan_tag" : f), vlan[f], v => setVlan({ ...vlan, [f]: v }), f === "ipaddr" ? "198.18.40.1/24" : f === "tag" ? "40" : f === "parent" ? "vtnet1" : ""))}
        </div><p className="text-xs text-slate-500">{t("guarded_change.vlanHint")}</p></>}
        {kind === "vip" && (vipOp === "delete" ? <p className="text-sm text-slate-600">{t("guarded_change.vipDeleteHint")}</p>
          : (vipOp === "add" || vipUuid) && <><div className="grid grid-cols-1 gap-3 sm:grid-cols-4">
            {vipOp === "add" && <FieldGroup label={fieldLabel(t, "mode")}><Select value={vip.mode ?? "carp"} onChange={e => setVip({ ...vip, mode: e.target.value })}><option value="carp">CARP</option><option value="ipalias">IP alias</option></Select></FieldGroup>}
            {vipOp === "add" && <FieldGroup label={fieldLabel(t, "interface")}><Select value={vip.interface ?? ""} onChange={e => setVip({ ...vip, interface: e.target.value })}>{ifaceChoices.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</Select></FieldGroup>}
            {(vipOp === "add" ? ["subnet", "subnet_bits", ...(vip.mode === "carp" ? ["vhid", "advskew", "password"] : []), "descr"] : ["subnet", "subnet_bits", "advskew", "descr"]).map(f =>
              text(fieldLabel(t, f === "subnet" ? "vip_address" : f), vip[f], v => setVip({ ...vip, [f]: v }), vipOp === "set" ? t("guarded_change.unchanged") : f === "subnet" ? "198.18.102.56" : f === "password" ? t("guarded_change.vipPasswordAuto") : "", f === "password" ? "password" : "text"))}
          </div><p className="text-xs text-slate-500">{t("guarded_change.vipHint")}</p></>)}
        {kind === "wireguard" && (wgOp === "delete" ? <p className="text-sm text-slate-600">{t("guarded_change.wgDeleteHint")}</p>
          : (wgOp === "add" || wgUuid) && <><div className="grid grid-cols-1 gap-3 sm:grid-cols-4">
            {(["name", "pubkey", "tunneladdress", "serveraddress", "serverport", "keepalive"] as const).map(f =>
              text(fieldLabel(t, f), peer[f], v => setPeer({ ...peer, [f]: v }), wgOp === "set" ? t("guarded_change.unchanged") : f === "tunneladdress" ? "198.18.206.2/32" : ""))}
            <YesNo label={fieldLabel(t, "enabled")} value={peer.enabled} changing={wgOp === "set"} onChange={v => setPeer({ ...peer, enabled: v })} />
          </div><p className="text-xs text-slate-500">{t("guarded_change.wgHint")}</p></>)}
        {(kind === "route" || kind === "wireguard" || kind === "interface" || kind === "gateway" || kind === "vip" || pkg.some(p => p.type === "route" || p.type === "wireguard_peer" || p.type === "interface_ip" || p.type === "gateway" || p.type === "vip")) && <label className="flex items-start gap-2 rounded-lg bg-amber-50 p-2 text-sm text-slate-700">
          <input type="checkbox" className="mt-1" checked={mgmtAck} onChange={e => setMgmtAck(e.target.checked)} />
          <span><span className="font-medium">{t("guarded_change.mgmtAck")}</span> – {t("guarded_change.mgmtAckHint")}</span></label>}
      </fieldset>;

  const applyBody = <>
      <fieldset disabled={disabled || busy} className="space-y-3">
        <p className="text-sm text-slate-500">{t(basic ? "guarded_change.basic.waiting" : "guarded_change.ui.applyHint")}</p>
        <StartNotes hostId={hostId} profileId={profileId} basic={basic} change={parts.length >= 2 ? { type: "changeset", op: "apply", parts } : incomplete ? null : build()} />
        <div className="flex flex-wrap gap-2">
          {!basic && <Button variant="outline" onClick={showPreview} loading={pvBusy} disabled={!profileId || incomplete}>{t("guarded_change.preview")}</Button>}
          {(!step || parts.length < 2) && <Button onClick={() => start(false, parts)} loading={busy} disabled={!ready || (step ? parts.length !== 1 : incomplete || pkg.length > 0)}>{t(approval.requires([hostId], areaOfGuardedChange((step && parts[0]?.type) || KIND_TYPE[kind])) ? "guarded_change.startWithApproval" : "guarded_change.start")}</Button>}
          {!rulesOnly && <Button variant="outline" onClick={addToPkg} disabled={incomplete || pkg.length >= PKG_MAX - (step ? 1 : 0)}>{t("guarded_change.pkgAdd")}</Button>}
        </div>
        {preview && <PreviewView p={preview} onAdopt={adoptProbe} />}
        {(step ? parts.length > 1 : pkg.length > 0) && <div className="rounded-lg border border-sky-200 bg-sky-50 p-3">
          <h4 className="mb-1 text-sm font-semibold text-slate-800">{t("guarded_change.pkgTitle", { n: String(parts.length) })}</h4>
          <p className="mb-2 text-xs text-slate-600">{t("guarded_change.pkgHint")}</p>
          <ol className="mb-2 list-decimal space-y-1 pl-5 text-sm">{parts.map((p, i) => <li key={i}>{changeLabel(p, t)}
            {i < pkg.length && <button type="button" className="ml-2 text-xs text-sky-700 underline" onClick={() => setPkg(pkg.filter((_, j) => j !== i))}>{t("guarded_change.pkgRemove")}</button>}</li>)}</ol>
          <Button onClick={() => start(true, parts)} loading={busy} disabled={!ready || parts.length < 2}>{t(approval.requires([hostId], parts.map(p => areaOfGuardedChange(p.type))) ? "guarded_change.pkgStartWithApproval" : "guarded_change.pkgStart", { n: String(parts.length) })}</Button>
          {parts.length < 2 && <span className="ml-2 text-xs text-slate-500">{t("guarded_change.pkgNeedTwo")}</span>}
        </div>}
      </fieldset>
      {disabled && <p className="mt-2 text-sm text-slate-500">{t("guarded_change.startDisabled")}</p>}
      {okMsg && <p role="status" className="mt-2 text-sm text-emerald-700">{okMsg}</p>}
      {msg && <p role="alert" className="mt-2 text-sm text-red-600">{msg}</p>}
      {disabled && <p className="mt-2 text-sm text-slate-500">{t("guarded_change.startDisabled")}</p>}
      {okMsg && <p role="status" className="mt-2 text-sm text-emerald-700">{okMsg}</p>}
      {msg && <p role="alert" className="mt-2 text-sm text-red-600">{msg}</p>}
  </>;

  const dialog = profileDialog && <ProfileModal hostId={hostId} profile={profileDialog.profile} readOnly={readOnlyProfiles} onClose={() => setProfileDialog(null)}
    onSaved={p => { setProfileDialog(null); setProfileId(p.id); setChosenLevel("full"); onProfilesChanged(); }} />;

  if (!step) return <div className="space-y-4">
    <Step n={1} title={t("guarded_change.basic.protection")} done={ready}>{protectionBody}</Step>
    <Step n={2} title={t("guarded_change.ui.stepChange")}>{changeBody}</Step>
    <Step n={3} title={t("guarded_change.ui.stepApply")}>{applyBody}</Step>
    {dialog}
  </div>;

  const at = CHANGE_STEPS.indexOf(step);
  const nextBlocked = step === "details" ? incomplete && !pkg.length : step === "test" ? !ready : false;
  return <div className="space-y-4">
    <Card className="p-4 sm:p-5">
      {step === "type" && <div className="space-y-4">
        {kindGroups.map(g => <fieldset key={g.group}>
          <legend className="mb-2 text-sm font-medium text-slate-500">{t(`guarded_change.ui.kindGroup.${g.group}`)}</legend>
          <div className="flex flex-wrap gap-2">{g.kinds.map(k => <Button key={k} variant={k === kind ? "primary" : "outline"} aria-pressed={k === kind}
            onClick={() => { if (k !== kind) pickKind(k); onGo?.("details"); }}>{t(KIND_LABEL[k])}{EXPERIMENTAL_KINDS.has(k) ? ` (${t("guarded_change.ui.experimental")})` : ""}</Button>)}</div>
        </fieldset>)}
        {moreKindsHint}
        {rulesOnlyHint}
      </div>}
      {step === "details" && <><h2 className="mb-3 text-base font-semibold text-slate-800">{t(KIND_LABEL[kind])}</h2>{changeBody}</>}
      {step === "test" && protectionBody}
      {step === "review" && (parts.length === 0
        ? <p className="text-sm text-slate-600">{t("guarded_change.basic.nothingYet")}</p>
        : <div className="space-y-3">
          {parts.length < 2 && <p className="text-base font-medium text-slate-800">{changeLabel(parts[0], t)}</p>}
          <p className="text-sm text-slate-600">{basic ? t("guarded_change.basic.level") : `${t("guarded_change.basic.levelFull")} · ${profile?.name ?? ""}`}</p>
          {applyBody}
        </div>)}
    </Card>
    <div className="flex flex-wrap justify-between gap-2">
      {at > 0 ? <Button variant="outline" onClick={() => onGo?.(CHANGE_STEPS[at - 1])}>{t("guarded_change.basic.back")}</Button> : <span />}
      {at > 0 && at < CHANGE_STEPS.length - 1 && <Button disabled={nextBlocked} onClick={() => onGo?.(CHANGE_STEPS[at + 1])}>{t("guarded_change.basic.next")}</Button>}
    </div>
    {dialog}
  </div>;
}

/** The firewall writes its preview notes in English; known ones get a translation key, anything else is shown as is. */
const PREVIEW_NOTES: Record<string, string> = {
  "a new network: no existing connection is affected": "guarded_change.previewNote.newNet",
  "connections to the old address end with the change": "guarded_change.previewNote.oldAddr",
  "active management connections use this network": "guarded_change.previewNote.mgmtNet",
  "active management connections arrive on this address": "guarded_change.previewNote.mgmtAddr",
  "the rule does not exist": "guarded_change.previewNote.noRule",
  "the gateway does not exist": "guarded_change.previewNote.noGateway",
  "the virtual IP does not exist": "guarded_change.previewNote.noVip",
  "the position in the loaded ruleset cannot be told (no MVC rule to anchor on)": "guarded_change.previewNote.noPosition",
  "the rule is not 'quick': the last matching rule decides - takeover not analysed": "guarded_change.previewNote.notQuick",
  "floating: the rule is loaded before all interface rules": "guarded_change.previewNote.floating",
  "the configuration still names the interface: Guarded Change refuses the deletion": "guarded_change.previewNote.stillNamed",
  "connections into this network end with the change": "guarded_change.previewNote.netGone",
};

/** B5.6: the impact preview of a change - computed by the firewall from its loaded ruleset and state table. */
export function PreviewView({ p, onAdopt }: { p: GuardedChangePreview; onAdopt: (probe: GuardedChangeProbe) => void }) {
  const { t, ts } = useLanguage();
  const dec = (d: string) => t(`guarded_change.previewDecision.${d}`);
  const note = (n: string) => {
    const out = /^outbound: the rule decides traffic LEAVING the firewall on (.+) - the post-tests show its effect only if the test flow leaves there$/.exec(n);
    if (out) return t("guarded_change.previewNote.outbound", { ifaces: out[1] === "every interface" ? t("guarded_change.previewNote.everyIface") : out[1] });
    return PREVIEW_NOTES[n] ? t(PREVIEW_NOTES[n]) : ts(n);
  };
  return <div className="rounded-lg border border-violet-200 bg-violet-50 p-3 text-sm" data-testid="gc-preview">
    <h4 className="mb-2 font-semibold text-slate-800">{t("guarded_change.previewTitle")}</h4>
    {!p.supported && <p className="text-slate-600">{(p.notes ?? []).map(note).join(" ")}</p>}
    {p.supported && p.type === "changeset" && <div className="space-y-2">{(p.parts ?? []).map((x, i) => <div key={i} className="rounded border border-violet-100 bg-white p-2">
      <p className="text-xs font-medium text-slate-500">{t("guarded_change.proofPart", { n: String(i + 1), type: partTypeLabel(x.type ?? "rule", t) })}</p><PreviewView p={x} onAdopt={onAdopt} /></div>)}</div>}
    {p.supported && p.type === "alias" && <div className="space-y-1">
      <p>{t("guarded_change.previewAlias", { added: (p.added ?? []).join(", ") || "–", removed: (p.removed ?? []).join(", ") || "–" })}</p>
      {(p.used_by ?? []).length > 0 && <p>{t("guarded_change.previewAliasUsed", { rules: (p.used_by ?? []).map(u => `${u.name} (${dec(u.decision)})`).join("; ") })}</p>}
    </div>}
    {p.supported && p.type === "route" && <ul className="list-disc pl-5">{(p.routes ?? []).map((r, i) => <li key={i}>{t("guarded_change.previewRoute", { when: t(`guarded_change.previewWhen.${r.when}`), net: r.network, via: r.via ?? t("guarded_change.previewNoRoute"), now: r.now ?? "–" })}</li>)}</ul>}
    {p.supported && p.type === "interface_ip" && <p>{t("guarded_change.previewIfIp", { iface: p.interface ?? "", old: p.old ?? "–", new: p.new ?? t("guarded_change.ifRemoved") })}</p>}
    {p.supported && p.type === "vlan_interface" && <p>{p.op === "delete" ? t("guarded_change.previewVlanDelete", { device: p.device ?? "", net: p.old ?? "–" }) : t("guarded_change.previewVlan", { device: p.device ?? "", net: p.new ?? "" })}</p>}
    {p.supported && p.type === "wireguard_peer" && <div className="space-y-1">
      <ul className="list-disc pl-5">{(p.routes ?? []).map((r, i) => <li key={i}>{r.network}: {r.before ? t("guarded_change.previewTunnel") : "–"} → <b>{r.after ? t("guarded_change.previewTunnel") : "–"}</b></li>)}</ul>
      {p.endpoint && p.endpoint.before !== p.endpoint.after && <p>{t("guarded_change.previewEndpoint", { before: p.endpoint.before ?? "–", after: p.endpoint.after ?? "–" })}</p>}</div>}
    {p.supported && p.type === "gateway" && <div className="space-y-1">
      {p.default && p.default.before !== p.default.after && <p className="font-medium">{t("guarded_change.previewDefault", { before: p.default.before ?? "–", after: p.default.after ?? "–" })}</p>}
      <ul className="list-disc pl-5">{(p.routes ?? []).map((r, i) => <li key={i}>{r.network}: {r.before ?? "–"} → <b>{r.after ?? "–"}</b></li>)}</ul></div>}
    {p.supported && p.type === "vip" && <p>{t("guarded_change.previewVip", { address: p.address ?? "", mode: p.mode ?? "", vhid: p.vhid ?? "–" })}</p>}
    {p.supported && (p.management_peers ?? []).length > 0 && <p className="text-amber-800">{t("guarded_change.previewMgmt", { peers: (p.management_peers ?? []).join(", ") })}</p>}
    {p.supported && p.type !== "changeset" && <div className="space-y-2">
      {p.shadow && <p className="text-red-700">{t("guarded_change.previewShadow", { name: p.shadow.name, decision: dec(p.shadow.decision) })}</p>}
      {(p.takes_over ?? []).length > 0 ? <div><p className="font-medium">{t("guarded_change.previewTakesOver")}</p>
        <ul className="list-disc pl-5">{(p.takes_over ?? []).map((x, i) => <li key={i}>{x.name}: {dec(x.decision)} → <b>{dec(x.becomes)}</b> <span className="text-xs text-slate-500">({t(`guarded_change.previewExtent.${x.extent}`)})</span></li>)}</ul></div>
        : !p.falls_back && (!p.type || p.type === "rule") && <p className="text-slate-600">{t("guarded_change.previewNoTakeover")}</p>}
      {p.falls_back && <p>{t("guarded_change.previewFallsBack", { name: p.falls_back.name, decision: dec(p.falls_back.decision) })}{p.falls_back.extent === "maybe" ? ` (${t("guarded_change.previewExtent.maybe")})` : ""}</p>}
      {p.live && <p>{p.live.connections > 0 ? t("guarded_change.previewLive", { n: String(p.live.connections), hosts: String(p.live.hosts) }) : t("guarded_change.previewLiveNone")}
        {p.live.maybe > 0 && ` ${t("guarded_change.previewLiveMaybe", { n: String(p.live.maybe) })}`}
        {p.live.sample.length > 0 && <details className="mt-1"><summary className="cursor-pointer text-xs text-slate-500">{t("guarded_change.previewLiveSample")}</summary>
          <ul className="font-mono text-xs">{p.live.sample.map((x, i) => <li key={i}>{x}</li>)}</ul></details>}</p>}
      {(p.probes ?? []).map(pr => <p key={pr.id} className="flex flex-wrap items-center gap-2">{t("guarded_change.previewProbe", { probe: `${pr.kind} ${pr.dst}${pr.port ? `:${pr.port}` : ""} → ${pr.expect}` })}
        <Button variant="outline" onClick={() => onAdopt(pr)}>{t("guarded_change.previewAdopt")}</Button></p>)}
      {(p.notes ?? []).map((n, i) => <p key={i} className="text-xs text-slate-500">{note(n)}</p>)}
    </div>}
  </div>;
}

/** B5.5: one CARP VIP on two firewalls in ONE linked operation (one window, confirmed only together, exactly one MASTER). */
export function CarpPair({ hostId, hosts, profiles, disabled, onStarted }: { hostId: string; hosts: Host[]; profiles: GuardedChangeProfile[]; disabled: boolean; onStarted: () => void }) {
  const { t, ts, errorMessage } = useLanguage();
  const approval = useApproval();
  const [partner, setPartner] = useState("");
  const [profA, setProfA] = useState("");
  const [profB, setProfB] = useState("");
  const [f, setF] = useState<Record<string, string>>({ interface: "opt2", subnet: "", subnet_bits: "24", vhid: "" });
  const [msg, setMsg] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [rollouts, setRollouts] = useState<GuardedChangeRollout[]>([]);
  const key = useRef(newKey());
  const mine = profiles.filter(p => p.host_id === hostId);
  const theirs = profiles.filter(p => p.host_id === partner);
  useEffect(() => { setProfA(mine[0]?.id ?? ""); }, [hostId, mine.map(p => p.id).join()]);
  useEffect(() => { setProfB(theirs[0]?.id ?? ""); }, [partner, theirs.map(p => p.id).join()]);
  useEffect(() => { api.guardedChangeRollouts().then(r => setRollouts(r.filter(x => x.mode === "linked").slice(0, 5))).catch(() => setRollouts([])); }, [busy]);
  async function start() {
    setBusy(true); setMsg(null);
    try {
      // the partner address on the same interface: the VHID may already be heard from it (it is the other CARP node)
      const [na, nb] = await Promise.all([api.getHostNetwork(hostId), api.getHostNetwork(partner)]);
      const addrOf = (n: HostNetwork) => n.interfaces.find(i => i.identifier === f.interface)?.addresses.find(a => a.address && !a.address.includes(":"))?.address?.split("/")[0] ?? "";
      const pw = Array.from(crypto.getRandomValues(new Uint8Array(18)), b => b.toString(16).padStart(2, "0")).join("");
      const vip = (skew: string) => ({ mode: "carp", interface: f.interface, subnet: f.subnet, subnet_bits: f.subnet_bits, vhid: f.vhid, advskew: skew, password: pw, descr: `${t("guarded_change.carpPairDescr")} ${f.vhid}` });
      const body = { name: `CARP ${f.subnet} VHID ${f.vhid}`, mode: "linked" as const, request_key: key.current, steps: [
        { profile_id: profA, change: { type: "vip" as const, op: "add" as const, vip: vip("0"), carp_partner: addrOf(nb) || undefined } },
        { profile_id: profB, change: { type: "vip" as const, op: "add" as const, vip: vip("100"), carp_partner: addrOf(na) || undefined } }] };
      const out = await approval.guard(() => api.guardedChangeRolloutStart(body));
      key.current = newKey();
      if (out.pending) { if (out.request) setMsg(t("guarded_change.approvalRequested")); return; }
      setMsg(t("guarded_change.carpPairStarted")); onStarted();
    } catch (e) { setMsg(errorMessage(e, "guarded_change.startFailed")); } finally { setBusy(false); }
  }
  const others = hosts.filter(h => h.id !== hostId);
  return <Card className="p-5">
    <p className="mb-3 text-sm text-slate-600">{t("guarded_change.carpPairHint")}</p>
    <fieldset disabled={disabled || busy} className="space-y-3">
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
        <FieldGroup label={t("guarded_change.carpPairMaster")}><Select value={profA} onChange={e => setProfA(e.target.value)}>{mine.map(p => <option key={p.id} value={p.id}>{p.name}</option>)}</Select></FieldGroup>
        <FieldGroup label={t("guarded_change.carpPairPartner")}><Select value={partner} onChange={e => setPartner(e.target.value)}><option value="">–</option>{others.map(h => <option key={h.id} value={h.id}>{h.name}</option>)}</Select></FieldGroup>
        <FieldGroup label={t("guarded_change.carpPairBackupProfile")}><Select value={profB} onChange={e => setProfB(e.target.value)}>{theirs.map(p => <option key={p.id} value={p.id}>{p.name}</option>)}</Select></FieldGroup>
      </div>
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-4">
        {(["interface", "subnet", "subnet_bits", "vhid"] as const).map(k => <FieldGroup key={k} label={fieldLabel(t, k === "subnet" ? "vip_address" : k)}><Input value={f[k] ?? ""} placeholder={k === "subnet" ? "198.18.30.56" : ""} onChange={e => setF({ ...f, [k]: e.target.value })} /></FieldGroup>)}
      </div>
      <p className="text-xs text-slate-500">{t("guarded_change.carpPairDetail")}</p>
      <Button onClick={start} loading={busy} disabled={!profA || !profB || !partner || !f.subnet || !f.vhid || !f.interface}>{t(approval.requires([hostId, partner], areaOfGuardedChange("vip")) ? "guarded_change.startWithApproval" : "guarded_change.carpPairStart")}</Button>
      {msg && <p role="status" className="text-sm text-slate-700">{msg}</p>}
      {rollouts.length > 0 && <div><h4 className="mb-1 text-sm font-semibold">{t("guarded_change.ui.recentPairs")}</h4><ul className="space-y-1 text-sm">{rollouts.map(r => <li key={r.id} className="flex flex-wrap items-center gap-2">
        <Badge tone={r.status === "completed" ? "success" : r.status === "running" ? "accent" : "danger"}>{t(`guarded_change.rolloutStatus.${r.status}`)}</Badge>
        <span>{r.name}</span>{r.stop_reason && <span className="text-xs text-slate-500">{ts(r.stop_reason)}</span>}</li>)}</ul></div>}
    </fieldset>
  </Card>;
}
