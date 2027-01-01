"use client";

// Shared pieces of the Guarded Change page: labels, tones, the countdown and the yes/no field.
import { useEffect, useState } from "react";
import { BadgeTone } from "@/components/ui/Badge";
import { Badge } from "@/components/ui/Badge";
import { FieldGroup, Select } from "@/components/ui/Field";
import { useLanguage } from "@/components/LanguageProvider";
import { SegmentedControl } from "@/components/ui/SegmentedControl";
import { GuardedChangeCapability, GuardedChangeChange, GuardedChangeLevel, GuardedChangeOperation, GuardedChangePreflight, GuardedChangeProbe, GuardedChangeProtection } from "@/lib/api";

export type T = (k: string, v?: Record<string, string>) => string;

export const OUTCOME_TONE: Record<string, BadgeTone> = {
  confirmed: "success", rolled_back: "info", conflict: "danger", failed: "danger", inconclusive: "warning", refused: "neutral",
};
export const VERDICT_TONE: Record<string, BadgeTone> = { PASS: "success", FAIL: "danger", INCONCLUSIVE: "warning" };
export const newKey = () => (typeof crypto !== "undefined" && "randomUUID" in crypto ? crypto.randomUUID() : String(Date.now()));
/** Soft warnings of the profile editor (r8, first hands-on test): a profile with one single "answered" probe, or one that kept the
 *  default port 443, fails (inconclusive) as soon as that target does not answer. Keys under guarded_change.ui. */
export function probeWarnings(probes: GuardedChangeProbe[]): Array<{ key: string; probe: string }> {
  const answered = probes.filter(p => p.expect === "answered");
  const out: Array<{ key: string; probe: string }> = [];
  if (answered.length === 1) out.push({ key: "probeWarnOnlyControl", probe: answered[0].id });
  for (const p of answered) if (p.kind === "tcp" && Number(p.port) === 443) out.push({ key: "probeWarnPort443", probe: p.id });
  return out;
}

export const emptyProbe = (): GuardedChangeProbe => ({ id: "tcp-443", kind: "tcp", dst: "", port: 443, mode: "connect", expect: "answered" });

/** The name a probe gets from what it checks (kept until a person types their own): tcp-18081, udp-53, ping-61, dns-example.com. */
export function autoProbeId(p: GuardedChangeProbe): string {
  const tail = (p.dst || "").split(/[.:]/).filter(Boolean).pop() ?? "";
  const raw = p.kind === "icmp" ? `ping-${tail || "ziel"}` : p.kind === "dns" ? `dns-${p.name || tail || "name"}` : `${p.kind}-${p.port ?? tail}`;
  return raw.replace(/[^A-Za-z0-9_-]+/g, "-").replace(/-+/g, "-").replace(/^-|-$/g, "").slice(0, 40) || p.kind;
}

/** A translation that falls back to `fallback` when the catalog has no entry (alarm codes the firewall may add later). */
export function tOr(t: T, key: string, fallback: string): string {
  const v = t(key);
  return v === key ? fallback : v;
}

/** The label of a form field (the plugin's field names stay the values sent; people read words). */
export const fieldLabel = (t: T, f: string) => tOr(t, `guarded_change.fieldName.${f}`, f);

export function changeLabel(c: GuardedChangeChange, t: T): string {
  if (c.type === "changeset") return `${t("guarded_change.opChangeset", { n: String(c.parts.length) })}: ${c.parts.map(p => changeLabel(p, t)).join(" + ")}`;
  if (c.type === "alias") return `${t("guarded_change.opAlias")} ${c.name}`;
  const word = (op: string) => t(`guarded_change.opWord.${op}`);
  if (c.type === "route") return `${t("guarded_change.opRoute")} (${word(c.op)}${c.route?.network ? ` ${c.route.network}` : ""})`;
  if (c.type === "vlan_interface") return c.op === "delete" ? `${t("guarded_change.opVlanDelete")} ${c.interface}` : `${t("guarded_change.opVlan")} ${c.parent}.${c.tag} ${c.ipaddr}/${c.subnet}`;
  if (c.type === "vip") return `${t("guarded_change.opVip")} (${word(c.op)}${c.vip?.subnet ? ` ${c.vip.subnet}` : ""}${c.vip?.vhid ? ` VHID ${c.vip.vhid}` : ""})`;
  if (c.type === "gateway") return `${t("guarded_change.opGateway")} (${word(c.op)}${c.gateway?.name ? ` ${c.gateway.name}` : ""})`;
  if (c.type === "wireguard_peer") return `${t("guarded_change.opWireguard")} (${word(c.op)})`;
  if (c.type === "interface_ip") return `${t("guarded_change.opInterface")} ${c.interface} → ${c.op === "remove" ? t("guarded_change.ifRemoved") : `${c.ipaddr}/${c.subnet}`}`;
  return c.op === "add" ? t("guarded_change.opAdd") : c.op === "delete" ? t("guarded_change.opDelete") : t("guarded_change.opSet");
}

const PART_TYPE: Record<string, string> = {
  rule: "partRule", alias: "opAlias", route: "opRoute", gateway: "opGateway", vip: "opVip", vlan_interface: "kindVlan",
  interface_ip: "opInterface", wireguard_peer: "opWireguard",
};
/** The kind of one part of a change set in words (the firewall's own name for anything unknown). */
export const partTypeLabel = (type: string, t: T): string => PART_TYPE[type] ? t(`guarded_change.${PART_TYPE[type]}`) : type;

/** Where a running operation stands, as one of five steps people can follow. */
export const RUN_STEPS = ["check", "pretest", "apply", "posttest", "confirm"] as const;
export function runStep(state: string): number {
  if (["queued", "preflight"].includes(state)) return 0;
  if (["pretest", "pretest_wait"].includes(state)) return 1;
  if (["arming", "linked_armed", "applying"].includes(state)) return 2;
  if (["posttest", "posttest_wait", "linked_wait"].includes(state)) return 3;
  return 4;
}

/** Basic protection: the steps a person follows (no tests; "keep" is theirs). */
export const BASIC_STEPS = ["check", "apply", "keep", "confirm"] as const;
export function basicStep(state: string): number {
  if (["queued", "preflight"].includes(state)) return 0;
  if (["arming", "applying"].includes(state)) return 1;
  if (state === "awaiting_keep") return 2;
  return 3;
}

/** What an operation came to, in the terms a person cares about. A proven rollback is the protection working ("undone"),
 *  never a red failure; "attention" is only what still needs somebody (a lock, a conflict, an unknown state). */
export type ResultKind = "running" | "kept" | "undone" | "nothing" | "attention";
export function resultKind(op: GuardedChangeOperation): ResultKind {
  if (op.state === "overdue" || op.state === "released") return "attention";
  if (op.state !== "done") return "running";
  if (op.holds_lock) return "attention";
  if (op.outcome === "confirmed") return "kept";
  if (op.change_state === "rolled_back") return "undone";
  if (op.change_state === "not_applied") return "nothing";
  return "attention";
}
export const RESULT_TONE: Record<ResultKind, BadgeTone> = { running: "accent", kept: "success", undone: "info", nothing: "neutral", attention: "danger" };

/** Which protection a new change starts with: with tests where a default test profile works on this firewall, else basic. */
export function defaultLevel(p: GuardedChangeProtection | null | undefined, hasProfile: boolean): GuardedChangeLevel {
  if (p && p.plugin === "ready") {
    if (p.full.possible) return "full";
    if (p.basic.possible) return "basic";
  }
  return hasProfile ? "full" : "basic";
}

/** Can this firewall give basic protection (the plugin says which levels it knows)? */
export const supportsBasic = (cap: GuardedChangeCapability | null | undefined) =>
  !!cap?.supported && !!(cap.info as { levels?: string[] } | undefined)?.levels?.includes("basic");

/** The one line "Protection": basic or with tests, and the honest limit of basic protection. */
export function LevelChoice({ value, onChange }: { value: GuardedChangeLevel; onChange: (v: GuardedChangeLevel) => void }) {
  const { t } = useLanguage();
  return <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
    <span className="text-sm font-medium text-slate-700">{t("guarded_change.basic.protection")}</span>
    <SegmentedControl label={t("guarded_change.basic.protection")} value={value} onChange={onChange}
      options={[{ value: "basic", label: t("guarded_change.basic.level") }, { value: "full", label: t("guarded_change.basic.levelFull") }]} />
    <span className="text-xs text-slate-500">{t(value === "basic" ? "guarded_change.basic.hint" : "guarded_change.basic.hintFull")}</span>
  </div>;
}

export function OutcomeBadges({ op }: { op: GuardedChangeOperation }) {
  const { t } = useLanguage();
  const undone = resultKind(op) === "undone";
  return <span className="inline-flex flex-wrap items-center gap-1">
    {op.state !== "done" && <Badge tone={op.state === "overdue" || op.state === "released" ? "danger" : "accent"}>{t(`guarded_change.state.${op.state}`)}</Badge>}
    {op.outcome && <Badge tone={undone ? "info" : OUTCOME_TONE[op.outcome] ?? "neutral"}>{t(undone ? "guarded_change.outcome.rolled_back" : `guarded_change.outcome.${op.outcome}`)}</Badge>}
    {op.holds_lock && op.state === "done" && <Badge tone="warning">{t("guarded_change.locked")}</Badge>}
  </span>;
}

export function Countdown({ until }: { until: string | null }) {
  const [now, setNow] = useState(Date.now());
  useEffect(() => { const id = setInterval(() => setNow(Date.now()), 1000); return () => clearInterval(id); }, []);
  if (!until) return null;
  const s = Math.round((new Date(until).getTime() - now) / 1000);
  return <span className={s < 30 ? "font-semibold text-red-700" : ""}>{s >= 0 ? `${s} s` : `−${-s} s`}</span>;
}

/** Yes/no for a "1"/"0" field: a checkbox when creating, a three-way choice (unchanged/yes/no) when changing. */
export function YesNo({ label, value, onChange, changing, hint }: { label: string; value: string | undefined; onChange: (v: string) => void; changing: boolean; hint?: string }) {
  const { t } = useLanguage();
  if (changing) {
    return <FieldGroup label={label} hint={hint}><Select value={value ?? ""} onChange={e => onChange(e.target.value)}>
      <option value="">{t("guarded_change.unchanged")}</option><option value="1">{t("guarded_change.yes")}</option><option value="0">{t("guarded_change.no")}</option></Select></FieldGroup>;
  }
  return <label className="flex items-center gap-2 self-end pb-2 text-sm text-slate-700" title={hint}>
    <input type="checkbox" checked={value === "1"} onChange={e => onChange(e.target.checked ? "1" : "0")} />{label}</label>;
}

export function PreflightView({ pf }: { pf: GuardedChangePreflight }) {
  const { t } = useLanguage();
  return <div className="mt-3 rounded-lg border border-slate-200 p-3 text-sm">
    <p className="font-medium">{pf.supported ? <Badge tone="success">{t("guarded_change.coverageOk")}</Badge> : <Badge tone="danger">{t("guarded_change.coverageNo")}</Badge>}
      {pf.iface_cidr && <span className="ml-2 text-slate-600">{pf.iface_cidr}</span>}</p>
    {pf.blockers.map((b, i) => <p key={`b${i}`} className="text-red-700"><code>{b.code}</code> {b.why ?? b.text ?? ""}</p>)}
    {pf.warnings.map((w, i) => <p key={`w${i}`} className="text-amber-800"><code>{w.code}</code> {w.why ?? w.text ?? ""}</p>)}
  </div>;
}
