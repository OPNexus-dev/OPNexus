"use client";

import { useLanguage } from "@/components/LanguageProvider";
import { Badge } from "@/components/ui/Badge";
import { changeSections, ChangeHost, Change, Notice, routeGroup, showValue, tidyChanges } from "@/lib/approvalView";
import { ChevronDown } from "lucide-react";
import { fwChangeValue, fwFieldLabel } from "@/lib/fwAccounts";
import { natFieldLabel, natValue } from "@/lib/natReview";
import { useBreakpoint } from "@/lib/useBreakpoint";
import { NETWORK_FLAG_FIELDS, reviewValue } from "@/lib/reviewValue";
import { plainFieldName, vpnFieldLabel, vpnKindOfFields, vpnKindOfRoute, vpnValue, type VpnKind } from "@/lib/vpnReviewLabels";
import { deployMessageClass } from "@/lib/deployMessage";

const ACCOUNT_GROUPS = new Set(["fw_accounts", "fw_groups"]);
const NAT_GROUPS = new Set(["port_forward", "one_to_one", "npt", "outbound_nat"]);
const isEndpoint = (v: unknown) => typeof v === "object" && v !== null && !Array.isArray(v) && ("network" in v || "port" in v);

function Rows({ changes: all, network = false, create = false, vpn = null, group = "" }: { changes: Change[]; network?: boolean; create?: boolean; vpn?: VpnKind | null; group?: string }) {
  const { t, ts } = useLanguage();
  // A rule, alias or NAT field by the name the review dialogs use ("Source", "IP version"), never by the firewall's own key (RV19: enabled, ipprotocol, source_net, placement).
  // A VPN tunnel's fields come under the firewall's own dotted names ("server.port"): the same names the requester saw in the review dialog (RV21b A2). The request's route says which
  // kind it is; without it the first part of the name does. A dotted name nothing knows is shown as its last part in words, never raw.
  const tableKind = network ? null : vpn ?? vpnKindOfFields(all.map((c) => c.field));
  const label = (field: string) => {
    if (network) return t(`network.field.${field}`);
    if (tableKind) return vpnFieldLabel(t, tableKind, field, (f) => (f.includes(".") ? plainFieldName(t, f) : ts(f)));
    // RV23: the kind of the request decides which catalogue a shared name ("descr", "type") is read from: "Full name" belongs to an account, "NAT type" to a NAT rule, an alias has a plain "Type".
    if (ACCOUNT_GROUPS.has(group)) { const text = fwFieldLabel(t, field); return text !== field ? text : ts(field); }
    if (NAT_GROUPS.has(group)) { const text = natFieldLabel(t, field, group === "outbound_nat"); return text !== field ? text : ts(field); }
    if (group) {
      const shared = t(`fields.${field}`) !== `fields.${field}` ? t(`fields.${field}`) : null;
      const text = shared ?? (natFieldLabel(t, field) !== field ? natFieldLabel(t, field) : ts(field));
      return text.includes(".") && text === field ? plainFieldName(t, field) : text;
    }
    const own = fwFieldLabel(t, field) !== field ? fwFieldLabel(t, field) : natFieldLabel(t, field) !== field ? natFieldLabel(t, field) : ts(field);
    return own.includes(".") && own === field ? plainFieldName(t, field) : own;
  };
  // The changes of a firewall account or group carry their own value kinds (rights by name, a key count, a flag); every other kind shows the value as it is.
  const changes = network ? all : tidyChanges(all);
  // The e-mail address and the note of an account are left out for a reader who may not see them (RV3): the row says so instead of showing a dash.
  // A new object has no earlier value: the BEFORE column of a hidden row shows the same dash as any empty value, the word is for what is really hidden (RV4-V3).
  const hiddenWord = (c: Change, which: "before" | "after") => c.personal_hidden === true && !(create && which === "before");
  // RV25: the server hides a secret as the English word "[redacted]" (the redaction itself is unchanged); the reader sees a word of their language.
  const value = (c: Change, which: "before" | "after") => !c.personal_hidden && c[which] === "[redacted]" ? t("approvals.diff.secretHidden") : plainValue(c, which);
  const plainValue = (c: Change, which: "before" | "after") => c.personal_hidden ? (create && which === "before" ? showValue("") : t("approvals.diff.personalHidden")) : (!network && (c.names || c.kind === "count" || c.field === "priv" || c.field === "disabled") ? fwChangeValue(t, c, which) : tableKind ? vpnValue(t, c.field, c[which]) : NAT_GROUPS.has(group) || isEndpoint(c[which]) ? natValue(t, c.field, c[which]) : reviewValue(t, c.field, c[which], showValue(c[which]), network && NETWORK_FLAG_FIELDS.has(c.field)));
  const phone = useBreakpoint() === "phone";
  if (changes.length === 0) return <p className="text-sm text-slate-500">{t("approvals.diff.noChanges")}</p>;
  if (phone) {
    // A phone has no room for three columns: each change reads as a small block, the old value above the new one.
    return (
      <ul className="divide-y divide-slate-100 text-sm">
        {changes.map((c, i) => (
          <li key={`${c.field}:${i}`} className="py-2">
            <p className="font-medium text-slate-700">{label(c.field)}</p>
            <p className="break-words text-slate-500"><span className="text-xs uppercase tracking-wide">{t("approvals.diff.before")} </span><span className={hiddenWord(c, "before") ? undefined : "font-mono"}>{value(c, "before")}</span></p>
            <p className="break-words text-slate-900"><span className="text-xs uppercase tracking-wide text-slate-500">{t("approvals.diff.after")} </span><span className={hiddenWord(c, "after") ? undefined : "font-mono"}>{value(c, "after")}</span></p>
          </li>
        ))}
      </ul>
    );
  }
  return (
    <table className="w-full table-fixed text-left text-sm">
      <thead>
        <tr className="text-xs uppercase tracking-wide text-slate-500">
          <th scope="col" className="w-1/4 py-1.5 pr-2 font-medium">{t("approvals.diff.field")}</th>
          <th scope="col" className="py-1.5 pr-2 font-medium">{t("approvals.diff.before")}</th>
          <th scope="col" className="py-1.5 font-medium">{t("approvals.diff.after")}</th>
        </tr>
      </thead>
      <tbody>
        {changes.map((c, i) => (
          <tr key={`${c.field}:${i}`} className="border-t border-slate-100 align-top">
            <th scope="row" className="break-words py-2 pr-2 font-normal text-slate-700">{label(c.field)}</th>
            <td className={`break-words py-2 pr-2 text-slate-500${hiddenWord(c, "before") ? "" : " font-mono"}`}>{value(c, "before")}</td>
            <td className={`break-words py-2 text-slate-900${hiddenWord(c, "after") ? "" : " font-mono"}`}>{value(c, "after")}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function HostBlock({ host, collapsible, vpn, group }: { host: ChangeHost; collapsible: boolean; vpn: VpnKind | null; group: string }) {
  const { t, ts } = useLanguage();
  const head = (
    <>
      <strong className="break-words">{host.name}</strong>
      {host.action && <Badge tone="info">{t(`review.actions.${host.action}`) === `review.actions.${host.action}` ? host.action : t(`review.actions.${host.action}`)}</Badge>}
    </>
  );
  const body = (
    <div className="mt-2 space-y-2">
      {host.message && <p className={`break-words text-sm ${deployMessageClass(host.message)}`}>{ts(host.message)}</p>}
      {host.changes.length > 0 && <Rows changes={host.changes} create={host.action === "create"} vpn={vpn} group={group} />}
    </div>
  );
  // On a phone the changes of a firewall fold away (one line per firewall first), elsewhere they are all open.
  return collapsible ? (
    <details className="group rounded-xl border border-slate-200 p-3" data-testid="approval-host">
      <summary className="flex min-h-11 cursor-pointer flex-wrap items-center gap-2 text-sm [&::-webkit-details-marker]:hidden">
        {head}
        <span className="ml-auto flex items-center gap-1 text-xs text-slate-600">{t("approvals.diff.showChanges", { count: tidyChanges(host.changes).length })}<ChevronDown size={16} aria-hidden="true" className="transition-transform group-open:rotate-180" /></span>
      </summary>
      {body}
    </details>
  ) : (
    <div className="rounded-xl border border-slate-200 p-3" data-testid="approval-host">
      <div className="flex flex-wrap items-center gap-2 text-sm">{head}</div>
      {body}
    </div>
  );
}

/**
 * What a request would roll out, firewall by firewall, as field / before / after (R18, DESIGN-APPROVAL 9.3). The same picture for every
 * kind of request: the plans of the policy objects, the network change, and the kinds that only name their firewalls. A bulk request
 * has one section per object. `preview` is what the server sent (the live picture, or the one taken when the request was filed).
 */
export function ApprovalChangeTable({ preview, label, routeKey }: { preview: unknown; label?: string; routeKey?: string }) {
  const { t, ts } = useLanguage();
  const phone = useBreakpoint() === "phone";
  const sections = changeSections(preview);
  const vpn = vpnKindOfRoute(routeKey);
  const group = routeKey ? routeGroup(routeKey) : "";
  // Prose as the server wrote it, a code in the catalog of the network changes (the same words as in the dialog that filed the request).
  const noticeText = (n: Notice, kind: "blocks" | "risks" | "warnings") => {
    if (n.code) { const key = `network.${kind}.${n.code}`; const text = t(key, n.params); if (text !== key) return text; }
    return n.text ? ts(n.text) : n.code;
  };
  const empty = sections.every((s) => s.hosts.length === 0 && s.changes.length === 0 && s.warnings.length === 0 && s.blocks.length === 0 && s.risks.length === 0);
  if (empty) return <p className="text-sm text-slate-500">{t("approvals.diff.nothing")}</p>;
  return (
    <div className="space-y-4" role="group" aria-label={label ?? t("approvals.diff.title")}>
      {sections.map((s) => (
        <section key={s.key} className="space-y-2" aria-label={s.title ?? undefined}>
          {s.title && <h3 className="break-words text-sm font-semibold text-slate-800">{s.title}</h3>}
          {s.blocks.map((n, i) => <p key={`b${i}`} role="alert" className="rounded-lg bg-red-50 p-2 text-sm text-red-800">{noticeText(n, "blocks")}</p>)}
          {s.risks.map((n, i) => <p key={`r${i}`} className="rounded-lg bg-flame-50 p-2 text-sm text-flame-800">{noticeText(n, "risks")}</p>)}
          {s.warnings.map((n, i) => <p key={`w${i}`} className="rounded-lg bg-flame-50 p-2 text-sm text-flame-800">{noticeText(n, "warnings")}</p>)}
          {s.changes.length > 0 && <Rows changes={s.changes} network={s.network} vpn={vpn} group={group} />}
          {s.hosts.map((h) => <HostBlock key={h.key} host={h} collapsible={phone && h.changes.length > 0} vpn={vpn} group={group} />)}
        </section>
      ))}
    </div>
  );
}
