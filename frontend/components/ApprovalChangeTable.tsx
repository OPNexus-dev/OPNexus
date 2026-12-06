"use client";

import { useLanguage } from "@/components/LanguageProvider";
import { Badge } from "@/components/ui/Badge";
import { changeSections, ChangeHost, Change, Notice, showValue } from "@/lib/approvalView";
import { useBreakpoint } from "@/lib/useBreakpoint";

function Rows({ changes, network = false }: { changes: Change[]; network?: boolean }) {
  const { t, ts } = useLanguage();
  const label = (field: string) => (network ? t(`network.field.${field}`) : ts(field));
  const phone = useBreakpoint() === "phone";
  if (changes.length === 0) return <p className="text-sm text-slate-500">{t("approvals.diff.noChanges")}</p>;
  if (phone) {
    // A phone has no room for three columns: each change reads as a small block, the old value above the new one.
    return (
      <ul className="divide-y divide-slate-100 text-sm">
        {changes.map((c, i) => (
          <li key={`${c.field}:${i}`} className="py-2">
            <p className="font-medium text-slate-700">{label(c.field)}</p>
            <p className="break-words text-slate-500"><span className="text-xs uppercase tracking-wide">{t("approvals.diff.before")} </span><span className="font-mono">{showValue(c.before)}</span></p>
            <p className="break-words text-slate-900"><span className="text-xs uppercase tracking-wide text-slate-500">{t("approvals.diff.after")} </span><span className="font-mono">{showValue(c.after)}</span></p>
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
            <td className="break-words py-2 pr-2 font-mono text-slate-500">{showValue(c.before)}</td>
            <td className="break-words py-2 font-mono text-slate-900">{showValue(c.after)}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function HostBlock({ host, collapsible }: { host: ChangeHost; collapsible: boolean }) {
  const { t, ts } = useLanguage();
  const head = (
    <>
      <strong className="break-words">{host.name}</strong>
      {host.action && <Badge tone="info">{t(`review.actions.${host.action}`) === `review.actions.${host.action}` ? host.action : t(`review.actions.${host.action}`)}</Badge>}
    </>
  );
  const body = (
    <div className="mt-2 space-y-2">
      {host.message && <p className="break-words text-sm text-red-700">{ts(host.message)}</p>}
      {host.changes.length > 0 && <Rows changes={host.changes} />}
    </div>
  );
  // On a phone the changes of a firewall fold away (one line per firewall first), elsewhere they are all open.
  return collapsible ? (
    <details className="rounded-xl border border-slate-200 p-3" data-testid="approval-host">
      <summary className="flex min-h-11 cursor-pointer flex-wrap items-center gap-2 text-sm [&::-webkit-details-marker]:hidden">{head}</summary>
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
export function ApprovalChangeTable({ preview, label }: { preview: unknown; label?: string }) {
  const { t, ts } = useLanguage();
  const phone = useBreakpoint() === "phone";
  const sections = changeSections(preview);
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
          {s.changes.length > 0 && <Rows changes={s.changes} network={s.network} />}
          {s.hosts.map((h) => <HostBlock key={h.key} host={h} collapsible={phone && h.changes.length > 0} />)}
        </section>
      ))}
    </div>
  );
}
