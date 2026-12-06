"use client";

import { CheckCircle2, ExternalLink } from "lucide-react";
import Link from "next/link";
import { useReasonText } from "@/components/BlueprintBits";
import { useLanguage } from "@/components/LanguageProvider";
import { Button } from "@/components/ui/Button";
import { BlueprintRun } from "@/lib/blueprints";

/** Step 6: finished. What was made, what was linked, what was skipped and why, and where to go next. */
export function BlueprintDoneStep({ run }: { run: BlueprintRun }) {
  const { t } = useLanguage();
  const reasonText = useReasonText();
  const items = run.items ?? [];
  const made = items.filter((i) => i.action === "create" && i.status === "confirmed").length;
  const linked = items.filter((i) => i.status === "linked" || i.action === "link").length;
  const unchanged = items.filter((i) => i.action === "unchanged").length;
  const left = items.filter((i) => i.action === "not_applicable" || i.action === "manual" || i.status === "skipped");
  const manual = items.filter((i) => i.action === "manual");

  return (
    <div className="space-y-5">
      <p className="flex items-center gap-2 text-base font-medium text-emerald-700" role="status">
        <CheckCircle2 size={20} aria-hidden="true" />{t("blueprints.done.title", { host: run.host_name })}
      </p>
      <ul className="grid gap-2 text-sm sm:grid-cols-3">
        <li className="rounded-xl border border-slate-200 p-3"><strong className="block text-xl tabular-nums">{made}</strong>{t("blueprints.done.made")}</li>
        <li className="rounded-xl border border-slate-200 p-3"><strong className="block text-xl tabular-nums">{linked + unchanged}</strong>{t("blueprints.done.linked")}</li>
        <li className="rounded-xl border border-slate-200 p-3"><strong className="block text-xl tabular-nums">{left.length}</strong>{t("blueprints.done.skipped")}</li>
      </ul>
      {left.length > 0 && (
        <section aria-labelledby="bp-skipped" className="space-y-1">
          <h3 id="bp-skipped" className="text-base font-semibold text-slate-900">{t("blueprints.done.skippedTitle")}</h3>
          <ul className="space-y-1 text-sm text-slate-700">
            {left.map((i) => <li key={i.id} className="break-words"><strong>{i.object_label}</strong>{i.reason ? `: ${reasonText(i.reason)}` : ""}</li>)}
          </ul>
        </section>
      )}
      {manual.length > 0 && (
        <p className="rounded-lg bg-slate-50 p-3 text-sm text-slate-700">
          {t("blueprints.done.vpnNote")}{" "}
          <Link href="/ipsec" className="underline">IPsec</Link>{" · "}<Link href="/openvpn" className="underline">OpenVPN</Link>{" · "}<Link href="/wireguard" className="underline">WireGuard</Link>
        </p>
      )}
      <div className="flex flex-wrap items-center gap-3">
        {run.host_id && <Button href={`/hosts/${run.host_id}`}>{t("blueprints.done.openHost")}</Button>}
        <Button variant="outline" href="/audit"><ExternalLink size={14} aria-hidden="true" />{t("blueprints.done.report")}</Button>
        <Button variant="ghost" href="/blueprints/run/new">{t("blueprints.done.another")}</Button>
      </div>
    </div>
  );
}
