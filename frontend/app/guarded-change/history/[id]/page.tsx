"use client";

// One guarded change: what came of it and what there is to do. The evidence has its own page.
import Link from "next/link";
import { useParams } from "next/navigation";
import { Card } from "@/components/ui/Card";
import { Loading } from "@/components/ui/Loading";
import { useLanguage } from "@/components/LanguageProvider";
import { useReadOnlyFor } from "@/lib/useReadOnly";
import { GC_ROOT } from "@/lib/guardedChangeSubpages";
import { OperationDetail } from "@/components/guarded-change/OperationDetail";
import { useOperation } from "@/components/guarded-change/pages";

export default function OperationPage() {
  const { t } = useLanguage();
  const id = String(useParams()?.id ?? "");
  const readOnly = useReadOnlyFor("guarded_change.operate");
  const { ops, error, reload } = useOperation(id);
  return <div className="space-y-4">
    {error && <p role="alert" className="text-sm text-red-600">{error}</p>}
    {!ops ? !error && <Loading className="py-8">{t("guarded_change.loading")}</Loading>
      : <>{ops.length > 1 && <h2 className="text-lg font-semibold text-slate-800">{t("guarded_change.ui.linkedTitle", { n: String(ops.length) })}</h2>}
        {ops.map(o => <Card key={o.id} className="p-4"><OperationDetail op={o} readOnly={readOnly} onChanged={reload} part="summary" /></Card>)}</>}
    <p><Link className="text-sm font-medium text-sky-700 underline" href={`${GC_ROOT}/history`}>{t("guarded_change.basic.backToHistory")}</Link></p>
  </div>;
}
