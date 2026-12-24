"use client";

import Link from "next/link";
import { ShieldCheck } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { BaselinesFrame } from "@/components/baselines/BaselinesFrame";
import { useWhen } from "@/components/baselines/BaselineBits";
import { useLanguage } from "@/components/LanguageProvider";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { EmptyState } from "@/components/ui/EmptyState";
import { Loading } from "@/components/ui/Loading";
import { ScrollCard } from "@/components/ui/ScrollCard";
import { Table, TBody, TD, TH, THead, TRow } from "@/components/ui/Table";
import { api } from "@/lib/api";
import { BaselineHistoryItem } from "@/lib/baselines";

/** Baselines, history (1.47, A-5): every baseline of every firewall, newest first, with who approved it and who ended it. No content of a configuration. */
export default function BaselineHistoryPage() {
  return <BaselinesFrame active="history">{(allowed) => <History allowed={allowed} />}</BaselinesFrame>;
}

function History({ allowed }: { allowed: boolean }) {
  const { t, errorMessage } = useLanguage();
  const when = useWhen();
  const [items, setItems] = useState<BaselineHistoryItem[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const load = useCallback(() => {
    api.getBaselineHistory().then((d) => { setItems(d.items); setError(null); }).catch((e) => setError(errorMessage(e, "baselines.history.failed")));
  }, [errorMessage]);
  useEffect(() => { if (allowed) load(); }, [allowed, load]);
  if (error) return <div><p role="alert" className="text-sm text-[rgb(var(--tone-danger-text))]">{error}</p><Button variant="ghost" onClick={load}>{t("baselines.retry")}</Button></div>;
  if (!items) return <Card className="p-6"><Loading>{t("baselines.loading")}</Loading></Card>;
  if (items.length === 0) return <EmptyState icon={ShieldCheck} title={t("baselines.history.empty")} />;
  return (
    <ScrollCard>
      <Table aria-label={t("baselines.history.title")}>
        <THead>
          <tr>
            <TH>{t("baselines.history.firewall")}</TH><TH>{t("baselines.history.approvedAt")}</TH><TH>{t("baselines.history.approvedBy")}</TH>
            <TH>{t("baselines.history.note")}</TH><TH>{t("baselines.history.ended")}</TH>
          </tr>
        </THead>
        <TBody>
          {items.map((h) => (
            <TRow key={h.id}>
              <TD><Link href={`/baselines/${h.host_id}`} className="font-medium text-slate-900 hover:underline">{h.host_name ?? h.host_id}</Link></TD>
              <TD className="whitespace-nowrap">{when(h.approved_at)}</TD>
              <TD>{h.approved_by}</TD>
              <TD className="break-words text-slate-600">{h.note ?? ""}</TD>
              <TD>{h.active ? <Badge tone="success">{t("baselines.history.active")}</Badge> : t("baselines.history.endedBy", { time: when(h.deactivated_at), name: h.deactivated_by ?? "" })}</TD>
            </TRow>
          ))}
        </TBody>
      </Table>
    </ScrollCard>
  );
}
