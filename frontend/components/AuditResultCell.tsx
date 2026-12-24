"use client";

import { AuditOperation } from "@/lib/api";
import { Badge } from "@/components/ui/Badge";
import { useLanguage } from "@/components/LanguageProvider";
import { auditLabel, auditTone } from "@/lib/audit";

/** The result of an operation in the list. An operation whose DNS/DHCP change a later entry took back says so on the collapsed row too (RV35); the time is in the tooltip
 *  and, in full, on the step inside. */
export function AuditResultCell({ op }: { op: AuditOperation }) {
  const { t, locale } = useLanguage();
  return (
    <span className="inline-flex flex-wrap items-center gap-1">
      <Badge tone={auditTone(op.result)}>{auditLabel(t, "status", op.result, op.kind)}</Badge>
      {op.undone_at && (
        <Badge tone="warning" title={t("network.undo.undoneOn", { when: new Date(op.undone_at).toLocaleString(locale) })} data-testid={`audit-row-undone-${op.correlation_id}`}>
          {t("audit.takenBackBadge")}
        </Badge>
      )}
    </span>
  );
}
