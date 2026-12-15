"use client";

// Two cards of the ISC move report that must not be overlooked (1.45 H5): the networks that have NO DHCP after the move (b), and the list of special cases
// that need a person (d). Both are read only. The names in the list are host names from the ISC configuration, never MAC addresses; they come with the report
// also for an account without `hosts.leases` (a name in the configuration is not a lease). The list is printable: the page prints as it stands.
import { useLanguage } from "@/components/LanguageProvider";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { MigrationReport, noDhcpInterfaces } from "@/lib/dhcpMigration";
import { Printer } from "lucide-react";

/** The interfaces that have ISC data but get no DHCP after the move: off in ISC, off on the firewall, or without link. A warning, shown whatever the filter says. */
export function NoDhcpCard({ report }: { report: MigrationReport }) {
  const { t } = useLanguage();
  const rows = noDhcpInterfaces(report);
  if (rows.length === 0) return null;
  return (
    <Card className="mb-4 border-[rgb(var(--tone-warning-text))] print:break-inside-avoid print:shadow-none" data-testid="migration-no-dhcp" role="alert">
      <h2 className="border-b border-slate-200 px-5 py-3 text-sm font-semibold text-[rgb(var(--tone-warning-text))]">{t("dhcp.migration.noDhcp.title", { n: rows.length })}</h2>
      <p className="px-5 pt-3 text-sm text-slate-700">{t("dhcp.migration.noDhcp.text")}</p>
      <ul className="space-y-1 px-5 py-3 text-sm text-slate-700">
        {rows.map((i) => (
          <li key={i.key} data-testid={`migration-no-dhcp-${i.key}`}>
            <span className="font-medium">{i.label || i.key}</span>{" "}
            <span className="font-mono text-xs text-slate-500">{i.key}{i.network ? ` · ${i.network}` : ""}</span>: {t(`dhcp.migration.reason.${i.no_dhcp}`)}
          </li>
        ))}
      </ul>
    </Card>
  );
}

/** The special cases the assistant cannot move (an assignment without address, an option without a usable number): what to do by hand, by host name. */
export function TodoCard({ report }: { report: MigrationReport }) {
  const { t } = useLanguage();
  if (report.todo.length === 0) return null;
  return (
    <Card className="mb-4 print:break-inside-avoid print:border-slate-400 print:shadow-none" data-testid="migration-todo">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 px-5 py-3">
        <h2 className="text-sm font-semibold text-slate-700">{t("dhcp.migration.todo.title", { n: report.todo_total })}</h2>
        <Button variant="outline" onClick={() => window.print()} className="print:hidden" data-testid="migration-todo-print"><Printer size={16} />{t("dhcp.migration.todo.print")}</Button>
      </div>
      <p className="px-5 pt-3 text-xs text-slate-500">{t("dhcp.migration.todo.text")}</p>
      <ul className="divide-y divide-slate-100 px-5 py-2 text-sm text-slate-700">
        {report.todo.map((x) => (
          <li key={x.item_id} className="py-1.5" data-testid="migration-todo-row">
            <div className="flex flex-wrap items-center gap-2">
              <span className={x.named ? "font-medium" : "font-mono text-xs"} data-testid="migration-todo-name">{x.name}</span>
              <Badge tone="neutral">{x.interface}</Badge>
              <Badge tone="warning">{t(`dhcp.migration.todo.category.${x.category}`)}</Badge>
            </div>
            <p className="mt-0.5 text-xs text-slate-600">{t(`dhcp.migration.reason.${x.reason}`)}</p>
          </li>
        ))}
      </ul>
      {report.todo_total > report.todo.length && <p className="border-t border-slate-100 px-5 py-2 text-xs text-slate-500" data-testid="migration-todo-more">{t("dhcp.migration.todo.more", { n: report.todo_total - report.todo.length })}</p>}
    </Card>
  );
}
