"use client";

// Helpers shared by the network pages (page.tsx, DnsPanel, DhcpPanel). Moved here unchanged from app/network/[tab]/page.tsx in 1.44 (WP-00),
// so the DNS and DHCP panels can live in their own files.
import { useLanguage } from "@/components/LanguageProvider";
import { MenuAction } from "@/components/ui/ActionMenu";
import { Button } from "@/components/ui/Button";
import { HostNetwork, NetworkAction, NetworkKind } from "@/lib/api";
import { Pencil, Plus, Trash2 } from "lucide-react";

// hostId/hostName are set when the dialog targets another node than the one on screen (transfer to a cluster partner).
export type Change = { kind: NetworkKind; action: NetworkAction; uuid?: string; preset?: Record<string, string>; hostId?: string; hostName?: string;
  /** The firewalls this dialog was handed on from ("Transfer to ..."): none of them is offered as a target again (RV29). */
  from?: { id: string; name: string }[] };
export type OpenChange = (change: Change) => void;
export type TableProps = { network: HostNetwork; onChange: OpenChange; readOnly: boolean };

export const dash = "–";

/** Edit (shown) and delete (in the menu) of one object; write actions are disabled for read-only accounts. */
export function objectActions(kind: NetworkKind, onChange: OpenChange, readOnly: boolean, t: (key: string) => string) {
  return (uuid: string): MenuAction[] => [
    { key: "edit", label: t("network.rowEdit"), icon: Pencil, onSelect: () => onChange({ kind, action: "set", uuid }), disabled: readOnly },
    { key: "delete", label: t("network.rowDelete"), icon: Trash2, tone: "danger", onSelect: () => onChange({ kind, action: "del", uuid }), disabled: readOnly },
  ];
}

export function Empty({ text }: { text: string }) {
  return <p className="px-5 py-6 text-sm text-slate-500">{text}</p>;
}

export function SubHeader({ title, kind, onChange, readOnly }: { title: string; kind: NetworkKind; onChange: OpenChange; readOnly: boolean }) {
  const { t } = useLanguage();
  return (
    <div className="flex items-center justify-between border-b border-slate-200 px-5 py-3">
      <h2 className="text-sm font-semibold text-slate-700">{title}</h2>
      <Button variant="outline" disabled={readOnly} onClick={() => onChange({ kind, action: "add" })}>
        <Plus size={16} />
        {t("network.rowAdd")}
      </Button>
    </div>
  );
}
