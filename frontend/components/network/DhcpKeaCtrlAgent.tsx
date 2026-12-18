"use client";

// 1.46 K5: the card "Kea Control Agent" on Netzwerk › DHCP: on or off, address and port. The Control Agent is the HTTP control API of Kea; it has NO password,
// so the server only accepts 127.0.0.1 (the block `kea_ctrl_agent_not_loopback`). OPNexus never calls it. The values are read from the firewall (hosts.read);
// *Change* opens the normal change dialog (kind kea_ctrl_agent, no uuid). Nothing here writes.
import { useLanguage } from "@/components/LanguageProvider";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { api } from "@/lib/api";
import { Pencil } from "lucide-react";
import { useEffect, useState } from "react";
import { DhcpKeaSettingsProps } from "./DhcpKeaSettings";

export function DhcpKeaCtrlAgent({ network, onChange, readOnly, services, reloadKey }: DhcpKeaSettingsProps) {
  const { t, errorMessage } = useLanguage();
  const [data, setData] = useState<Record<string, string> | null>(null);
  const [error, setError] = useState<string | null>(null);
  const keaThere = services !== null && services.kea.installed === true;
  useEffect(() => {
    if (!keaThere) return;
    let cancelled = false;
    setError(null);
    api
      .getNetworkItem(network.host_id, "kea_ctrl_agent", "settings")
      .then((d) => !cancelled && setData(d))
      .catch((e) => !cancelled && setError(errorMessage(e, "network.dhcp.ctrlAgent.loadFailed")));
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [network.host_id, keaThere, reloadKey]);
  if (!keaThere) return null;
  const on = data?.["general.enabled"] === "1";
  return (
    <div data-testid="dhcp-kea-ctrl-agent">
      <div className="flex items-center justify-between border-b border-slate-200 bg-slate-50 px-5 py-2">
        <h2 className="text-xs font-semibold uppercase text-slate-500">{t("network.dhcp.ctrlAgent.title")}</h2>
        <Button variant="outline" disabled={readOnly || data === null} onClick={() => onChange({ kind: "kea_ctrl_agent", action: "set" })}>
          <Pencil size={16} />
          {t("network.dhcp.keaSettings.change")}
        </Button>
      </div>
      {error ? (
        <p className="px-5 py-3 text-sm text-red-700" data-testid="dhcp-kea-ctrl-agent-error">
          {error}
        </p>
      ) : data === null ? (
        <p className="px-5 py-3 text-sm text-slate-500">{t("common.loading")}</p>
      ) : (
        <dl className="grid grid-cols-[max-content_1fr] gap-x-6 gap-y-1 px-5 py-3 text-sm">
          <dt className="text-slate-500">{t("network.field.agentEnabled")}</dt>
          <dd data-testid="kea-agent-enabled">
            <Badge tone={on ? "success" : "neutral"}>{t(on ? "network.dhcp.keaSettings.on" : "network.dhcp.keaSettings.off")}</Badge>
          </dd>
          <dt className="text-slate-500">{t("network.field.general.http_host")}</dt>
          <dd data-testid="kea-agent-host">{data["general.http_host"] || "–"}</dd>
          <dt className="text-slate-500">{t("network.field.general.http_port")}</dt>
          <dd data-testid="kea-agent-port">{data["general.http_port"] || "–"}</dd>
        </dl>
      )}
      <p className="px-5 pb-3 text-xs text-slate-500">{t("network.hint.keaCtrlAgent")}</p>
    </div>
  );
}
