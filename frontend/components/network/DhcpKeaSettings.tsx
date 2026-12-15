"use client";

// P2-15 (1.44 Phase 2): the card "Kea settings" on Netzwerk › DHCP: on or off, the networks Kea serves, the lease time and the firewall rules. The values are
// read from the firewall (hosts.read); *Change* opens the normal change dialog (kind kea_settings, no uuid), whose preview carries the protection of the
// settings (a block for a second DHCP server or a hand-written configuration, a risk for DHCP that stops for a network with leases). 1.45 K1: the row
// "High availability" (on or off, the name of this node); the peers are the list "Kea HA peers" under the DHCP options. Nothing here writes.
import { useLanguage } from "@/components/LanguageProvider";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { api } from "@/lib/api";
import { DhcpServices } from "@/lib/dhcp";
import { Pencil } from "lucide-react";
import { useEffect, useState } from "react";
import { TableProps } from "./shared";

export type DhcpKeaSettingsProps = TableProps & {
  /** What the page knows about the DHCP services of this firewall (null while it loads). */
  services: DhcpServices | null;
  reloadKey: number;
};

export function DhcpKeaSettings({ network, onChange, readOnly, services, reloadKey }: DhcpKeaSettingsProps) {
  const { t, errorMessage } = useLanguage();
  const [data, setData] = useState<Record<string, string> | null>(null);
  const [error, setError] = useState<string | null>(null);
  const keaThere = services !== null && services.kea.installed === true;
  useEffect(() => {
    if (!keaThere) return;
    let cancelled = false;
    setError(null);
    api
      .getNetworkItem(network.host_id, "kea_settings", "settings")
      .then((d) => !cancelled && setData(d))
      .catch((e) => !cancelled && setError(errorMessage(e, "network.dhcp.keaSettings.loadFailed")));
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [network.host_id, keaThere, reloadKey]);
  if (!keaThere) return null;
  const names = (data?.["general.interfaces"] ?? "")
    .split(",")
    .filter(Boolean)
    .map((id) => network.interfaces.find((i) => i.identifier === id)?.description || id);
  return (
    <div data-testid="dhcp-kea-settings">
      <div className="flex items-center justify-between border-b border-slate-200 bg-slate-50 px-5 py-2">
        <h2 className="text-xs font-semibold uppercase text-slate-500">{t("network.dhcp.keaSettings.title")}</h2>
        <Button variant="outline" disabled={readOnly || data === null} onClick={() => onChange({ kind: "kea_settings", action: "set" })}>
          <Pencil size={16} />
          {t("network.dhcp.keaSettings.change")}
        </Button>
      </div>
      {error ? (
        <p className="px-5 py-3 text-sm text-red-700" data-testid="dhcp-kea-settings-error">
          {error}
        </p>
      ) : data === null ? (
        <p className="px-5 py-3 text-sm text-slate-500">{t("common.loading")}</p>
      ) : (
        <dl className="grid grid-cols-[max-content_1fr] gap-x-6 gap-y-1 px-5 py-3 text-sm">
          <dt className="text-slate-500">{t("network.field.general.enabled")}</dt>
          <dd data-testid="kea-settings-enabled">
            <Badge tone={data["general.enabled"] === "1" ? "success" : "neutral"}>{t(data["general.enabled"] === "1" ? "network.dhcp.keaSettings.on" : "network.dhcp.keaSettings.off")}</Badge>
          </dd>
          <dt className="text-slate-500">{t("network.field.general.interfaces")}</dt>
          <dd data-testid="kea-settings-interfaces">{names.length > 0 ? names.join(", ") : t("network.dhcp.keaSettings.none")}</dd>
          <dt className="text-slate-500">{t("network.field.general.valid_lifetime")}</dt>
          <dd data-testid="kea-settings-lifetime">{data["general.valid_lifetime"] || "–"}</dd>
          <dt className="text-slate-500">{t("network.field.general.fwrules")}</dt>
          <dd data-testid="kea-settings-fwrules">{t(data["general.fwrules"] === "1" ? "network.dhcp.keaSettings.rulesOn" : "network.dhcp.keaSettings.rulesOff")}</dd>
          {"ha.enabled" in data && (
            <>
              <dt className="text-slate-500">{t("dhcp.kea.ha.title")}</dt>
              <dd data-testid="kea-settings-ha">
                <Badge tone={data["ha.enabled"] === "1" ? "success" : "neutral"}>{t(data["ha.enabled"] === "1" ? "dhcp.kea.ha.on" : "dhcp.kea.ha.off")}</Badge>
                {data["ha.enabled"] === "1" && (
                  <span className="ml-2 text-slate-600" data-testid="kea-settings-ha-name">
                    {t("network.field.ha.this_server_name")}: {data["ha.this_server_name"] || t("dhcp.kea.ha.nameEmpty")}
                  </span>
                )}
              </dd>
            </>
          )}
        </dl>
      )}
    </div>
  );
}
