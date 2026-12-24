"use client";

import { useLanguage } from "@/components/LanguageProvider";
import { HostNetwork } from "@/lib/api";
import { AlertTriangle } from "lucide-react";

/**
 * The notes above the pages of Netzwerk for the chosen firewall: which interface OPNexus manages it by, what could not be read, what cannot be configured.
 * The "too old to change interface IPs" note is only for the page where interface IPs are changed (`showInterfaceNote`): on DNS, DHCP, gateways... it is about something else (RV18a, U3).
 * The management note is only for the pages where a change can touch the management path (interfaces, VLANs, VIPs, gateways, routes, devices): on DNS and DHCP it was noise (1.47).
 */
export function NetworkNotices({ network, showManagement = true, showInterfaceNote = true }: { network: HostNetwork; showManagement?: boolean; showInterfaceNote?: boolean }) {
  const { t } = useLanguage();
  const interfaceNote = showInterfaceNote && !network.can_configure_interfaces;
  if (!showManagement && network.unavailable.length === 0 && !interfaceNote) return null;
  return (
    <div className="mb-4 space-y-2">
      {showManagement && (network.management_device ? (
        <p className="flex items-start gap-2 text-sm text-slate-600">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-600" aria-hidden />
          <span>{t("network.managementNote", { device: network.management_device })}</span>
        </p>
      ) : (
        <p className="text-sm text-slate-500">{t("network.managementUnknown")}</p>
      ))}
      {network.unavailable.length > 0 && (
        <p className="text-sm text-amber-700">
          {t("network.unavailable", { sections: network.unavailable.map((s) => t(`network.sections.${s}`)).join(", ") })}
        </p>
      )}
      {interfaceNote && (
        <p className="text-sm text-slate-500">{t("network.cannotConfigure")}</p>
      )}
    </div>
  );
}
