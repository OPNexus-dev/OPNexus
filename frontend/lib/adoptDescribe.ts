import type { AdoptKind } from "@/lib/api";
import { wordText } from "@/lib/reviewValue";

// The alias types OPNexus manages (the others only show OPNsense's own English label).
const ALIAS_TYPES = ["host", "network", "port", "networkgroup", "mac", "asn"];

function endpoint(net: string | undefined, port: string | undefined): string {
  const base = net || "any";
  return port ? `${base}:${port}` : base;
}

/** One line that says what a candidate found on a firewall is (shared by the take-over dialog and the assistant). */
export function describeAdoptItem(kind: AdoptKind | "rule", i: Record<string, string>, t: (key: string, params?: Record<string, string>) => string): string {
  switch (kind) {
    case "aliases":
      return [ALIAS_TYPES.includes(i.type) ? t(`aliases.type.${i.type}`) : i.type_label, t("adopt.entries", { count: i.entries })].filter(Boolean).join(" · ");
    case "port-forward":
      return `${i.interface_label} · ${i.protocol} ${endpoint(i.source, i.source_port)} → ${endpoint(i.destination, i.destination_port)} ⇒ ${endpoint(i.target, i.target_port)}`;
    case "one-to-one":
      return `${i.interface_label} · ${i.type.toUpperCase()} · ${i.source} ⇄ ${i.external}${i.destination && i.destination !== "any" ? ` · ${t("adopt.towards", { destination: i.destination })}` : ""}`;
    case "categories":
      return i.color ? `#${i.color}` : t("categories.colorNone");
    case "npt":
      return `${i.interface_label} · ${i.source} → ${i.destination || (i.trackif ? t("nat.npt.trackShort", { interface: i.trackif }) : t("nat.npt.interfaceAddress"))}`;
    case "outbound-nat":
      return `${i.interface_label} · ${i.protocol} ${endpoint(i.source, i.source_port)} → ${endpoint(i.destination, i.destination_port)} ⇒ ${i.target ? endpoint(i.target, i.target_port) : t("adopt.interfaceAddress")}`;
    case "rule":
      return `${i.interface_label} · ${wordText(t, "direction", i.direction) ?? i.direction} · ${wordText(t, "action", i.action) ?? i.action} · ${i.ipprotocol ? `${wordText(t, "ipprotocol", i.ipprotocol) ?? i.ipprotocol} · ` : ""}${i.protocol} ${i.source_net}${i.source_port ? `:${i.source_port}` : ""} → ${i.destination_net}${i.destination_port ? `:${i.destination_port}` : ""}`;
  }
}
