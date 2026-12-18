// What the preview of a network change shows beyond the raw answer (1.44 Phase 2, P2-03, H-3): service names written like names, and ids shown as the thing they
// stand for. Pure functions; the dialog (NetworkChangeModal.tsx) calls them.
import type { NetworkChangePreview, NetworkRisk } from "@/lib/api";

type Translate = (key: string, params?: Record<string, string>) => string;

/** The parameters of a risk, warning or block text. A service id ("kea", "dnsmasq") becomes its name ("Kea", "dnsmasq"); an id nobody knows stays as it is. */
export function riskParams(t: Translate, risk: NetworkRisk): Record<string, string> {
  const params = { ...risk.params };
  if (typeof params.service === "string" && params.service) {
    const key = `network.service.${params.service}`;
    const name = t(key);
    params.service = name === key ? params.service : name;
  }
  // The area whose last entries stay on the partner (hasync_last_entries_stay): the name of the comparison's section, not its id
  if (risk.code === "hasync_last_entries_stay" && typeof params.what === "string") {
    const key = `network.sections.${params.what}`;
    const name = t(key);
    params.what = name === key ? params.what : name;
  }
  // The sync items the config sync copies (hasync_copies_all): ids of OPNsense's list, shown by name; an id this list does not know stays as it is.
  if ((risk.code === "hasync_copies_all" || risk.code === "hasync_copies_all_relay" || risk.code === "hasync_copies_all_dns") && typeof params.items === "string" && params.items) {
    params.items = params.items.split(",").map((id) => id.trim()).filter(Boolean).map((id) => {
      const key = `hasync.item.${id}`;
      const name = t(key);
      return name === key ? id : name;
    }).join(", ");
  }
  return params;
}

/** The name of a value of a changed field, if the server sent one (a Kea reservation's subnet is a UUID on the firewall; the name is its network). */
export function valueLabel(plan: Pick<NetworkChangePreview, "labels">, field: string, value: string | null): string | null {
  if (!value) return null;
  const names = plan.labels?.[field];
  if (!names) return null;
  if (names[value]) return names[value];
  // A field that holds several ids ("a,b", an own-options list) is named id by id; an id that is not known stays as it is.
  const parts = value.split(",");
  return parts.length > 1 && parts.some((p) => names[p]) ? parts.map((p) => names[p] ?? p).join(", ") : null;
}
