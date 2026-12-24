// What the preview of a network change shows beyond the raw answer (1.44 Phase 2, P2-03, H-3): service names written like names, and ids shown as the thing they
// stand for. Pure functions; the dialog (NetworkChangeModal.tsx) calls them.
import type { NetworkChangePreview, NetworkRisk } from "@/lib/api";

type Translate = (key: string, params?: Record<string, string>) => string;

/** The "same change may be needed on {hosts} as well" warnings without the firewalls the dialog was handed on from (they have the entry already); a warning that names
 *  nobody else is dropped (RV33). Every other warning stays. */
export function withoutOrigin(warnings: NetworkRisk[], cameFrom: { name: string }[] | undefined): NetworkRisk[] {
  const origin = new Set((cameFrom ?? []).map((c) => c.name));
  if (origin.size === 0) return warnings;
  return warnings.flatMap((w) => {
    if (w.code !== "cluster_peers" && w.code !== "cluster_peers_setting") return [w];
    const names = String(w.params?.hosts ?? "").split(",").map((n) => n.trim()).filter(Boolean);
    const left = names.filter((n) => !origin.has(n));
    if (left.length === names.length) return [w];
    return left.length === 0 ? [] : [{ ...w, params: { ...w.params, hosts: left.join(", ") } }];
  });
}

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
  // The key another entry holds (entry_key_taken): the names of the form's fields, in words
  if (risk.code === "entry_key_taken" && typeof params.key === "string") {
    params.key = params.key.split(",").map((f) => f.trim()).filter(Boolean).map((f) => {
      const key = `network.keyName.${f}`;
      const name = t(key);
      return name === key ? f : name;
    }).join(" + ");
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

/** The words the form shows for a value of a select ("wan" is "WAN", "ipalias" is "IP Alias"): the label of the choice the firewall sent with the form, in the words of
 *  `optionText`. Null when the field has no choices or the value is none of them (the preview then shows the value as it is). */
export function choiceLabel(
  t: Translate, template: Record<string, { options: { value: string; label?: string }[] | null }> | null | undefined, field: string, value: string | null,
): string | null {
  if (!value) return null;
  const option = template?.[field]?.options?.find((o) => o.value === value);
  return option ? optionText(t, field, option) : null;
}

/** The words of one choice of a select of a network dialog. The firewall words its choices in English ("MX (mail server)"); for the few fields whose choices are fixed (the type of a DNS
 *  record) the catalog `network.option.<field>.<value>` has them in the language of the page, every other choice is shown as the firewall sent it (RV18a, F-5). */
export function optionText(t: Translate, field: string, option: { value: string; label?: string }): string {
  const key = `network.option.${field}.${option.value}`;
  const text = t(key);
  return text !== key ? text : option.label || option.value;
}

/** The OPNsense sync item (id of its list, `hasync.item.<id>`) that carries a change of this kind from the sync source to its partner, or null when none does. The partner
 *  is the RECEIVER of that sync: a write there is blocked by the preview (Unbound, Kea, the relay, tunables, log targets) or overwritten by the next sync. dnsmasq is left
 *  out on purpose: its sync only warns, so a transfer to the partner stays possible (RV30, audit finding 1). */
export function syncItemOfKind(kind: string): string | null {
  if (kind.startsWith("dnsmasq_") || kind === "dhcp_host" || kind === "dhcp_range") return null;
  if (kind.startsWith("kea_")) return "kea";
  if (kind.startsWith("dhcrelay_")) return "dhcrelay";
  if (kind === "tunable") return "sysctl";
  if (kind === "syslog_destination") return "syslog-ng";
  if (kind === "dns_host" || kind === "dns_forward" || kind === "dns_dot" || kind === "dns_host_alias" || kind === "dns_acl" || kind === "unbound_settings" || kind === "dns_dnsbl") return "dnsresolver";
  return null;
}

/** The sync items OPNexus can start a sync for ("Sync now" in the result); tunables and log targets travel with the sync of OPNsense only. */
export function syncNowItem(item: string | null): boolean {
  return item === "dnsresolver" || item === "kea" || item === "dhcrelay";
}
