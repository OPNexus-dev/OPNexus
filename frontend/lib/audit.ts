import type { BadgeTone } from "@/components/ui/Badge";

type Translate = (key: string, params?: Record<string, string | number>) => string;

/** An internal id as readable words, for a value the catalogs have no text for yet: `api-keys` -> "Api keys", `fleet.view` -> "Fleet view", `ids_profile` -> "Ids profile".
 *  A safety net, not the goal: `scripts/check_audit_texts.py` keeps the catalogs complete for every id the backend writes. */
export function humanizeId(value: string): string {
  const words = value.replace(/[._/-]+/g, " ").replace(/\s+/g, " ").trim();
  return words ? words.charAt(0).toUpperCase() + words.slice(1) : value;
}

/** Text of an audit `kind`, `action` or `status`; readable words made from the id when nothing is known for it (never the raw id). A change of a network object is written as `<kind>.<add|set|del>`
 *  (`dns_host.set`): there is one text per verb and the name of the kind comes from `network.kinds`, so a new kind needs no entry here.
 *  A status can mean something else for one kind (`saved`: a network batch is saved and NOT applied, a maintenance window exception is saved and live): give the
 *  kind of the event as well and `audit.statusByKind.<kind>.<status>` wins over `audit.status.<status>`. */
export function auditLabel(t: Translate, ns: "kind" | "action" | "status", value: string, kind?: string): string {
  if (ns === "status" && kind) {
    const own = t(`audit.statusByKind.${kind}.${value}`);
    if (own !== `audit.statusByKind.${kind}.${value}`) return own;
  }
  const key = `audit.${ns}.${value}`;
  const text = t(key);
  if (text !== key) return text;
  if (ns === "action") {
    // an action word that is also the first part of dotted ones (`batch` and `batch.execute`) keeps its own text under `<word>.self`
    const own = t(`${key}.self`);
    if (own !== `${key}.self`) return own;
    const match = /^(.+)\.(add|set|del)$/.exec(value);
    if (match) {
      const kindKey = `network.kinds.${match[1]}`;
      const kind = t(kindKey);
      if (kind !== kindKey) return t(`audit.networkAction.${match[2]}`, { kind });
    }
  }
  return humanizeId(value);
}

/** The status of an entry of the activity list (dashboard, wallboard). A CARP handover that OPNexus confirmed itself by observing the roles is "acknowledged" like one a person
 *  confirmed by hand, but it was not completed manually (live test I, F-I5): the server marks it (`automatic`) and the list says so. Every other entry keeps its label. */
export function activityStatusLabel(t: Translate, item: { status: string; kind: string; automatic?: boolean }): string {
  if (item.status === "acknowledged" && item.automatic === true) return t("audit.status.acknowledgedAuto");
  return auditLabel(t, "status", item.status, item.kind);
}

/** What an audit row calls its object. The audit keeps the raw name of the object (a service of the firewall `kea-dhcp`, or the kind of an unnamed object
 *  `kea_settings`); the page shows the translated name of the kind (`network.kinds.<kind>`) or of the service (`audit.entity.<name>`), and any other name as it is. */
export function auditEntityLabel(t: Translate, name: string | null | undefined): string | null {
  if (!name) return null;
  // only the shape of a kind (`kea_settings`) is looked up as one: an object a person named "vlan" or "rule" keeps its own name
  const keys = [`audit.entity.${name}`, ...(/^[a-z0-9]+(?:_[a-z0-9]+)+$/.test(name) ? [`network.kinds.${name}`] : [])];
  for (const key of keys) {
    const text = t(key);
    if (text !== key) return text;
  }
  return name;
}

/** Colour of an audit result/step state. The text always comes with the colour, so this never carries meaning alone. */
export function auditTone(status: string): BadgeTone {
  switch (status) {
    case "success":
      return "success";
    case "error":
    case "revert_failed":
    case "denied":
    case "rejected":
    case "failed":
    case "apply_failed":
    case "aborted":
      return "danger";
    case "applied":
    case "ok":
    case "completed":
    case "succeeded":
    case "done":
    case "verified":
    case "confirmed":
      return "success";
    case "unverified":
    case "saved":
    case "apply_uncertain":
    case "partial":
      return "warning";
    case "refused":                // turned away by a rule (a permission is missing, an HA receiver): nobody rejected it, so amber, not red
    case "awaiting_approval":      // a push that waits for a second person: amber, not the red of a refusal
    case "pending":
    case "starting":
    case "submitted":
    case "interrupted":
    case "unknown":
      return "warning";
    case "reverted":
    case "removed":
    case "acknowledged":
      return "info";
    default:
      return "neutral"; // requested, accepted
  }
}

/** Start of a "last 24 hours / 7 days / 30 days" range as an ISO string; "" for no limit. */
export function sinceFor(range: string, now: Date = new Date()): string {
  const days = range === "24h" ? 1 : range === "7d" ? 7 : range === "30d" ? 30 : 0;
  return days ? new Date(now.getTime() - days * 86_400_000).toISOString() : "";
}

/** Kinds the audit list and the change report can be filtered by (the middleware's `kind` values). */
export const AUDIT_KINDS = ["rule","rule_cleanup","alias","category","port_forward","one_to_one","npt","outbound_nat","host","user","role","auth","backup","fleet_settings","network","network_batch","dns","dhcp","ipsec_tunnel","openvpn_instance","wireguard_tunnel","certificate","acme","notification","gui_access","guarded_change","system","plugin_job","report_schedule","setting_rollout","ids_profile","ids_rollout","policy_hierarchy","rule_order","overlay","settings"];

/** `YYYY-MM-DD` of a date in the browser's time zone (what a date input holds). */
export function dateInputValue(date: Date): string {
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}`;
}

/** Start (00:00) or end (23:59:59.999) of the day a date input holds, in the browser's time zone, as an ISO string; "" for no date. */
export function dayBoundary(value: string, edge: "start" | "end"): string {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(value)) return "";
  const date = new Date(`${value}T${edge === "start" ? "00:00:00.000" : "23:59:59.999"}`);
  return Number.isNaN(date.getTime()) ? "" : date.toISOString();
}
