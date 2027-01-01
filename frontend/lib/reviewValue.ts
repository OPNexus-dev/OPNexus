import { KIND_FIELDS } from "@/lib/networkKinds";

type Translate = (key: string) => string;

// The review, preview, approval and history tables show what a roll-out changes, field by field. A switch (a checkbox of the form) reaches them as the firewall's
// own "1"/"0" (or true/false in the config files and the audit): this turns it into Yes/No (Ja/Nein). It is the one place that decides what a switch is, so
// the tables do not each keep a list of their own (RV12).
//
// A field counts as a switch only if its NAME is a known switch AND its value is exactly 0/1/"0"/"1"/true/false. Numbers (a port, an MTU, a keepalive, a
// sequence), free text and lists never change, whatever they are called.

/** The names of the switches of the payloads that are rolled out (rule, alias, category, NAT, VPN and account payloads); a dotted name ("server.enabled", "child.enabled") counts by its last part. */
export const FLAG_FIELDS: ReadonlySet<string> = new Set([
  "enabled", "disabled", "verify_tls", "log", "quick", "source_not", "destination_not", "not", "auto", "disableroutes", "debug",
  // the other switches of a rule, a NAT rule and a DNS entry that the baseline comparison lists field by field (RV21b F-9)
  "interfacenot", "disablereplyto", "allowopts", "nosync", "nopfsync", "addptr", "nordr", "nobinat", "tcpflags_any",
  // RV23: "received-on-not" (rule), "counters" (alias: collect statistics) and the like, the "All fields" of the baseline comparison
  "received-on-not", "received_on_not", "counters",
]);

/** Names that are switches by their form: "...-not" / "..._not" (an inverted match), "disable...". The value still has to be exactly 0/1/true/false, so a number or text never changes. */
const FLAG_NAME_PATTERN = /(^|[-_])not$|^disable/;

/** The switches of the network dialogs (DNS, DHCP, interfaces...): every field the form shows as a checkbox, by the firewall's own (possibly dotted) name. */
export const NETWORK_FLAG_FIELDS: ReadonlySet<string> = new Set(
  Object.values(KIND_FIELDS).flatMap((fields) => fields.filter((f) => f.type === "check").map((f) => f.name)),
);

/** Is this a value a switch can have? "0", "1", 0, 1, true, false. Nothing else ("10", "", 2, "yes"). */
export function isFlagValue(value: unknown): boolean {
  return value === "0" || value === "1" || value === 0 || value === 1 || typeof value === "boolean";
}

/** Is the switch on? */
export const isFlagOn = (value: unknown): boolean => value === "1" || value === 1 || value === true;

/** Is this field, by its name, a switch of a rolled-out payload (the last part of a dotted name counts)? */
export function isFlagField(field: string): boolean {
  const last = field.slice(field.lastIndexOf(".") + 1);
  return FLAG_FIELDS.has(last) || FLAG_NAME_PATTERN.test(last);
}

/** The text of a value that is a switch (Yes/No), or null when the field or the value is not one. `knownSwitch`: the caller knows the field is a checkbox of its form (a network dialog); the value still has to be 0/1/true/false. */
export function flagText(t: Translate, field: string, value: unknown, knownSwitch = false): string | null {
  return (knownSwitch || isFlagField(field)) && isFlagValue(value) ? t(isFlagOn(value) ? "review.yes" : "review.no") : null;
}

/** The readable text of the few fields of a rule whose value is a word of the firewall ("block", "top", "in", "inet"): the catalog key under `review.value`. */
const VALUE_TEXT: Readonly<Record<string, readonly string[]>> = {
  action: ["pass", "block", "reject"],
  direction: ["in", "out"],
  placement: ["top", "end"],
  ipprotocol: ["inet", "inet6", "inet46"],
};

/** The text of such a word ("block" -> "Block"), or null for any other field or value (an unknown word stays as it is). */
export function wordText(t: Translate, field: string, value: unknown): string | null {
  const known = VALUE_TEXT[field.slice(field.lastIndexOf(".") + 1)];
  if (!known || typeof value !== "string" || !known.includes(value)) return null;
  const text = t(`review.value.${field.slice(field.lastIndexOf(".") + 1)}.${value}`);
  return text.startsWith("review.value.") ? null : text;
}

/**
 * One value of a change table: a switch as Yes/No, everything else as the caller shows it (`fallback`), or as plain text when none is given (empty: a dash).
 * `knownSwitch`: the caller knows the field is a switch (a checkbox of a network dialog, see NETWORK_FLAG_FIELDS).
 */
export function reviewValue(t: Translate, field: string, value: unknown, fallback?: string, knownSwitch = false): string {
  const flag = flagText(t, field, value, knownSwitch);
  if (flag !== null) return flag;
  const word = wordText(t, field, value);
  if (word !== null) return word;
  if (fallback !== undefined) return fallback;
  if (value === null || value === undefined || value === "") return "—";
  return typeof value === "object" ? JSON.stringify(value) : String(value);
}

/** Is this field a checkbox of the network dialog of this kind (the form decides, not a name list)? */
export function isCheckField(kind: string, field: string): boolean {
  return (KIND_FIELDS as Record<string, { name: string; type: string }[] | undefined>)[kind]?.some((f) => f.name === field && f.type === "check") ?? false;
}
