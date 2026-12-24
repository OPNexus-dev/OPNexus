import type { TranslationParams } from "@/lib/i18n";
import { wordText } from "@/lib/reviewValue";

type Translate = (key: string, params?: TranslationParams) => string;

// The review dialogs of port forwards and 1:1 NAT show what a roll-out changes, field by field. The firewall's own field names and values ("local-port", "natreflection", "pass",
// "source_not", `{"network":"any","port":"","not":"0"}`) are made readable here, the way the rule dialog does it (RV3, R10). Anything unknown is shown as it is.

const FLAG_FIELDS = new Set(["disabled", "enabled", "source_not", "destination_not", "log"]);
const OWN_LABELS = new Set(["disabled", "enabled", "source", "destination", "target", "local-port", "natreflection", "descr", "description", "pass", "source_not", "destination_not", "type", "external", "log",
  "interface", "ipprotocol", "protocol", "source_net", "destination_net"]);

const isFlag = (value: unknown) => value === "0" || value === "1" || value === 0 || value === 1 || typeof value === "boolean";
const isOn = (value: unknown) => value === "1" || value === 1 || value === true;

/** The fields of an outbound NAT draft that need their own wording (the port forward words "Redirect to ..." do not fit: here the traffic is translated). */
const OUTBOUND_LABELS = new Set(["target", "target_port"]);

/** The readable name of a field of a port forward, 1:1 NAT or (`outbound`) outbound NAT change (a field this does not know keeps its name). */
export function natFieldLabel(t: Translate, field: string, outbound = false): string {
  if (outbound && OUTBOUND_LABELS.has(field)) {
    const own = `natReview.outbound.${field}`;
    const text = t(own);
    if (text !== own) return text;
  }
  if (OWN_LABELS.has(field)) {
    const key = `natReview.field.${field}`;
    const text = t(key);
    if (text !== key) return text;
  }
  const shared = `fields.${field}`;
  return t(shared) !== shared ? t(shared) : field;
}

/** One address of a port forward (`{network, port, not}`) as a person writes it: `not 203.0.113.0/24:8080`. */
function endpoint(t: Translate, value: Record<string, unknown>): string {
  const network = String(value.network ?? "").trim();
  const port = String(value.port ?? "").trim();
  if (!network && !port) return "—";
  const text = `${!network || network === "any" ? t("natReview.anyAddress") : network}${port ? `:${port}` : ""}`;
  return isOn(value.not) ? t("natReview.not", { value: text }) : text;
}

/** The readable value of a field of such a change. */
export function natValue(t: Translate, field: string, value: unknown): string {
  if (value === null || value === undefined) return "—";
  if (typeof value === "object" && !Array.isArray(value)) {
    const record = value as Record<string, unknown>;
    if ("network" in record || "port" in record) return endpoint(t, record);
    const parts = Object.entries(record).filter(([, v]) => v !== "" && v !== null && v !== undefined).map(([k, v]) => `${k}: ${String(v)}`);
    return parts.length ? parts.join(", ") : "—";
  }
  if (Array.isArray(value)) return value.length ? value.map(String).join(", ") : "—";
  if (FLAG_FIELDS.has(field) && isFlag(value)) return t(isOn(value) ? "natReview.yes" : "natReview.no");
  if (field === "natreflection") return value === "" ? t("nat.reflectionDefault") : value === "disable" ? t("nat.reflectionDisabled") : t("nat.reflectionEnabled");
  if (field === "pass") return value === "" ? t("natReview.noFilterRule") : String(value);
  // The firewall's own words as a person writes them: "inet" -> IPv4, "tcp" -> TCP, "wan" -> WAN (RV21b F-6). Anything else stays as it is.
  if (field === "ipprotocol" || field === "ip_version") return wordText(t, "ipprotocol", value) ?? String(value);
  if (field === "protocol" && typeof value === "string") return protocolText(value);
  if (field === "interface" && typeof value === "string") return interfaceText(value);
  if (field === "type" && (value === "binat" || value === "nat")) return t(value === "binat" ? "nat.binat" : "nat.natOutbound");
  return value === "" ? "—" : String(value);
}

/** A protocol word of the firewall for reading: "tcp" -> "TCP", "tcp/udp" -> "TCP/UDP" (a number or an unknown word stays as it is). */
export function protocolText(value: string): string {
  return /^[a-z]+(\/[a-z]+)*$/.test(value) && value.length <= 12 ? value.toUpperCase() : value;
}

/** An interface identifier of the firewall for reading: "wan" -> "WAN", "lan" -> "LAN" (an "opt1" or a name keeps its form). */
export function interfaceText(value: string): string {
  return value === "wan" || value === "lan" ? value.toUpperCase() : value;
}
