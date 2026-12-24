import type { TranslationParams } from "@/lib/i18n";
import { reviewValue } from "@/lib/reviewValue";

type Translate = (key: string, params?: TranslationParams) => string;

// The review dialogs of the three VPN kinds show what a roll-out changes, field by field. The backend sends each changed field under the name of the
// firewall's own payload ("server.tunneladdress", "peer.keepalive", "child.local_ts", "psk.keyType"), and a secret under a German label. This is the one
// label catalog per kind: the names read like the labels of the forms (RV18a, B2). A field this does not know falls back to the raw key (through `ts`, so a
// German source sentence of the backend is still translated); a secret stays masked, only its LABEL is looked up here, the value never reaches this file.

export type VpnKind = "wireguard" | "ipsec" | "openvpn";

/** The fields every kind can send, as "section.key" (the way the backend names them). The text of each is `review.vpnField.<kind>.<section>_<key>` in the catalogs. */
export const VPN_REVIEW_FIELDS: Record<VpnKind, readonly string[]> = {
  wireguard: [
    "server.enabled", "server.name", "server.privkey", "server.pubkey", "server.port", "server.mtu", "server.dns", "server.tunneladdress", "server.disableroutes", "server.debug",
    "peer.enabled", "peer.name", "peer.pubkey", "peer.psk", "peer.tunneladdress", "peer.serveraddress", "peer.serverport", "peer.keepalive",
  ],
  ipsec: [
    "connection.enabled", "connection.proposals", "connection.version", "connection.local_addrs", "connection.remote_addrs", "connection.description",
    "local.enabled", "local.auth", "local.id", "local.description",
    "remote.enabled", "remote.auth", "remote.id", "remote.description",
    "child.enabled", "child.esp_proposals", "child.local_ts", "child.remote_ts", "child.description",
    "psk.ident", "psk.remote_ident", "psk.keyType", "psk.Key", "psk.description",
  ],
  openvpn: [
    "statickey.mode", "statickey.key", "statickey.description",
    "instance.enabled", "instance.role", "instance.proto", "instance.port", "instance.local", "instance.remote", "instance.server", "instance.cert", "instance.ca", "instance.description",
  ],
};

/** The German labels the backend puts on the secret fields instead of the raw key (their value is masked there), mapped to the field they stand for. */
const SECRET_LABELS: Record<VpnKind, Record<string, string>> = {
  wireguard: { "Server-Privatschlüssel": "server.privkey", "Peer-PSK": "peer.psk" },
  ipsec: { "Pre-Shared-Key": "psk.Key" },
  openvpn: { "Static-Key": "statickey.key" },
};

/** The catalog key of the readable name of a field, or null when the kind does not know the field. */
export function vpnFieldKey(kind: VpnKind, field: string): string | null {
  const name = SECRET_LABELS[kind][field] ?? field;
  return VPN_REVIEW_FIELDS[kind].includes(name) ? `review.vpnField.${kind}.${name.replace(".", "_")}` : null;
}

/** The readable name of one changed field of a VPN review table; a field it does not know keeps what `fallback` makes of it (the raw key, or the translated backend text). */
export function vpnFieldLabel(t: Translate, kind: VpnKind, field: string, fallback: (field: string) => string = (f) => f): string {
  const key = vpnFieldKey(kind, field);
  if (key) {
    const text = t(key);
    if (text !== key) return text;
  }
  return fallback(field);
}

/** The VPN kind a request's route belongs to ("wireguard.deploy" -> wireguard), or null. */
export function vpnKindOfRoute(routeKey: string | null | undefined): VpnKind | null {
  const group = (routeKey ?? "").split(".")[0];
  return group === "wireguard" || group === "ipsec" || group === "openvpn" ? group : null;
}

/** The VPN kind a whole table belongs to when the request's route is not at hand: every field of it is a field this catalog knows of the same kind (a network or rule table never is), else null. */
export function vpnKindOfFields(fields: readonly string[]): VpnKind | null {
  if (fields.length === 0) return null;
  const kinds = (["wireguard", "ipsec", "openvpn"] as const).filter((kind) => fields.every((f) => vpnFieldKnown(kind, f)));
  return kinds.length === 1 ? kinds[0] : null;
}

function vpnFieldKnown(kind: VpnKind, field: string): boolean {
  return VPN_REVIEW_FIELDS[kind].includes(SECRET_LABELS[kind][field] ?? field);
}

/**
 * The name of a field of a change table of ANY kind that has a dotted name no catalog knows: the last part as words ("tunneladdress" -> "Tunneladdress", "local_ts" -> "Local ts"),
 * never the raw dotted key. The shared catalog `fields.<part>` (EN+DE) is asked first. A safety net: the VPN catalogs above cover every field the backend sends today.
 */
export function plainFieldName(t: Translate, field: string): string {
  const dot = field.lastIndexOf(".");
  if (dot < 0) return field;
  const last = field.slice(dot + 1);
  const shared = `fields.${last}`;
  if (t(shared) !== shared) return t(shared);
  const words = last.replace(/([a-z])([A-Z])/g, "$1 $2").replace(/[_-]+/g, " ").trim().toLowerCase();
  return words ? words.charAt(0).toUpperCase() + words.slice(1) : field;
}

const PROTO = /^(udp|tcp)([46])?$/;

/**
 * One value of a VPN review table in words: a switch as Yes/No, "server"/"udp"/"crypt"/"psk"/"default" as the names the form uses, a certificate or CA by the name in `refNames`
 * (or, when the name is not known, as "selected certificate"/"selected CA": the firewall's own reference id says nothing to a reader), an empty value as a dash. A secret stays masked by the backend.
 */
export function vpnValue(t: Translate, field: string, value: unknown, refNames?: Record<string, string>): string {
  const plain = value === null || value === undefined || value === "" ? "—" : typeof value === "object" ? JSON.stringify(value) : String(value);
  const flag = reviewValue(t, field, value, plain);
  if (flag !== plain) return flag;
  if (typeof value !== "string" || !value) return plain;
  const word = (key: string) => { const text = t(key); return text === key ? plain : text; };
  switch (field) {
    case "instance.role": return value === "server" || value === "client" ? t(value === "server" ? "ovpn.roleServer" : "ovpn.roleClient") : plain;
    case "instance.proto": {
      const m = PROTO.exec(value);
      return m ? `${m[1].toUpperCase()}${m[2] ? ` (${m[2] === "4" ? "IPv4" : "IPv6"})` : ""}` : plain;
    }
    case "statickey.mode": return value === "crypt" || value === "auth" ? t(value === "crypt" ? "ovpn.modeCrypt" : "ovpn.modeAuth") : plain;
    case "instance.ca": return refNames?.[value] ?? t("review.vpnValue.selectedCa");
    case "instance.cert": return refNames?.[value] ?? t("review.vpnValue.selectedCert");
    case "local.auth": case "remote.auth": return value.toLowerCase() === "psk" ? t("ipsec.psk") : plain;
    case "connection.version": return word(`review.vpnValue.ike.${value}`);
    case "connection.proposals": case "child.esp_proposals": return value === "default" ? t("review.vpnValue.default") : plain;
    default: return plain;
  }
}
