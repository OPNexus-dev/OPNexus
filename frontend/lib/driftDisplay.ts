// How the rows of the network comparison are shown (1.46, live round H, F-H8a): the comparison and the list "what the sync carries along" got the keys and signatures as the
// server builds them (`192.0.2.152|True`, `host.example.com|A`, `lan|192.0.2.10|192.0.2.50`). They are written out here, with their labels. Display only: the same
// keys and values the server sends, never a new value; anything this does not recognise is shown exactly as it came.
type Translate = (key: string, params?: Record<string, string>) => string;

const NAME = "network.compare.fmt";

/** The name of an object in the comparison or in the sync list (the key of the row). */
export function formatKey(category: string, key: string, t: Translate): string {
  switch (category) {
    case "dns_hosts": {
      const cut = key.lastIndexOf("|");
      return cut > 0 ? `${key.slice(0, cut)} (${t(`${NAME}.typeOf`, { type: key.slice(cut + 1) })})` : key;
    }
    case "kea_reservations": {
      const parts = key.split("|");
      return parts.length === 2 && parts[0] && parts[1] ? `${parts[0]} (${t(`${NAME}.mac`, { mac: parts[1] })})` : key;
    }
    case "dhcp_ranges": {
      const parts = key.split("|");
      return parts.length === 3 && parts[0] ? `${parts[0]}: ${t(`${NAME}.rangeTo`, { start: parts[1], end: parts[2] })}` : key;
    }
    case "dns_forwards": {
      // `forward:example.com|192.0.2.53@53`: the kind, the domain (empty: all), the server and its port
      const colon = key.indexOf(":");
      const bar = key.indexOf("|");
      if (colon <= 0 || bar < colon) return key;
      const kind = key.slice(0, colon);
      if (kind !== "forward" && kind !== "dot") return key;
      const rest = key.slice(bar + 1);
      const at = rest.lastIndexOf("@");
      const server = at > 0 ? rest.slice(0, at) : rest;
      const port = at > 0 ? rest.slice(at + 1) : "";
      const what = t(`${NAME}.via`, { what: t(`${NAME}.kind.${kind}`), domain: key.slice(colon + 1, bar) || t(`${NAME}.allDomains`), server });
      return port ? `${what}, ${t(`${NAME}.port`, { port })}` : what;
    }
    default:
      return key;
  }
}

const isOn = (flag: string) => ["1", "true", "True"].includes(flag.trim());

/** The name of an object with a short note (its state) in the same brackets: `host.example.com (type A, waiting)`, not `host.example.com (type A) (waiting)`. */
export function formatKeyWithNote(category: string, key: string, note: string, t: Translate): string {
  const name = formatKey(category, key, t);
  return name.endsWith(")") ? `${name.slice(0, -1)}, ${note})` : `${name} (${note})`;
}

/** What one firewall holds for an object (the signature of the row). An empty answer means "nothing to say besides that it is there". */
export function formatSignature(category: string, signature: string, t: Translate): string {
  const parts = signature.split("|");
  switch (category) {
    case "dns_hosts": {
      // `address|enabled`
      return parts.length === 2 && parts[0] ? (isOn(parts[1]) ? parts[0] : `${parts[0]} (${t(`${NAME}.off`)})`) : signature;
    }
    case "dhcp_hosts": {
      // `address|hardware address`
      return parts.length === 2 ? [parts[0], parts[1] && t(`${NAME}.mac`, { mac: parts[1] })].filter(Boolean).join(", ") : signature;
    }
    case "kea_subnets": {
      // `pools|routers|dns servers`
      return parts.length === 3
        ? [parts[0] && t(`${NAME}.pools`, { value: parts[0] }), parts[1] && t(`${NAME}.routers`, { value: parts[1] }), parts[2] && t(`${NAME}.dnsServers`, { value: parts[2] })].filter(Boolean).join("; ")
        : signature;
    }
    case "dhcp_ranges": {
      // `lease time|domain`
      return parts.length === 2 ? [parts[0] && t(`${NAME}.leaseTime`, { seconds: parts[0] }), parts[1] && t(`${NAME}.domain`, { domain: parts[1] })].filter(Boolean).join(", ") : signature;
    }
    case "dns_forwards": {
      // `enabled|verify host name`
      return parts.length === 2 ? [t(`${NAME}.${isOn(parts[0]) ? "on" : "off"}`), parts[1] && t(`${NAME}.verifies`, { name: parts[1] })].filter(Boolean).join(", ") : signature;
    }
    default:
      return signature;
  }
}
