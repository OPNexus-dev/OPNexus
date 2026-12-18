import { describe, expect, it } from "vitest";
import { formatKey, formatKeyWithNote, formatSignature } from "@/lib/driftDisplay";
import { translate, type Language } from "@/lib/i18n";

// Live round H, F-H8a: the comparison and the sync list showed the keys and signatures as the server builds them.
describe.each<Language>(["en", "de"])("the rows of the comparison, written out (%s)", (language) => {
  const t = (key: string, params?: Record<string, string>) => translate(language, key, params);
  const en = language === "en";

  it("puts a note into the brackets of the name instead of adding a second pair (live round K)", () => {
    expect(formatKeyWithNote("dns_hosts", "h146d.example.com|A", en ? "waiting" : "wartet", t)).toBe(en ? "h146d.example.com (type A, waiting)" : "h146d.example.com (Typ A, wartet)");
    expect(formatKeyWithNote("routes", "10.9.0.0/16", en ? "waiting" : "wartet", t)).toBe(en ? "10.9.0.0/16 (waiting)" : "10.9.0.0/16 (wartet)");
  });

  it("names a DNS entry by name and type, with the address and whether it is switched off", () => {
    expect(formatKey("dns_hosts", "h146d.example.com|A", t)).toBe(en ? "h146d.example.com (type A)" : "h146d.example.com (Typ A)");
    expect(formatSignature("dns_hosts", "192.0.2.152|True", t)).toBe("192.0.2.152");
    expect(formatSignature("dns_hosts", "192.0.2.152|1", t)).toBe("192.0.2.152");
    expect(formatSignature("dns_hosts", "192.0.2.152|False", t)).toBe(en ? "192.0.2.152 (switched off)" : "192.0.2.152 (ausgeschaltet)");
    expect(formatSignature("dns_hosts", "192.0.2.152|0", t)).toBe(en ? "192.0.2.152 (switched off)" : "192.0.2.152 (ausgeschaltet)");
  });

  it("names a DHCP host by its address and hardware address, a range by its interface and span, and says nothing of what is empty", () => {
    expect(formatSignature("dhcp_hosts", "192.0.2.5|00:00:5e:00:53:01", t)).toBe("192.0.2.5, MAC 00:00:5e:00:53:01");
    expect(formatSignature("dhcp_hosts", "192.0.2.5|", t)).toBe("192.0.2.5");
    expect(formatKey("dhcp_ranges", "lan|192.0.2.10|192.0.2.50", t)).toBe(en ? "lan: 192.0.2.10 to 192.0.2.50" : "lan: 192.0.2.10 bis 192.0.2.50");
    expect(formatSignature("dhcp_ranges", "86400|example.com", t)).toBe(en ? "lease time 86400 s, domain example.com" : "Lease-Zeit 86400 s, Domain example.com");
    expect(formatSignature("dhcp_ranges", "|", t)).toBe("");
    expect(formatSignature("dhcp_ranges", "|example.com", t)).toBe(en ? "domain example.com" : "Domain example.com");
  });

  it("writes a DNS forward and a reservation out", () => {
    expect(formatKey("dns_forwards", "forward:internal.example|192.0.2.53@53", t)).toBe(en ? "Forward for internal.example via 192.0.2.53, port 53" : "Weiterleitung für internal.example über 192.0.2.53, Port 53");
    expect(formatKey("dns_forwards", "dot:|2001:db8::53@853", t)).toBe(en ? "DNS over TLS for all domains via 2001:db8::53, port 853" : "DNS über TLS für alle Domains über 2001:db8::53, Port 853");
    expect(formatSignature("dns_forwards", "True|dns.example", t)).toBe(en ? "on, verifies dns.example" : "an, prüft dns.example");
    expect(formatSignature("dns_forwards", "False|", t)).toBe(en ? "switched off" : "ausgeschaltet");
    expect(formatKey("kea_reservations", "192.0.2.50|aa:bb:cc:00:11:22", t)).toBe("192.0.2.50 (MAC aa:bb:cc:00:11:22)");
    expect(formatSignature("kea_subnets", "192.0.2.100-192.0.2.150|192.0.2.1|", t)).toBe(en ? "pools 192.0.2.100-192.0.2.150; router 192.0.2.1" : "Pools 192.0.2.100-192.0.2.150; Router 192.0.2.1");
  });

  it("shows what it does not recognise exactly as it came", () => {
    expect(formatKey("dns_hosts", "no-type", t)).toBe("no-type");
    expect(formatKey("dhcp_ranges", "lan|only-two", t)).toBe("lan|only-two");
    expect(formatKey("dns_forwards", "other:x|y", t)).toBe("other:x|y");
    expect(formatKey("kea_reservations", "192.0.2.50", t)).toBe("192.0.2.50");     // the sync list names a reservation by its address only
    expect(formatKey("routes", "10.9.0.0/16", t)).toBe("10.9.0.0/16");
    expect(formatSignature("routes", "gw|false", t)).toBe("gw|false");
    expect(formatSignature("dns_hosts", "garbage", t)).toBe("garbage");
  });
});
