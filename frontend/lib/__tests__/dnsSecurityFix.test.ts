import { describe, expect, it } from "vitest";
import { KIND_FIELDS } from "@/lib/networkKinds";
import { PRIVATE_RANGES, SECURITY_FIXES, securityFix, securityFixHref } from "@/lib/dnsSecurityFix";

// "Fix in OPNexus" of the security view (P2-17): the finding ids are the ones of compliance_service.py.
describe("security fixes of the DNS findings", () => {
  it("covers exactly the four findings that are settings of Unbound", () => {
    expect(Object.keys(SECURITY_FIXES).sort()).toEqual(["dns_dnssec", "dns_identity", "dns_query_logging", "dns_rebind_protection"]);
  });

  it("only presets fields the settings form really has", () => {
    for (const [id, fix] of Object.entries(SECURITY_FIXES)) {
      const names = KIND_FIELDS[fix.kind].map((f) => f.name);
      for (const field of Object.keys(fix.preset)) expect(names, `${id}: ${field}`).toContain(field);
    }
  });

  it("sets the safe side: DNSSEC on, identity and version hidden, private ranges back, logging off", () => {
    expect(SECURITY_FIXES.dns_dnssec.preset).toEqual({ "general.dnssec": "1" });
    expect(SECURITY_FIXES.dns_identity.preset).toEqual({ "advanced.hideidentity": "1", "advanced.hideversion": "1" });
    expect(SECURITY_FIXES.dns_query_logging.preset).toEqual({ "advanced.logqueries": "0", "advanced.logreplies": "0" });
    expect(SECURITY_FIXES.dns_rebind_protection.preset["advanced.privateaddress"]).toBe(PRIVATE_RANGES);
    expect(PRIVATE_RANGES.split(",")).toContain("192.168.0.0/16");
  });

  it("links to the DNS page of the firewall with the finding named, and to nothing for other findings", () => {
    expect(securityFixHref("dns_dnssec", "h 1")).toBe("/network/dns/settings?host=h%201&fix=dns_dnssec");
    expect(securityFixHref("rules_unused", "h1")).toBeNull();
    expect(securityFixHref("constructor", "h1")).toBeNull();
    expect(securityFix("__proto__")).toBeNull();
    expect(securityFix("dns_dnssec")?.kind).toBe("unbound_settings");
  });
});
