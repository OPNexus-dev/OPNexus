import { describe, expect, it } from "vitest";
import { findingLink } from "@/lib/securityLinks";

// 1.48 A4: a finding that names a place in OPNexus or in OPNsense has a link to it.
describe("links of security findings", () => {
  it("leads to the page of OPNexus that shows the thing", () => {
    expect(findingLink("firmware_current", "h1", null)).toEqual({ href: "/updates", labelKey: "security.go.updates" });
    expect(findingLink("wan_any_any", "h1", null)?.href).toBe("/hosts/h1/policy#live-rules");
    expect(findingLink("ids_enabled", "h1", null)?.href).toBe("/ids");
  });

  it("leads to the firewall itself where OPNexus has no page, and only to a web address", () => {
    expect(findingLink("remote_logging", "h1", "https://192.0.2.1/")).toEqual({ href: "https://192.0.2.1/ui/syslog", labelKey: "security.go.opnsense", external: true });
    expect(findingLink("remote_logging", "h1", null)).toBeNull();
    expect(findingLink("webgui_https", "h1", "javascript:alert(1)")).toBeNull();
  });

  it("knows no link for an unknown or inherited name", () => {
    expect(findingLink("constructor", "h1", "https://192.0.2.1")).toBeNull();
    expect(findingLink("rules_unused", "h1", "https://192.0.2.1")).toBeNull();
  });
});
