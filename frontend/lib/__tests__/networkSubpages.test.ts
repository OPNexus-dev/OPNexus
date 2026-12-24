import { describe, expect, it } from "vitest";
import {
  ANCHOR_SUBPAGE, DHCP_CARD_SUBPAGE, NAV_LABEL_KEY, RESERVED_SLUGS, SUBPAGES, anchorSubPage, checkRefSubpage, compareHref, currentSubPage, isFleetPage, isSubPage, legacyTarget, subPageHref, subPageTitleKey, subPagesOf,
} from "@/lib/networkSubpages";
import { CHECK_KINDS } from "@/lib/dhcp";
import en from "@/lib/i18n/en.json";
import de from "@/lib/i18n/de.json";

const has = (catalog: unknown, key: string) => key.split(".").reduce<unknown>((node, part) => (node && typeof node === "object" ? (node as Record<string, unknown>)[part] : undefined), catalog) !== undefined;

describe("sub-pages of Network: the list", () => {
  it("has the default page without a slug of its own, once, and no duplicate slugs", () => {
    for (const pages of Object.values(SUBPAGES)) {
      expect(pages.filter((p) => p.slug === "")).toHaveLength(1);
      expect(pages[0].slug).toBe("");
      expect(new Set(pages.map((p) => p.slug)).size).toBe(pages.length);
    }
  });

  it("gives DNS its five pages and 'All firewalls' in a fixed order", () => {
    expect(subPagesOf("dns").map((p) => p.slug)).toEqual(["", "forwards", "access", "settings", "diagnostics", "fleet"]);
    expect(subPagesOf("vlans")).toEqual([]);
  });

  it("gives DHCP its four pages in a fixed order, and never the migration report (a page of its own)", () => {
    expect(subPagesOf("dhcp").map((p) => p.slug)).toEqual(["", "assignments", "service", "ha"]);
    expect(isSubPage("dhcp", "migration")).toBe(false);
    expect(RESERVED_SLUGS.dhcp).toContain("migration");
    expect(subPageHref("dhcp", "ha")).toBe("/network/dhcp/ha");
    expect(subPageHref("dhcp", "")).toBe("/network/dhcp");
  });

  it("never gives a slug that a page of its own already holds (a static route wins against [sub])", () => {
    for (const [area, slugs] of Object.entries(RESERVED_SLUGS)) for (const slug of slugs) expect(isSubPage(area, slug)).toBe(false);
  });

  it("names every page in English and German", () => {
    for (const page of [...subPagesOf("dns"), ...subPagesOf("dhcp")]) {
      expect(has(en, page.labelKey), page.labelKey).toBe(true);
      expect(has(de, page.labelKey), page.labelKey).toBe(true);
    }
    for (const key of Object.values(NAV_LABEL_KEY)) {
      expect(has(en, key), key).toBe(true);
      expect(has(de, key), key).toBe(true);
    }
  });

  it("writes the addresses: the default is the area, the others add the slug", () => {
    expect(subPageHref("dns", "")).toBe("/network/dns");
    expect(subPageHref("dns", "diagnostics")).toBe("/network/dns/diagnostics");
    expect(isSubPage("dns", undefined)).toBe(true);
    expect(isSubPage("dns", "entries")).toBe(false);      // the default has no slug of its own: one page, one address
    expect(currentSubPage("dns", "fleet")?.labelKey).toBe("network.subpages.dns.fleet");
    expect(currentSubPage("dns", "foo")).toBeNull();
    expect(isFleetPage("dns", "fleet")).toBe(true);
    expect(isFleetPage("dns", "settings")).toBe(false);
  });
});

describe("old addresses lead to the right page (legacyTarget)", () => {
  it("leaves the addresses that are right alone, with their query (?host=, ?q=)", () => {
    expect(legacyTarget("dns", undefined, "", "")).toBeNull();
    expect(legacyTarget("dns", undefined, "?host=h1&q=host-a.example.test", "")).toBeNull();
    expect(legacyTarget("dns", "forwards", "?host=h1", "")).toBeNull();
    expect(legacyTarget("dhcp", undefined, "?host=h1", "")).toBeNull();
    expect(legacyTarget("dhcp", "assignments", "?host=h1", "")).toBeNull();
    expect(legacyTarget("dhcp", "ha", "?host=h1", "")).toBeNull();
    expect(legacyTarget("vlans", undefined, "", "")).toBeNull();
  });

  it("sends 'Fix in OPNexus' of the security view to Settings, with the whole query", () => {
    expect(legacyTarget("dns", undefined, "?host=h1&fix=dns_dnssec", "")).toBe("/network/dns/settings?host=h1&fix=dns_dnssec");
    expect(legacyTarget("dns", "forwards", "?host=h1&fix=dns_identity", "")).toBe("/network/dns/settings?host=h1&fix=dns_identity");
    expect(legacyTarget("dns", "settings", "?host=h1&fix=dns_dnssec", "")).toBeNull();
  });

  it("ignores a fix id that is no finding (an inherited name such as 'constructor' too)", () => {
    expect(legacyTarget("dns", undefined, "?fix=nothing", "")).toBeNull();
    expect(legacyTarget("dns", undefined, "?fix=constructor", "")).toBeNull();
  });

  it("sends every old anchor to the page that holds its card, keeping query and hash", () => {
    for (const [id, slug] of Object.entries(ANCHOR_SUBPAGE)) {
      const target = legacyTarget("dns", undefined, "?host=h1", `#${id}`);
      if (slug === "") expect(target, id).toBeNull();
      else expect(target, id).toBe(`/network/dns/${slug}?host=h1#${id}`);
    }
    expect(legacyTarget("dns", undefined, "", "#dns-forwards")).toBe("/network/dns/forwards#dns-forwards");
    expect(legacyTarget("dns", undefined, "", "dns-acls")).toBe("/network/dns/access#dns-acls");      // a hash without the sign works too
  });

  it("does nothing for an unknown anchor, and keeps an anchor that is already on its page", () => {
    expect(legacyTarget("dns", undefined, "", "#something-else")).toBeNull();
    expect(legacyTarget("dns", "forwards", "", "#something-else")).toBeNull();
    expect(legacyTarget("dns", "forwards", "", "#dns-dot")).toBeNull();
    expect(legacyTarget("dns", "diagnostics", "", "#dns-dot")).toBe("/network/dns/forwards#dns-dot");
  });

  it("covers every card anchor of the DNS pages (the table is the single list)", () => {
    expect(Object.keys(ANCHOR_SUBPAGE)).toHaveLength(19);
    for (const slug of Object.values(ANCHOR_SUBPAGE)) expect(isSubPage("dns", slug)).toBe(true);
    expect(anchorSubPage("#dns-usage")).toBe("diagnostics");
    expect(anchorSubPage("#constructor")).toBeNull();
  });

  it("never takes a DNS anchor or a DNS fix id for a DHCP address", () => {
    expect(legacyTarget("dhcp", undefined, "?host=h1", "#dns-forwards")).toBeNull();
    expect(legacyTarget("dhcp", "service", "?fix=dns_dnssec", "")).toBeNull();
  });

  it("sends the old DHCP addresses that are not a sub-page to the overview, keeping the firewall (migration is not touched here: it is a page of its own)", () => {
    expect(legacyTarget("dhcp", "entries", "?host=h1", "")).toBe("/network/dhcp?host=h1");
    expect(legacyTarget("dhcp", "forwards", "", "")).toBe("/network/dhcp");
  });

  it("sends an unknown sub-page to its area, and any sub-page of an area without sub-pages too (query stays)", () => {
    expect(legacyTarget("dns", "foo", "?host=h1&q=x", "")).toBe("/network/dns?host=h1&q=x");
    expect(legacyTarget("dns", "entries", "", "")).toBe("/network/dns");
    expect(legacyTarget("dhcp", "foo", "?host=h1", "")).toBe("/network/dhcp?host=h1");
    expect(legacyTarget("vlans", "foo", "", "")).toBe("/network/vlans");
    expect(legacyTarget("vlans", "foo", "?host=h1", "#x")).toBe("/network/vlans?host=h1#x");
  });
});

describe("where a row of the comparison leads", () => {
  it("sends the forwards to their page, the host overrides to the entries and the rest to the page of the area", () => {
    expect(compareHref("dns_forwards", "dns")).toBe("/network/dns/forwards");
    expect(compareHref("dns_hosts", "dns")).toBe("/network/dns");
    expect(compareHref("vlans", "vlans")).toBe("/network/vlans");
    expect(compareHref("kea_ha", "dhcp")).toBe("/network/dhcp/ha");
  });

  it("sends every DHCP category to the sub-page that shows it", () => {
    for (const c of ["dhcp_hosts", "kea_subnets", "kea_reservations", "dhcp_ranges"]) expect(compareHref(c, "dhcp"), c).toBe("/network/dhcp/assignments");
    expect(compareHref("dhcp_service", "dhcp")).toBe("/network/dhcp/service");
    expect(compareHref("constructor", "dhcp")).toBe("/network/dhcp");      // an inherited name is no category
  });
});

describe("where the Show of a check leads (checkRefSubpage)", () => {
  it("sends every object that is a row of a table to Assignments, and a Kea option to Service (all seven kinds)", () => {
    for (const kind of CHECK_KINDS) {
      const slug = checkRefSubpage(kind);
      expect(isSubPage("dhcp", slug), kind).toBe(true);
      expect(slug, kind).toBe(kind === "kea_option" ? "service" : "assignments");
    }
    expect(CHECK_KINDS).toHaveLength(7);
  });

  it("puts every card of the list on a sub-page of DHCP, and the jump targets are cards of their page", () => {
    for (const slug of Object.values(DHCP_CARD_SUBPAGE)) expect(isSubPage("dhcp", slug)).toBe(true);
    expect(DHCP_CARD_SUBPAGE["dhcp-isc"]).toBe(checkRefSubpage("isc_staticmap"));
    expect(DHCP_CARD_SUBPAGE["dhcp-options"]).toBe(checkRefSubpage("kea_option"));
  });
});

describe("browser title of a sub-page", () => {
  it("names the page of the path, the default one included", () => {
    expect(subPageTitleKey("/network/dns")).toBe("network.subpages.dns.entries");
    expect(subPageTitleKey("/network/dns/diagnostics")).toBe("network.subpages.dns.diagnostics");
    expect(subPageTitleKey("/network/dns/fleet/")).toBe("network.subpages.dns.fleet");
  });

  it("names the DHCP pages too, the default one (Overview) included", () => {
    expect(subPageTitleKey("/network/dhcp")).toBe("network.subpages.dhcp.overview");
    expect(subPageTitleKey("/network/dhcp/ha")).toBe("network.subpages.dhcp.ha");
  });

  it("has none for other pages and unknown sub-pages", () => {
    expect(subPageTitleKey("/network/dns/foo")).toBeNull();
    expect(subPageTitleKey("/network/vlans")).toBeNull();
    expect(subPageTitleKey("/network/dhcp/migration")).toBeNull();
    expect(subPageTitleKey(null)).toBeNull();
    expect(subPageTitleKey("/rules")).toBeNull();
  });
});
