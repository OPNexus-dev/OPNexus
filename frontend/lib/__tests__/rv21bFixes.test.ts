import { describe, expect, it } from "vitest";
import { translate, type TranslationParams } from "@/lib/i18n";
import { aliasNameProblem, badAliasNames } from "@/lib/aliasName";
import { natValue } from "@/lib/natReview";
import { flagText, reviewValue } from "@/lib/reviewValue";
import { plainFieldName, vpnKindOfFields, vpnKindOfRoute, vpnValue } from "@/lib/vpnReviewLabels";
import { fixFieldLabel } from "@/lib/baselines";

const EN = "en" as const;
const DE = "de" as const;
const tEn = (key: string, params?: TranslationParams) => translate(EN, key, params);
const tDe = (key: string, params?: TranslationParams) => translate(DE, key, params);

describe("RV21b: alias names", () => {
  it("a name over 32 characters is named as too long, not cut; a bad start is invalid", () => {
    expect(aliasNameProblem("")).toBeNull();
    expect(aliasNameProblem("web_1")).toBeNull();
    expect(aliasNameProblem("a".repeat(32))).toBeNull();
    expect(aliasNameProblem("a".repeat(33))).toBe("tooLong");
    expect(aliasNameProblem("1web")).toBe("invalid");
    expect(aliasNameProblem("we b")).toBe("invalid");
    expect(tEn("aliases.nameTooLong", { count: 33, max: 32 })).toContain("33");
    expect(tDe("aliases.nameTooLong", { count: 33, max: 32 })).toContain("33");
  });
  it("finds entries that start with a digit and are neither address, network nor (for ports) port or range", () => {
    expect(badAliasNames("1web, 203.0.113.7, web1, 198.51.100.0/24", "address")).toEqual(["1web"]);
    expect(badAliasNames("any", "address")).toEqual([]);
    expect(badAliasNames("", "port")).toEqual([]);
    expect(badAliasNames("80, 8000-8100, 1000:2000, 9x, web_ports", "port")).toEqual(["9x"]);
    expect(badAliasNames("2001:db8::/32 3foo", "address")).toEqual(["3foo"]);
  });
});

describe("RV21b: VPN labels and values", () => {
  it("knows the kind by route and by the fields of a table", () => {
    expect(vpnKindOfRoute("wireguard.deploy")).toBe("wireguard");
    expect(vpnKindOfRoute("rules.deploy")).toBeNull();
    expect(vpnKindOfFields(["server.port", "peer.name"])).toBe("wireguard");
    expect(vpnKindOfFields(["connection.version", "psk.Key"])).toBe("ipsec");
    expect(vpnKindOfFields(["Static-Key", "instance.role"])).toBe("openvpn");
    expect(vpnKindOfFields(["general.dnssec"])).toBeNull();
    expect(vpnKindOfFields(["server.port", "enabled"])).toBeNull();
    expect(vpnKindOfFields([])).toBeNull();
  });
  it("a dotted key nothing knows is its last part in words", () => {
    expect(plainFieldName(tEn, "server.future_option")).toBe("Future option");
    expect(plainFieldName(tEn, "x.enabled")).toBe("Active");
    expect(plainFieldName(tDe, "x.enabled")).toBe("Aktiv");
  });
  it.each([["en", tEn, "Server", "Default", "IKEv2", "Selected CA"], ["de", tDe, "Server", "Standard", "IKEv2", "Ausgewählte CA"]] as const)("values are words (%s)", (_l, t, server, standard, ike, ca) => {
    expect(vpnValue(t, "instance.role", "server")).toBe(server);
    expect(vpnValue(t, "instance.proto", "udp")).toBe("UDP");
    expect(vpnValue(t, "instance.proto", "tcp6")).toBe("TCP (IPv6)");
    expect(vpnValue(t, "connection.proposals", "default")).toBe(standard);
    expect(vpnValue(t, "connection.version", "2")).toBe(ike);
    expect(vpnValue(t, "instance.ca", "6ac90b77c02c2")).toBe(ca);
    expect(vpnValue(t, "instance.ca", "6ac90b77c02c2", { "6ac90b77c02c2": "FW3-CA" })).toBe("FW3-CA");
    expect(vpnValue(t, "peer.psk", "")).toBe("—");
    expect(vpnValue(t, "server.port", "51820")).toBe("51820");
    expect(vpnValue(t, "server.enabled", "1")).toBe(t("review.yes"));
  });
});

describe("RV21b F-6/F-7: port forward words and the unified interface name", () => {
  it("translates the protocol family, the protocol and the interface", () => {
    expect(natValue(tDe, "ipprotocol", "inet")).toBe("IPv4");
    expect(natValue(tDe, "protocol", "tcp")).toBe("TCP");
    expect(natValue(tDe, "protocol", "tcp/udp")).toBe("TCP/UDP");
    expect(natValue(tDe, "interface", "wan")).toBe("WAN");
    expect(natValue(tDe, "interface", "opt1")).toBe("opt1");
  });
  it("German says Schnittstelle for the interface everywhere, next to 'Schnittstelle verfolgen'", () => {
    expect(tDe("fields.interface")).toBe("Schnittstelle");
    expect(tDe("fields.trackif")).toBe("Schnittstelle verfolgen");
  });
});

describe("RV21b F-9/F-10: baseline values and field names", () => {
  it("the switches of a rule read Yes/No in the 'All fields' fold-out, numbers stay numbers", () => {
    for (const f of ["interfacenot", "disablereplyto", "allowopts", "nosync", "nopfsync", "addptr"]) {
      expect(flagText(tEn, f, "0")).toBe("No");
      expect(flagText(tEn, f, "1")).toBe("Yes");
    }
    expect(flagText(tEn, "sequence", "1")).toBeNull();
    expect(reviewValue(tEn, "nosync", "1")).toBe("Yes");
  });
  it("the path words of the fix dialog are lower case: the dialog turns them into names", () => {
    expect(tEn("fields.content")).toBe("Content");
    expect(tEn("fields.enabled")).toBe("Active");
    expect(fixFieldLabel("content", { word: (n) => (n === "content" ? "content" : null) })).toBe("content");
  });
});

describe("RV21b F-5: an empty NAT comparison", () => {
  it("has a sentence of its own", () => {
    expect(tEn("drift.natNone")).toBe("No NAT rules to compare");
    expect(tDe("drift.natNone")).toContain("Keine NAT-Regeln");
  });
});

describe("RV21b F-4: German roles in the Kea set-up", () => {
  it("say primär and Standby, not Primary", () => {
    const intro = tDe("dhcp.kea.setup.intro", { host: "fw-a", partner: "fw-b" });
    expect(intro).not.toContain("Primary");
    expect(intro).toContain("primär");
  });
});
