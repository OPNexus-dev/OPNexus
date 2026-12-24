import { describe, expect, it } from "vitest";
import de from "@/lib/i18n/de.json";
import en from "@/lib/i18n/en.json";
import { AREAS, deviatingSections, pathDisplay, isSecret, LEVELS, levelRank, ruleSummary, snapshotTime, sortSections, stateTone, StoredSection, totalEntries, valueLines } from "@/lib/baselines";

const section = (area: string, severity: StoredSection["severity"], over: Partial<StoredSection> = {}): StoredSection => ({
  area, severity, changed: 0, added: 0, removed: 0, reordered: 0, rekeyed: 0, suppressed: 0, truncated: false, expected: 0, paths: [], ...over,
});

describe("baseline helpers", () => {
  it("orders the areas worst level first, then in the order of the configuration", () => {
    const sorted = sortSections([section("aliases", "medium"), section("rules", "high"), section("system", "medium"), section("nat", "low")]);
    expect(sorted.map((s) => s.area)).toEqual(["rules", "system", "aliases", "nat"]);
    expect(levelRank("high")).toBeGreaterThan(levelRank("medium"));
    expect(levelRank("nothing")).toBe(0);
  });

  it("lists as deviating only an area with an entry or a shortened list", () => {
    const rows = [section("rules", "high", { changed: 1 }), section("nat", "low"), section("aliases", "medium", { truncated: true }), section("system", "low", { suppressed: 4 })];
    expect(deviatingSections(rows).map((s) => s.area)).toEqual(["rules", "aliases"]);
    expect(totalEntries(section("rules", "high", { changed: 1, added: 2, removed: 3, reordered: 4, rekeyed: 5 }))).toBe(15);
  });

  it("never lets a mark of a secret through, however deep it sits", () => {
    const mark = "‹0123456789ab›";
    expect(isSecret(mark)).toBe(true);
    expect(isSecret("‹secret›")).toBe(true);
    expect(isSecret("plain text")).toBe(false);
    expect(valueLines(mark)).toEqual([]);
    const lines = valueLines({ name: "root", password: mark, nested: { token: mark, mode: "x" } });
    expect(lines.join("\n")).not.toContain("0123456789ab");
    expect(lines).toContain("password: ‹secret›");
    expect(lines).toContain("  token: ‹secret›");
    expect(lines).toContain("  mode: x");
  });

  it("reads the time of a backup from its id and says nothing for another id", () => {
    expect(snapshotTime("20261219T010203123456.xml")).toBe("2026-12-19T01:02:03Z");
    expect(snapshotTime("config.xml")).toBeNull();
    expect(snapshotTime(null)).toBeNull();
  });

  it("tones the states: in line is good, a deviation or a changed file is bad, what cannot be judged is a warning", () => {
    expect(stateTone("clean")).toBe("success");
    expect(stateTone("drift")).toBe("danger");
    expect(stateTone("baseline_integrity")).toBe("danger");
    expect(stateTone("stale")).toBe("warning");
    expect(stateTone("no_baseline")).toBe("neutral");
  });
});

describe("baseline texts", () => {
  const states = ["pending", "clean", "drift", "no_baseline", "no_backup", "stale", "baseline_integrity", "error", "disabled"];
  it("have every area, level, state and kind in both languages", () => {
    for (const c of [en, de]) {
      const b = c.baselines as unknown as Record<string, Record<string, string>>;
      for (const a of AREAS) expect(b.area[a], `area ${a}`).toBeTruthy();
      for (const l of LEVELS) expect(b.level[l], `level ${l}`).toBeTruthy();
      for (const s of states) expect(b.state[s], `state ${s}`).toBeTruthy();
      for (const s of states.filter((x) => x !== "clean" && x !== "drift")) expect(b.stateHint[s], `hint ${s}`).toBeTruthy();
      for (const k of ["changed", "added", "removed", "reordered", "rekeyed"]) { expect(b.kind[k], `kind ${k}`).toBeTruthy(); expect(b.count[k], `count ${k}`).toBeTruthy(); }
    }
  });
  it("name the alarm type in the lists that need it", () => {
    for (const c of [en, de]) {
      expect((c.alarms.type as Record<string, string>).baseline_drift).toBeTruthy();
      expect((c.wallboard.problem as Record<string, string>).baseline_drift).toBeTruthy();
    }
  });
});

describe("ruleSummary (RV4-V1/V2): a whole rule in one readable line", () => {
  it("names description, action, interface and source -> destination, and marks a disabled one", () => {
    const rule = { enabled: "1", statetype: "keep", sequence: "1", action: "block", interface: "wan", source_net: "any", destination_net: "203.0.113.5", description: "Block test", protocol: "TCP" };
    expect(ruleSummary(rule)).toEqual({ text: "Block test \u00b7 block \u00b7 TCP \u00b7 wan \u00b7 any \u2192 203.0.113.5", disabled: false });
    expect(ruleSummary({ ...rule, enabled: "0" })?.disabled).toBe(true);
  });

  it("reads a port forward with nested source and destination", () => {
    const nat = { interface: "wan", descr: "Web", source: { any: "1" }, destination: { network: "wanip", port: "8123" }, target: "192.0.2.10" };
    expect(ruleSummary(nat)?.text).toBe("Web \u00b7 wan \u00b7 any \u2192 wanip:8123 \u00b7 \u2192 192.0.2.10");
  });

  it("RV7: a legacy port forward shows the address it redirects to (with its local port), so a hand change of the target is visible in the line", () => {
    const nat = { interface: "wan", descr: "Web", protocol: "tcp", source: { any: "1" }, destination: { network: "198.51.100.7", port: "8081" }, target: "192.0.2.50", "local-port": "80" };
    expect(ruleSummary(nat, { omitName: true, redirectLabel: "redirects to" })?.text).toBe("tcp \u00b7 wan \u00b7 any \u2192 198.51.100.7:8081 \u00b7 redirects to 192.0.2.50:80");
    expect(ruleSummary({ ...nat, "local-port": "8088" })?.text).toContain("\u2192 192.0.2.50:8088");
    expect(ruleSummary({ ...nat, target: undefined } as never, { omitName: true })?.text).toBe("tcp \u00b7 wan \u00b7 any \u2192 198.51.100.7:8081");
  });

  it("reads a model based port forward without a source: destination -> target:port", () => {
    const nat = { interface: "wan", descr: "Web", protocol: "tcp", disabled: "1", destination_net: "wanip", destination_port: "8123", target: "192.0.2.10", "local-port": "80", sequence: "200" };
    expect(ruleSummary(nat)).toEqual({ text: "Web \u00b7 tcp \u00b7 wan \u00b7 wanip:8123 \u2192 192.0.2.10:80", disabled: true });
  });

  it("reads flat destination/network and destination/port keys of a port forward", () => {
    const nat = { interface: "wan", descr: "Web", protocol: "tcp", disabled: "1", "destination/network": "wanip", "destination/port": "8000", target: "192.0.2.60", "local-port": "8000" };
    expect(ruleSummary(nat)?.text).toBe("Web \u00b7 tcp \u00b7 wan \u00b7 wanip:8000 \u2192 192.0.2.60:8000");
  });

  it("RV7 B3: the real port forward entry of 26.x (flat keys, no source) ends with 'redirects to target:port', not with an arrow", () => {
    const entry = { descr: "RV7 hand pf", interface: "wan", protocol: "tcp", disabled: "1", "destination/network": "203.0.113.60", "destination/port": "8081", target: "192.0.2.30", "local-port": "81" };
    expect(ruleSummary(entry, { omitName: true, redirectLabel: "redirects to" })).toEqual({ text: "tcp \u00b7 wan \u00b7 203.0.113.60:8081 \u00b7 redirects to 192.0.2.30:81", disabled: true });
    expect(ruleSummary(entry, { redirectLabel: "redirects to" })?.text).toBe("RV7 hand pf \u00b7 tcp \u00b7 wan \u00b7 203.0.113.60:8081 \u00b7 redirects to 192.0.2.30:81");
    expect(ruleSummary({ ...entry, "local-port": undefined } as never, { omitName: true, redirectLabel: "redirects to" })?.text).toBe("tcp \u00b7 wan \u00b7 203.0.113.60:8081 \u00b7 redirects to 192.0.2.30");
  });

  it("RV6: names protocol and ports, so two rules that differ only in a port read differently", () => {
    const rule = { action: "pass", interface: "lan", source_net: "192.0.2.0/24", destination_net: "198.51.100.9", protocol: "udp", destination_port: "5353", description: "mdns" };
    expect(ruleSummary(rule)?.text).toBe("mdns \u00b7 pass \u00b7 udp \u00b7 lan \u00b7 192.0.2.0/24 \u2192 198.51.100.9:5353");
    expect(ruleSummary({ ...rule, destination_port: "8123", protocol: "tcp", source_port: "1024" })?.text).toBe("mdns \u00b7 pass \u00b7 tcp \u00b7 lan \u00b7 192.0.2.0/24:1024 \u2192 198.51.100.9:8123");
    expect(ruleSummary({ ...rule, protocol: "any", destination_port: "" })?.text).toBe("mdns \u00b7 pass \u00b7 lan \u00b7 192.0.2.0/24 \u2192 198.51.100.9");
  });

  it("RV6: leaves the name out when the row already names the object, and shows the external address of a 1:1 NAT", () => {
    const one = { type: "binat", interface: "wan", source_net: "192.0.2.77/32", destination_net: "any", external: "198.51.100.77", descr: "RV4 11 test", enabled: "0" };
    expect(ruleSummary(one)?.text).toContain("RV4 11 test");
    expect(ruleSummary(one, { omitName: true, externalLabel: "external" })).toEqual({ text: "binat \u00b7 wan \u00b7 192.0.2.77/32 \u2192 any \u00b7 external 198.51.100.77", disabled: true });
  });

  it("gives nothing for a value that is no rule (the cell keeps the raw lines) and never a secret", () => {
    expect(ruleSummary("text")).toBeNull();
    expect(ruleSummary({ name: "root", password: "\u2039012345678901\u203a" })).toBeNull();
    expect(ruleSummary({ interface: "wan" })).toBeNull();
    expect(ruleSummary(["a"])).toBeNull();
    expect(ruleSummary(null)).toBeNull();
  });
});

describe("pathDisplay (RV7): the path in the language of the page", () => {
  const de = { word: (n: string) => ({ nat: "NAT", rule: "Regel", target: "Ziel" } as Record<string, string>)[n] ?? null, quotes: ["\u201e", "\u201c"] as [string, string] };
  it("without words it is as before", () => {
    expect(pathDisplay("rules/rule[a1]/description", "ALLOW ANY").text).toBe("rules \u203a rule \u201cALLOW ANY\u201d \u203a description");
    expect(pathDisplay("system/hostname").text).toBe("system \u203a hostname");
  });
  it("German words and quotation marks for the names the catalog knows, the rest stays", () => {
    expect(pathDisplay("nat/rule[uuid-1]/target", "Mein Eintrag", de)).toEqual({ text: "NAT \u203a Regel \u201eMein Eintrag\u201c \u203a Ziel", detail: "uuid-1" });
    expect(pathDisplay("nat/rule[uuid-1]/odd_tag", "X", de).text).toBe("NAT \u203a Regel \u201eX\u201c \u203a odd_tag");
    expect(pathDisplay("nat/rule", null, de).text).toBe("NAT \u203a Regel");
  });
  it("a name that contains a slash or a bracket stays whole", () => {
    expect(pathDisplay("nat/rule[10.0.0.0/24]/target", "LAN/WAN", de).text).toBe("NAT \u203a Regel \u201eLAN/WAN\u201c \u203a Ziel");
  });
});
