import { describe, expect, it } from "vitest";
import { AREAS, areaTitleKey, areaViewOf, legacyAddress, SETTINGS_ANCHORS } from "@/lib/subpages";
import en from "@/lib/i18n/en.json";
import de from "@/lib/i18n/de.json";

const lookup = (catalogue: unknown, key: string) => key.split(".").reduce<unknown>((node, part) => (node as Record<string, unknown> | undefined)?.[part], catalogue);

describe("areas with sub-pages", () => {
  it("every page has one address and a name in both languages", () => {
    const pages = Object.values(AREAS).flat();
    expect(new Set(pages.map((p) => p.href)).size).toBe(pages.length);
    for (const p of pages) {
      expect(p.href).not.toMatch(/[?#]/);
      expect(typeof lookup(en, p.labelKey), p.labelKey).toBe("string");
      expect(typeof lookup(de, p.labelKey), p.labelKey).toBe("string");
    }
  });

  it("names the view of a path and the title of a sub-page", () => {
    expect(areaViewOf("rules", "/rules/live")).toBe("live");
    expect(areaViewOf("rules", "/rules")).toBe("managed");
    expect(areaViewOf("nat", undefined)).toBe("port-forward");
    expect(areaTitleKey("/rollouts/plans")).toBe("rollouts.tab.plans");
    expect(areaTitleKey("/rules")).toBeNull();
    expect(areaTitleKey("/hosts/1")).toBeNull();
  });
});

describe("old addresses", () => {
  it.each(Object.entries(SETTINGS_ANCHORS))("/settings#%s", (anchor, target) => {
    expect(legacyAddress("/settings", "", `#${anchor}`)).toBe(target);
  });

  it.each([
    ["/nat", "?type=port-forward", "", "/nat"],
    ["/nat", "?type=port-forward&rule=r1", "", "/nat?rule=r1"],
    ["/nat", "?type=one-to-one&rule=r1", "", "/nat/one-to-one?rule=r1"],
    ["/nat", "?type=outbound-nat", "", "/nat/outbound"],
    ["/nat", "?type=npt&rule=r1", "", "/nat/npt?rule=r1"],
    ["/nat", "?type=live-drift", "", "/nat/live"],
    ["/nat", "?type=nonsense", "", "/nat"],
    ["/rules", "?tab=live", "", "/rules/live"],
    ["/rules", "?tab=lifecycle", "", "/rules/lifecycle"],
    ["/aliases", "?tab=live", "", "/aliases/live"],
    ["/analysis", "?tab=cleanup&host=h1", "", "/analysis/cleanup?host=h1"],
    ["/rollouts", "?tab=plans", "", "/rollouts/plans"],
    ["/rollouts", "?tab=windows", "", "/rollouts/windows"],
    ["/plugins", "?tab=jobs&job=j1", "", "/plugins/jobs?job=j1"],
    ["/plugins", "?tab=ids", "", "/ids"],
    ["/certificates", "?cert=c1", "", "/certificates/trust?cert=c1"],
    ["/hosts/h1", "", "#backups", "/hosts/h1/backups"],
    ["/hosts/h1", "", "#live-rules", "/hosts/h1/policy#live-rules"],
    ["/settings", "", "#roles", "/users/roles"],
  ])("%s%s%s -> %s", (path, search, hash, target) => {
    expect(legacyAddress(path, search, hash)).toBe(target);
  });

  it.each([
    ["/settings", "", ""], ["/settings", "", "#unknown"], ["/settings", "", "#__proto__"], ["/nat", "?rule=r1", ""], ["/rules", "?rule=r1&group=g", ""], ["/aliases", "?alias=a&new=1", ""],
    ["/certificates", "", ""], ["/hosts", "", "#backups"], ["/hosts/new", "", "#backups"], ["/hosts/h1", "", ""], ["/hosts/h1/policy", "", "#live-rules"], ["/nat/npt", "?rule=r1", ""],
    ["/analysis", "?src=a&dst=b", ""], ["/guarded-change", "?op=1", ""],
  ])("%s%s%s stays", (path, search, hash) => {
    expect(legacyAddress(path, search, hash)).toBeNull();
  });

  it("never leads to another old address (no loop)", () => {
    const targets = [...Object.values(SETTINGS_ANCHORS), "/nat?rule=r1", "/plugins/jobs?job=j", "/certificates/trust?cert=c", "/hosts/h1/policy#live-rules", "/hosts/h1/backups"];
    for (const t of targets) {
      const url = new URL(t, "http://x");
      expect(legacyAddress(url.pathname, url.search, url.hash), t).toBeNull();
    }
  });
});
