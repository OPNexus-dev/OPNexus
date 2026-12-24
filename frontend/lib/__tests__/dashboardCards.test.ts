import { describe, expect, it } from "vitest";
import {
  CARD_CATALOG, CARD_KEYS, entryState, FACTORY_LAYOUT_V1, factoryLayout, hiddenEntries, hideEntry, moveTo, normalizeLayout, showEntry, TILE_CATALOG, TILE_KEYS,
} from "@/lib/dashboardCards";
import { permissionLabel } from "@/lib/permissionLabel";

const held = (...p: string[]) => ({ loaded: true, known: true, permissions: new Set(p) });

describe("the dashboard catalog", () => {
  it("the factory layout is the quiet one and frozen: no new entry, only entries that exist", () => {
    expect(FACTORY_LAYOUT_V1).toEqual({
      v: 1, tiles: ["hosts", "online", "pending", "warnings"], cards: ["fleet", "gateways", "posture", "pending", "warnings", "activity"],
    });
    for (const key of ["approvals", "baseline_drift", "reports_due"]) {
      expect(FACTORY_LAYOUT_V1.tiles).not.toContain(key);
      expect(FACTORY_LAYOUT_V1.cards).not.toContain(key);
    }
    expect(FACTORY_LAYOUT_V1.tiles.every((k) => TILE_KEYS.includes(k))).toBe(true);
    expect(FACTORY_LAYOUT_V1.cards.every((k) => CARD_KEYS.includes(k))).toBe(true);
    const copy = factoryLayout();
    copy.cards.push("approvals");
    expect(FACTORY_LAYOUT_V1.cards).not.toContain("approvals");      // a copy: nobody edits the frozen one
  });

  it("the baseline and reports cards are ready (their data exists), have their own right and are off at the factory", () => {
    expect(CARD_CATALOG.find((c) => c.key === "baseline_drift")?.ready).toBe(true);
    expect(CARD_CATALOG.find((c) => c.key === "baseline_drift")?.permissions).toEqual(["backups.read"]);
    expect(CARD_CATALOG.find((c) => c.key === "reports_due")?.ready).toBe(true);
    expect(CARD_CATALOG.find((c) => c.key === "reports_due")?.permissions).toEqual(["reports.read"]);
    expect(CARD_KEYS).toContain("baseline_drift");
    expect(CARD_KEYS).toContain("reports_due");
    expect(hiddenEntries(CARD_CATALOG, FACTORY_LAYOUT_V1.cards).map((c) => c.key)).toEqual(["approvals", "baseline_drift", "reports_due"]);
    expect(hiddenEntries(TILE_CATALOG, FACTORY_LAYOUT_V1.tiles).map((c) => c.key)).toEqual(["approvals"]);
  });

  it("a layout from outside loses unknown keys and doubles, and is nothing at all when it is not a layout", () => {
    expect(normalizeLayout({ v: 1, tiles: ["hosts", "x", "hosts"], cards: ["fleet", "not_a_card", 3] })).toEqual({ v: 1, tiles: ["hosts"], cards: ["fleet"] });
    for (const bad of [null, [], "x", { v: 2, tiles: [], cards: [] }, { v: 1, tiles: "hosts", cards: [] }, { v: 1, tiles: [] }]) expect(normalizeLayout(bad)).toBeNull();
  });

  it("moving, hiding and showing keep the order of the rest", () => {
    expect(moveTo(["a", "b", "c", "d"], "a", 2)).toEqual(["b", "c", "a", "d"]);
    expect(moveTo(["a", "b", "c"], "c", 0)).toEqual(["c", "a", "b"]);
    expect(moveTo(["a", "b", "c"], "b", 99)).toEqual(["a", "c", "b"]);
    expect(moveTo(["a", "b"], "zz", 0)).toEqual(["a", "b"]);
    expect(hideEntry(["a", "b", "c"], "b")).toEqual(["a", "c"]);
    expect(showEntry(["a"], "b")).toEqual(["a", "b"]);
    expect(showEntry(["a", "b"], "a")).toEqual(["a", "b"]);
  });

  it("an entry is content when one of its rights is held, a lock when none is, a placeholder while the answer is not there", () => {
    const pending = CARD_CATALOG.find((c) => c.key === "pending")!;
    expect(entryState(pending, held("vpn.read"))).toBe("ok");
    expect(entryState(pending, held("hosts.read"))).toBe("locked");
    expect(entryState(pending, { loaded: false, known: false, permissions: new Set() })).toBe("unknown");
    expect(entryState(pending, { loaded: true, known: false, permissions: new Set() })).toBe("ok");       // a server that does not say: nothing is locked
    expect(entryState(CARD_CATALOG.find((c) => c.key === "fleet")!, held())).toBe("ok");                  // the page right is checked by the page lock
  });

  it("every catalog entry with rights names permissions of the catalog form", () => {
    for (const entry of [...TILE_CATALOG, ...CARD_CATALOG]) for (const p of entry.permissions ?? []) expect(p).toMatch(/^[a-z_]+\.[a-z_]+$/);
  });
});

describe("permissionLabel", () => {
  it("takes the plain text of the catalog and falls back to the key", () => {
    const t = (key: string) => (key === "accessRoles.perm.audit.read" ? "Read the audit trail" : key);
    expect(permissionLabel(t, "audit.read")).toBe("Read the audit trail");
    expect(permissionLabel(t, "unknown.thing")).toBe("unknown.thing");
  });
});
