import { describe, expect, it } from "vitest";
import type { FirewallCategory } from "@/lib/api";
import { categoryCell, categoryIdsOf, categoryIdsOfSnapshot, categoryMap, categoryNames, cssColor, toggleCategory } from "@/lib/categoryAssign";

const cat = (id: string, name: string, color = ""): FirewallCategory => ({ id, name, color } as unknown as FirewallCategory);

describe("categoryIdsOf", () => {
  it("is null while the object does not manage its categories, even if the list is empty", () => {
    expect(categoryIdsOf({ categories_managed: false, category_ids: [] })).toBeNull();
    expect(categoryIdsOf({})).toBeNull();
    expect(categoryIdsOf(null)).toBeNull();
  });
  it("is a copy of the ids when it does, and an empty list stays an empty list", () => {
    const item = { categories_managed: true, category_ids: ["a"] };
    const out = categoryIdsOf(item)!;
    out.push("b");
    expect(item.category_ids).toEqual(["a"]);
    expect(categoryIdsOf({ categories_managed: true, category_ids: [] })).toEqual([]);
  });
});

describe("categoryIdsOfSnapshot", () => {
  it("reads null when the revision has no category_ids", () => {
    expect(categoryIdsOfSnapshot({})).toBeNull();
    expect(categoryIdsOfSnapshot({ category_ids: null })).toBeNull();
    expect(categoryIdsOfSnapshot({ category_ids: ["a"] })).toEqual(["a"]);
    expect(categoryIdsOfSnapshot({ category_ids: [] })).toEqual([]);
  });
});

describe("helpers", () => {
  it("toggles without touching the input", () => {
    const ids = ["a"];
    expect(toggleCategory(ids, "b")).toEqual(["a", "b"]);
    expect(toggleCategory(ids, "a")).toEqual([]);
    expect(ids).toEqual(["a"]);
  });
  it("accepts only six hex digits as a colour", () => {
    expect(cssColor("3366FF")).toBe("#3366ff");
    expect(cssColor("")).toBeNull();
    expect(cssColor("12345")).toBeNull();
    expect(cssColor(undefined)).toBeNull();
  });
  it("shows names for central ids in the preview cells, sorted, and leaves empty values alone", () => {
    const byId = categoryMap([cat("1", "Web"), cat("2", "Admin")]);
    expect(categoryCell("1,2", byId)).toBe("Admin, Web");
    expect(categoryCell("1,gone-id-123", byId)).toBe("gone-id-123, Web");          // not an id: a name the server already put there
    expect(categoryCell("3f2b8e5c-1111-4222-8333-444455556666,1", byId)).toBe("3f2b8e5c, Web");      // an id of a deleted category is shortened
    // the server names the categories itself (joined with ", "): the cell shows them as they are, nothing is cut (U1)
    expect(categoryCell("u1-cat-a, u1-cat-b", byId)).toBe("u1-cat-a, u1-cat-b");
    expect(categoryCell("u1-cat-b, Web", byId)).toBe("u1-cat-b, Web");
    expect(categoryCell("", byId)).toBe("");
    expect(categoryCell(null, byId)).toBeNull();
    expect(categoryNames(["1", "x", "2"], byId)).toEqual(["Admin", "Web"]);
  });
});
