import { describe, expect, it } from "vitest";
import { AUDIT_KINDS, auditLabel } from "@/lib/audit";
import { objectPage, routeGroup } from "@/lib/approvalView";
import { navPermission } from "@/components/Nav";
import { translate, type Language } from "@/lib/i18n";

describe("categories in the shared lists (1.47, B-1a)", () => {
  it.each<Language>(["en", "de"])("is an audit kind with a text in %s, and so are its relink and adopt actions", (lang) => {
    const t = (key: string, params?: Record<string, string | number>) => translate(lang, key, params);
    expect(AUDIT_KINDS).toContain("category");
    expect(auditLabel(t, "kind", "category")).not.toBe("category");
    expect(auditLabel(t, "action", "relink")).not.toBe("relink");
  });

  it("an approval of a category links to the categories page and is grouped as categories", () => {
    expect(objectPage("category")).toBe("/categories");
    expect(routeGroup("categories.deploy")).toBe("categories");
  });

  it("the page needs the right to read the policy", () => {
    expect(navPermission("/categories")).toBe("policy.read");
  });

  it.each<Language>(["en", "de"])("has a sentence for each of the three approvals in %s", (lang) => {
    for (const verb of ["deploy", "delete", "remove"]) {
      const text = translate(lang, `approvals.summary.categories.${verb}`, { name: "N", host: "H" });
      expect(text).not.toContain("approvals.summary");
      expect(text).toContain("N");
    }
  });

  it.each<Language>(["en", "de"])("has texts for every finding of the preview and the target check in %s", (lang) => {
    for (const code of ["basis", "blocked_open", "retained", "disabled_hosts", "previous_error"]) expect(translate(lang, `categories.preview.${code}`)).not.toBe(`categories.preview.${code}`);
    for (const code of ["category_forbidden", "category_ha_sync_receiver"]) expect(translate(lang, `network.blocks.${code}`)).not.toBe(`network.blocks.${code}`);
    for (const code of ["category_will_link", "category_was_auto", "category_ha_sync_unclear", "category_sync_incomplete"]) expect(translate(lang, `network.warnings.${code}`)).not.toBe(`network.warnings.${code}`);
  });

  it.each<Language>(["en", "de"])("has a menu entry and adopt texts in %s", (lang) => {
    for (const key of ["nav.items.categories", "adopt.title.categories", "adopt.reasons.name_conflict_case", "adopt.reasons.auto_category", "dashboard.kinds.category", "configCode.kind.categories"]) {
      expect(translate(lang, key), key).not.toBe(key);
    }
  });
});
