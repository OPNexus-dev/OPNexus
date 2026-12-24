import { describe, expect, it } from "vitest";
import { AUDIT_KINDS, auditLabel } from "@/lib/audit";
import { objectPage, routeGroup } from "@/lib/approvalView";
import { translate, type Language } from "@/lib/i18n";

describe("NPTv6 in the shared lists (1.47, B-6)", () => {
  it.each<Language>(["en", "de"])("is an audit kind with a text in %s, and its re-link has one", (lang) => {
    const t = (key: string, params?: Record<string, string | number>) => translate(lang, key, params);
    expect(AUDIT_KINDS).toContain("npt");
    expect(auditLabel(t, "kind", "npt")).toBe("NPTv6");
    expect(auditLabel(t, "action", "relink")).not.toBe("relink");
  });

  it("an approval of an NPTv6 rule links to the NPTv6 tab and is grouped as npt", () => {
    expect(objectPage("npt")).toBe("/nat?type=npt");
    expect(routeGroup("npt.deploy")).toBe("npt");
  });

  it.each<Language>(["en", "de"])("has a sentence for each of the three approvals in %s", (lang) => {
    for (const verb of ["deploy", "delete", "remove"]) {
      const text = translate(lang, `approvals.summary.npt.${verb}`, { name: "N", host: "H" });
      expect(text).toContain("NPTv6");
      expect(text).not.toContain("approvals.summary");
    }
  });

  it.each<Language>(["en", "de"])("has texts for every finding of the preview and the target check in %s", (lang) => {
    const preview = ["basis", "blocked_open", "retained", "missing_variable", "invalid_after_variables", "not_applicable", "disabled_hosts", "previous_error", "trackif_needs_pd", "destination_from_interface"];
    for (const code of preview) expect(translate(lang, `nat.npt.preview.${code}`)).not.toBe(`nat.npt.preview.${code}`);
    for (const code of ["npt_forbidden", "npt_unsupported", "npt_ha_sync_receiver", "invalid_after_variables"]) expect(translate(lang, `network.blocks.${code}`)).not.toBe(`network.blocks.${code}`);
    for (const code of ["npt_ha_sync_unclear", "npt_sync_copies_to_partner", "npt_overlap"]) expect(translate(lang, `network.warnings.${code}`)).not.toBe(`network.warnings.${code}`);
  });
});
