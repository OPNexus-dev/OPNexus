import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { DOCS_PAGES, docsPathFor, docsUrl } from "@/lib/docs";

describe("links to the documentation (U3b)", () => {
  it("points to the page in the language of the interface (German pages live under /de/)", () => {
    expect(docsUrl("en", "/settings/")).toBe("https://docs.opnexus.dev/settings/");
    expect(docsUrl("de", "/settings/")).toBe("https://docs.opnexus.dev/de/settings/");
    expect(docsUrl("de")).toBe("https://docs.opnexus.dev/de/");
  });

  it("knows the page of a screen and falls back to the start page", () => {
    expect(docsPathFor("/settings")).toBe(DOCS_PAGES.settings);
    expect(docsPathFor("/rules/abc")).toBe(DOCS_PAGES.rules);
    expect(docsPathFor("/hosts")).toBe(DOCS_PAGES.hosts);
    expect(docsPathFor("/hosts/abc")).toBe(DOCS_PAGES.hosts);
    expect(docsPathFor("/ids")).toBe("/");
    for (const screen of ["nat", "baselines", "approvals", "accounts", "hosts", "cluster"]) expect(docsPathFor(`/${screen}`), screen).not.toBe("/");
    expect(docsPathFor(null)).toBe("/");
  });

  it("lists only pages that exist on the documentation site (when the repository root is readable, i.e. not in the copy on the build host)", () => {
    let known: Record<string, unknown>;
    try {
      known = JSON.parse(readFileSync(new URL("../../../docs-site/lastmod.json", import.meta.url), "utf8"));
    } catch {
      return;
    }
    // The index of the published site lags behind a release by one deployment: a page that is new in it is checked against the feature index of the build instead.
    let features = "";
    try { features = readFileSync(new URL("../../../scripts/build_docs.mjs", import.meta.url), "utf8"); } catch { /* not readable: only the published pages are checked */ }
    for (const path of Object.values(DOCS_PAGES)) {
      if (!(path in known) && features) {
        expect(features, path).toContain(`"${path.slice(1, -1)}"`);
        continue;
      }
      expect(path in known, path).toBe(true);
      expect(`/de${path}` in known, `/de${path}`).toBe(true);
    }
  });
});
