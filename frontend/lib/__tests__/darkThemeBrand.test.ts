import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

// The brand text colours 600-900 are dark blues: on the anthracite dark theme they fail the contrast check (axe color-contrast, found on
// /blueprints and /approvals in 1.43.0). Every such class that a page or component uses needs a dark override in globals.css.

const root = join(__dirname, "..", "..");
const css = readFileSync(join(root, "app", "globals.css"), "utf8");

function sources(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    if (name === "node_modules" || name === "__tests__" || name === ".next") return [];
    if (statSync(path).isDirectory()) return sources(path);
    return /\.tsx?$/.test(name) ? [path] : [];
  });
}

describe("brand text colours in the dark theme", () => {
  const used = new Set<string>();
  for (const dir of ["app", "components"]) {
    for (const file of sources(join(root, dir))) {
      // plain classes only: variants (hover:, focus:) are not what the contrast check meets at rest
      for (const m of readFileSync(file, "utf8").matchAll(/(?<![\w:-])text-brand-([6-9]00)\b/g)) used.add(m[1]);
    }
  }

  it("finds the classes the pages use (guards the scan itself)", () => {
    expect(used.has("700")).toBe(true);
  });

  it.each([...used].sort())("text-brand-%s has a dark override that is not dark blue", (shade) => {
    const rule = new RegExp(String.raw`\[data-theme="dark"\]\s+\.text-brand-${shade}\s*\{\s*color:\s*theme\('colors\.brand\.([1-4]00)'\)`);
    expect(css).toMatch(rule);
  });
});

// Stock amber (notices such as the confirmation window) is a light cream box with brown text: without an override it stays so in the dark theme (V-07).
describe("amber notices in the dark theme", () => {
  const used = new Set<string>();
  for (const dir of ["app", "components"]) {
    for (const file of sources(join(root, dir))) {
      for (const m of readFileSync(file, "utf8").matchAll(/(?<![\w:-])((?:bg|text|border)-amber-[0-9]+)\b/g)) used.add(m[1]);
    }
  }

  it("finds the classes the pages use (guards the scan itself)", () => {
    expect(used.has("bg-amber-50")).toBe(true);
  });

  it.each([...used].sort())("%s has a dark override", (name) => {
    expect(css).toContain(`[data-theme="dark"] .${name} {`);
  });
});
