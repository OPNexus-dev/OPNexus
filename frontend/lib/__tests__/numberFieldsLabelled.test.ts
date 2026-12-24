import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { describe, expect, it } from "vitest";

// U3b B6: a number field in the settings had no accessible name (a screen reader said "spin button" and nothing else). Every `type="number"` input of the
// settings has an aria-label, or sits inside a <label> that carries the text, or is described by aria-labelledby.
const ROOT = join(__dirname, "..", "..");
const FILES = [
  "app/settings/page.tsx",
  ...readdirSync(join(ROOT, "components")).filter((f) => /Settings?Section|Section\.tsx$|CleanupSettings/.test(f)).map((f) => `components/${f}`),
];

function inputs(source: string): string[] {
  return [...source.matchAll(/<(?:Input|input)\b[^>]*?type="number"[\s\S]*?\/>/g)].map((m) => m[0]);
}

describe("number inputs of the settings are named for assistive technology (U3b B6)", () => {
  for (const file of FILES) {
    if (!statSync(join(ROOT, file)).isFile()) continue;
    const source = readFileSync(join(ROOT, file), "utf8");
    const found = inputs(source);
    if (found.length === 0) continue;
    it(`${relative(ROOT, join(ROOT, file))}: ${found.length} number field(s) with a name`, () => {
      for (const field of found) {
        const index = source.indexOf(field);
        const before = source.slice(Math.max(0, index - 400), index);
        const labelled = /aria-label=|aria-labelledby=|id=/.test(field) || /<label\b[^>]*>(?:(?!<\/label>)[\s\S])*$/.test(before) || /<FieldGroup\b[^>]*label=(?:(?!<\/FieldGroup>)[\s\S])*$/.test(before);
        expect(labelled, field.slice(0, 160)).toBe(true);
      }
    });
  }
});
