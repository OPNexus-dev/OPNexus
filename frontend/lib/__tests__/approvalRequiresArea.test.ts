import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

/**
 * R1-6 (1.47 live re-test): a button that asks `approval.requires(hosts)` without the area labels every change as under the duty as soon as ANY
 * area is. Every call in the components must name the area of its change (the server decides; this keeps the LABEL right).
 */
function walk(dir: string, out: string[] = []): string[] {
  for (const name of readdirSync(dir)) {
    if (name === "node_modules" || name === "__tests__" || name === ".next") continue;
    const full = join(dir, name);
    if (statSync(full).isDirectory()) walk(full, out);
    else if (/\.tsx?$/.test(name)) out.push(full);
  }
  return out;
}

describe("approval.requires names the area", () => {
  it("no component asks without an area", () => {
    const root = join(__dirname, "..", "..");
    const bad: string[] = [];
    for (const file of [...walk(join(root, "components")), ...walk(join(root, "app"))]) {
      const lines = readFileSync(file, "utf8").split("\n");
      lines.forEach((line, i) => {
        const m = line.match(/approval\.requires\((.*)\)/);
        if (!m) return;
        // the call ends with the area (a string, an array, or a helper) after the host list: a top-level comma
        let depth = 0, commas = 0;
        for (const ch of m[1]) { if ("([{".includes(ch)) depth++; else if (")]}".includes(ch)) depth--; else if (ch === "," && depth === 0) commas++; }
        if (commas < 1) bad.push(`${file.slice(root.length + 1)}:${i + 1}`);
      });
    }
    expect(bad).toEqual([]);
  });
});
