import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import de from "@/lib/i18n/de.json";
import en from "@/lib/i18n/en.json";
import { permissionLabel } from "@/lib/permissionLabel";
import { translate } from "@/lib/i18n";

// R1-10 (live test 1.47): a lock tooltip / note read "Missing right: accounts.write" and "(permission policy.deploy is missing)": the right was shown by its internal key.
// Two guards: every right the pages ask about has a label in both catalogs, and no catalog text outside the label table names a right by its key.

type Tree = { [key: string]: string | Tree };
const flat = (o: Tree, prefix = ""): [string, string][] => Object.entries(o).flatMap(([k, v]) => (typeof v === "string" ? [[prefix + k, v] as [string, string]] : flat(v, `${prefix}${k}.`)));
const permKeys = (cat: Tree) => flat((cat.accessRoles as Tree).perm as Tree).map(([k]) => k);

function sources(dir: string, out: string[] = []): string[] {
  for (const name of readdirSync(dir)) {
    if (name === "node_modules" || name === ".next" || name === "__tests__") continue;
    const p = join(dir, name);
    if (statSync(p).isDirectory()) sources(p, out);
    else if (/\.(ts|tsx)$/.test(name) && !/\.test\./.test(name)) out.push(p);
  }
  return out;
}

describe("a right is never shown by its internal key", () => {
  const code = ["app", "components", "lib"].flatMap((d) => sources(join(process.cwd(), d)));
  const asked = new Set<string>();
  for (const file of code) {
    const text = readFileSync(file, "utf8");
    for (const m of text.matchAll(/\b(?:useMissingPermission|useCan|useHolds|useWriteLack|mayRead)\(\s*"([a-z_]+\.[a-z_]+)"/g)) asked.add(m[1]);
    for (const m of text.matchAll(/\buseReadOnlyFor\(([^)]*)\)/g)) for (const k of m[1].matchAll(/"([a-z_]+\.[a-z_]+)"/g)) asked.add(k[1]);
    for (const m of text.matchAll(/<WriteLock(?:Note)?\s[^>]*?permission="([a-z_]+\.[a-z_]+)"/g)) asked.add(m[1]);
  }

  it("finds the rights the pages ask about (the scan itself works)", () => {
    expect(asked.has("accounts.write")).toBe(true);
    expect(asked.has("policy.deploy")).toBe(true);
    expect(asked.has("hosts.prepare")).toBe(true);
  });

  for (const [lang, cat] of [["en", en], ["de", de]] as const) {
    it(`every right a page asks about has a label in the ${lang} catalog`, () => {
      const have = new Set(permKeys(cat as Tree));
      expect([...asked].filter((k) => !have.has(k)).sort()).toEqual([]);
    });

    it(`permissionLabel gives words, not the key, for the rights of the accounts, IDS, baseline and account-name areas (${lang})`, () => {
      for (const key of ["accounts.write", "accounts.deploy", "hosts.accounts", "ids.write", "ids.deploy", "backups.baseline", "hosts.prepare", "policy.write", "policy.deploy"]) {
        const label = permissionLabel((k) => translate(lang, k), key);
        expect(label, key).not.toBe(key);
        expect(label, key).not.toMatch(/^[a-z_]+\.[a-z_]+$/);
      }
    });

    it(`no ${lang} text outside the label table names a right by its key`, () => {
      const keys = permKeys(cat as Tree);
      const bad = flat(cat as Tree)
        .filter(([k]) => !k.startsWith("accessRoles.perm."))
        .filter(([, v]) => keys.some((p) => new RegExp(`(?<![\\w./-])${p.replace(".", "\\.")}(?![\\w/-])`).test(v)) || /(?<![\w./-])[a-z_]+\.(?:write|deploy|prepare)\b(?![\w/-])/.test(v))
        .map(([k]) => k);
      expect(bad).toEqual([]);
    });
  }

  it("every area of a right has a name for the roles editor in both catalogs", () => {
    for (const cat of [en, de]) {
      const areas = new Set(permKeys(cat as Tree).map((k) => k.split(".")[0]));
      const named = new Set(Object.keys(((cat.accessRoles as Tree).area as Tree)));
      expect([...areas].filter((a) => !named.has(a)).sort()).toEqual([]);
    }
  });
});
