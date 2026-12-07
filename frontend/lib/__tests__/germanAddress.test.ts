import { describe, expect, it } from "vitest";
import de from "@/lib/i18n/de.json";

// V-08: the German interface speaks to the reader with "du" everywhere. Mixed forms ("Dein Antrag ..." next to "Mit Ihrer Sitzung") were a
// finding of the 1.43.0 review. "Sie" as the third person (a rule, a firewall: "Sie wird auch von allen Ziel-Hosts entfernt") is fine.
const FORMAL: Array<[string, RegExp]> = [
  ["imperative with Sie", /\b[A-ZÄÖÜ][a-zäöüß]+(en|n) Sie\b/],
  ["Sie + verb of address", /\bSie (können|dürfen|haben|müssen|sollten|sehen|sind|geben|erreichen|wollen|werden Sie)\b/],
  ["conjunction + Sie", /\b([Nn]achdem|[Dd]ass|[Oo]b|[Ww]enn|[Ff]alls|[Dd]amit|[Bb]evor|[Ww]eil|[Ss]obald|[Ww]ie) Sie\b/],
  ["Ihr as possessive of Sie", /\bIhr(e|en|em|er|es)?\b(?! Inhalt)/],
];

const strings = (o: unknown, path = ""): Array<[string, string]> =>
  typeof o === "string" ? [[path, o]] : o && typeof o === "object" ? Object.entries(o).flatMap(([k, v]) => strings(v, path ? `${path}.${k}` : k)) : [];

describe("German interface texts use the du form (V-08)", () => {
  const all = strings(de);

  it("has no formal address in any text", () => {
    const found = all.flatMap(([key, text]) => FORMAL.filter(([, re]) => re.test(text)).map(([what]) => `${key}: ${what}: ${text.slice(0, 80)}`));
    expect(found).toEqual([]);
  });

  it("the scan itself catches what it is for", () => {
    const hit = (text: string) => FORMAL.some(([, re]) => re.test(text));
    expect(hit("Prüfen Sie den Stand")).toBe(true);
    expect(hit("Mit Ihrer Sitzung")).toBe(true);
    expect(hit("nachdem Sie es geöffnet haben")).toBe(true);
    expect(hit("Sie können nichts vergeben")).toBe(true);
    expect(hit("Sie wird auch von allen Ziel-Hosts entfernt.")).toBe(false);
    expect(hit("Ihr Inhalt wird vorher gesichert.")).toBe(false);
    expect(hit("Prüfe den Stand")).toBe(false);
  });
});
