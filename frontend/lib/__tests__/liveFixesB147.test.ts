import { describe, expect, it } from "vitest";
import de from "@/lib/i18n/de.json";
import en from "@/lib/i18n/en.json";

// 1.47 live test B: texts of the findings 4, 5 and 6 (the backend tests cannot read the frontend files).
type Tree = Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any
const catalogs: [string, Tree][] = [["en", en as Tree], ["de", de as Tree]];

describe("live test B texts", () => {
  it("the alias name error names the allowed characters in both languages", () => {
    expect(en.errors.ALIAS_NAME_INVALID).toMatch(/letters/);
    expect(en.errors.ALIAS_NAME_INVALID).toMatch(/digits/);
    expect(en.errors.ALIAS_NAME_INVALID).toMatch(/underscore/);
    expect(en.errors.ALIAS_NAME_INVALID).toMatch(/A-Z/);
    expect(de.errors.ALIAS_NAME_INVALID).toMatch(/Buchstaben/);
    expect(de.errors.ALIAS_NAME_INVALID).toMatch(/Ziffern/);
    expect(de.errors.ALIAS_NAME_INVALID).toMatch(/Unterstrich/);
  });

  it("the check before an update has an 'unknown' text with the reason for backup, partner and restart", () => {
    for (const [lang, c] of catalogs) {
      const item = c.updates.audit.item;
      for (const key of ["backup", "partner", "reboot_pending"]) {
        expect(item[key].unknown, `${lang} ${key}`).toContain("{reason}");
      }
    }
  });

  it("the restart text names both causes (the available update, an earlier update) and not only an earlier one", () => {
    expect(en.updates.audit.item.reboot_pending.warn).toMatch(/available update/);
    expect(en.updates.audit.item.reboot_pending.warn).toMatch(/earlier update/);
    expect(de.updates.audit.item.reboot_pending.warn).toMatch(/verfügbare Update/);
    expect(de.updates.audit.item.reboot_pending.warn).toMatch(/früheres Update/);
    expect(de.updates.audit.item.reboot_pending.warn).not.toMatch(/\(e?s\)/);
  });

  it("the HA check without a config sync target has a text in both languages", () => {
    for (const [, c] of catalogs) expect(c.cluster.ha.haCheck.config_sync_missing).toBeTruthy();
  });
});
