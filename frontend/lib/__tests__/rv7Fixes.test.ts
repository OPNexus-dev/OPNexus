import { describe, expect, it } from "vitest";
import { withoutEmptySecrets } from "../vpnForm";
import en from "../i18n/en.json";
import de from "../i18n/de.json";

describe("withoutEmptySecrets", () => {
  it("leaves out an empty private key and an empty pre-shared key (box not ticked) instead of sending an empty string", () => {
    const body = withoutEmptySecrets({ server_name: "wg0", server_private_key: "", peer_psk_material: "" });
    expect(body).toEqual({ server_name: "wg0" });
    expect("peer_psk_material" in body).toBe(false);
  });
  it("keeps a typed secret", () => {
    expect(withoutEmptySecrets({ server_private_key: "k", peer_psk_material: "p" })).toEqual({ server_private_key: "k", peer_psk_material: "p" });
  });
  it("does not change the form it was given", () => {
    const form = { server_private_key: "", a: 1 };
    withoutEmptySecrets(form);
    expect(form).toEqual({ server_private_key: "", a: 1 });
  });
});

describe("SECRET_FIELD_REQUIRED text", () => {
  it("exists in both languages and names the field kinds", () => {
    expect(en.errors.SECRET_FIELD_REQUIRED).toMatch(/private key/);
    expect(en.errors.SECRET_FIELD_REQUIRED).toMatch(/pre-shared key/);
    expect(de.errors.SECRET_FIELD_REQUIRED).toMatch(/Pre-Shared-Key/);
  });
});

import { backupIsRecent, COPY_SOURCE_MAX_AGE_HOURS } from "../settingRollout";
describe("backupIsRecent (RV7 B5)", () => {
  const now = Date.parse("2026-12-21T12:00:00Z");
  it("is true up to the limit and false beyond it; unknown age counts as recent", () => {
    expect(backupIsRecent({ at: "2026-12-21T08:00:00Z" }, now)).toBe(true);
    expect(backupIsRecent({ at: new Date(now - COPY_SOURCE_MAX_AGE_HOURS * 3600_000).toISOString() }, now)).toBe(true);
    expect(backupIsRecent({ at: new Date(now - COPY_SOURCE_MAX_AGE_HOURS * 3600_000 - 60_000).toISOString() }, now)).toBe(false);
    expect(backupIsRecent(undefined, now)).toBe(true);
    expect(backupIsRecent({ at: null }, now)).toBe(true);
  });
});

import { translate, translateReasonParams, translateServerParams } from "@/lib/i18n";
const message = (language: "en" | "de", code: string, params: Record<string, string>) =>
  translate(language, `errors.${code}`, translateReasonParams(language, code, translateServerParams(language, params)));

describe("RV7 B4: the read-only refusal names the right by the name of the roles page and the lock line", () => {
  it("English and German show the catalog label, never the key", () => {
    for (const key of ["hosts.prepare", "backups.baseline"]) {
      const [area, perm] = key.split(".");
      const enLabel = (en.accessRoles.perm as Record<string, Record<string, string>>)[area][perm];
      const deLabel = (de.accessRoles.perm as Record<string, Record<string, string>>)[area][perm];
      expect(message("en", "READ_ONLY_ACCESS", { permission: key, admin_only: "false" })).toContain(`“${enLabel}”`);
      expect(message("de", "READ_ONLY_ACCESS", { permission: key, admin_only: "false" })).toContain(`„${deLabel}“`);
      expect(message("en", "READ_ONLY_ACCESS", { permission: key, admin_only: "false" })).not.toContain(key);
    }
  });
  it("the lock lines do not name the right a second time under another name", () => {
    for (const cat of [en, de]) {
      const lock = cat.hostDetail as unknown as Record<string, string>;
      for (const text of [lock.lockBackup, lock.lockRestore, ...Object.values(cat.baselines.lock as Record<string, string>)]) {
        expect(text).not.toMatch(/Prepare host changes|Host-Änderungen vorbereiten|“Baselines”|„Basislinien“/);
      }
    }
  });
});
