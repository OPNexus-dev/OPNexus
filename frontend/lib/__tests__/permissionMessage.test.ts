import { describe, expect, it } from "vitest";
import de from "@/lib/i18n/de.json";
import en from "@/lib/i18n/en.json";
import { translate, translateReasonParams, translateServerParams } from "@/lib/i18n";

// The refusal the server sends when a role lacks a permission: { code: "PERMISSION_MISSING", params: { permission: "policy.read" } }.
// The page shows the sentence of the roles editor instead of the raw key.
const message = (language: "en" | "de", code: string, params: Record<string, string>) =>
  translate(language, `errors.${code}`, translateReasonParams(language, code, translateServerParams(language, params)));

describe("PERMISSION_MISSING names the permission in words (R29b)", () => {
  it("English", () => {
    expect(message("en", "PERMISSION_MISSING", { permission: "policy.read" }))
      .toBe(`Your role does not include this permission: “${en.accessRoles.perm.policy.read}”.`);
    expect(message("en", "PERMISSION_MISSING", { permission: "policy.read" })).not.toContain("policy.read");
  });

  it("German", () => {
    expect(message("de", "PERMISSION_MISSING", { permission: "policy.read" }))
      .toBe(`Deine Rolle enthält dieses Recht nicht: „${de.accessRoles.perm.policy.read}“.`);
  });

  it("an unknown key stays as the server sent it", () => {
    expect(message("en", "PERMISSION_MISSING", { permission: "no.such" })).toBe("Your role does not include this permission: “no.such”.");
    expect(message("de", "PERMISSION_MISSING", { permission: "unmapped" })).toBe("Deine Rolle enthält dieses Recht nicht: „unmapped“.");
    expect(message("en", "PERMISSION_MISSING", { permission: "policy" })).toContain("“policy”");   // an area, not a permission
  });

  it("every permission of the roles editor reads the same in the refusal", () => {
    for (const [area, perms] of Object.entries(en.accessRoles.perm as Record<string, Record<string, string>>)) {
      for (const [name, text] of Object.entries(perms)) expect(message("en", "PERMISSION_MISSING", { permission: `${area}.${name}` })).toContain(text);
    }
  });

  it("the list of permissions one cannot hand out reads in words as well", () => {
    expect(message("en", "ROLE_PERMISSION_NOT_YOURS", { permissions: "policy.deploy, hosts.manage" }))
      .toContain(`${en.accessRoles.perm.policy.deploy} · ${en.accessRoles.perm.hosts.manage}`);
  });
});
