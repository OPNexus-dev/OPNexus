import { describe, expect, it } from "vitest";
import { translate, translateReasonParams, type Language } from "@/lib/i18n";

const say = (language: Language, key: string, params?: Record<string, string>) => translate(language, key, params);

describe("RV21a A3: a missing right is named in words, never by its key", () => {
  it("the permission of a refusal becomes the label of the roles page, in both languages", () => {
    const en = say("en", "errors.APPROVAL_PERMISSION_MISSING", translateReasonParams("en", "APPROVAL_PERMISSION_MISSING", { permission: "accounts.deploy" }));
    expect(en).toContain("Roll firewall accounts and groups out to the firewalls");
    expect(en).not.toContain("accounts.deploy");
    const de = say("de", "errors.APPROVAL_PERMISSION_MISSING", translateReasonParams("de", "APPROVAL_PERMISSION_MISSING", { permission: "accounts.deploy" }));
    expect(de).toContain("Firewall-Konten und -Gruppen auf Firewalls ausrollen");
    expect(de).not.toContain("accounts.deploy");
  });
  it("the report refusal names its right in words too", () => {
    expect(say("en", "errors.REPORT_KIND_NOT_READABLE", translateReasonParams("en", "REPORT_KIND_NOT_READABLE", { permission: "policy.read" }))).not.toContain("policy.read");
  });
  it("a right this front end has no text for stays as the server wrote it", () => {
    expect(say("en", "errors.APPROVAL_PERMISSION_MISSING", translateReasonParams("en", "APPROVAL_PERMISSION_MISSING", { permission: "future.thing" }))).toContain("future.thing");
  });
});
