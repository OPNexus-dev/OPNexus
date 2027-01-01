import { describe, expect, it } from "vitest";
import de from "@/lib/i18n/de.json";
import en from "@/lib/i18n/en.json";
import { translate, translateReasonParams, translateServerParams } from "@/lib/i18n";

// U3b B4: a failed test of a channel names the CLASS of the cause, not "Request to the target service failed".
const message = (language: "en" | "de", code: string, params: Record<string, string>) =>
  translate(language, `errors.${code}`, translateReasonParams(language, code, translateServerParams(language, params)));

const KINDS = ["not_configured", "unreadable", "insecure", "address", "http", "blocked", "tls", "timeout", "dns", "refused", "unreachable", "auth", "rejected", "needs_secret", "recipients", "recipients_many", "generic", "other"];

describe("the test of a notification channel names its cause (U3b B4)", () => {
  it("has a text in both languages for every cause class the server sends", () => {
    for (const kind of KINDS) {
      expect((en.settings.notify.testReason as Record<string, string>)[kind], kind).toBeTruthy();
      expect((de.settings.notify.testReason as Record<string, string>)[kind], kind).toBeTruthy();
    }
  });

  it("reads like a cause, for the test and for a saved channel", () => {
    for (const code of ["NOTIFICATION_TEST_FAILED", "NOTIFICATION_CHANNEL_TEST_FAILED"]) {
      const en_ = message("en", code, { channel: "Ops chat", reason: "refused", reason_details: "{}" });
      expect(en_).toContain("connection was refused");
      expect(en_).not.toMatch(/Request to the target service failed/i);
      expect(message("de", code, { channel: "Ops-Chat", reason: "timeout", reason_details: "{}" })).toMatch(/antwortete nicht|rechtzeitig/);
    }
  });

  it("puts the HTTP status of the receiver into the sentence", () => {
    expect(message("en", "NOTIFICATION_TEST_FAILED", { channel: "webhook", reason: "http", reason_details: JSON.stringify({ http: "503" }) })).toContain("HTTP 503");
    expect(message("de", "NOTIFICATION_TEST_FAILED", { channel: "Webhook", reason: "http", reason_details: JSON.stringify({ http: "503" }) })).toContain("HTTP 503");
  });
});

describe("the limit of the notification test (RV2)", () => {
  it("is worded in both languages with the seconds to wait", () => {
    expect(message("en", "NOTIFICATION_TEST_THROTTLED", { wait: "42" })).toContain("42 seconds");
    expect(message("de", "NOTIFICATION_TEST_THROTTLED", { wait: "42" })).toContain("42 Sekunden");
  });
});

describe("the sentences of the late review (RV16)", () => {
  it("name what to type again for the new target, in both languages", () => {
    for (const kind of ["smtp", "webhook", "oidc", "s3", "channel", "host", "other"]) {
      expect(message("en", "SECRET_NEEDED_FOR_NEW_TARGET", { kind }), kind).toMatch(/again .*Nothing was saved/);
      expect(message("de", "SECRET_NEEDED_FOR_NEW_TARGET", { kind }), kind).toMatch(/erneut ein.*Es wurde nichts gespeichert/);
    }
    expect(message("en", "SECRET_NEEDED_FOR_NEW_TARGET", { kind: "smtp" })).toContain("password again for the new mail server");
    expect(message("de", "SECRET_NEEDED_FOR_NEW_TARGET", { kind: "webhook" })).toContain("Signaturschlüssel für die neue Adresse");
  });

  it("says why a sender address is refused", () => {
    expect(message("en", "NOTIFICATION_SENDER_INVALID", {})).toContain("line breaks");
    expect(message("de", "NOTIFICATION_SENDER_INVALID", {})).toContain("Zeilenumbrüche");
  });
});
