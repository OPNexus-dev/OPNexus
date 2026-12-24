import { describe, expect, it } from "vitest";
import { apiKeyFileName, apiKeyFileText, generatePassword, groupSeed, needsTicket } from "@/lib/fwSecrets";

describe("fwSecrets helpers", () => {
  it("makes a password of the asked length from the readable alphabet and never the same twice", () => {
    const a = generatePassword(); const b = generatePassword();
    expect(a).toHaveLength(24);
    expect(a).not.toBe(b);
    expect(a).toMatch(/^[A-Za-z0-9\-_.,:+=!?%]+$/);
    expect(a).not.toMatch(/[0OIl]/);   // no look-alikes
    expect(generatePassword(40)).toHaveLength(40);
  });

  it("groups a seed in fours without changing it", () => {
    expect(groupSeed("ABCDEFGHIJKLMNOP")).toBe("ABCD EFGH IJKL MNOP");
    expect(groupSeed("ABCD EFGH").replace(/ /g, "")).toBe("ABCDEFGH");
  });

  it("writes the key file the way the firewall's own download does", () => {
    expect(apiKeyFileText("K", "S")).toBe("key=K\nsecret=S\n");
    expect(apiKeyFileName("fw 1/x", "j.doe")).toBe("fw_1_x_j.doe_apikey.txt");
  });

  it("reads the refusal for want of a ticket by its code and the action it names", () => {
    expect(needsTicket({ code: "ACCOUNTS_SECRET_NEEDS_TICKET", params: { action: "otp" } })).toBe("otp");
    expect(needsTicket({ code: "ACCOUNTS_SECRET_NEEDS_TICKET", params: { action: "x" } })).toBeNull();
    expect(needsTicket({ code: "OTHER" })).toBeNull();
    expect(needsTicket(null)).toBeNull();
  });
});
