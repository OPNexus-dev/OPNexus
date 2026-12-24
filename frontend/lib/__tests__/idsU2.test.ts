import { describe, expect, it } from "vitest";
import de from "@/lib/i18n/de.json";
import en from "@/lib/i18n/en.json";
import { translate, translateReasonParams } from "@/lib/i18n";
import type { IdsDeployment } from "@/lib/api";
import { deploymentActions, emptyIdsProfile, isIpAddress, isNetwork, isProbeTarget, isRuleAddress, problemText, profileInvalidText, profileProblems, reviewValue, visibleChanges } from "@/lib/ids";
import { itemCodeText } from "@/lib/idsRollout";

const translateIn = (lang: "en" | "de", key: string, params?: Record<string, string | number>) => translate(lang, key, params);
const tEn = (key: string, params?: Record<string, string | number>) => translateIn("en", key, params);
const tDe = (key: string, params?: Record<string, string | number>) => translateIn("de", key, params);
const dep = (over: Partial<IdsDeployment> = {}): IdsDeployment => ({
  host_id: "h1", host_name: "fw-a", status: "success", message: null, revert_deadline: null, confirmed_at: null, observe_state: "passed", observe_reason: null, observe_elapsed: 30, observe_seconds: 120, ...over,
});

describe("U2 B1: every field the backend sends in a change row has a text (the key family ids.field.*)", () => {
  // the keys of ids_profile_deploy_service._base_payload plus "schedule" (pinned by backend/tests/test_ids_u2fix.py)
  const FIELDS = ["enabled", "mode", "ips_engine", "interfaces", "promisc", "homenet", "mpm_algo", "detect_profile", "logging", "rulesets", "policies", "user_rules", "overrides", "schedule"];
  const flat = (node: unknown, key: string): unknown => key.split(".").reduce<unknown>((n, p) => (n && typeof n === "object" ? (n as Record<string, unknown>)[p] : undefined), node);
  for (const field of FIELDS) {
    it(`ids.field.${field} exists in English and German`, () => {
      expect(typeof flat(en, `ids.field.${field}`)).toBe("string");
      expect(typeof flat(de, `ids.field.${field}`)).toBe("string");
      expect(tEn(`ids.field.${field}`)).not.toBe(`ids.field.${field}`);
    });
  }
});

describe("U2 U1/U10: the review table shows words, not JSON", () => {
  it("writes lists, switches, rules and the update time out", () => {
    expect(reviewValue(tEn, "interfaces", ["lan"])).toBe("lan");
    expect(reviewValue(tEn, "homenet", ["192.0.2.0/24", "198.51.100.0/24"])).toBe("192.0.2.0/24, 198.51.100.0/24");
    expect(reviewValue(tEn, "schedule", { enabled: true, hour: 4, minute: 15 })).toBe("Daily at 04:15");
    expect(reviewValue(tEn, "schedule", { enabled: true, hour: 3, minute: 0, stagger_minutes: 10, canary_earlier_hours: 2 })).toBe("Daily at 03:00, staggered by 10 min, canary 2 h earlier");
    expect(reviewValue(tDe, "schedule", { enabled: true, hour: 4, minute: 15 })).toBe("Täglich um 04:15 Uhr");
    expect(reviewValue(tEn, "schedule", {})).toBe("Not managed by the profile");
    expect(reviewValue(tEn, "promisc", false)).toBe("No");
    expect(reviewValue(tDe, "promisc", true)).toBe("Ja");
    expect(reviewValue(tEn, "mode", "ips")).toBe("IPS (can drop traffic)");
    const rule = { key: "rule-1", description: "U2 lab alert", enabled: true, source: "192.0.2.10", destination: "203.0.113.20", fingerprint: "", action: "alert", bypass: false };
    expect(reviewValue(tEn, "user_rules", [rule])).toBe("U2 lab alert: Alert 192.0.2.10 → 203.0.113.20");
    expect(reviewValue(tEn, "user_rules", [{ ...rule, source: "", enabled: false }])).toBe("U2 lab alert: Alert any → 203.0.113.20 (off)");
    expect(reviewValue(tEn, "overrides", [{ sid: 2000001, action: "drop" }])).toBe("Signature 2000001: Drop");
  });

  it("never prints braces, brackets or the internal key of a row, in either language", () => {
    const values: [string, unknown][] = [
      ["logging", { syslog: false, syslog_eve: false, log_payload: false }], ["logging", { syslog: true, alert_save_logs: 5 }], ["logging", {}],
      ["policies", [{ key: "policy-1", description: "scans", enabled: true, prio: 1, action: ["alert", "drop"], rulesets: ["a.rules"], content: [], new_action: "drop" }]],
      ["user_rules", [{ key: "rule-1", description: "x", enabled: true, source: "", destination: "", action: "drop" }]], ["overrides", []], ["rulesets", ["a.rules", "b.rules"]],
    ];
    for (const t of [tEn, tDe]) for (const [field, value] of values) {
      const text = reviewValue(t, field, value);
      expect(text, `${field} ${JSON.stringify(value)}`).not.toMatch(/[{}\[\]"]|rule-1|policy-1/);
    }
    expect(reviewValue(tEn, "logging", { syslog: false, syslog_eve: false })).toBe("Alerts to syslog: off\nEVE output to syslog: off");
  });

  it("empty is a dash and a row that reads the same on both sides is no change", () => {
    expect(reviewValue(tEn, "homenet", [])).toBe("—");
    expect(reviewValue(tEn, "homenet", null)).toBe("—");
    const rows = [
      { field: "homenet", before: null, after: [] }, { field: "overrides", before: [], after: null },
      { field: "logging", before: { syslog: false }, after: {} }, { field: "interfaces", before: ["lan"], after: ["lan", "opt1"] },
    ];
    // logging {syslog:false} -> {} is the profile not managing logging (nothing is written): no change (1.47 R-C C6)
    expect(visibleChanges(tEn, rows).map((r) => r.field)).toEqual(["interfaces"]);
    // a profile that does manage logging still shows its change
    expect(visibleChanges(tEn, [{ field: "logging", before: {}, after: { syslog: true } }, { field: "logging", before: { syslog: false }, after: { syslog: true } }])).toHaveLength(2);
  });
});

describe("U2 B2/U13: what a person can do with a deployment", () => {
  it("offers Undo once: after an undo the row says so and there is no second Undo", () => {
    expect(deploymentActions(dep()).canUndo).toBe(true);
    const after = deploymentActions(dep({ undone: true }));
    expect(after.canUndo).toBe(false);
    expect(after.undone).toBe(true);
    expect(after.canRemove).toBe(true);                                   // the way to the original state stays
  });

  it("offers Take back now only where there is something to take back", () => {
    expect(deploymentActions(dep({ status: "pending", revert_deadline: "2026-12-20T10:00:00Z" })).canRevertNow).toBe(true);
    expect(deploymentActions(dep({ status: "error", revert_deadline: "2026-12-20T10:00:00Z" })).canRevertNow).toBe(true);     // outcome unknown: the deadline is armed
    expect(deploymentActions(dep({ status: "error", revert_deadline: null })).canRevertNow).toBe(false);                      // already taken back automatically
  });
});

describe("U2 U8: the stale line", () => {
  it("does not say 'being watched' once the check has passed or failed", () => {
    const item = { code: "written", params: {}, host_name: "fw-a" };
    expect(itemCodeText(tEn, { ...item, observe_state: "running" })).toBe("Written. The firewall is being watched.");
    expect(itemCodeText(tEn, { ...item, observe_state: "passed" })).toBeNull();
    expect(itemCodeText(tEn, { ...item, observe_state: "failed" })).toBeNull();
  });
});

describe("U2 U11: the form finds bad addresses before saving", () => {
  const rule = (over: Record<string, string> = {}) => ({ key: "rule-1", description: "r", enabled: true, source: "192.0.2.10", destination: "", fingerprint: "", action: "alert", bypass: false, ...over });
  const base = emptyIdsProfile();

  it("knows addresses and networks", () => {
    for (const ok of ["192.0.2.1", "192.0.2.0/24", "2001:db8::1", "2001:db8::/32", "::1", "::ffff:192.0.2.1"]) expect(isNetwork(ok), ok).toBe(true);
    for (const bad of ["999.1.1.1/99", "999.1.1.1", "192.0.2.0/33", "2001:db8::/129", "1.2.3", "192.0.2.1/", "2001:::1", "bad host!!"]) expect(isNetwork(bad), bad).toBe(false);
    expect(isIpAddress("2001:db8:0:0:0:0:0:1")).toBe(true);
    expect(isIpAddress("1:2:3:4:5:6:7:8:9")).toBe(false);
  });

  it("accepts any, empty, lists and alias names; refuses what only looks like an address", () => {
    for (const ok of ["", "any", "ANY", "192.0.2.1, 198.51.100.0/24", "LAN_hosts", "$HOME_NET"]) expect(isRuleAddress(ok), ok).toBe(true);
    for (const bad of ["999.1.1.1/99", "192.0.2.1 999.0.0.1", "bad host!!", "10.0.0"]) expect(isRuleAddress(bad), bad).toBe(false);
  });

  it("knows the address of a watch check: an IP address or a host name", () => {
    for (const ok of ["192.0.2.1", "2001:db8::1", "gateway.example.org", "fw-1"]) expect(isProbeTarget(ok), ok).toBe(true);
    for (const bad of ["bad host!!", "", "999.1.1.1", "-x.example.org", "a..b"]) expect(isProbeTarget(bad), bad).toBe(false);
  });

  it("lists the problem with its place", () => {
    const problems = profileProblems({ ...base, observe_seconds: 1, user_rules: [rule({ source: "999.1.1.1/99" })], probes: [{ type: "ping", target: "bad host!!" }] });
    expect(problems).toEqual(expect.arrayContaining([
      { field: "observe_seconds", reason: "range" }, { field: "user_rules[0].source", reason: "address" }, { field: "probes[0].target", reason: "address" },
    ]));
    expect(problems.map((p) => problemText(tEn, p))).toEqual(expect.arrayContaining([
      "Watch time: must be between 60 and 900 seconds",
      "User rule 1 (source): must be empty (any), an IP address, a network such as 192.0.2.0/24 or the name of an alias",
      "Watch check 1 (address): must be an IP address or a host name",
    ]));
    expect(profileProblems({ ...base, observe_seconds: 180, user_rules: [rule()], probes: [{ type: "tcp", target: "192.0.2.1", port: 443 }] })).toEqual([]);
    expect(profileProblems({ ...base, user_rules: [rule({ description: " " })] })).toEqual([{ field: "user_rules[0].description", reason: "required" }]);
    expect(profileProblems({ ...base, probes: [{ type: "tcp", target: "192.0.2.1", port: null }] })).toEqual([{ field: "probes[0].port", reason: "range" }]);
  });
});

describe("U2 U12: the server's reason words become sentences", () => {
  it("turns observe_seconds / out_of_range into the allowed range, in both languages", () => {
    expect(profileInvalidText(tEn, "observe_seconds", "out_of_range")).toEqual({ field: "Watch time", reason: "must be between 60 and 900 seconds" });
    expect(profileInvalidText(tDe, "observe_seconds", "out_of_range")).toEqual({ field: "Beobachtungszeit", reason: "muss zwischen 60 und 900 Sekunden liegen" });
    expect(profileInvalidText(tEn, "user_rules[2].destination", "address")).toEqual({
      field: "User rule 3 (destination)", reason: "must be empty (any), an IP address, a network such as 192.0.2.0/24 or the name of an alias",
    });
    expect(profileInvalidText(tEn, "schedule.hour", "out_of_range").reason).toBe("must be from 0 to 23");
    expect(profileInvalidText(tEn, "policies[0].new_action", "not_allowed")).toEqual({ field: "Policy 1 (new action)", reason: "is not an allowed value" });
  });

  it("is what the error message of IDS_PROFILE_INVALID shows", () => {
    const params = translateReasonParams("en", "IDS_PROFILE_INVALID", { field: "observe_seconds", reason: "out_of_range" });
    expect(tEn("errors.IDS_PROFILE_INVALID", params)).toBe("The profile is not valid: Watch time: must be between 60 and 900 seconds");
    const de1 = translateReasonParams("de", "IDS_PROFILE_INVALID", { field: "probes[0].target", reason: "address" });
    expect(tDe("errors.IDS_PROFILE_INVALID", de1)).not.toMatch(/probes|address|\[0\]/);
  });

  it("every reason word the server can send has a text", () => {
    for (const reason of ["required", "too_many", "too_long", "not_allowed", "duplicate", "out_of_range", "format", "not_in_profile", "address"]) {
      expect(profileInvalidText(tEn, "name", reason).reason, reason).not.toBe(reason);
      expect(profileInvalidText(tDe, "name", reason).reason, reason).not.toBe(reason);
    }
  });
});
