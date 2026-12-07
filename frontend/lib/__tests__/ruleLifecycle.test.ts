import { beforeEach, describe, expect, it, vi } from "vitest";
import de from "@/lib/i18n/de.json";
import en from "@/lib/i18n/en.json";

const m = vi.hoisted(() => ({ saveRuleLifecycle: vi.fn(), setRuleExpiry: vi.fn(), getGovernance: vi.fn() }));
vi.mock("@/lib/api", async () => ({ ...(await vi.importActual<typeof import("@/lib/api")>("@/lib/api")), api: m }));

import type { RuleLifecycle } from "@/lib/api";
import {
  canRetryExpiry, configOf, earliestExpiry, DEFAULT_CONFIG, draftChanged, draftIsEmpty, draftOf, draftProblem, EMPTY_DRAFT, expiryFlags, fromLocalInput, isActiveState,
  isProblemState, lifecycleBadges, matchesLifecycleFilter, reviewStateOf, runRecertify, saveLifecycleDraft, toLocalInput, utcToday,
} from "@/lib/ruleLifecycle";

const NOW = new Date("2026-12-05T12:00:00Z");
const config = { reviewIntervalDays: 365, reviewWarnDays: 14, expiryWarnDays: 7 };
const fmt = { instant: (iso: string) => `@${iso}`, day: (ymd: string) => `#${ymd}` };
const lc = (over: Partial<RuleLifecycle> = {}): RuleLifecycle => ({
  rule_id: "r1", owner: null, ticket: null, review_on: null, reviewed_at: null, reviewed_by: null, expires_at: null, auto_disable: false, expiry_state: "none",
  expiry_next_try: null, expiry_detail: null, updated_at: "2026-12-01T00:00:00Z", updated_by: "olivia", ...over,
});

beforeEach(() => Object.values(m).forEach((fn) => fn.mockReset()));

describe("settings", () => {
  it("is off unless the server says so", () => {
    expect(configOf(undefined)).toBeNull();
    expect(configOf({})).toBeNull();
    expect(configOf({ rule_lifecycle_enabled: false, rule_review_warn_days: 3 })).toBeNull();
    expect(configOf([] as never)).toBeNull();
  });
  it("takes the numbers from the server, the defaults otherwise", () => {
    expect(configOf({ rule_lifecycle_enabled: true })).toEqual(DEFAULT_CONFIG);
    expect(configOf({ rule_lifecycle_enabled: true, rule_review_interval_days: 90, rule_review_warn_days: 0, rule_expiry_warn_days: 30 })).toEqual({ reviewIntervalDays: 90, reviewWarnDays: 0, expiryWarnDays: 30 });
  });
});

describe("review state (same rule as the server's report)", () => {
  it("none without a date, overdue before today, due within the warning days, ok after", () => {
    expect(utcToday(NOW)).toBe("2026-12-05");
    expect(reviewStateOf(null, 14, NOW)).toBe("none");
    expect(reviewStateOf("2026-12-04", 14, NOW)).toBe("overdue");
    expect(reviewStateOf("2026-12-05", 14, NOW)).toBe("due");      // today is due, not overdue
    expect(reviewStateOf("2026-12-19", 14, NOW)).toBe("due");      // the last warning day
    expect(reviewStateOf("2026-12-20", 14, NOW)).toBe("ok");
    expect(reviewStateOf("2026-12-06", 0, NOW)).toBe("ok");        // no warning days: only overdue counts
  });
  it("uses the UTC day, like the server", () => {
    const lateEvening = new Date("2026-12-05T23:30:00Z");
    expect(utcToday(lateEvening)).toBe("2026-12-05");
    expect(reviewStateOf("2026-12-05", 0, lateEvening)).toBe("due");
  });
});

describe("expiry flags", () => {
  it("expiring only ahead and within the warning days; expired once it has passed", () => {
    expect(expiryFlags(null, 7, NOW)).toEqual({ expiring: false, expired: false });
    expect(expiryFlags("2026-12-12T12:00:00Z", 7, NOW)).toEqual({ expiring: true, expired: false });     // exactly at the limit
    expect(expiryFlags("2026-12-12T12:00:01Z", 7, NOW)).toEqual({ expiring: false, expired: false });
    expect(expiryFlags("2026-12-05T12:00:00Z", 7, NOW)).toEqual({ expiring: false, expired: true });     // now counts as expired
    expect(expiryFlags("2026-12-01T00:00:00Z", 7, NOW)).toEqual({ expiring: false, expired: true });
    expect(expiryFlags("not a date", 7, NOW)).toEqual({ expiring: false, expired: false });
  });
});

describe("filters of the chips and the report", () => {
  it("review_due includes overdue; review_overdue only the passed ones", () => {
    const due = lc({ review_on: "2026-12-10" }), overdue = lc({ review_on: "2026-12-01" }), later = lc({ review_on: "2027-06-01" });
    expect([due, overdue, later].map((x) => matchesLifecycleFilter(x, "review_due", config, NOW))).toEqual([true, true, false]);
    expect([due, overdue, later].map((x) => matchesLifecycleFilter(x, "review_overdue", config, NOW))).toEqual([false, true, false]);
  });
  it("expiring, expired and problem", () => {
    expect(matchesLifecycleFilter(lc({ expires_at: "2026-12-08T00:00:00Z" }), "expiring", config, NOW)).toBe(true);
    expect(matchesLifecycleFilter(lc({ expires_at: "2026-12-30T00:00:00Z" }), "expiring", config, NOW)).toBe(false);
    expect(matchesLifecycleFilter(lc({ expires_at: "2026-12-01T00:00:00Z" }), "expired", config, NOW)).toBe(true);
    for (const state of ["skipped", "failed", "missed"] as const) expect(matchesLifecycleFilter(lc({ expiry_state: state }), "problem", config, NOW)).toBe(true);
    for (const state of ["none", "scheduled", "running", "verifying", "done"] as const) expect(matchesLifecycleFilter(lc({ expiry_state: state }), "problem", config, NOW)).toBe(false);
  });
  it("a done expiry that left the rule active on a disabled firewall is a problem too", () => {
    expect(matchesLifecycleFilter(lc({ expiry_state: "done", expiry_detail: { code: "disabled_host", hosts: ["fw2"] } }), "problem", config, NOW)).toBe(true);
    expect(matchesLifecycleFilter(lc({ expiry_state: "done", expiry_detail: { code: "already_disabled" } }), "problem", config, NOW)).toBe(false);
  });
  it("no_owner also matches a rule without any lifecycle data; the others do not", () => {
    expect(matchesLifecycleFilter(null, "no_owner", config, NOW)).toBe(true);
    expect(matchesLifecycleFilter(lc({ owner: "net-team" }), "no_owner", config, NOW)).toBe(false);
    expect(matchesLifecycleFilter(null, "review_due", config, NOW)).toBe(false);
    expect(matchesLifecycleFilter(null, "problem", config, NOW)).toBe(false);
  });
  it("no filter and 'all' match everything", () => {
    expect(matchesLifecycleFilter(null, "", config, NOW)).toBe(true);
    expect(matchesLifecycleFilter(null, "all", config, NOW)).toBe(true);
  });
});

describe("state helpers", () => {
  it("problem and active states", () => {
    expect(["skipped", "failed", "missed"].every((s) => isProblemState(s as never))).toBe(true);
    expect(["none", "scheduled", "running", "verifying", "done"].some((s) => isProblemState(s as never))).toBe(false);
    expect(isActiveState("running")).toBe(true);
    expect(isActiveState("verifying")).toBe(true);
    expect(isActiveState("scheduled")).toBe(false);
  });
  it("retry is offered only for a skipped or failed AUTOMATIC expiry that still has a date", () => {
    expect(canRetryExpiry(lc({ expiry_state: "failed", auto_disable: true, expires_at: "2026-12-01T00:00:00Z" }))).toBe(true);
    expect(canRetryExpiry(lc({ expiry_state: "skipped", auto_disable: true, expires_at: "2026-12-01T00:00:00Z" }))).toBe(true);
    expect(canRetryExpiry(lc({ expiry_state: "missed", auto_disable: true, expires_at: "2026-12-01T00:00:00Z" }))).toBe(false);
    expect(canRetryExpiry(lc({ expiry_state: "failed", auto_disable: false, expires_at: "2026-12-01T00:00:00Z" }))).toBe(false);
    expect(canRetryExpiry(lc({ expiry_state: "failed", auto_disable: true, expires_at: null }))).toBe(false);
    expect(canRetryExpiry(null)).toBe(false);
  });
});

describe("badges of a rule", () => {
  const texts = (x: RuleLifecycle | null) => lifecycleBadges(x, config, fmt, NOW).map((b) => `${b.tone}:${b.text}`);
  it("nothing for a rule without data and nothing while the feature is off", () => {
    expect(lifecycleBadges(null, config, fmt, NOW)).toEqual([]);
    expect(lifecycleBadges(undefined, config, fmt, NOW)).toEqual([]);
    expect(lifecycleBadges(lc({ review_on: "2026-01-01", expiry_state: "failed" }), null, fmt, NOW)).toEqual([]);
    expect(texts(lc())).toEqual([]);
  });
  it("review: overdue is red, due is amber, later shows nothing", () => {
    expect(texts(lc({ review_on: "2026-12-01" }))).toEqual(["danger:overdue"]);
    expect(texts(lc({ review_on: "2026-12-12" }))).toEqual(["warning:due"]);
    expect(texts(lc({ review_on: "2027-03-01" }))).toEqual([]);
    expect(lifecycleBadges(lc({ review_on: "2026-12-12" }), config, fmt, NOW)[0].params).toEqual({ date: "#2026-12-12" });
  });
  it("expiry: amber within the warning days, neutral further away, with the date", () => {
    expect(texts(lc({ expires_at: "2026-12-08T10:00:00Z", auto_disable: true, expiry_state: "scheduled" }))).toEqual(["warning:expiresOff"]);
    expect(texts(lc({ expires_at: "2027-02-08T10:00:00Z", auto_disable: false }))).toEqual(["neutral:expires"]);
    expect(lifecycleBadges(lc({ expires_at: "2026-12-08T10:00:00Z" }), config, fmt, NOW)[0].params).toEqual({ date: "@2026-12-08T10:00:00Z" });
  });
  it("an expired reminder (no automatic switch-off) is amber", () => {
    expect(texts(lc({ expires_at: "2026-12-01T10:00:00Z", auto_disable: false }))).toEqual(["warning:expired"]);
  });
  it("an expiry that did not happen: skipped amber, failed and missed red, with a hint", () => {
    const base = { expires_at: "2026-12-01T10:00:00Z", auto_disable: true } as const;
    expect(texts(lc({ ...base, expiry_state: "skipped" }))).toEqual(["warning:expiry.skipped"]);
    expect(texts(lc({ ...base, expiry_state: "failed" }))).toEqual(["danger:expiry.failed"]);
    expect(texts(lc({ ...base, expiry_state: "missed" }))).toEqual(["danger:expiry.missed"]);
    expect(lifecycleBadges(lc({ ...base, expiry_state: "failed" }), config, fmt, NOW)[0].tip).toBe("problemTip");
  });
  it("done and running", () => {
    expect(texts(lc({ expires_at: "2026-12-01T10:00:00Z", auto_disable: true, expiry_state: "done" }))).toEqual(["neutral:expiry.done"]);
    expect(texts(lc({ expires_at: "2026-12-01T10:00:00Z", auto_disable: true, expiry_state: "running" }))).toEqual(["warning:expiry.running"]);
  });
  it("review and expiry show side by side", () => {
    expect(texts(lc({ review_on: "2026-11-01", expires_at: "2026-12-06T00:00:00Z", auto_disable: true, expiry_state: "scheduled" }))).toEqual(["danger:overdue", "warning:expiresOff"]);
  });
});

describe("the form", () => {
  it("converts a local date and time to an instant with an offset and back", () => {
    const iso = fromLocalInput("2026-12-24T18:30");
    expect(iso).toMatch(/Z$|[+-]\d\d:\d\d$/);
    expect(new Date(iso!).getTime()).toBe(new Date(2026, 11, 24, 18, 30).getTime());
    expect(toLocalInput(iso)).toBe("2026-12-24T18:30");
    expect(fromLocalInput("")).toBeNull();
    expect(fromLocalInput("garbage")).toBeNull();
    expect(toLocalInput(null)).toBe("");
    expect(toLocalInput("garbage")).toBe("");
  });
  it("draftOf reads the stored values, an absent lifecycle is an empty form", () => {
    expect(draftOf(null)).toEqual(EMPTY_DRAFT);
    expect(draftOf(lc({ owner: "net-team", ticket: "CHG-1", review_on: "2027-01-01", auto_disable: true, expires_at: "2026-12-24T17:30:00Z" }))).toMatchObject({ owner: "net-team", ticket: "CHG-1", reviewOn: "2027-01-01", autoDisable: true });
  });
  it("an empty form is not worth a second request; whitespace does not count as a change", () => {
    expect(draftIsEmpty(EMPTY_DRAFT)).toBe(true);
    expect(draftIsEmpty({ ...EMPTY_DRAFT, owner: "  " })).toBe(true);
    expect(draftIsEmpty({ ...EMPTY_DRAFT, autoDisable: true })).toBe(false);
    expect(draftChanged({ ...EMPTY_DRAFT, owner: "a " }, { ...EMPTY_DRAFT, owner: "a" })).toBe(false);
    expect(draftChanged({ ...EMPTY_DRAFT, owner: "b" }, { ...EMPTY_DRAFT, owner: "a" })).toBe(true);
  });
  it("what the server refuses is caught first: automatic without a date, an expiry under 5 minutes ahead, a new review date in the past", () => {
    const soon = toLocalInput(new Date(NOW.getTime() + 2 * 60_000).toISOString());
    const later = toLocalInput(new Date(NOW.getTime() + 3600_000).toISOString());
    expect(draftProblem({ ...EMPTY_DRAFT, autoDisable: true }, EMPTY_DRAFT, NOW)).toBe("needsDate");
    expect(draftProblem({ ...EMPTY_DRAFT, expiresLocal: soon }, EMPTY_DRAFT, NOW)).toBe("expiryPast");
    expect(draftProblem({ ...EMPTY_DRAFT, expiresLocal: later }, EMPTY_DRAFT, NOW)).toBeNull();
    expect(draftProblem({ ...EMPTY_DRAFT, reviewOn: "2026-12-01" }, EMPTY_DRAFT, NOW)).toBe("reviewPast");
    expect(draftProblem({ ...EMPTY_DRAFT, reviewOn: "2026-12-05" }, EMPTY_DRAFT, NOW)).toBeNull();      // today is fine
    expect(draftProblem({ ...EMPTY_DRAFT, expiresLocal: "nonsense" }, EMPTY_DRAFT, NOW)).toBe("expiryInvalid");
  });
  it("V-11: an expiry that only just reaches 5 minutes is refused up front (the field holds whole minutes, the request takes a moment)", () => {
    const at = (ms: number) => toLocalInput(new Date(NOW.getTime() + ms).toISOString());
    expect(draftProblem({ ...EMPTY_DRAFT, expiresLocal: at(5 * 60_000) }, EMPTY_DRAFT, NOW)).toBe("expiryPast");
    expect(draftProblem({ ...EMPTY_DRAFT, expiresLocal: at(5 * 60_000 + 30_000) }, EMPTY_DRAFT, NOW)).toBe("expiryPast");
    expect(draftProblem({ ...EMPTY_DRAFT, expiresLocal: at(6 * 60_000) }, EMPTY_DRAFT, NOW)).toBeNull();
    // 12:00:40: "now + 6 min" typed as 12:06 is cut from 12:06:40, which the server would refuse a moment later
    const late = new Date("2026-12-05T12:00:40Z");
    expect(draftProblem({ ...EMPTY_DRAFT, expiresLocal: toLocalInput("2026-12-05T12:06:00Z") }, EMPTY_DRAFT, late)).toBe("expiryPast");
    expect(draftProblem({ ...EMPTY_DRAFT, expiresLocal: toLocalInput("2026-12-05T12:07:00Z") }, EMPTY_DRAFT, late)).toBeNull();
  });
  it("V-11: the earliest expiry is a full minute at least 6 minutes ahead", () => {
    expect(earliestExpiry(NOW).toISOString()).toBe("2026-12-05T12:06:00.000Z");
    expect(earliestExpiry(new Date("2026-12-05T12:00:01Z")).toISOString()).toBe("2026-12-05T12:07:00.000Z");
  });
  it("a date that is left as it is is no problem, even if it is overdue or about to pass", () => {
    const stored = { ...EMPTY_DRAFT, reviewOn: "2026-11-01", expiresLocal: toLocalInput("2026-12-05T12:01:00Z") };
    expect(draftProblem({ ...stored, owner: "x" }, stored, NOW)).toBeNull();
  });
});

describe("saveLifecycleDraft: two routes, each with the version mark of the call before", () => {
  const both = { write: true, deploy: true };
  const stamp = (n: number) => `2026-12-0${n}T00:00:00Z`;

  it("a new rule: owner/ticket/review first with expected_updated_at null, then the expiry with the mark that came back", async () => {
    m.saveRuleLifecycle.mockResolvedValue(lc({ updated_at: stamp(2) }));
    m.setRuleExpiry.mockResolvedValue(lc({ updated_at: stamp(3) }));
    const steps: string[] = [];
    const draft = { owner: " net-team ", ticket: "CHG-7", reviewOn: "2027-01-15", expiresLocal: "2027-02-01T08:00", autoDisable: true };
    const out = await saveLifecycleDraft("r1", draft, null, both, (l) => steps.push(l.updated_at!));
    expect(m.saveRuleLifecycle).toHaveBeenCalledWith("r1", { owner: "net-team", ticket: "CHG-7", review_on: "2027-01-15", expected_updated_at: null });
    expect(m.setRuleExpiry).toHaveBeenCalledWith("r1", { expires_at: new Date(2027, 1, 1, 8, 0).toISOString(), auto_disable: true, expected_updated_at: stamp(2) });
    expect(steps).toEqual([stamp(2), stamp(3)]);
    expect(out?.updated_at).toBe(stamp(3));
  });

  it("sends only what changed: nothing at all when nothing did", async () => {
    const base = lc({ owner: "net-team", review_on: "2027-01-15" });
    expect(await saveLifecycleDraft("r1", draftOf(base), base, both)).toBe(base);
    expect(m.saveRuleLifecycle).not.toHaveBeenCalled();
    expect(m.setRuleExpiry).not.toHaveBeenCalled();
    m.saveRuleLifecycle.mockResolvedValue(lc({ owner: "other" }));
    await saveLifecycleDraft("r1", { ...draftOf(base), owner: "other" }, base, both);
    expect(m.saveRuleLifecycle).toHaveBeenCalledWith("r1", { owner: "other", ticket: null, review_on: "2027-01-15", expected_updated_at: base.updated_at });
    expect(m.setRuleExpiry).not.toHaveBeenCalled();
  });

  it("an empty expiry removes it (and the automatic switch-off with it)", async () => {
    const base = lc({ expires_at: "2027-02-01T08:00:00Z", auto_disable: true, expiry_state: "scheduled" });
    m.setRuleExpiry.mockResolvedValue(lc());
    await saveLifecycleDraft("r1", { ...draftOf(base), expiresLocal: "", autoDisable: true }, base, both);
    expect(m.setRuleExpiry).toHaveBeenCalledWith("r1", { expires_at: null, auto_disable: false, expected_updated_at: base.updated_at });
  });

  it("without policy.deploy the expiry is not sent, without policy.write the owner is not", async () => {
    m.saveRuleLifecycle.mockResolvedValue(lc());
    m.setRuleExpiry.mockResolvedValue(lc());
    const draft = { owner: "x", ticket: "", reviewOn: "", expiresLocal: "2027-02-01T08:00", autoDisable: true };
    await saveLifecycleDraft("r1", draft, null, { write: true, deploy: false });
    expect(m.saveRuleLifecycle).toHaveBeenCalledTimes(1);
    expect(m.setRuleExpiry).not.toHaveBeenCalled();
    await saveLifecycleDraft("r1", draft, null, { write: false, deploy: true });
    expect(m.saveRuleLifecycle).toHaveBeenCalledTimes(1);
    expect(m.setRuleExpiry).toHaveBeenCalledTimes(1);
  });

  it("when the second call fails the first one is not lost: onStep has heard of it, and the error goes on", async () => {
    m.saveRuleLifecycle.mockResolvedValue(lc({ owner: "x", updated_at: stamp(2) }));
    m.setRuleExpiry.mockRejectedValue(Object.assign(new Error("no"), { status: 422, code: "RULE_EXPIRY_IN_PAST" }));
    const steps: RuleLifecycle[] = [];
    await expect(saveLifecycleDraft("r1", { ...EMPTY_DRAFT, owner: "x", expiresLocal: "2027-02-01T08:00" }, null, both, (l) => steps.push(l))).rejects.toMatchObject({ code: "RULE_EXPIRY_IN_PAST" });
    expect(steps).toHaveLength(1);
    expect(steps[0].owner).toBe("x");
  });
});

describe("runRecertify", () => {
  it("one call per rule, one after the other; a failure does not stop the others", async () => {
    const order: string[] = [];
    const out = await runRecertify(["a", "b", "c"], async (id) => { order.push(id); if (id === "b") throw new Error("nope"); });
    expect(order).toEqual(["a", "b", "c"]);
    expect(out.done).toEqual(["a", "c"]);
    expect(out.failed.map((f) => f.item)).toEqual(["b"]);
  });
});

describe("texts", () => {
  const flat = (node: unknown, prefix = ""): string[] => (node && typeof node === "object" ? Object.entries(node).flatMap(([k, v]) => flat(v, `${prefix}${k}.`)) : [prefix.slice(0, -1)]);
  it("every expiry state, filter and reason of the interface has a text in both languages", () => {
    for (const catalog of [de, en]) {
      const keys = new Set(flat(catalog));
      for (const state of ["none", "scheduled", "running", "verifying", "done", "skipped", "failed", "missed"]) expect(keys.has(`ruleLifecycle.state.${state}`)).toBe(true);
      for (const f of ["all", "review_due", "review_overdue", "expiring", "expired", "problem", "no_owner"]) expect(keys.has(`ruleLifecycle.report.filter.${f}`)).toBe(true);
      for (const r of ["already_disabled", "never_deployed", "open_deployment", "draft_differs", "retained_target", "missing_variable", "maintenance", "cleanup", "unreachable", "management_path", "inconsistent"]) expect(keys.has(`ruleLifecycle.reason.${r}`)).toBe(true);
      for (const a of ["expiry_update", "recertify", "expiry_skipped", "expiry_failed", "expiry_done", "expiry_missed", "settings"]) expect(keys.has(`audit.action.${a}`)).toBe(true);
      expect(keys.has("audit.kind.rule_lifecycle")).toBe(true);
    }
  });
});

describe("withoutLifecycle", () => {
  it("drops the lifecycle and keeps everything else; the original is not touched", async () => {
    const { withoutLifecycle } = await import("@/lib/ruleLifecycle");
    const rule = { id: "r", description: "d", lifecycle: lc() };
    const plain = withoutLifecycle(rule);
    expect(plain).toEqual({ id: "r", description: "d" });
    expect(plain).not.toHaveProperty("lifecycle");
    expect(rule.lifecycle).not.toBeUndefined();
  });
});
