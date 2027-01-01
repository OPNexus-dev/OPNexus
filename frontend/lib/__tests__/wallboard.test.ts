import { describe, expect, it } from "vitest";
import type { DashboardHost, NotificationProblem } from "@/lib/api";
import de from "@/lib/i18n/de.json";
import en from "@/lib/i18n/en.json";
import { translate, type Language } from "@/lib/i18n";
import {
  afterLoginTarget, alarmRows, problemText, fitCount, freshness, isSessionEnd, knownProblemTypes, nextDelay, problemSeverity, summarizeClusters, summarizeFleet, summarizeProblems,
  WALLBOARD_FAST_MS, WALLBOARD_MAX_BACKOFF_MS, WALLBOARD_STALE_AFTER_MISSES,
} from "@/lib/wallboard";

const host = (over: Partial<DashboardHost>): DashboardHost => ({ id: "h", name: "fw", status: "online", carp_status: null, cluster_name: null, gateways: null, api_rights_missing: null, ...over });
const problem = (over: Partial<NotificationProblem>): NotificationProblem => ({
  id: "p", problem_type: "host_offline", status: "open", context: {}, first_detected_at: "2026-12-16T10:00:00Z", last_seen_at: "2026-12-16T10:00:00Z", resolved_at: null, last_notified_at: null, resolved_notified_at: null, ...over,
});

describe("alarm levels", () => {
  it("sorts the types into three levels, an unknown type is a warning, an expired certificate is critical", () => {
    expect(problemSeverity({ problem_type: "host_offline", context: {} })).toBe("critical");
    expect(problemSeverity({ problem_type: "rule_drift", context: {} })).toBe("warning");
    expect(problemSeverity({ problem_type: "approval_pending", context: {} })).toBe("info");
    expect(problemSeverity({ problem_type: "something_new" as never, context: {} })).toBe("warning");
    expect(problemSeverity({ problem_type: "cert_expiry", context: { status: "expired" } })).toBe("critical");
    expect(problemSeverity({ problem_type: "cert_expiry", context: { status: "expiring" } })).toBe("warning");
  });

  it("an open Guarded Change alarm is critical and has its own text", () => {
    expect(knownProblemTypes()).toContain("guarded_change_attention");
    expect(problemSeverity({ problem_type: "guarded_change_attention", context: {} })).toBe("critical");
  });

  it("every type with a level has a text in both languages", () => {
    for (const type of knownProblemTypes()) {
      expect((en.wallboard.problem as Record<string, string>)[type], `en ${type}`).toBeTruthy();
      expect((de.wallboard.problem as Record<string, string>)[type], `de ${type}`).toBeTruthy();
    }
  });

  it("counts only open alarms and lists the worst first, newest first within a level", () => {
    const sum = summarizeProblems([
      problem({ id: "a", problem_type: "rule_review_due", last_seen_at: "2026-12-16T12:00:00Z" }),
      problem({ id: "b", problem_type: "host_offline", last_seen_at: "2026-12-16T09:00:00Z" }),
      problem({ id: "c", problem_type: "host_offline", last_seen_at: "2026-12-16T11:00:00Z" }),
      problem({ id: "d", problem_type: "rule_drift" }),
      problem({ id: "e", problem_type: "host_offline", status: "resolved" }),
    ]);
    expect(sum.counts).toEqual({ critical: 2, warning: 1, info: 1 });
    expect(sum.total).toBe(4);
    expect(sum.ordered.map((o) => o.problem.id)).toEqual(["c", "b", "d", "a"]);
  });
});

describe("fleet and pairs", () => {
  it("counts online, offline and switched off, names the offline ones and counts gateways with problems", () => {
    const gw = (state: string) => ({ name: "g", address: null, status: "", state, loss: null, delay: null, stddev: null, monitor: null, alert_enabled: true }) as never;
    const fleet = summarizeFleet([
      host({ id: "1", name: "a" }),
      host({ id: "2", name: "b", status: "offline" }),
      host({ id: "3", name: "c", status: "disabled" }),
      host({ id: "4", name: "d", gateways: [gw("online"), gw("offline"), gw("degraded")] }),
    ]);
    expect(fleet).toMatchObject({ total: 4, online: 2, offline: 1, disabled: 1, offlineNames: ["b"], gatewaysDown: 2 });
  });

  it("does not count a gateway an admin switched off on purpose (forced_down), nor one that was never measured (unknown): neither is a failure, and no alarm exists for them", () => {
    const gw = (state: string) => ({ name: "g", address: null, status: "", state, loss: null, delay: null, stddev: null, monitor: null, alert_enabled: true }) as never;
    const fleet = summarizeFleet([host({ id: "1", name: "a", gateways: [gw("forced_down"), gw("unknown"), gw("online"), gw("offline")] })]);
    expect(fleet.gatewaysDown).toBe(1);
  });

  it("judges a pair: one master and all up is ok, a member down is degraded, two masters is a split, no master is flagged; worst first", () => {
    const rows = summarizeClusters([
      host({ id: "1", name: "a1", cluster_name: "ok", carp_status: "MASTER" }), host({ id: "2", name: "a2", cluster_name: "ok", carp_status: "BACKUP" }),
      host({ id: "3", name: "b1", cluster_name: "down", carp_status: "MASTER" }), host({ id: "4", name: "b2", cluster_name: "down", carp_status: null, status: "offline" }),
      host({ id: "5", name: "c1", cluster_name: "split", carp_status: "MASTER" }), host({ id: "6", name: "c2", cluster_name: "split", carp_status: "MASTER" }),
      host({ id: "7", name: "d1", cluster_name: "nomaster", carp_status: "BACKUP" }), host({ id: "8", name: "d2", cluster_name: "nomaster", carp_status: "BACKUP" }),
      host({ id: "9", name: "single" }),
    ]);
    expect(rows.map((r) => [r.name, r.health])).toEqual([["split", "split"], ["nomaster", "noMaster"], ["down", "degraded"], ["ok", "ok"]]);
    expect(rows.find((r) => r.name === "ok")?.members.map((m) => m.role)).toEqual(["MASTER", "BACKUP"]);
  });

  it("a master that is offline does not count as a master", () => {
    const rows = summarizeClusters([host({ id: "1", cluster_name: "x", carp_status: "MASTER", status: "offline" }), host({ id: "2", cluster_name: "x", carp_status: "BACKUP" })]);
    expect(rows[0].health).toBe("noMaster");
  });
});

describe("freshness and retries", () => {
  it("is fresh within three periods, stale after, never before the first read", () => {
    const t0 = 1_000_000;
    expect(freshness(null, t0)).toBe("never");
    expect(freshness(t0, t0 + WALLBOARD_FAST_MS * WALLBOARD_STALE_AFTER_MISSES)).toBe("fresh");
    expect(freshness(t0, t0 + WALLBOARD_FAST_MS * WALLBOARD_STALE_AFTER_MISSES + 1)).toBe("stale");
  });

  it("waits the normal period after a success, doubles after each failure, and never more than the cap", () => {
    expect(nextDelay(0)).toBe(WALLBOARD_FAST_MS);
    expect(nextDelay(1)).toBe(WALLBOARD_FAST_MS * 2);
    expect(nextDelay(2)).toBe(Math.min(WALLBOARD_MAX_BACKOFF_MS, WALLBOARD_FAST_MS * 4));
    for (let n = 3; n < 40; n++) expect(nextDelay(n)).toBe(WALLBOARD_MAX_BACKOFF_MS);
  });

  it("only a 401 ends the session; a refusal of one part, a network error and a server error do not", () => {
    expect(isSessionEnd({ status: 401 })).toBe(true);
    for (const status of [403, 404, 500, 502, 0]) expect(isSessionEnd({ status })).toBe(false);
    expect(isSessionEnd(new TypeError("Failed to fetch"))).toBe(false);
    expect(isSessionEnd(null)).toBe(false);
  });

  it("sign-in returns only to the wallboard, never to another address", () => {
    expect(afterLoginTarget("/wallboard")).toBe("/wallboard");
    for (const bad of [null, undefined, "", "/dashboard", "https://evil.example/wallboard", "//evil.example", "/wallboard/../x", "/wallboard?x=1"]) expect(afterLoginTarget(bad)).toBe("/dashboard");
  });
});

describe("how many rows fit", () => {
  it("shows all when the last one fits, even without room for the \"+ N more\" line", () => {
    expect(fitCount(300, [100, 200, 300], 32)).toBe(3);
    expect(fitCount(300, [], 32)).toBe(0);
  });
  it("otherwise keeps room for the \"+ N more\" line", () => {
    expect(fitCount(300, [100, 200, 300, 400], 32)).toBe(2);      // 300 would leave no room for the line
    expect(fitCount(300, [100, 250, 300, 400], 32)).toBe(2);      // 250 fits above 268
    expect(fitCount(300, [100, 200, 270, 400], 32)).toBe(2);      // 270 > 268
  });
  it("never goes below zero and never above the number of rows", () => {
    expect(fitCount(20, [100, 200], 32)).toBe(0);
    expect(fitCount(10_000, [100, 200], 32)).toBe(2);
  });
});

describe.each<Language>(["en", "de"])("the alarm rows of the wallboard (%s)", (language) => {
  const t = (key: string, params?: Record<string, string | number>) => translate(language, key, params);
  const off = (id: string) => problem({ id, problem_type: "approvals_disabled", context: { switched_off: true, weakened: ["switched_off"], changed_by: "a" } });
  const weaker = (id: string, areas: string[]) => problem({ id, problem_type: "approvals_disabled", context: { switched_off: false, weakened: ["areas_removed"], areas_removed: areas } });

  it("names what was taken out of the approval duty instead of calling it switched off (U4 U4)", () => {
    const one = problemText(t, weaker("a", ["policy"]));
    expect(one).toContain(t("approvals.settings.area.policy"));
    expect(one).not.toBe(problemText(t, off("b")));
    expect(problemText(t, weaker("a", ["policy", "vpn"]))).toContain(t("approvals.settings.area.vpn"));
    // many kinds are counted, not listed
    expect(problemText(t, weaker("a", ["policy", "vpn", "network", "ids"]))).toContain("4");
    expect(problemText(t, weaker("a", ["policy", "vpn", "network", "ids"]))).not.toContain(t("approvals.settings.area.vpn"));
    expect(problemText(t, off("b"))).toBe(t("wallboard.problem.approvals_disabled"));
    expect(problemText(t, problem({ problem_type: "host_offline" }))).toBe(t("wallboard.problem.host_offline"));
  });

  it("never shows a raw code: an unknown weakening code is left out", () => {
    const text = problemText(t, problem({ problem_type: "approvals_disabled", context: { switched_off: false, weakened: ["something_new", "self_approval"] } }));
    expect(text).not.toContain("something_new");
    expect(text).not.toContain("wallboard.weakened");
    expect(text).toContain(t("wallboard.weakened.self_approval"));
  });

  it("collapses alarms that read the same into one row with a count and keeps different ones apart", () => {
    const ordered = summarizeProblems([off("1"), off("2"), off("3"), weaker("4", ["policy"]), weaker("5", ["policy"]), problem({ id: "6", problem_type: "host_offline", context: { host_name: "fw-a" } }), problem({ id: "7", problem_type: "host_offline", context: { host_name: "fw-b" } })]).ordered;
    const rows = alarmRows(t, ordered);
    expect(rows).toHaveLength(4);
    expect(rows.find((r) => r.text === t("wallboard.problem.approvals_disabled"))?.count).toBe(3);
    expect(rows.filter((r) => r.problem.problem_type === "host_offline").map((r) => r.count)).toEqual([1, 1]);
    expect(new Set(rows.map((r) => r.key)).size).toBe(rows.length);
  });
});
