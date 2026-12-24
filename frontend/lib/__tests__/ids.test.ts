import { afterEach, describe, expect, it, vi } from "vitest";
import type { IdsDeployment } from "@/lib/api";
import { api } from "@/lib/api";
import { translate } from "@/lib/i18n";
import {
  MAX_WAVES, canaryProblem, deploymentActions, deploymentTone, downloadSummary, dropsTraffic, emptyIdsProfile, emptyWave, findingKey, formatBytes, formatClock, lines, moveWave, newOverride, newPolicy,
  nextKey, observeProgress, observeReasonText, profileProblems, rolledBackText, rolloutState, scheduleDefaults, scheduleManaged, toCreate, waveHostIds, waveOverlaps,
} from "@/lib/ids";

const dep = (over: Partial<IdsDeployment> = {}): IdsDeployment => ({
  host_id: "h1", host_name: "fw-a", status: "pending", message: null, revert_deadline: null, confirmed_at: null, observe_state: "running", observe_reason: null, observe_elapsed: 30, observe_seconds: 120, ...over,
});
const check = (over: Record<string, unknown> = {}) => ({ host_id: "h1", host_name: "fw-a", status: "ok" as const, blocks: [], risks: [], warnings: [], ...over });

describe("IDS profile helpers", () => {
  it("splits lines and commas, drops blanks and duplicates", () => {
    expect(lines("lan\n opt1 ,lan\n\n")).toEqual(["lan", "opt1"]);
  });

  it("makes the next free key", () => {
    expect(nextKey([{ key: "policy-1" }, { key: "policy-3" }], "policy")).toBe("policy-2");
    expect(newPolicy([], ["a.rules", "b.rules"]).rulesets).toEqual(["a.rules"]);
    expect(newOverride([{ sid: 2000005, action: "drop" }]).sid).toBe(2000006);
  });

  it("keeps only the editable fields of a stored profile", () => {
    const stored = { ...emptyIdsProfile(), name: "Edge", id: "p1", updated_at: "x", deployments: [] } as never;
    const out = toCreate(stored) as unknown as Record<string, unknown>;
    expect(out.name).toBe("Edge");
    expect("id" in out || "deployments" in out || "updated_at" in out).toBe(false);
  });

  it("knows when a profile drops traffic", () => {
    const base = emptyIdsProfile();
    expect(dropsTraffic(base)).toBe(false);
    expect(dropsTraffic({ ...base, mode: "ips" })).toBe(true);
    expect(dropsTraffic({ ...base, overrides: [{ sid: 1, action: "drop" }] })).toBe(true);
    expect(dropsTraffic({ ...base, policies: [{ ...newPolicy([], []), action: ["alert"], new_action: "drop" }] })).toBe(true);
    expect(dropsTraffic({ ...base, policies: [{ ...newPolicy([], []), enabled: false, new_action: "drop" }] })).toBe(false);
  });

  it("blocks stop the rollout, every risk needs a tick, the IPS switch needs the typed name", () => {
    expect(rolloutState(check({ blocks: [{ code: "ids_unsupported" }] }), new Set(), "", "Edge").ready).toBe(false);
    const risky = check({ risks: [{ code: "ids_new_drop" }, { code: "ids_mode_to_ips" }] });
    expect(rolloutState(risky, new Set(["ids_new_drop"]), "Edge", "Edge")).toMatchObject({ ready: false, unticked: ["ids_mode_to_ips"], needsName: true, nameOk: true });
    expect(rolloutState(risky, new Set(["ids_new_drop", "ids_mode_to_ips"]), "edge", "Edge").ready).toBe(false);
    expect(rolloutState(risky, new Set(["ids_new_drop", "ids_mode_to_ips"]), " Edge ", "Edge").ready).toBe(true);
    expect(rolloutState(check(), new Set(), "", "Edge").ready).toBe(true);
    expect(rolloutState(check({ status: "unavailable" }), new Set(), "", "Edge").ready).toBe(false);
    expect(rolloutState(undefined, new Set(), "", "Edge").ready).toBe(false);
  });

  it("offers confirm only when the check has passed", () => {
    expect(deploymentActions(dep()).canConfirm).toBe(false);
    expect(deploymentActions(dep()).observing).toBe(true);
    expect(deploymentActions(dep({ observe_state: "passed" })).canConfirm).toBe(true);
    expect(deploymentActions(dep({ status: "success" }))).toMatchObject({ canUndo: true, canRemove: true, canRevertNow: false });
    expect(deploymentActions(dep({ status: "revert_failed" })).canRetryRollback).toBe(true);
    expect(deploymentActions(dep({ status: "error", revert_deadline: "2026-12-20T10:00:00Z" })).canRevertNow).toBe(true);
  });

  it("does not offer to let go of an error whose revert deadline is still armed (the way back is still to come)", () => {
    expect(deploymentActions(dep({ status: "error", revert_deadline: "2026-12-01T10:00:00Z" })).canRemove).toBe(false);
    expect(deploymentActions(dep({ status: "error", revert_deadline: null })).canRemove).toBe(true);
  });

  it("tones and progress", () => {
    expect(deploymentTone(dep({ status: "success" }))).toBe("success");
    expect(deploymentTone(dep({ observe_state: "passed" }))).toBe("info");
    expect(deploymentTone(dep({ status: "revert_failed" }))).toBe("danger");
    expect(observeProgress(dep())).toBe(25);
    expect(observeProgress(dep({ observe_elapsed: 500 }))).toBe(100);
    expect(observeProgress(dep({ observe_seconds: null }))).toBe(0);
  });

  it("finds the text of a finding where the server texts live", () => {
    expect(findingKey("preview", "ips_mode")).toBe("ids.preview.ips_mode");
    expect(findingKey("risks", "ids_new_drop")).toBe("network.risks.ids_new_drop");
  });
});

const say = (language: "en" | "de") => (key: string, params?: Record<string, string | number>) => translate(language, key, params);
const en = say("en");
const de = say("de");

describe("schedule and waves of a profile", () => {
  it("an empty profile does not manage the update job and plans its waves itself", () => {
    const p = emptyIdsProfile();
    expect(p.schedule).toEqual({});
    expect(p.waves).toEqual([]);
    expect(scheduleManaged(p.schedule)).toBe(false);
    expect(scheduleManaged(scheduleDefaults())).toBe(true);
    const stored = { ...p, schedule: { enabled: true, hour: 3, minute: 5, stagger_minutes: 10, canary_earlier_hours: 2 }, waves: [{ label: "A", host_ids: ["h1"], group_ids: [], soak_minutes: 30 }] };
    expect(toCreate(stored).schedule).toMatchObject({ hour: 3, minute: 5 });
    expect(toCreate(stored).waves).toHaveLength(1);
    expect(toCreate({ ...p, schedule: undefined, waves: undefined } as never).waves).toEqual([]);
  });

  it("flags an hour, minute, stagger, canary time or property name out of range", () => {
    const base = { ...emptyIdsProfile(), schedule: scheduleDefaults() };
    expect(profileProblems(base)).toEqual([]);
    expect(profileProblems({ ...base, schedule: { ...scheduleDefaults(), hour: 24 } }).map((p) => p.field)).toEqual(["schedule.hour"]);
    expect(profileProblems({ ...base, schedule: { ...scheduleDefaults(), minute: -1 } }).map((p) => p.field)).toEqual(["schedule.minute"]);
    expect(profileProblems({ ...base, schedule: { ...scheduleDefaults(), stagger_minutes: 121 } }).map((p) => p.field)).toEqual(["schedule.stagger_minutes"]);
    expect(profileProblems({ ...base, schedule: { ...scheduleDefaults(), canary_earlier_hours: 13 } }).map((p) => p.field)).toEqual(["schedule.canary_earlier_hours"]);
    expect(profileProblems({ ...base, schedule: { ...scheduleDefaults(), token_property: "has space" } }).map((p) => p.field)).toEqual(["schedule.token_property"]);
    expect(profileProblems({ ...base, schedule: { ...scheduleDefaults(), token_property: "abuse_ch.token-1" } })).toEqual([]);
    expect(profileProblems({ ...base, schedule: {} })).toEqual([]);                     // not managed: nothing to check
  });

  it("a firewall in two waves is a problem, a wave limit of ten holds, waves move", () => {
    const groups = [{ id: "g1", name: "Edge", description: "", host_ids: ["h2", "h3"] }];
    const waves = [{ label: "A", host_ids: ["h1", "h2"], group_ids: [], soak_minutes: 0 }, { label: "B", host_ids: [], group_ids: ["g1"], soak_minutes: 0 }];
    expect(waveHostIds(waves[1], groups as never)).toEqual(["h2", "h3"]);
    expect(waveOverlaps(waves, groups as never)).toEqual(["h2"]);
    expect(waveOverlaps([waves[0]], groups as never)).toEqual([]);
    expect(profileProblems({ ...emptyIdsProfile(), waves }, groups as never).map((p) => p.field)).toEqual(["waves"]);
    expect(profileProblems({ ...emptyIdsProfile(), waves: Array.from({ length: MAX_WAVES + 1 }, (_, i) => ({ label: `W${i}`, host_ids: [`h${i}`], group_ids: [], soak_minutes: 0 })) }).map((p) => p.field)).toEqual(["waves"]);
    expect(emptyWave([]).soak_minutes).toBe(0);
    expect(moveWave(waves, 0, 1).map((w) => w.label)).toEqual(["B", "A"]);
    expect(moveWave(waves, 0, -1).map((w) => w.label)).toEqual(["A", "B"]);
  });

  it("a profile that can drop traffic needs a first wave of exactly one firewall", () => {
    const one = { label: "A", host_ids: ["h1"], group_ids: [], soak_minutes: 30 };
    const two = { label: "A", host_ids: ["h1", "h2"], group_ids: [], soak_minutes: 30 };
    expect(canaryProblem([one, two], true, [])).toBe(false);
    expect(canaryProblem([two, one], true, [])).toBe(true);
    expect(canaryProblem([two, one], false, [])).toBe(false);
    expect(canaryProblem([], true, [])).toBe(false);                                  // automatic plan: the server builds a canary
  });
});

describe("download plan display", () => {
  it("shows a time as two digits each and the estimate in the unit that fits", () => {
    expect(formatClock(4, 5)).toBe("04:05");
    expect(formatClock(23, 59)).toBe("23:59");
    expect(formatBytes(14 * 1024 * 1024, "en-GB")).toBe("14 MB");
    expect(formatBytes(1536, "en-GB")).toBe("1.5 KB");
    expect(formatBytes(2.5 * 1024 ** 3, "de-DE")).toBe("2,5 GB");
    expect(formatBytes(0, "en-GB")).toBe("0 B");
    expect(downloadSummary({ managed: true, schedule: {}, rows: [{ host_id: "a" }, { host_id: "b" }], bytes_per_run: 14 * 1024 * 1024, token_set: false, token_property: null } as never, "en-GB")).toEqual({ size: "14 MB", count: 2 });
  });
});

describe("a deployment that was taken back says why, in the language of the page", () => {
  const back = (over: Partial<IdsDeployment> = {}): IdsDeployment => dep({ status: "reverted", message: "Taken back after the check failed", rolled_back_reason: "expired", rolled_back_at: "2026-12-01T10:30:00Z", rolled_back_detail: null, ...over });

  it("builds its own sentence and ignores the English message of the server", () => {
    const text = rolledBackText(en, back(), "en-GB")!;
    expect(text).toMatch(/nobody confirmed/i);
    expect(text).not.toMatch(/Taken back after the check failed/);
    expect(text).toMatch(/2026|12|01|10|11|09|30/);                                   // the time is in it (any zone)
    expect(rolledBackText(de, back(), "de-DE")!).toMatch(/niemand/i);
    expect(rolledBackText(en, back({ rolled_back_reason: "manual" }), "en-GB")!).toMatch(/by a person/i);
    expect(rolledBackText(de, back({ rolled_back_reason: "manual" }), "de-DE")!).toMatch(/von einer Person/i);
    expect(rolledBackText(en, back({ rolled_back_reason: "write_failed" }), "en-GB")!).toMatch(/could not be written/i);
  });

  it("names the failed check by its reason and shows an unknown detail as it is", () => {
    const observation = (detail: string | null) => back({ rolled_back_reason: "observation_failed", rolled_back_detail: detail });
    expect(rolledBackText(en, observation("suricata_not_running"), "en-GB")!).toMatch(/Suricata was not running/);
    expect(rolledBackText(de, observation("gateway_down"), "de-DE")!).toMatch(/Gateway/);
    expect(rolledBackText(en, observation("api_unreachable"), "en-GB")!).toMatch(/API/);
    expect(rolledBackText(en, observation("log_error"), "en-GB")!).toMatch(/log/i);
    expect(rolledBackText(en, observation("probe_failed"), "en-GB")!).toMatch(/check/i);
    expect(rolledBackText(en, observation("something_new"), "en-GB")!).toContain("something_new");
    expect(rolledBackText(en, observation(null), "en-GB")!).not.toMatch(/null|undefined/);
    expect(observeReasonText(en, "suricata_not_running")).toMatch(/Suricata/);
  });

  it("has no sentence without a reason (the page then shows the server text)", () => {
    expect(rolledBackText(en, dep({ status: "error", message: "x" }), "en-GB")).toBeNull();
    expect(rolledBackText(en, back({ rolled_back_reason: null }), "en-GB")).toBeNull();
  });
});

describe("the calls of the roll-out, download plan, token and rules update", () => {
  afterEach(() => vi.unstubAllGlobals());
  const answer = (body: unknown = {}, status = 200) => vi.fn(() => Promise.resolve(new Response(status === 204 ? null : JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } })));
  const call = (mock: ReturnType<typeof answer>) => { const [url, init] = mock.mock.calls[0] as unknown as [string, RequestInit]; return { url: url.replace(/^.*\/api/, ""), method: init.method ?? "GET", body: init.body ? JSON.parse(String(init.body)) : undefined }; };

  it.each([
    ["download plan", (a: typeof api) => a.idsDownloadPlan("p1"), "GET", "/ids/profiles/p1/download-plan", undefined],
    ["set the token", (a: typeof api) => a.setIdsToken("p1", "abcdefgh12345678"), "PUT", "/ids/profiles/p1/token", { token: "abcdefgh12345678" }],
    ["forget the token", (a: typeof api) => a.forgetIdsToken("p1"), "DELETE", "/ids/profiles/p1/token", undefined],
    ["property names", (a: typeof api) => a.idsHostProperties("h1"), "GET", "/ids/hosts/h1/properties", undefined],
    ["rules now", (a: typeof api) => a.idsRulesUpdate("h1"), "POST", "/hosts/h1/ids/rules-update", undefined],
    ["list", (a: typeof api) => a.listIdsRollouts(), "GET", "/ids/rollouts", undefined],
    ["one", (a: typeof api) => a.getIdsRollout("j1"), "GET", "/ids/rollouts/j1", undefined],
    ["preview", (a: typeof api) => a.idsRolloutPreview("j1"), "GET", "/ids/rollouts/j1/preview", undefined],
    ["plan", (a: typeof api) => a.createIdsRollout("p1"), "POST", "/ids/rollouts", { profile_id: "p1" }],
    ["delete", (a: typeof api) => a.deleteIdsRollout("j1"), "DELETE", "/ids/rollouts/j1", undefined],
    ["start", (a: typeof api) => a.startIdsRollout("j1", { preview_token: "t".repeat(64), acknowledged_risks: ["x"], confirm_name: "Edge" }), "POST", "/ids/rollouts/j1/start", { preview_token: "t".repeat(64), acknowledged_risks: ["x"], confirm_name: "Edge" }],
    ["confirm", (a: typeof api) => a.confirmIdsRollout("j1"), "POST", "/ids/rollouts/j1/confirm", undefined],
    ["advance", (a: typeof api) => a.advanceIdsRollout("j1"), "POST", "/ids/rollouts/j1/advance", undefined],
    ["resume", (a: typeof api) => a.resumeIdsRollout("j1"), "POST", "/ids/rollouts/j1/resume", undefined],
    ["abort", (a: typeof api) => a.abortIdsRollout("j1"), "POST", "/ids/rollouts/j1/abort", undefined],
  ])("%s", async (_name, run, method, path, body) => {
    const mock = answer(method === "DELETE" && path.includes("rollouts") ? null : {}, method === "DELETE" && path.includes("rollouts") ? 204 : 200);
    vi.stubGlobal("fetch", mock);
    await run(api);
    expect(call(mock)).toEqual({ url: path, method, body });
  });
});
