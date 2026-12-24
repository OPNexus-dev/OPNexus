import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { api } from "@/lib/api";
import { resetPresentationForTests, setPresentationActive } from "@/lib/presentation";
import { formatDateTime } from "@/lib/format";
import { translate } from "@/lib/i18n";
import {
  IdsRolloutItem, IdsRolloutView, confirmState, isLiveIdsRollout, itemCodeText, rolloutActions, rolloutTone, waveNotReady, waveRows,
} from "@/lib/idsRollout";

const say = (language: "en" | "de") => (key: string, params?: Record<string, string | number>) => translate(language, key, params);
const en = say("en");
const de = say("de");

const item = (over: Partial<IdsRolloutItem> = {}): IdsRolloutItem => ({
  id: "i1", host_id: "h1", host_name: "fw-a", wave: 0, position: 0, status: "queued", phase: null, started_at: null, finished_at: null, code: null, params: {}, attempts: 0,
  revert_deadline: null, deployment_status: null, observe_state: null, observe_elapsed: null, observe_seconds: null, observe_reason: null, deployment_deadline: null, ...over,
});
const job = (over: Partial<IdsRolloutView> = {}): IdsRolloutView => ({
  id: "j1", profile_id: "p1", profile_name: "Edge IPS", mode: "ips", risky: true, status: "draft", end_reason: null, pause_reason: null, pause_detail: null, current_wave: 0,
  waves: [{ index: 0, label: "Canary", soak_minutes: 30, host_ids: ["h1"] }, { index: 1, label: "Rest", soak_minutes: 0, host_ids: ["h2", "h3"] }],
  acknowledged_risks: [], created_by: "ann", created_at: "2026-12-01T10:00:00Z", started_by: null, started_at: null, finished_at: null, confirm_deadline: null, counts: {},
  items: [item(), item({ id: "i2", host_id: "h2", host_name: "fw-b", wave: 1, position: 1 }), item({ id: "i3", host_id: "h3", host_name: "fw-c", wave: 1, position: 2 })], ...over,
});

describe("what a person can do with a roll-out in each state", () => {
  it("draft: check and start, or delete", () => {
    expect(rolloutActions(job())).toMatchObject({ canStart: true, canDelete: true, canConfirm: false, canAdvance: false, canResume: false, canAbort: false });
  });
  it("running: abort only", () => {
    expect(rolloutActions(job({ status: "running" }))).toMatchObject({ canStart: false, canAbort: true, canConfirm: false, canAdvance: false, canResume: false });
  });
  it("awaiting confirmation: confirm the wave or abort", () => {
    expect(rolloutActions(job({ status: "awaiting_confirm" }))).toMatchObject({ canConfirm: true, canAbort: true });
  });
  it("paused after a wave: continue with the next wave (or abort); after a failed firewall: try again (or abort)", () => {
    expect(rolloutActions(job({ status: "paused", pause_reason: "wave_done" }))).toMatchObject({ canAdvance: true, canResume: false, canAbort: true });
    expect(rolloutActions(job({ status: "paused", pause_reason: "item_failed" }))).toMatchObject({ canAdvance: false, canResume: true, canAbort: true });
    expect(rolloutActions(job({ status: "paused", pause_reason: "revert_failed" }))).toMatchObject({ canResume: false, canAbort: true });
  });
  it("cancelling and finished roll-outs offer nothing", () => {
    for (const status of ["cancelling", "done", "cancelled", "failed"] as const) {
      expect(rolloutActions(job({ status }))).toMatchObject({ canStart: false, canDelete: false, canConfirm: false, canAdvance: false, canResume: false, canAbort: false });
    }
    expect(rolloutActions(job({ status: "paused", pause_reason: "cancel_requested" })).canAbort).toBe(false);
  });
  it("is asked again while it moves, including while it is being stopped", () => {
    for (const status of ["running", "awaiting_confirm", "cancelling", "paused"] as const) expect(isLiveIdsRollout(job({ status }))).toBe(true);
    for (const status of ["draft", "done", "cancelled", "failed"] as const) expect(isLiveIdsRollout(job({ status }))).toBe(false);
  });
});

describe("the wave can be confirmed only after every firewall of it passed its check", () => {
  const waiting = (...states: (IdsRolloutItem["observe_state"])[]) => job({
    status: "awaiting_confirm", items: states.map((s, i) => item({ id: `i${i}`, host_id: `h${i}`, host_name: `fw-${i}`, status: "pending_confirm", observe_state: s })),
  });
  it("is not ready while a firewall is still being watched", () => {
    expect(confirmState(waiting("passed", "running"))).toEqual({ ready: false, reason: "observing", waiting: 1 });
    expect(confirmState(waiting("writing"))).toMatchObject({ ready: false, reason: "observing" });
    expect(confirmState(waiting(null))).toMatchObject({ ready: false, reason: "observing" });
  });
  it("is not ready when a check failed (the firewall is taken back by the server)", () => {
    expect(confirmState(waiting("passed", "failed"))).toMatchObject({ ready: false, reason: "failed" });
  });
  it("is ready when all passed", () => {
    expect(confirmState(waiting("passed", "passed"))).toEqual({ ready: true, reason: null, waiting: 0 });
  });
  it("ignores firewalls of earlier waves that are already confirmed", () => {
    const j = waiting("passed");
    j.items.push(item({ id: "old", host_id: "hx", host_name: "fw-old", status: "confirmed", observe_state: null }));
    expect(confirmState(j).ready).toBe(true);
  });
});

describe("the waves as a stepper", () => {
  it("groups the firewalls by wave and says which wave is done, current or next", () => {
    const j = job({ status: "awaiting_confirm", current_wave: 0, items: [item({ status: "pending_confirm" }), item({ id: "i2", host_id: "h2", host_name: "fw-b", wave: 1, status: "queued" })] });
    const rows = waveRows(j);
    expect(rows.map((r) => [r.index, r.label, r.soak_minutes, r.items.map((i) => i.host_name), r.state])).toEqual([
      [0, "Canary", 30, ["fw-a"], "current"],
      [1, "Rest", 0, ["fw-b"], "upcoming"],
    ]);
    const done = waveRows(job({ status: "paused", pause_reason: "wave_done", current_wave: 1, items: [item({ status: "confirmed" }), item({ id: "i2", host_id: "h2", host_name: "fw-b", wave: 1, status: "queued" })] }));
    expect(done.map((r) => r.state)).toEqual(["done", "upcoming"]);
  });
});

describe("texts of the steps and of the refusal of the next wave", () => {
  it("writes the result code of a step in words, in both languages", () => {
    expect(itemCodeText(en, item({ code: "written" }))).toMatch(/written/i);
    expect(itemCodeText(de, item({ code: "written" }))).toMatch(/geschrieben/i);
    expect(itemCodeText(en, item({ code: "write_failed", params: { reason: "boom" } }))).toContain("boom");
    expect(itemCodeText(en, item({ code: "blocked_by_check", params: { codes: "ids_host_busy" } }))).toContain("ids_host_busy");
    expect(itemCodeText(en, item({ code: "rolled_back", params: { reason: "expired" } }))).toMatch(/nobody confirmed/i);
    expect(itemCodeText(en, item({ code: "rolled_back", params: { reason: "observation_failed", detail: "gateway_down" } }))).toMatch(/gateway/i);
    expect(itemCodeText(en, item({ code: null }))).toBeNull();
    expect(itemCodeText(en, item({ code: "new_unknown_code" }))).toBe("new_unknown_code");
  });

  it("every item code of the brief has a text in both languages", () => {
    const codes = ["written", "already_there", "confirmed", "confirmed_elsewhere", "kept_on_cancel", "cancelled", "reverted", "revert_failed", "interrupted", "host_unavailable", "profile_gone",
      "profile_changed", "partner_not_ok", "host_busy", "blocked_by_check", "ack_stale", "unreachable", "write_failed", "refused", "outcome_unknown", "rolled_back"];
    for (const code of codes) {
      expect(itemCodeText(en, item({ code, params: { reason: "manual", codes: "x" } })), `en ${code}`).not.toBe(code);
      expect(itemCodeText(de, item({ code, params: { reason: "manual", codes: "x" } })), `de ${code}`).not.toBe(code);
    }
  });

  it("explains why the next wave is not ready", () => {
    expect(waveNotReady(en, "soak until 14:30 UTC")).toMatch(/14:30 UTC/);
    expect(waveNotReady(de, "soak until 14:30 UTC")).toMatch(/Wartezeit/);
    expect(waveNotReady(en, "not_confirmed")).toMatch(/confirm/i);
    // R-C C8: an instant is written as the local date and time (the way lists write it), never as UTC, and there is no full stop of its own (the error text adds it)
    const local = waveNotReady(en, "soak until 2026-12-20T18:25:00Z");
    expect(local).not.toMatch(/UTC|\.$/);
    expect(local).toContain(formatDateTime("2026-12-20T18:25:00Z", "en-GB"));
    expect(waveNotReady(de, "soak until 2026-12-20T18:25:00Z", "de-DE")).toContain(formatDateTime("2026-12-20T18:25:00Z", "de-DE"));
    expect(waveNotReady(en, "not_confirmed")).not.toMatch(/\.$/);
    expect(waveNotReady(en, "fw1: suricata_not_running")).toMatch(/fw1.*Suricata/);
    expect(waveNotReady(en, "something else")).toBe("something else");
  });

  it("tones: stopping is a warning, a failed roll-out is dangerous", () => {
    expect(rolloutTone("cancelling")).toBe("warning");
    expect(rolloutTone("failed")).toBe("danger");
    expect(rolloutTone("done")).toBe("success");
  });
});

describe("presentation mode", () => {
  const fetchMock = vi.fn();
  const json = (body: unknown, status = 200) => Promise.resolve(new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } }));
  beforeEach(() => { resetPresentationForTests(); fetchMock.mockReset(); vi.stubGlobal("fetch", fetchMock); });
  afterEach(() => { vi.unstubAllGlobals(); resetPresentationForTests(); });

  it("shows stand-ins for the firewalls of a roll-out, its preview and the download plan", async () => {
    setPresentationActive(true);
    fetchMock.mockImplementation((url: string) => {
      if (url.endsWith("/api/hosts")) return json([{ id: "11111111-1111-1111-1111-111111111111", name: "kunde-fw-1", base_url: "https://192.0.2.10", status: "online", cluster_name: "kunde-ha" }]);
      if (url.endsWith("/api/ids/rollouts")) return json({ jobs: [job({ items: [item({ host_name: "kunde-fw-1" })] })] });
      if (url.endsWith("/preview")) return json({ rows: [{ host_name: "kunde-fw-1", cluster_name: "kunde-ha" }], blocks: [{ code: "ids_host_busy", params: { what: "plugin" }, host: "kunde-fw-1" }], download_plan: [{ host_name: "kunde-fw-1", hour: 3, minute: 0 }] });
      return json({ managed: true, rows: [{ host_id: "x", host_name: "kunde-fw-1" }] });
    });
    const jobs = await api.listIdsRollouts();
    expect(jobs.jobs[0].items[0].host_name).toBe("fw-01");
    const plan = await api.idsRolloutPreview("j1");
    expect(plan.rows[0].host_name).toBe("fw-01");
    expect(plan.rows[0].cluster_name).toBe("cluster-01");
    expect(plan.blocks[0].host).toBe("fw-01");
    expect(plan.download_plan[0].host_name).toBe("fw-01");
    expect((await api.idsDownloadPlan("p1")).rows[0].host_name).toBe("fw-01");
  });

  it("refuses every write of the new pages without sending it", async () => {
    setPresentationActive(true);
    fetchMock.mockImplementation(() => json({}));
    const writes = [
      () => api.createIdsRollout("p1"), () => api.deleteIdsRollout("j1"), () => api.startIdsRollout("j1", { preview_token: "t", acknowledged_risks: [] }), () => api.confirmIdsRollout("j1"),
      () => api.advanceIdsRollout("j1"), () => api.resumeIdsRollout("j1"), () => api.abortIdsRollout("j1"), () => api.idsRulesUpdate("h1"), () => api.setIdsToken("p1", "abcdefgh12"), () => api.forgetIdsToken("p1"),
    ];
    for (const write of writes) await expect(write()).rejects.toMatchObject({ code: "PRESENTATION_MODE" });
    expect(fetchMock.mock.calls.some(([url]) => /\/(rollouts|token|rules-update)/.test(String(url)))).toBe(false);
  });
});

describe("the new state and the end reasons have texts in both languages", () => {
  it("Cancelling and the three reasons a job ended", () => {
    expect(en("plugins.jobs.status.cancelling")).toBe("Cancelling…");
    expect(de("plugins.jobs.status.cancelling")).toBe("Wird abgebrochen…");
    expect(en("settingRollout.status.cancelling")).toBe("Cancelling…");
    expect(de("settingRollout.status.cancelling")).toBe("Wird abgebrochen…");
    expect(en("ids.rollout.status.cancelling")).toBe("Cancelling…");
    expect(en("fleetJob.endReason.cancelled")).toBe("Stopped by a person");
    expect(en("fleetJob.endReason.reverted")).toBe("Taken back by a person");
    expect(en("fleetJob.endReason.expired")).toBe("Taken back: nobody confirmed in time");
    expect(de("fleetJob.endReason.cancelled")).toBe("Von einer Person angehalten");
    expect(de("fleetJob.endReason.reverted")).toBe("Von einer Person zurückgenommen");
    expect(de("fleetJob.endReason.expired")).toBe("Zurückgenommen: Niemand hat rechtzeitig bestätigt");
  });

  it("the approval line of a roll-out in waves counts firewalls and waves with the right plural", () => {
    expect(en("approvals.summary.ids_rollouts.start", { name: "Edge", mode: "ips", count: 1, waves: 1 })).toBe("IDS/IPS roll-out of “Edge” (mode ips) to 1 firewall in 1 wave");
    expect(en("approvals.summary.ids_rollouts.start", { name: "Edge", mode: "ips", count: 4, waves: 2 })).toBe("IDS/IPS roll-out of “Edge” (mode ips) to 4 firewalls in 2 waves");
    expect(de("approvals.summary.ids_rollouts.start", { name: "Edge", mode: "ids", count: 3, waves: 1 })).toBe("IDS/IPS-Rollout von „Edge“ (Modus ids) auf 3 Firewalls in 1 Welle");
    expect(en("audit.kind.ids_rollout")).toBe("IDS roll-out");
    expect(de("audit.kind.ids_rollout")).toBe("IDS-Rollout");
  });

  it("the plural texts of the roll-out never print a pseudo plural", () => {
    for (const language of ["en", "de"] as const) {
      const t = say(language);
      for (const key of ["ids.rollout.soakShort", "ids.rollout.progress", "ids.rollout.firewalls", "ids.plan.estimate", "ids.waves.overlap", "ids.editor.problems", "ids.rollout.confirmWhy.observing", "ids.rollout.review.download"]) {
        for (const n of [0, 1, 2]) expect(t(key, { minutes: n, count: n, finished: 1, total: n, size: "1 MB", hosts: "a" }), `${language} ${key} ${n}`).not.toMatch(/\\(s\\)|\\(e\\)|\\(n\\)|plural/);
      }
    }
    expect(en("ids.rollout.soakShort", { minutes: 0 })).toMatch(/^no waiting time/);
    expect(en("ids.rollout.soakShort", { minutes: 1 })).toMatch(/^1 minute waiting/);
    expect(en("ids.rollout.soakShort", { minutes: 30 })).toMatch(/^30 minutes waiting/);
  });
});
