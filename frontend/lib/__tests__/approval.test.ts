import { renderHook } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

// The real API client, with the network replaced: what the refusal of a rollout looks like to the code that has to ask for an approval.
const fetchMock = vi.fn();
vi.stubGlobal("fetch", fetchMock);

import { api, ApiError, ApprovalCall, ApprovalSummary } from "@/lib/api";
import { forgetPermissions } from "@/lib/usePermissions";
import { APPROVAL_REQUIRED, ApprovalNeeded, approvalNeeded, approvalRequiredFor, refreshApprovals, resetApprovalStore, useApprovalRaw, withApproval } from "@/lib/approval";

function refusal(params: Record<string, unknown> = { hosts: "fw-a, fw-b", host_ids: ["h1", "h2"], route_key: "rules.deploy", can_request: true }, code = APPROVAL_REQUIRED) {
  return new Response(JSON.stringify({ detail: { code, params } }), { status: 409, headers: { "Content-Type": "application/json" } });
}

async function refused(call: () => Promise<unknown>): Promise<ApiError> {
  try { await call(); } catch (e) { return e as ApiError; }
  throw new Error("the call did not fail");
}

beforeEach(() => { fetchMock.mockReset(); resetApprovalStore(); });
afterEach(() => resetApprovalStore());

describe("the API client keeps the refused call (only for APPROVAL_REQUIRED)", () => {
  it("a deploy: method, path with the id, the body without a query", async () => {
    fetchMock.mockResolvedValue(refusal());
    const error = await refused(() => api.deployAlias("a1", "tok", true));
    expect(error.code).toBe(APPROVAL_REQUIRED);
    expect(error.call).toEqual({ method: "POST", path: "/api/aliases/a1/deploy", query: {}, body: { preview_token: "tok", acknowledge_management_risk: true } });
  });

  it("a delete: the query becomes its own object and there is no body", async () => {
    fetchMock.mockResolvedValue(refusal());
    const error = await refused(() => api.deleteRule("r1", true));
    expect(error.call).toEqual({ method: "DELETE", path: "/api/rules/r1", query: { acknowledge_management_risk: "true" }, body: null });
  });

  it("a delete that only lets go of the rule carries its own query switch (U1)", async () => {
    fetchMock.mockResolvedValue(refusal());
    const error = await refused(() => api.deleteRule("r1", false, true));
    expect(error.call).toEqual({ method: "DELETE", path: "/api/rules/r1", query: { keep_on_firewalls: "true" }, body: null });
  });

  it("a call without a body and without a query (certificate push)", async () => {
    fetchMock.mockResolvedValue(refusal());
    const error = await refused(() => api.pushManagedCertificate("c1"));
    expect(error.call).toEqual({ method: "POST", path: "/api/certificates/managed/c1/push", query: {}, body: null });
  });

  it("any other refusal carries no call (nothing to file)", async () => {
    fetchMock.mockResolvedValue(refusal({}, "MANAGEMENT_PATH_AT_RISK"));
    const error = await refused(() => api.deployAlias("a1", "tok"));
    expect(error.code).toBe("MANAGEMENT_PATH_AT_RISK");
    expect(error.call).toBeUndefined();
  });
});

describe("approvalNeeded", () => {
  const call: ApprovalCall = { method: "POST", path: "/api/rules/r1/deploy", query: {}, body: { preview_token: "t" } };
  const make = (params?: Record<string, unknown>, recorded = true) => {
    const e = new ApiError(409, "x", APPROVAL_REQUIRED, params as Record<string, string>);
    if (recorded) e.call = call;
    return e;
  };

  it("reads the firewalls, the key, the flag and the call", () => {
    expect(approvalNeeded(make({ hosts: "fw-a", host_ids: ["h1"], route_key: "rules.deploy", can_request: false }))).toEqual({ hosts: "fw-a", hostIds: ["h1"], routeKey: "rules.deploy", canRequest: false, call });
  });

  it("lets the person try when the server did not say whether asking is allowed", () => {
    expect(approvalNeeded(make({ hosts: "fw-a" }))?.canRequest).toBe(true);
  });

  it("is nothing for another code, for an error without a recorded call and for what is no error", () => {
    expect(approvalNeeded(Object.assign(new ApiError(409, "x", "APPROVAL_STALE"), { call }))).toBeNull();   // another code, even with a call at hand
    expect(approvalNeeded(new ApiError(409, "x", "APPROVAL_STALE"))).toBeNull();
    expect(approvalNeeded(make({}, false))).toBeNull();
    expect(approvalNeeded(new Error("network"))).toBeNull();
    expect(approvalNeeded(null)).toBeNull();
    expect(approvalNeeded("APPROVAL_REQUIRED")).toBeNull();
  });
});

describe("withApproval", () => {
  const call: ApprovalCall = { method: "POST", path: "/api/aliases/a1/deploy", query: {}, body: {} };
  const required = () => Object.assign(new ApiError(409, "x", APPROVAL_REQUIRED, { hosts: "fw-a" }), { call });

  it("returns the value when the server accepts, and asks nobody", async () => {
    const ask = vi.fn();
    expect(await withApproval(() => Promise.resolve("done"), ask)).toEqual({ pending: false, value: "done" });
    expect(ask).not.toHaveBeenCalled();
  });

  it("opens the request dialog on the refusal and never repeats the call, whatever the dialog answers", async () => {
    const run = vi.fn(() => Promise.reject(required()));
    const filed = { id: "req1" } as never;
    const ask = vi.fn((_needed: ApprovalNeeded) => Promise.resolve(filed));
    expect(await withApproval(run, ask)).toEqual({ pending: true, request: filed });
    expect(run).toHaveBeenCalledTimes(1);
    expect(ask).toHaveBeenCalledTimes(1);
    expect(ask.mock.calls[0][0]).toMatchObject({ hosts: "fw-a", call });

    const cancelled = await withApproval(run, () => Promise.resolve(null));
    expect(cancelled).toEqual({ pending: true, request: null });
    expect(run).toHaveBeenCalledTimes(2);   // once per withApproval, never inside it
  });

  it("hands every other error on unchanged, without asking", async () => {
    const ask = vi.fn();
    const other = new ApiError(409, "x", "MANAGEMENT_PATH_AT_RISK");
    await expect(withApproval(() => Promise.reject(other), ask)).rejects.toBe(other);
    const plain = new Error("down");
    await expect(withApproval(() => Promise.reject(plain), ask)).rejects.toBe(plain);
    expect(ask).not.toHaveBeenCalled();
  });

  it("without a dialog host the refusal stays an error the person can read", async () => {
    const error = required();
    await expect(withApproval(() => Promise.reject(error), null)).rejects.toBe(error);
  });

  it("an approval refused after the management acknowledgement is still asked for exactly once", async () => {
    // withManagementAck inside: the first call needs the acknowledgement, the repeat (with it) is refused for the approval.
    const run = vi.fn(() => Promise.reject(required()));
    const ask = vi.fn(() => Promise.resolve(null));
    await withApproval(run, ask);
    expect(ask).toHaveBeenCalledTimes(1);
  });
});

describe("approvalRequiredFor (only a hint for labels)", () => {
  const summary = (extra: Partial<ApprovalSummary> = {}): ApprovalSummary => ({ enabled: true, mode: "all", applies_to: "everyone", exempt: false, host_ids: [], open: 0, waiting_for_me: 0, mine_open: 0, ...extra });

  it("is false while the summary is unknown, off, or the account rolls out directly", () => {
    expect(approvalRequiredFor(null, ["h1"])).toBe(false);
    expect(approvalRequiredFor(summary({ enabled: false }), ["h1"])).toBe(false);
    expect(approvalRequiredFor(summary({ exempt: true }), ["h1"])).toBe(false);
  });

  it("is true for every firewall in mode all, even when the targets are not known", () => {
    expect(approvalRequiredFor(summary(), ["h1"])).toBe(true);
    expect(approvalRequiredFor(summary(), undefined)).toBe(true);
  });

  it("in mode selected only when a target is one of the picked firewalls", () => {
    const picked = summary({ mode: "selected", host_ids: ["h2", "h3"] });
    expect(approvalRequiredFor(picked, ["h1"])).toBe(false);
    expect(approvalRequiredFor(picked, ["h1", "h3"])).toBe(true);
    expect(approvalRequiredFor(picked, [])).toBe(false);
    expect(approvalRequiredFor(picked, undefined)).toBe(false);
  });
});

describe("approvalRequiredFor by kind of change (Q-1)", () => {
  const on = (areas?: string[], extra: Partial<ApprovalSummary> = {}): ApprovalSummary => ({ enabled: true, mode: "all", applies_to: "everyone", exempt: false, host_ids: [], open: 0, waiting_for_me: 0, mine_open: 0, ...(areas ? { areas } : {}), ...extra });

  it("an area that is under the duty asks for an approval, one that is taken out does not", () => {
    const summary = on(["policy", "vpn"]);
    expect(approvalRequiredFor(summary, ["h1"], "policy")).toBe(true);
    expect(approvalRequiredFor(summary, ["h1"], "network")).toBe(false);
    expect(approvalRequiredFor(summary, ["h1"], "system")).toBe(false);
  });

  it("no area named, an unknown one, or a server without the areas is the strict case", () => {
    expect(approvalRequiredFor(on(["vpn"]), ["h1"])).toBe(true);
    expect(approvalRequiredFor(on(["vpn"]), ["h1"], undefined)).toBe(true);
    expect(approvalRequiredFor(on(["vpn"]), ["h1"], [undefined])).toBe(true);
    expect(approvalRequiredFor(on(), ["h1"], "network")).toBe(true);
    expect(approvalRequiredFor(on(["vpn"]), ["h1"], [])).toBe(true);
  });

  it("several areas (the rows of a batch): under the duty as soon as one of them is", () => {
    expect(approvalRequiredFor(on(["policy"]), ["h1"], ["network", "system"])).toBe(false);
    expect(approvalRequiredFor(on(["system"]), ["h1"], ["network", "system"])).toBe(true);
    expect(approvalRequiredFor(on(["policy"]), ["h1"], ["network", undefined])).toBe(true);
  });

  it("the area never makes a rollout required that the mode, the firewalls or the account free", () => {
    expect(approvalRequiredFor(on(["policy"], { enabled: false }), ["h1"], "policy")).toBe(false);
    expect(approvalRequiredFor(on(["policy"], { exempt: true }), ["h1"], "policy")).toBe(false);
    expect(approvalRequiredFor(on(["policy"], { mode: "selected", host_ids: ["h2"] }), ["h1"], "policy")).toBe(false);
    expect(approvalRequiredFor(on(["policy"], { mode: "selected", host_ids: ["h2"] }), ["h2"], "policy")).toBe(true);
    expect(approvalRequiredFor(on(["policy"], { mode: "selected", host_ids: ["h2"] }), ["h2"], "network")).toBe(false);
  });
});

describe("the shared summary", () => {
  const apiMock = api as unknown as Record<string, unknown>;
  const original = { summary: api.approvalSummary, list: api.listApprovals };
  afterEach(() => { apiMock.approvalSummary = original.summary; apiMock.listApprovals = original.list; });

  const on = (extra: Partial<ApprovalSummary> = {}): ApprovalSummary => ({ enabled: true, mode: "all", applies_to: "everyone", exempt: false, host_ids: [], open: 0, waiting_for_me: 0, mine_open: 0, ...extra });

  it("with the duty off asks the summary only: the list of open requests is never fetched", async () => {
    // Even a server that still counts open requests (they were not closed) must not make a page with the duty off ask for them.
    const summary = vi.fn(() => Promise.resolve({ ...on({ open: 3 }), enabled: false, mode: "off" as const }));
    const list = vi.fn(() => Promise.resolve([]));
    apiMock.approvalSummary = summary; apiMock.listApprovals = list;
    await refreshApprovals();
    expect(summary).toHaveBeenCalledTimes(1);
    expect(list).not.toHaveBeenCalled();
  });

  it("with the duty on but nothing open does not fetch the list either; with something open it does", async () => {
    const list = vi.fn(() => Promise.resolve([]));
    apiMock.listApprovals = list;
    apiMock.approvalSummary = () => Promise.resolve(on({ open: 0 }));
    await refreshApprovals();
    expect(list).not.toHaveBeenCalled();
    apiMock.approvalSummary = () => Promise.resolve(on({ open: 2 }));
    await refreshApprovals();
    expect(list).toHaveBeenCalledWith({ status: "open", limit: 200 });
  });

  it("a 403 (no right to read approvals) is not asked again until the next sign-in", async () => {
    const summary = vi.fn(() => Promise.reject(new ApiError(403, "no", "PERMISSION_DENIED")));
    apiMock.approvalSummary = summary;
    await refreshApprovals();
    await refreshApprovals();
    expect(summary).toHaveBeenCalledTimes(1);
  });

  it("signing in or out forgets the answer (the next account may be allowed to read, or may be exempt)", async () => {
    const summary = vi.fn(() => Promise.reject(new ApiError(403, "no", "PERMISSION_DENIED")));
    apiMock.approvalSummary = summary;
    await refreshApprovals();
    forgetPermissions();
    await refreshApprovals();
    expect(summary).toHaveBeenCalledTimes(2);
  });

  it("asks once at a time, and a refresh that comes while one runs gets one more request (the running one may predate the change), shared by all such calls (RV15b N1)", async () => {
    const gates: ((v: ApprovalSummary) => void)[] = [];
    const summary = vi.fn(() => new Promise<ApprovalSummary>((resolve) => { gates.push(resolve); }));
    apiMock.approvalSummary = summary;
    const all = Promise.all([refreshApprovals(), refreshApprovals(), refreshApprovals()]);
    await vi.waitFor(() => expect(gates).toHaveLength(1));
    gates[0](on({ open: 0 }));                                  // the first answer: from before the decision
    await vi.waitFor(() => expect(gates).toHaveLength(2));
    gates[1](on({ open: 0, waiting_for_me: 0, mine_open: 7 }));   // the second: after it
    await all;
    expect(summary).toHaveBeenCalledTimes(2);                   // three calls, two requests
  });

  it("the store ends with the answer of the LAST request, not the one that was running when the action happened (RV15b N1)", async () => {
    const answers = [on({ mine_open: 1 }), on({ mine_open: 2 })];
    let n = 0;
    apiMock.approvalSummary = () => Promise.resolve(answers[n++]);
    await Promise.all([refreshApprovals(), refreshApprovals()]);
    const { result } = renderHook(() => useApprovalRaw());       // mounting after the refresh: the store is loaded and fresh, it asks nothing more
    expect(result.current.raw?.mine_open).toBe(2);
  });

  it("an answer that was asked for before a sign-out is dropped (RV15b N1)", async () => {
    let release: (v: ApprovalSummary) => void = () => {};
    let asked = false;
    apiMock.approvalSummary = () => new Promise<ApprovalSummary>((resolve) => { asked = true; release = resolve; });
    const old = refreshApprovals();
    await vi.waitFor(() => expect(asked).toBe(true));
    resetApprovalStore();                                         // the sign-out: the store starts again
    release(on({ mine_open: 9 }));
    await old;
    const { result } = renderHook(() => useApprovalRaw());
    expect(result.current.raw).toBeNull();
  });

  it("a server without the endpoint or a broken answer reads as off and does not throw", async () => {
    apiMock.approvalSummary = () => { throw new TypeError("not a function"); };
    await expect(refreshApprovals()).resolves.toBeUndefined();
  });
});
