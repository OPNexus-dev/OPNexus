import { describe, expect, it, vi } from "vitest";
import { ApiError } from "@/lib/api";
import { MANAGEMENT_PATH_AT_RISK, confirmWithFinding, riskyHosts, withManagementAck } from "@/lib/managementAck";

const atRisk = (hosts = "fw-a, fw-b") => new ApiError(409, "refused", MANAGEMENT_PATH_AT_RISK, { hosts });

describe("withManagementAck", () => {
  it("runs once without asking when the server accepts", async () => {
    const run = vi.fn(() => Promise.resolve("done"));
    const ask = vi.fn(() => Promise.resolve(true));
    expect(await withManagementAck(run, ask)).toEqual({ declined: false, value: "done" });
    expect(run).toHaveBeenCalledTimes(1);
    expect(run).toHaveBeenCalledWith(false);
    expect(ask).not.toHaveBeenCalled();
  });

  it("asks with the firewalls when the server refuses for that reason, and repeats with the acknowledgement on yes", async () => {
    const run = vi.fn((ack: boolean) => (ack ? Promise.resolve("done") : Promise.reject(atRisk())));
    const ask = vi.fn(() => Promise.resolve(true));
    expect(await withManagementAck(run, ask)).toEqual({ declined: false, value: "done" });
    expect(ask).toHaveBeenCalledWith("fw-a, fw-b");
    expect(run.mock.calls.map((c) => c[0])).toEqual([false, true]);
  });

  it("stops on no: the call is not repeated and nothing is thrown", async () => {
    const run = vi.fn(() => Promise.reject(atRisk()));
    expect(await withManagementAck(run, () => Promise.resolve(false))).toEqual({ declined: true });
    expect(run).toHaveBeenCalledTimes(1);
  });

  it("keeps a call that returns nothing apart from a declined one (a delete answers 204)", async () => {
    const accepted = await withManagementAck(() => Promise.resolve(undefined), () => Promise.resolve(true));
    expect(accepted.declined).toBe(false);
    const declined = await withManagementAck(() => Promise.reject(atRisk()), () => Promise.resolve(false));
    expect(declined.declined).toBe(true);
  });

  it("does not ask for any other error and hands it on unchanged", async () => {
    const ask = vi.fn(() => Promise.resolve(true));
    const other = new ApiError(409, "something else", "OFFENES_DEPLOYMENT_ZUERST_KLAEREN");
    await expect(withManagementAck(() => Promise.reject(other), ask)).rejects.toBe(other);
    const plain = new Error("network");
    await expect(withManagementAck(() => Promise.reject(plain), ask)).rejects.toBe(plain);
    expect(ask).not.toHaveBeenCalled();
  });

  it("asks only once: a refusal that comes back even with the acknowledgement is an error, not a loop", async () => {
    const run = vi.fn(() => Promise.reject(atRisk()));
    const ask = vi.fn(() => Promise.resolve(true));
    await expect(withManagementAck(run, ask)).rejects.toBeInstanceOf(ApiError);
    expect(run).toHaveBeenCalledTimes(2);
    expect(ask).toHaveBeenCalledTimes(1);
  });

  it("copes with a refusal that names no firewall", async () => {
    const ask = vi.fn(() => Promise.resolve(false));
    await withManagementAck(() => Promise.reject(new ApiError(409, "x", MANAGEMENT_PATH_AT_RISK)), ask);
    expect(ask).toHaveBeenCalledWith("");
  });
});

describe("confirmWithFinding (R12b-1)", () => {
  const host = (name: string, risk: string) => ({ host_id: name, host_name: name, status: "ok" as const, risk: risk as "none" | "unknown" | "blocks", opnexus_address_known: true, findings: [] });
  const answer = (...hosts: [string, string][]) => ({ risk: "blocks" as const, hosts: hosts.map(([n, r]) => host(n, r)) });

  it("asks the plain question when nothing is found and sends no acknowledgement", async () => {
    const confirm = vi.fn(() => Promise.resolve(true));
    const out = await confirmWithFinding({ check: () => Promise.resolve(answer(["fw-a", "none"])), plain: "Delete?", risky: (h) => `risk ${h}`, confirm });
    expect(out).toEqual({ proceed: true, acknowledged: false });
    expect(confirm).toHaveBeenCalledTimes(1);
    expect(confirm).toHaveBeenCalledWith("Delete?", undefined);
  });

  it("puts the finding into the one question and acknowledges when it is confirmed", async () => {
    const confirm = vi.fn(() => Promise.resolve(true));
    const out = await confirmWithFinding({ check: () => Promise.resolve(answer(["fw-a", "blocks"], ["fw-b", "none"])), plain: "Delete?", risky: (h) => `risk ${h}`, confirm });
    expect(out).toEqual({ proceed: true, acknowledged: true });
    expect(confirm).toHaveBeenCalledTimes(1);
    expect(confirm).toHaveBeenCalledWith("Delete?\n\nrisk fw-a", { danger: true });
  });

  it("a declined question proceeds with nothing and acknowledges nothing", async () => {
    const out = await confirmWithFinding({ check: () => Promise.resolve(answer(["fw-a", "blocks"])), plain: "Delete?", risky: (h) => h, confirm: () => Promise.resolve(false) });
    expect(out).toEqual({ proceed: false, acknowledged: false });
  });

  it("counts an unclear answer only in strict mode (changes without a way back)", async () => {
    const check = () => Promise.resolve(answer(["fw-a", "unknown"]));
    expect(await riskyHosts(check)).toBe("");
    expect(await riskyHosts(check, true)).toBe("fw-a");
    const confirm = vi.fn(() => Promise.resolve(true));
    expect(await confirmWithFinding({ check, plain: "Remove?", risky: (h) => `risk ${h}`, confirm, strict: true })).toEqual({ proceed: true, acknowledged: true });
  });

  it("a check that fails is no finding: the plain question, the server still decides", async () => {
    const confirm = vi.fn(() => Promise.resolve(true));
    expect(await confirmWithFinding({ check: () => Promise.reject(new Error("down")), plain: "Delete?", risky: (h) => h, confirm, strict: true })).toEqual({ proceed: true, acknowledged: false });
  });
});
