import { describe, expect, it, vi } from "vitest";
import { ApiError } from "@/lib/api";
import { MANAGEMENT_PATH_AT_RISK, withManagementAck } from "@/lib/managementAck";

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
