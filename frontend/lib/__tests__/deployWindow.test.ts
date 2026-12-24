import { describe, expect, it } from "vitest";
import { canConfirm, confirmToast, unconfirmedHosts, windowHasRunOut } from "@/lib/deployWindow";

// RV15a H1: the confirm buttons of rules, NAT, aliases and categories.
const now = Date.parse("2026-12-22T10:00:00Z");
const t = (key: string, params?: Record<string, string | number>) => (params ? `${key} ${JSON.stringify(params)}` : key);

describe("deployWindow", () => {
  it("offers Confirm only while a window is still running", () => {
    expect(canConfirm([{ status: "pending", revert_deadline: "2026-12-22T10:00:20Z" }], now)).toBe(true);
    expect(canConfirm([{ status: "pending", revert_deadline: "2026-12-22T09:59:59Z" }], now)).toBe(false);
    expect(canConfirm([{ status: "success", revert_deadline: null }], now)).toBe(false);
    expect(canConfirm([{ status: "pending", revert_deadline: "2026-12-22T09:59:59Z" }, { status: "pending", revert_deadline: "2026-12-22T10:05:00Z" }], now)).toBe(true);
  });

  it("knows a window that ran out on every pending firewall", () => {
    expect(windowHasRunOut([{ status: "pending", revert_deadline: "2026-12-22T09:59:59Z" }], now)).toBe(true);
    expect(windowHasRunOut([{ status: "pending", revert_deadline: "2026-12-22T10:05:00Z" }], now)).toBe(false);
    expect(windowHasRunOut([{ status: "success" }], now)).toBe(false);
  });

  it("names the firewalls that were not confirmed after the call, and a green toast only when there are none", () => {
    const out = { deployments: [{ status: "success", host_name: "fw-a" }, { status: "reverted", host_name: "fw-b" }, { status: "pending", host_name: "fw-c" }] };
    expect(unconfirmedHosts(out)).toEqual(["fw-b", "fw-c"]);
    expect(confirmToast(out, t)[1]).toBe("danger");
    expect(confirmToast(out, t)[0]).toContain("fw-b, fw-c");
    expect(confirmToast({ deployments: [{ status: "success", host_name: "fw-a" }] }, t)).toEqual(["rules.confirmed", "success"]);
    expect(confirmToast(null, t)).toEqual(["rules.confirmed", "success"]);
  });
});
