import { renderHook, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

let me: ReturnType<typeof vi.fn>;
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return { ...actual, api: { me: (...a: unknown[]) => me(...a) } };
});

import { forgetPermissions, useCan, useHolds, usePermissions } from "@/lib/usePermissions";
import { useReadOnly } from "@/lib/useReadOnly";

beforeEach(() => {
  forgetPermissions();
  me = vi.fn(() => Promise.resolve({ authenticated: true, role: "auditor", permissions: ["audit.read"], read_only: true }));
});

describe("permissions of the signed-in account (R29)", () => {
  it("answers from what the server says the account holds", async () => {
    const { result } = renderHook(() => ({ audit: useHolds("audit.read"), deploy: useCan("policy.deploy"), readOnly: useReadOnly() }));
    await waitFor(() => expect(result.current.audit).toBe(true));
    expect(result.current.deploy).toBe(false);
    expect(result.current.readOnly).toBe(true);
  });

  it("is optimistic until it knows (controls are not greyed out for a moment), strict for what should be hidden", async () => {
    me = vi.fn(() => new Promise(() => {}));
    const { result } = renderHook(() => ({ can: useCan("policy.deploy"), holds: useHolds("policy.deploy"), readOnly: useReadOnly() }));
    expect(result.current).toEqual({ can: true, holds: false, readOnly: false });
  });

  it("asks only once for many components, and again after forgetPermissions()", async () => {
    renderHook(() => [usePermissions(), usePermissions(), useCan("x")]);
    await waitFor(() => expect(me).toHaveBeenCalledTimes(1));
    forgetPermissions();
    renderHook(() => usePermissions());
    await waitFor(() => expect(me).toHaveBeenCalledTimes(2));
  });

  it("an older server without the list leaves the role name as the only hint", async () => {
    me = vi.fn(() => Promise.resolve({ authenticated: true, role: "read_only" }));
    const { result } = renderHook(() => useReadOnly());
    await waitFor(() => expect(result.current).toBe(true));
  });
});
