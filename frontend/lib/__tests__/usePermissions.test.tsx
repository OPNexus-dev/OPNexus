import { act, renderHook, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi, type Mock } from "vitest";

let me: Mock<(...args: unknown[]) => unknown>;
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return { ...actual, api: { me: (...a: unknown[]) => me(...a) } };
});

import { forgetPermissions, useCan, useHolds, usePermissions, usePermitted } from "@/lib/usePermissions";
import { resetPresentationForTests, setPresentationActive } from "@/lib/presentation";
import { useReadOnly, useReadOnlyFor } from "@/lib/useReadOnly";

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

  it("a late answer to the question before forgetPermissions() never overwrites the newer one", async () => {
    let releaseOld: (v: unknown) => void = () => {};
    me = vi.fn(() => new Promise((res) => { releaseOld = res; }));          // the old account's answer is slow
    const { result } = renderHook(() => useHolds("policy.recertify"));
    await waitFor(() => expect(me).toHaveBeenCalledTimes(1));
    me = vi.fn(() => Promise.resolve({ authenticated: true, role: "read", permissions: ["policy.read"], read_only: true }));
    forgetPermissions();                                                    // role changed: ask again
    await waitFor(() => expect(me).toHaveBeenCalledTimes(1));
    releaseOld({ authenticated: true, role: "reviewer", permissions: ["policy.read", "policy.recertify"], read_only: false });
    await new Promise((r) => setTimeout(r, 20));
    expect(result.current).toBe(false);                                     // the old role's right does not come back
  });

  it("an older server without the list leaves the role name as the only hint", async () => {
    me = vi.fn(() => Promise.resolve({ authenticated: true, role: "read_only" }));
    const { result } = renderHook(() => useReadOnly());
    await waitFor(() => expect(result.current).toBe(true));
  });

  it("usePermitted waits for the answer instead of guessing, and an older server is asked anyway", async () => {
    const { result } = renderHook(() => ({ audit: usePermitted("audit.read"), deploy: usePermitted("policy.deploy") }));
    expect(result.current).toEqual({ audit: null, deploy: null });
    await waitFor(() => expect(result.current).toEqual({ audit: true, deploy: false }));
    me = vi.fn(() => Promise.resolve({ authenticated: true, role: "read_only" }));
    forgetPermissions();
    const old = renderHook(() => usePermitted("policy.deploy"));
    await waitFor(() => expect(old.result.current).toBe(true));
  });

  it("forgetPermissions makes components that are already showing ask again (sign-in as someone else)", async () => {
    const { result } = renderHook(() => useHolds("audit.read"));
    await waitFor(() => expect(result.current).toBe(true));
    me = vi.fn(() => Promise.resolve({ authenticated: true, role: "x", permissions: ["logs.read"], read_only: true }));
    forgetPermissions();
    await waitFor(() => expect(result.current).toBe(false));
  });

  it("useReadOnlyFor greys out for a role that holds other write rights but not the one asked for", async () => {
    me = vi.fn(() => Promise.resolve({ authenticated: true, role: "x", permissions: ["policy.read", "vpn.write"], read_only: false }));
    const { result } = renderHook(() => ({ policy: useReadOnlyFor("policy.write"), vpn: useReadOnlyFor("vpn.write"), both: useReadOnlyFor("vpn.write", "policy.write") }));
    await waitFor(() => expect(result.current.policy).toBe(true));
    expect(result.current.vpn).toBe(false);
    expect(result.current.both).toBe(true);
  });
});


describe("presentation mode disables what the API would answer with 423 (P12 N4)", () => {
  beforeEach(() => {
    resetPresentationForTests();
    forgetPermissions();
    me = vi.fn(() => Promise.resolve({ authenticated: true, role: "admin", permissions: ["hosts.read", "hosts.leases", "hosts.operate", "notifications.ack", "policy.write"], read_only: false }));
  });

  it("a write permission is not held while the mode is on, the reads and the lease read are", async () => {
    const { result } = renderHook(() => ({ ack: useCan("notifications.ack"), write: useCan("policy.write"), operate: useHolds("hosts.operate"), leases: useHolds("hosts.leases"), read: useHolds("hosts.read") }));
    await waitFor(() => expect(result.current.leases).toBe(true));
    expect(result.current).toEqual({ ack: true, write: true, operate: true, leases: true, read: true });
    act(() => setPresentationActive(true));
    await waitFor(() => expect(result.current.ack).toBe(false));
    expect(result.current).toEqual({ ack: false, write: false, operate: false, leases: true, read: true });
    act(() => setPresentationActive(false));
    await waitFor(() => expect(result.current.ack).toBe(true));
    resetPresentationForTests();
  });

  it("a control that stays visible asks with showInPresentation and checks the mode itself", async () => {
    const { result } = renderHook(() => useCan("notifications.ack", true));
    await waitFor(() => expect(me).toHaveBeenCalled());
    act(() => setPresentationActive(true));
    expect(result.current).toBe(true);
    resetPresentationForTests();
  });
});
