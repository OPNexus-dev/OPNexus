import { renderHook, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi, type Mock } from "vitest";

let me: Mock<(...args: unknown[]) => unknown>;
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return { ...actual, api: { me: (...a: unknown[]) => me(...a) } };
});

import { navGroups, navPermission, useVisibleNavGroups } from "@/components/Nav";
import { forgetPermissions } from "@/lib/usePermissions";

const as = (permissions: string[]) => { me = vi.fn(() => Promise.resolve({ authenticated: true, role: "custom", permissions, read_only: true })); };
const hrefs = (groups: { items: { href: string }[] }[]) => groups.flatMap((g) => g.items.map((i) => i.href));

// Expectations come from navPermission() (the same table the menu uses, which mirrors the GET rows of backend/app/route_permissions.py)
// applied to every real menu entry: nothing is listed by hand that the table could contradict.
const everything = navGroups.flatMap((g) => g.items.map((i) => i.href));

beforeEach(() => { forgetPermissions(); as([]); });

describe("menu follows the permissions of the signed-in account (R29b)", () => {
  it("a role with only hosts.read, logs.read and audit.read sees exactly the pages those permissions open", async () => {
    const held = new Set(["hosts.read", "logs.read", "audit.read"]);
    as([...held]);
    const { result } = renderHook(() => useVisibleNavGroups());
    await waitFor(() => expect(hrefs(result.current).length).toBeLessThan(everything.length));
    const expected = everything.filter((href) => { const need = navPermission(href); return !need || held.has(need); });
    expect(hrefs(result.current)).toEqual(expected);
    // spelled out for the reader: what the route table says about these pages
    expect(navPermission("/rules")).toBe("policy.read");
    expect(navPermission("/ipsec")).toBe("vpn.read");
    expect(navPermission("/certificates")).toBe("certificates.read");
    expect(navPermission("/plugins")).toBe("hosts.read");
    const keys = result.current.map((g) => g.key);
    expect(keys).not.toContain("vpn");                                              // no vpn.read, no certificates.read
    const listed = (key: string) => result.current.find((g) => g.key === key)?.items.filter((i) => !i.hideInNav).map((i) => i.href);
    expect(listed("policy")).toEqual(["/ids"]);                                     // IDS/IPS stands with the policy and needs hosts.read only
    expect(listed("monitoring")).toEqual(["/logs", "/audit"]);                      // not /security: no security.read
    expect(listed("hostsystem")).toContain("/plugins");
    expect(hrefs(result.current)).toContain("/hosts");
    expect(hrefs(result.current)).toContain("/dashboard");                          // GET /api/dashboard needs hosts.read
    expect(hrefs(result.current)).not.toContain("/updates");
    expect(hrefs(result.current)).not.toContain("/users");
    expect(hrefs(result.current)).not.toContain("/overlay");
  });

  it("a group none of whose pages can be read is gone, its pages too", async () => {
    as(["vpn.read"]);
    const { result } = renderHook(() => useVisibleNavGroups());
    await waitFor(() => expect(result.current.length).toBeLessThan(navGroups.length));
    expect(result.current.map((g) => g.key)).toEqual(["vpn", "system"]);            // system keeps Settings and API tokens: own account, every role
    expect(result.current.find((g) => g.key === "vpn")?.items).toHaveLength(4);
  });

  it("an account that holds every permission sees every page", async () => {
    as([...new Set(everything.map((h) => navPermission(h)).filter((p): p is string => !!p))]);
    const { result } = renderHook(() => useVisibleNavGroups());
    await waitFor(() => expect(me).toHaveBeenCalled());
    await waitFor(() => expect(hrefs(result.current)).toEqual(everything));
  });

  it("shows everything until the server has answered, and for a server that does not list permissions", async () => {
    me = vi.fn(() => Promise.resolve({ authenticated: true, role: "read_only" }));
    const { result } = renderHook(() => useVisibleNavGroups());
    expect(hrefs(result.current)).toEqual(everything);
    await waitFor(() => expect(me).toHaveBeenCalled());
    expect(hrefs(result.current)).toEqual(everything);
  });

  it("does not keep the menu of the account that signed out", async () => {
    as(["hosts.read", "policy.read", "vpn.read"]);
    const first = renderHook(() => useVisibleNavGroups());
    await waitFor(() => expect(hrefs(first.result.current)).toContain("/rules"));
    as(["audit.read"]);
    forgetPermissions();                                                            // what the login page and the sign-out button do
    await waitFor(() => expect(hrefs(first.result.current)).not.toContain("/rules"));
    expect(hrefs(first.result.current)).toContain("/audit");
    const second = renderHook(() => useVisibleNavGroups());                         // a page that mounts afterwards asks again too
    await waitFor(() => expect(hrefs(second.result.current)).not.toContain("/rules"));
  });
});
