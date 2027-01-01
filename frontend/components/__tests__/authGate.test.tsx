import { act, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

let pathname = "/hosts";
const replace = vi.fn();
let me: () => Promise<unknown>;
vi.mock("next/link", () => ({ default: ({ href, children, ...rest }: { href: string; children: React.ReactNode }) => <a href={href} {...rest}>{children}</a> }));
vi.mock("next/navigation", () => ({ usePathname: () => pathname, useRouter: () => ({ replace, push: () => {} }) }));
vi.mock("@/components/Nav", () => ({ Nav: () => <nav data-testid="nav" />, approvalsNavItem: { href: "/approvals" }, blueprintsNavItem: { href: "/blueprints" }, guardedChangeNavItem: { href: "/guarded-change" }, navGroups: [], matchesNav: () => false, isActiveNav: () => false, navLabelKey: () => "x" }));
vi.mock("@/components/CommandPalette", () => ({ CommandPalette: () => null }));
vi.mock("@/components/LoginInfoBanner", () => ({ LoginInfoBanner: () => null }));
vi.mock("@/components/UpdateBanner", () => ({ UpdateBanner: () => null }));
vi.mock("@/components/LanguageProvider", () => ({ useLanguage: () => ({ t: (key: string) => key }) }));
vi.mock("@/lib/api", async () => {
  class ApiError extends Error {
    status: number; code?: string;
    constructor(status: number, message: string, code?: string) { super(message); this.status = status; this.code = code; }
  }
  return { ApiError, api: { me: () => me() } };
});

import { ApiError } from "@/lib/api";
import { AuthGate, UNREACHABLE_RETRY_MS } from "@/components/AuthGate";

const signedIn = { authenticated: true, username: "julian", role: "admin" };
const flush = async () => { await act(async () => { await Promise.resolve(); await Promise.resolve(); }); };

describe("AuthGate (B-6: only the server's no ends the session)", () => {
  beforeEach(() => { replace.mockClear(); pathname = "/hosts"; sessionStorage.clear(); });
  afterEach(() => { vi.useRealTimers(); });

  it("a valid session shows the page", async () => {
    me = () => Promise.resolve(signedIn);
    render(<AuthGate><p>content</p></AuthGate>);
    await flush();
    expect(screen.getByText("content")).toBeInTheDocument();
    expect(replace).not.toHaveBeenCalled();
  });

  it("a 401 and a 403 send the browser to /login", async () => {
    for (const status of [401, 403]) {
      replace.mockClear();
      me = () => Promise.reject(new ApiError(status, "no"));
      const view = render(<AuthGate><p>content</p></AuthGate>);
      await flush();
      expect(replace).toHaveBeenCalledWith("/login");
      expect(screen.queryByText("content")).toBeNull();
      view.unmount();
    }
  });

  it("the wallboard opened without a session comes back after the sign-in, other pages do not set a way back (P12 N3)", async () => {
    sessionStorage.clear();
    pathname = "/wallboard";
    me = () => Promise.resolve({ authenticated: false });
    const view = render(<AuthGate><p>content</p></AuthGate>);
    await flush();
    expect(replace).toHaveBeenCalledWith("/login");
    expect(sessionStorage.getItem("opnexus-after-login")).toBe("/wallboard");
    view.unmount();
    sessionStorage.clear();
    pathname = "/hosts";
    me = () => Promise.reject(new ApiError(401, "no"));
    render(<AuthGate><p>content</p></AuthGate>);
    await flush();
    expect(replace).toHaveBeenCalledWith("/login");
    expect(sessionStorage.getItem("opnexus-after-login")).toBeNull();
  });

  it("signing out by the server's no also forgets the stand-ins of presentation mode (P12 N-3)", async () => {
    sessionStorage.setItem("opnexus-presentation-map", "{\"v4\":{\"10.1.1\":\"192.0.2\"}}");
    me = () => Promise.resolve({ authenticated: false });
    render(<AuthGate><p>content</p></AuthGate>);
    await flush();
    expect(sessionStorage.getItem("opnexus-presentation-map")).toBeNull();
  });

  it("an answer that says 'not signed in' sends the browser to /login", async () => {
    me = () => Promise.resolve({ authenticated: false });
    render(<AuthGate><p>content</p></AuthGate>);
    await flush();
    expect(replace).toHaveBeenCalledWith("/login");
  });

  it("a network error or a 5xx keeps the session: no redirect, a retry state instead", async () => {
    for (const failure of [new TypeError("Failed to fetch"), new ApiError(502, "bad gateway"), new ApiError(500, "boom")]) {
      replace.mockClear();
      me = () => Promise.reject(failure);
      const view = render(<AuthGate><p>content</p></AuthGate>);
      await flush();
      expect(replace).not.toHaveBeenCalled();
      expect(screen.getByRole("alert")).toBeInTheDocument();
      expect(screen.getByText("common.authUnreachable")).toBeInTheDocument();
      expect(screen.queryByText("content")).toBeNull();
      view.unmount();
    }
  });

  it("tells apart an application that does not answer and a connection that cannot be made", async () => {
    const cases: [unknown, string, string][] = [
      [new ApiError(502, "x", "BACKEND_UNAVAILABLE"), "common.authUnreachableBackendTitle", "common.authUnreachableBackend"],
      [new ApiError(0, "x", "NETWORK_UNREACHABLE"), "common.authUnreachableNetworkTitle", "common.authUnreachableNetwork"],
    ];
    for (const [failure, title, text] of cases) {
      me = () => Promise.reject(failure);
      const view = render(<AuthGate><p>content</p></AuthGate>);
      await flush();
      expect(screen.getByText(title)).toBeInTheDocument();
      expect(screen.getByText(text)).toBeInTheDocument();
      view.unmount();
    }
  });

  it("the retry button asks again and the page appears when the answer comes", async () => {
    let fail = true;
    me = () => (fail ? Promise.reject(new TypeError("Failed to fetch")) : Promise.resolve(signedIn));
    render(<AuthGate><p>content</p></AuthGate>);
    await flush();
    fail = false;
    fireEvent.click(screen.getByRole("button", { name: "common.authRetry" }));
    await flush();
    expect(screen.getByText("content")).toBeInTheDocument();
    expect(screen.queryByRole("alert")).toBeNull();
    expect(replace).not.toHaveBeenCalled();
  });

  it("it also asks again by itself after a few seconds", async () => {
    vi.useFakeTimers();
    let fail = true;
    me = () => (fail ? Promise.reject(new TypeError("net::ERR_NETWORK_CHANGED")) : Promise.resolve(signedIn));
    render(<AuthGate><p>content</p></AuthGate>);
    await flush();
    expect(screen.getByRole("alert")).toBeInTheDocument();
    fail = false;
    await act(async () => { await vi.advanceTimersByTimeAsync(UNREACHABLE_RETRY_MS + 10); });
    await flush();
    expect(screen.getByText("content")).toBeInTheDocument();
    expect(replace).not.toHaveBeenCalled();
  });

  it("a standby node is left alone (its own redirect handles it)", async () => {
    me = () => Promise.reject(new ApiError(503, "standby", "NODE_STANDBY"));
    render(<AuthGate><p>content</p></AuthGate>);
    await flush();
    expect(replace).not.toHaveBeenCalled();
    expect(screen.queryByText("content")).toBeNull();
    expect(screen.queryByRole("alert")).toBeNull();
  });
});
