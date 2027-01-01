import { act, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

// The two optional sign-in rules: the browser's report of user input for the idle timeout, and where the frame sends an account that
// has to set up a second factor or whose session ran out.
let pathname = "/hosts";
const replace = vi.fn();
const router = { replace, push: () => {} };
vi.mock("next/link", () => ({ default: ({ href, children, ...rest }: { href: string; children: React.ReactNode }) => <a href={href} {...rest}>{children}</a> }));
vi.mock("next/navigation", () => ({ usePathname: () => pathname, useRouter: () => router }));
vi.mock("@/components/Nav", () => ({ Nav: () => <nav />, approvalsNavItem: { href: "/approvals" }, blueprintsNavItem: { href: "/blueprints" }, guardedChangeNavItem: { href: "/guarded-change" }, navGroups: [], matchesNav: () => false, isActiveNav: () => false, navLabelKey: () => "x" }));
vi.mock("@/components/CommandPalette", () => ({ CommandPalette: () => null }));
vi.mock("@/components/LoginInfoBanner", () => ({ LoginInfoBanner: () => null }));
vi.mock("@/components/UpdateBanner", () => ({ UpdateBanner: () => null }));
vi.mock("@/components/PendingConfirmBar", () => ({ PendingConfirmBar: () => null }));
vi.mock("@/components/ProxyPendingBanner", () => ({ ProxyPendingBanner: () => null }));
const lang = { t: (key: string) => key, language: "en", locale: "en-GB", errorMessage: (e: unknown) => `err:${(e as Error).message}` };
vi.mock("@/components/LanguageProvider", () => ({ useLanguage: () => lang }));
vi.mock("@/lib/usePermissions", () => ({ useCan: () => true, useHolds: () => true, usePermissions: () => ({ loaded: true, permissions: new Set<string>(), readOnly: false }) }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));

import { AuthGate, SECOND_FACTOR_SETUP_PATH } from "@/components/AuthGate";
import { SystemSettingsSection } from "@/components/SystemSettingsSection";
import { ACTIVITY_HEADER, IDLE_ENDED_KEY, idleTimeoutOn, REPORT_EVERY_MS, SECOND_FACTOR_EVENT, SESSION_ENDED_EVENT, setIdleTimeout } from "@/lib/activity";
import { api } from "@/lib/api";

type Call = { url: string; headers: Record<string, string> };
let calls: Call[] = [];
let answer: (url: string) => { status?: number; body: unknown; idle?: string };

beforeEach(() => {
  pathname = "/hosts";
  calls = [];
  replace.mockClear();
  answer = () => ({ body: {} });
  vi.stubGlobal("fetch", vi.fn(async (url: string, init: RequestInit = {}) => {
    calls.push({ url, headers: (init.headers ?? {}) as Record<string, string> });
    const a = answer(url);
    const status = a.status ?? 200;
    return { ok: status < 400, status, statusText: "", headers: new Headers(a.idle ? { "X-OPNexus-Idle-Timeout": a.idle } : {}), json: async () => a.body };
  }));
});
afterEach(() => { setIdleTimeout(0); vi.useRealTimers(); vi.unstubAllGlobals(); });

const carried = () => calls.filter((c) => c.headers[ACTIVITY_HEADER] === "1").length;
const input = () => fireEvent.keyDown(window, { key: "a" });

describe("the report of user input (idle timeout)", () => {
  it("sends nothing while the timeout is off", async () => {
    await api.listHosts();
    input();
    await api.listHosts();
    expect(carried()).toBe(0);
  });

  it("is switched on by the server's answer; only a request after input carries the header, once", async () => {
    answer = () => ({ body: [], idle: "900" });
    await api.listHosts();
    expect(idleTimeoutOn()).toBe(true);
    vi.useFakeTimers();
    await api.listHosts();                       // a page polling by itself
    expect(carried()).toBe(0);
    input();
    await api.listHosts();
    expect(carried()).toBe(1);
    await api.listHosts();
    expect(carried()).toBe(1);
  });

  it("a page that asks for nothing reports its input itself, not for every key", async () => {
    vi.useFakeTimers();
    setIdleTimeout(900);
    answer = () => ({ body: { authenticated: true }, idle: "900" });
    input(); input(); input();
    await act(async () => { await vi.advanceTimersByTimeAsync(10); });
    expect(calls.map((c) => c.url)).toEqual(["/api/auth/me"].map((p) => expect.stringContaining(p)));
    expect(carried()).toBe(1);
    input();
    await act(async () => { await vi.advanceTimersByTimeAsync(REPORT_EVERY_MS - 1000); });
    expect(calls).toHaveLength(1);
    await act(async () => { await vi.advanceTimersByTimeAsync(2000); });
    expect(calls).toHaveLength(2);
    expect(carried()).toBe(2);
    await act(async () => { await vi.advanceTimersByTimeAsync(10 * REPORT_EVERY_MS); });
    expect(calls).toHaveLength(2);                // no input, no report
  });

  it("says that the session ended when the report itself finds it gone", async () => {
    const ended = vi.fn();
    window.addEventListener(SESSION_ENDED_EVENT, ended);
    vi.useFakeTimers();
    setIdleTimeout(900);
    answer = () => ({ body: { authenticated: false } });      // no header: the server has no session to speak of
    input();
    await act(async () => { await vi.advanceTimersByTimeAsync(10); });
    expect(ended).toHaveBeenCalledTimes(1);
    window.removeEventListener(SESSION_ENDED_EVENT, ended);
  });

  it("is switched off again when the session state no longer says it", async () => {
    setIdleTimeout(900);
    answer = () => ({ body: { authenticated: true } });
    await api.me();
    expect(idleTimeoutOn()).toBe(false);
  });

  it("says that the session ended only while the timeout is on", async () => {
    const ended = vi.fn();
    window.addEventListener(SESSION_ENDED_EVENT, ended);
    answer = () => ({ status: 401, body: { detail: { code: "NICHT_AUTHENTIFIZIERT", params: {} } } });
    await expect(api.listHosts()).rejects.toThrow();
    expect(ended).not.toHaveBeenCalled();
    setIdleTimeout(900);
    await expect(api.listHosts()).rejects.toThrow();
    expect(ended).toHaveBeenCalledTimes(1);
    window.removeEventListener(SESSION_ENDED_EVENT, ended);
  });
});

describe("why the session ended (the notice on the sign-in page)", () => {
  const gone = () => ({ status: 401, body: { detail: { code: "NICHT_AUTHENTIFIZIERT", params: {} } } });
  const noted = () => sessionStorage.getItem(IDLE_ENDED_KEY);
  const after = (ms: number) => vi.advanceTimersByTimeAsync(ms);
  beforeEach(() => { sessionStorage.clear(); vi.useFakeTimers(); setIdleTimeout(900); });

  it("inactivity, when nothing was typed or moved for as long as the timeout", async () => {
    answer = gone;
    await after(900_000);
    await expect(api.listHosts()).rejects.toThrow();
    expect(noted()).toBe("1");
  });

  it("not inactivity, when the person was just working (revoked or expired)", async () => {
    answer = gone;
    await after(600_000);
    input();
    await expect(api.listHosts()).rejects.toThrow();
    expect(noted()).toBeNull();
  });

  it("inactivity, when the person comes back to a page that asked for nothing and moves the mouse first", async () => {
    answer = gone;
    await after(1_000_000);
    input();                       // the report goes out by itself and finds the session gone
    await after(10);
    await expect(api.listHosts()).rejects.toThrow();
    expect(noted()).toBe("1");
  });

  it("forgets the pause once the server has taken the input: the session was alive (used in another tab)", async () => {
    answer = () => ({ body: { authenticated: true }, idle: "900" });
    await after(1_000_000);
    input();
    await after(10);
    answer = gone;
    await expect(api.listHosts()).rejects.toThrow();
    expect(noted()).toBeNull();
  });

  it("is said the same way when /auth/me answers without a session", async () => {
    answer = () => ({ body: { authenticated: false } });
    await after(900_000);
    await api.me();
    expect(noted()).toBe("1");
  });
});

const flush = async () => { await act(async () => { for (let i = 0; i < 6; i++) await Promise.resolve(); }); };
const signedIn = { authenticated: true, username: "julian", role: "admin" };

describe("the frame", () => {
  it("shows only the set-up page to an account that has to set up a second factor", async () => {
    answer = () => ({ body: { ...signedIn, second_factor_setup_required: true } });
    render(<AuthGate><p>content</p></AuthGate>);
    await flush();
    expect(replace).toHaveBeenCalledWith(SECOND_FACTOR_SETUP_PATH);
    expect(screen.queryByText("content")).toBeNull();
  });

  it("moves there when a request is refused for it while a page is open, and to /login when the session ran out", async () => {
    answer = () => ({ body: signedIn });
    render(<AuthGate><p>content</p></AuthGate>);
    await flush();
    expect(screen.getByText("content")).toBeInTheDocument();
    answer = () => ({ status: 403, body: { detail: { code: "SECOND_FACTOR_SETUP_REQUIRED", params: {} } } });
    await act(async () => { await api.listHosts().catch(() => {}); });
    expect(replace).toHaveBeenLastCalledWith(SECOND_FACTOR_SETUP_PATH);
    expect(screen.queryByText("content")).toBeNull();
    act(() => { window.dispatchEvent(new Event(SESSION_ENDED_EVENT)); });
    expect(replace).toHaveBeenLastCalledWith("/login");
  });

  it("does not move the set-up page itself", async () => {
    pathname = SECOND_FACTOR_SETUP_PATH;
    render(<AuthGate><p>set up</p></AuthGate>);
    act(() => { window.dispatchEvent(new Event(SECOND_FACTOR_EVENT)); });
    expect(screen.getByText("set up")).toBeInTheDocument();
    expect(replace).not.toHaveBeenCalled();
  });
});

describe("Settings > Sign-in", () => {
  const settings = [
    { key: "session_idle_timeout_minutes", group: "security", kind: "int", unit: "minutes", min: 0, max: 1440, value: 0, default: 0, source: "default", env: null },
    { key: "require_second_factor", group: "security", kind: "bool", unit: "", min: null, max: null, value: false, default: false, source: "default", env: null },
  ];

  it("says what the two settings do, and hints at a proxy that is not trusted", async () => {
    answer = () => ({ body: { version: "v", settings, proxy_untrusted: true } });
    render(<SystemSettingsSection groups={["security"]} />);
    expect(await screen.findByText("accountSecurity.proxyHint")).toBeInTheDocument();
    expect(screen.getByText("settings.system.field.require_second_factor.note")).toBeInTheDocument();
    expect(screen.getByText("settings.system.field.session_idle_timeout_minutes.note")).toBeInTheDocument();
  });

  it("shows no hint otherwise", async () => {
    answer = () => ({ body: { version: "v", settings } });
    render(<SystemSettingsSection groups={["security"]} />);
    await screen.findByText("settings.system.field.require_second_factor.note");
    expect(screen.queryByText("accountSecurity.proxyHint")).toBeNull();
  });
});
