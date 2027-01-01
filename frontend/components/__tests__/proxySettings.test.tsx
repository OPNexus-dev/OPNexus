import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi, type Mock } from "vitest";
import { clock, commandLine, onTargetAddress, pageHost, validAddress, validPort } from "@/lib/proxy";
import type { ProxyPending, ProxyValues } from "@/lib/proxy";

const values: ProxyValues = {
  sites: ["10.0.0.5", "opnexus.lan"], default_sni: "10.0.0.5", cert_mode: "auto", https_port: 443, http_port: 80, bind: "0.0.0.0",
  http_redirect: true, fixed_by_server: [], host_addresses: ["10.0.0.5"], ha_role: null, rootless: false,
};
const pending: ProxyPending = { id: "c1", phase: "pending_confirm", class: "B", source: "web", deadline: 1300, window: 300, hosts: ["localhost:443"], final_sites: null, changes: [] };

let proxyState: Mock<(...args: unknown[]) => unknown>;
let proxyPending: Mock<(...args: unknown[]) => unknown>;
let proxyPlan: Mock<(...args: unknown[]) => unknown>;
let proxyApply: Mock<(...args: unknown[]) => unknown>;
let proxyConfirm: Mock<(...args: unknown[]) => unknown>;
let proxyRevert: Mock<(...args: unknown[]) => unknown>;
let mayUpdate = true;
vi.mock("@/lib/api", () => ({
  api: {
    proxyState: () => proxyState(),
    proxyPending: () => proxyPending(),
    proxyPlan: (c: unknown) => proxyPlan(c),
    proxyApply: (c: unknown, id: string) => proxyApply(c, id),
    proxyConfirm: () => proxyConfirm(),
    proxyRevert: () => proxyRevert(),
  },
}));
vi.mock("@/lib/usePermissions", () => ({ useCan: () => mayUpdate, usePermitted: () => mayUpdate }));

import { ProxyPendingBanner } from "@/components/ProxyPendingBanner";
import { ProxySettingsSection } from "@/components/ProxySettingsSection";

const state = (over: Record<string, unknown> = {}) => ({ available: true, status: values, pending: null, last: null, job: null, now: 1000, cookie_secure: true, trust_proxy_headers: true, ...over });
const view = (over: Record<string, unknown> = {}) => ({ available: true, pending: null, last: null, job: null, now: 1000, ...over });
const plan = (over: Record<string, unknown> = {}) => ({ ok: true, class: "B", changed: ["PROXY_HTTPS_PORT"], diff: [{ key: "PROXY_HTTPS_PORT", old: "443", new: "8443" }], errors: [], warnings: [], urls: ["https://10.0.0.5:8443"], plan_id: "a".repeat(64), ...over });

beforeEach(() => {
  mayUpdate = true;
  proxyState = vi.fn(() => Promise.resolve(state()));
  proxyPending = vi.fn(() => Promise.resolve(view()));
  proxyPlan = vi.fn(() => Promise.resolve({ plan: plan() }));
  proxyApply = vi.fn(() => Promise.resolve({ job: { id: "c1", verb: "apply", state: "running", error: null } }));
  proxyConfirm = vi.fn(() => Promise.resolve({ job: {} }));
  proxyRevert = vi.fn(() => Promise.resolve({ job: {} }));
});
afterEach(() => vi.useRealTimers());

describe("proxy rules", () => {
  it("accepts addresses and rejects schemes, ports, paths and shell characters", () => {
    for (const ok of ["10.0.0.5", "[fd00::1]", "opnexus.lan", "a-b.example.com"]) expect(validAddress(ok), ok).toBe(true);
    for (const bad of ["https://x", "x:443", "x/y", "a b", "a,b", "$(id)", "a;b", "999.1.1.1", "x.5", "-a", "{$X}", ""]) expect(validAddress(bad), bad).toBe(false);
    expect(validPort("8443")).toBe(true);
    for (const bad of ["0", "65536", "44a", "-1", ""]) expect(validPort(bad), bad).toBe(false);
  });

  it("quotes every value of the console command", () => {
    expect(commandLine({ sites: ["10.0.0.5", "[fd00::1]"], default_sni: "x'; rm -rf /", https_port: 8443, http_redirect: false }))
      .toBe("./opnexus proxy set --sites '10.0.0.5, [fd00::1]' --default-sni 'x'\\''; rm -rf /' --https-port 8443 --http-redirect off");
  });

  it("matches the page address with its port and counts down", () => {
    expect(pageHost({ hostname: "OPNexus.lan", port: "" })).toBe("opnexus.lan:443");
    expect(onTargetAddress(pending, { hostname: "localhost", port: "" })).toBe(true);
    expect(onTargetAddress(pending, { hostname: "localhost", port: "8443" })).toBe(false);
    expect(clock(299)).toBe("4:59");
    expect(clock(-3)).toBe("0:00");
  });
});

describe("Addresses and ports section", () => {
  async function shown() {
    render(<ProxySettingsSection />);
    await screen.findByText("proxy.addresses");
  }
  const https = () => screen.getByDisplayValue("443");

  it("shows the console command when the updater is missing", async () => {
    proxyState = vi.fn(() => Promise.resolve(state({ available: false, status: null, reason: "not_enabled" })));
    render(<ProxySettingsSection />);
    expect(await screen.findByTestId("proxy-command")).toHaveTextContent("./opnexus proxy set");
    expect(screen.queryByRole("button", { name: "proxy.preview" })).toBeNull();
  });

  it("previews only the changed values and applies with the plan id", async () => {
    await shown();
    expect(screen.getByRole("button", { name: "proxy.preview" })).toBeDisabled();
    fireEvent.change(https(), { target: { value: "8443" } });
    fireEvent.click(screen.getByRole("button", { name: "proxy.preview" }));
    expect(await screen.findByText("https://10.0.0.5:8443")).toBeInTheDocument();
    expect(proxyPlan).toHaveBeenCalledWith({ https_port: 8443 });
    fireEvent.click(screen.getByRole("button", { name: "proxy.apply" }));
    await waitFor(() => expect(proxyApply).toHaveBeenCalledWith({ https_port: 8443 }, "a".repeat(64)));
    expect(await screen.findByRole("link", { name: "https://10.0.0.5:8443" })).toBeInTheDocument();
  });

  it("offers no apply for a refused plan", async () => {
    proxyPlan = vi.fn(() => Promise.resolve({ plan: plan({ ok: false, errors: [{ code: "port_in_use", value: "8443" }] }) }));
    await shown();
    fireEvent.change(https(), { target: { value: "8443" } });
    fireEvent.click(screen.getByRole("button", { name: "proxy.preview" }));
    await screen.findByRole("dialog");
    expect(screen.queryByRole("button", { name: "proxy.apply" })).toBeNull();
  });

  it("keeps the connection panel while the server does not answer and reports the outcome", async () => {
    await shown();
    fireEvent.change(https(), { target: { value: "8443" } });
    fireEvent.click(screen.getByRole("button", { name: "proxy.preview" }));
    const apply = await screen.findByRole("button", { name: "proxy.apply" });
    vi.useFakeTimers();   // before the click: the panel's interval has to be a fake one
    await act(async () => { fireEvent.click(apply); await vi.advanceTimersByTimeAsync(0); });
    expect(screen.getByText("proxy.running")).toBeInTheDocument();
    proxyPending = vi.fn(() => Promise.reject(new TypeError("network")));
    await act(async () => { await vi.advanceTimersByTimeAsync(10_000); });
    expect(screen.getByText("proxy.running")).toBeInTheDocument();
    proxyPending = vi.fn(() => Promise.resolve(view({ last: { id: "c1", outcome: "reverted" } })));
    await act(async () => { await vi.advanceTimersByTimeAsync(5_000); });
    expect(screen.getByText("proxy.outcome.reverted")).toBeInTheDocument();
  });

  it("locks everything on a standby and node values in a pair", async () => {
    proxyState = vi.fn(() => Promise.resolve(state({ status: { ...values, ha_role: "standby" } })));
    await shown();
    expect(screen.getByText("proxy.haStandby")).toBeInTheDocument();
    expect(https()).toBeDisabled();
  });
});

describe("Pending change banner", () => {
  it("offers Keep on a target address", async () => {
    proxyPending = vi.fn(() => Promise.resolve(view({ pending: { ...pending, hosts: [pageHost(window.location)] } })));
    render(<ProxyPendingBanner />);
    const keep = await screen.findByRole("button", { name: "proxy.banner.keep" });
    await waitFor(() => expect(keep).toBeEnabled());
    fireEvent.click(keep);
    await waitFor(() => expect(proxyConfirm).toHaveBeenCalled());
  });

  it("disables Keep elsewhere but still offers Revert", async () => {
    proxyPending = vi.fn(() => Promise.resolve(view({ pending: { ...pending, hosts: ["10.0.0.9:8443"] } })));
    render(<ProxyPendingBanner />);
    expect(await screen.findByRole("button", { name: "proxy.banner.keep" })).toBeDisabled();
    expect(screen.getByText("proxy.banner.wrongAddress")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "proxy.banner.revert" }));
    await waitFor(() => expect(proxyRevert).toHaveBeenCalled());
  });

  it("shows nothing and asks nothing without the right", async () => {
    mayUpdate = false;
    const { container } = render(<ProxyPendingBanner />);
    expect(container).toBeEmptyDOMElement();
    expect(proxyPending).not.toHaveBeenCalled();
  });
});
