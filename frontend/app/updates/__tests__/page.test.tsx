import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

const lang = vi.hoisted(() => ({
  t: (key: string, params?: Record<string, unknown>) => (params ? `${key} ${JSON.stringify(params)}` : key),
  ts: (text: string) => text, locale: "en-GB", language: "en", setLanguage: () => {}, errorMessage: (_e: unknown, key?: string) => key ?? "err",
}));
vi.mock("@/components/LanguageProvider", () => ({ useLanguage: () => lang }));
const navigation = vi.hoisted(() => ({ pathname: "/updates" }));
vi.mock("next/navigation", () => ({ usePathname: () => navigation.pathname }));
vi.mock("@/lib/useReadOnly", () => ({ useReadOnly: () => false, useReadOnlyFor: () => false }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));
vi.mock("@/components/RolloutStatusBanner", () => ({ RolloutStatusBanner: () => null }));
vi.mock("next/link", () => ({ default: ({ children, href, ...rest }: { children: React.ReactNode; href: string }) => <a href={href} {...rest}>{children}</a> }));
const api = vi.hoisted(() => ({
  listHosts: vi.fn(), hostMaintenance: vi.fn(), me: vi.fn(), previewMaintenance: vi.fn(), acknowledgeMaintenance: vi.fn(), firmwareLatestRuns: vi.fn(),
}));
vi.mock("@/lib/api", async (original) => ({ ...(await original<typeof import("@/lib/api")>()), api }));

import { ApiError } from "@/lib/api";
import UpdatesPage from "@/app/updates/page";
import { STATUS_READ_TIMEOUT_MS } from "@/lib/maintenanceNotices";

const HOST = { id: "h1", name: "fw-a", enabled: true, base_url: "https://fw-a.test", cluster_name: "ha", carp_status: "BACKUP" };
const NOTICE = { code: "partner_without_dhcp", params: { service: "kea", partners: "fw-b" } };
const PENDING = "Eine frühere Wartungsaktion (CARP-Übergabe auf fw-b) im Host/Cluster muss zuerst geprüft und abgeschlossen werden.";
const state = (extra: Record<string, unknown> = {}, update: string[] = []) => ({
  host_name: "fw-a", base_url: "https://fw-a.test", version: "26.7.10", running: "ready", firmware_status: "update", firmware_message: "",
  last_check: null, reboot_required: false, backup: null, backup_fresh: true, carp_status: "BACKUP", cluster_name: "ha", peers: [],
  packages: {}, upgrade_sets: {}, actions: { reboot: [], update, major_update: ["x"] }, notices: [], ...extra,
});
const read = (s: unknown, operations: unknown[] = []) => ({ state: s, error: null, operations });
const op = { id: "o1", host_id: "h1", action: "carp_enter", status: "submitted", created_at: new Date().toISOString(), expires_at: new Date().toISOString(), actor: "admin", message: "" };
const upstream = () => new ApiError(502, "x", "UPSTREAM_REQUEST_FAILED");

describe("Updates page: advice, named blocker, retry", () => {
  beforeEach(() => {
    Object.values(api).forEach((f) => f.mockReset());
    api.listHosts.mockResolvedValue([HOST]);
    api.me.mockResolvedValue({ role: "read_only" });   // no automatic update check
    navigation.pathname = "/updates";
  });

  it("shows the DHCP advice next to the downtime sentence of the update preview", async () => {
    api.hostMaintenance.mockResolvedValue(read(state()));
    api.previewMaintenance.mockResolvedValue({ preview_id: "p", expires_at: new Date(Date.now() + 300000).toISOString(), action: "update", state: state({ notices: [NOTICE] }) });
    render(<UpdatesPage />);
    fireEvent.click(await screen.findByRole("button", { name: /updates.prepareUpdate/ }));
    await screen.findByText("updates.downtimeShort");
    expect(screen.getByText(/maint.notice.partner_without_dhcp/)).toBeInTheDocument();
  });

  it("keeps the firmware cards on their own page: the package check replaces them instead of adding to the page (1.47, B-8)", async () => {
    api.hostMaintenance.mockResolvedValue(read(state()));
    api.firmwareLatestRuns.mockResolvedValue([]);
    const first = render(<UpdatesPage />);
    await screen.findByRole("button", { name: /updates.prepareUpdate/ });
    expect(screen.getByRole("link", { name: "updates.tab.firmware" })).toHaveAttribute("aria-current", "page");
    expect(screen.getByRole("link", { name: "updates.tab.audit" })).toHaveAttribute("href", "/updates/audit");
    first.unmount();
    navigation.pathname = "/updates/audit";
    render(<UpdatesPage />);
    await screen.findByText("updates.audit.none");
    expect(screen.queryByRole("button", { name: /updates.prepareUpdate/ })).toBeNull();
    expect(screen.queryByText("updates.sumHosts")).toBeNull();
  });

  it("shows no advice when there is none", async () => {
    api.hostMaintenance.mockResolvedValue(read(state()));
    api.previewMaintenance.mockResolvedValue({ preview_id: "p", expires_at: new Date(Date.now() + 300000).toISOString(), action: "update", state: state() });
    render(<UpdatesPage />);
    fireEvent.click(await screen.findByRole("button", { name: /updates.prepareUpdate/ }));
    await screen.findByText("updates.downtimeShort");
    expect(screen.queryByText(/maint.notice/)).toBeNull();
  });

  it("offers 'try again' after one failed read of the preview and opens it on the second try", async () => {
    api.hostMaintenance.mockResolvedValue(read(state()));
    api.previewMaintenance.mockRejectedValueOnce(upstream()).mockResolvedValueOnce({ preview_id: "p", expires_at: new Date(Date.now() + 300000).toISOString(), action: "update", state: state() });
    render(<UpdatesPage />);
    fireEvent.click(await screen.findByRole("button", { name: /updates.prepareUpdate/ }));
    fireEvent.click(await screen.findByRole("button", { name: "maint.retry" }));
    await screen.findByText("updates.downtimeShort");
    expect(api.previewMaintenance).toHaveBeenCalledTimes(2);
  });

  it("offers no retry for a preview that was refused", async () => {
    api.hostMaintenance.mockResolvedValue(read(state()));
    api.previewMaintenance.mockRejectedValueOnce(new ApiError(409, "x", "ACTION_NOT_ALLOWED"));
    render(<UpdatesPage />);
    fireEvent.click(await screen.findByRole("button", { name: /updates.prepareUpdate/ }));
    await screen.findByText("updates.previewFailed");
    expect(screen.queryByRole("button", { name: "maint.retry" })).toBeNull();
  });

  it("explains the open earlier action by name (the old sentence without a name still gets the generic text)", async () => {
    api.hostMaintenance.mockResolvedValue(read(state({ actions: { reboot: [PENDING], update: [PENDING], major_update: [PENDING] } }), [op]));
    render(<UpdatesPage />);
    await screen.findByText("fw-a");
    // the blocker is shown in the tooltip of the locked button: hover it
    fireEvent.focus(await screen.findByRole("button", { name: /updates.prepareUpdate/ }).then((b) => b.closest("span") ?? b));
    const text = await screen.findAllByText(/updates.blocker.pending.named/);
    expect(text[0].textContent).toContain("maint.action.carp_enter");
    expect(text[0].textContent).toContain("fw-b");
  });

  it("repeats the confirmation in the finish window after one failed read", async () => {
    api.hostMaintenance.mockResolvedValue(read(state(), [op]));
    api.acknowledgeMaintenance.mockRejectedValueOnce(upstream()).mockResolvedValueOnce({ ...op, status: "acknowledged" });
    render(<UpdatesPage />);
    fireEvent.click(await screen.findByRole("button", { name: /updates.reviewFinish/ }));
    fireEvent.change(await screen.findByLabelText("maint.finishHostnameAria"), { target: { value: "fw-a" } });
    fireEvent.click(screen.getByRole("checkbox"));
    fireEvent.click(screen.getByRole("button", { name: /maint.saveFinish/ }));
    fireEvent.click(await screen.findByRole("button", { name: "maint.retry" }));
    await waitFor(() => expect(api.acknowledgeMaintenance).toHaveBeenCalledTimes(2));
  });
});

describe("Updates page: a status read that never answers ends (U4 U8)", () => {
  beforeEach(() => {
    Object.values(api).forEach((f) => f.mockReset());
    api.listHosts.mockResolvedValue([HOST]);
    api.me.mockResolvedValue({ role: "read_only" });
  });

  it("says after the timeout that the firewall did not answer and offers 'try again', which reads again", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      let calls = 0;
      api.hostMaintenance.mockImplementation((_id: string, options?: RequestInit) => {
        calls += 1;
        if (calls > 1) return Promise.resolve(read(state()));
        return new Promise((_resolve, reject) => options?.signal?.addEventListener("abort", () => reject(new DOMException("aborted", "AbortError"))));
      });
      render(<UpdatesPage />);
      await screen.findByText("updates.readingStatus");
      await vi.advanceTimersByTimeAsync(STATUS_READ_TIMEOUT_MS + 100);
      expect(await screen.findByText(/updates.statusTimeout/)).toBeInTheDocument();
      expect(screen.queryByText("updates.readingStatus")).toBeNull();
      fireEvent.click(screen.getByRole("button", { name: "updates.statusRetry" }));
      expect(await screen.findByRole("button", { name: /updates.prepareUpdate/ })).toBeInTheDocument();
      expect(screen.queryByText(/updates.statusTimeout/)).toBeNull();
    } finally {
      vi.useRealTimers();
    }
  });
});

describe("Updates page: the pair and running jobs stay current (RV15b M4)", () => {
  const HOST_B = { id: "h2", name: "fw-b", enabled: true, base_url: "https://fw-b.test", cluster_name: "ha", carp_status: "MASTER" };
  const HOST_C = { id: "h3", name: "fw-c", enabled: true, base_url: "https://fw-c.test", cluster_name: null, carp_status: null };
  beforeEach(() => {
    Object.values(api).forEach((f) => f.mockReset());
    api.listHosts.mockResolvedValue([HOST, HOST_B, HOST_C]);
    api.me.mockResolvedValue({ role: "read_only" });
  });
  const callsFor = (id: string) => api.hostMaintenance.mock.calls.filter((c) => c[0] === id).length;

  it("after the finish step of one node the other node of the pair is read again, an unrelated firewall is not", async () => {
    api.hostMaintenance.mockImplementation((id: string) => Promise.resolve(read(state(), id === "h1" ? [op] : [])));
    api.acknowledgeMaintenance.mockResolvedValue({ ...op, status: "acknowledged" });
    render(<UpdatesPage />);
    fireEvent.click(await screen.findByRole("button", { name: /updates.reviewFinish/ }));
    await waitFor(() => expect(callsFor("h1")).toBe(2));          // the open finish dialog reads its own firewall again
    const before = { h1: callsFor("h1"), h2: callsFor("h2"), h3: callsFor("h3") };
    fireEvent.change(await screen.findByLabelText("maint.finishHostnameAria"), { target: { value: "fw-a" } });
    fireEvent.click(screen.getByRole("checkbox"));
    fireEvent.click(screen.getByRole("button", { name: /maint.saveFinish/ }));
    await waitFor(() => expect(callsFor("h2")).toBe(before.h2 + 1));
    expect(callsFor("h1")).toBe(before.h1 + 1);
    expect(callsFor("h3")).toBe(before.h3);
  });

  it("reads a firewall with an open operation again every 20 s, and leaves quiet firewalls alone", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      api.hostMaintenance.mockImplementation((id: string) => Promise.resolve(read(state(), id === "h1" ? [op] : [])));
      render(<UpdatesPage />);
      await screen.findByRole("button", { name: /updates.reviewFinish/ });
      const before = { h1: callsFor("h1"), h2: callsFor("h2"), h3: callsFor("h3") };
      await vi.advanceTimersByTimeAsync(20_500);
      await waitFor(() => expect(callsFor("h1")).toBe(before.h1 + 1));
      expect(callsFor("h2")).toBe(before.h2);
      expect(callsFor("h3")).toBe(before.h3);
    } finally {
      vi.useRealTimers();
    }
  });

  it("reads a firewall that says it is busy with a firmware job again, and stops once it is ready", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      let busy = true;
      api.hostMaintenance.mockImplementation((id: string) => Promise.resolve(read(state({ running: id === "h1" && busy ? "busy" : "ready" }))));
      render(<UpdatesPage />);
      await screen.findByText("updates.fw.running");
      await vi.advanceTimersByTimeAsync(20_500);
      await waitFor(() => expect(callsFor("h1")).toBe(2));
      busy = false;
      await vi.advanceTimersByTimeAsync(20_500);
      await waitFor(() => expect(callsFor("h1")).toBe(3));
      await waitFor(() => expect(screen.queryByText("updates.fw.running")).toBeNull());
      await vi.advanceTimersByTimeAsync(40_500);
      expect(callsFor("h1")).toBe(3);
    } finally {
      vi.useRealTimers();
    }
  });
});

describe("Updates page: the CARP badges describe the firewall they sit on (RV18b F-2)", () => {
  const HOST_B = { id: "h2", name: "fw-b", enabled: true, base_url: "https://fw-b.test", cluster_name: "ha", carp_status: "MASTER" };
  beforeEach(() => {
    Object.values(api).forEach((f) => f.mockReset());
    api.listHosts.mockResolvedValue([HOST, HOST_B]);
    api.me.mockResolvedValue({ role: "read_only" });
  });

  it("puts 'CARP maintenance mode' on the firewall that is in maintenance and 'Partner in CARP maintenance' on its MASTER partner", async () => {
    api.hostMaintenance.mockImplementation((id: string) => Promise.resolve(read(id === "h1"
      ? state({ carp_status: "BACKUP", carp_maintenance_mode: true, peers: [{ id: "h2", name: "fw-b", enabled: true, status: "online", carp_status: "MASTER", carp_maintenance_mode: false }] })
      : state({ host_name: "fw-b", carp_status: "MASTER", carp_maintenance_mode: false, peers: [{ id: "h1", name: "fw-a", enabled: true, status: "online", carp_status: "BACKUP", carp_maintenance_mode: true }] }))));
    render(<UpdatesPage />);
    await screen.findAllByText("updates.carpMode");
    const cards = screen.getAllByRole("link").filter((a) => /^fw-[ab]$/.test(a.textContent ?? ""));
    const cardOf = (name: string) => cards.find((a) => a.textContent === name)!.closest(".overflow-hidden") as HTMLElement;
    expect(cardOf("fw-a").textContent).toContain("updates.carpMode");
    expect(cardOf("fw-a").textContent).not.toContain("updates.carpPartnerMode");
    expect(cardOf("fw-b").textContent).toContain("updates.carpPartnerMode");
    expect(cardOf("fw-b").textContent).not.toMatch(/updates\.carpMode(?!Tip)/);
  });
});

describe("Updates page: a card of which nothing was read (RV27 F-5)", () => {
  beforeEach(() => {
    Object.values(api).forEach((f) => f.mockReset());
    api.listHosts.mockResolvedValue([HOST]);
    api.me.mockResolvedValue({ role: "read_only" });
  });

  it("carries no green 'Up to date' badge but a neutral 'Not read yet' one", async () => {
    api.hostMaintenance.mockResolvedValue(read(state({ firmware_status: "unknown", last_check: null, packages: {} })));
    render(<UpdatesPage />);
    await screen.findByRole("button", { name: /updates.prepareUpdate/ });
    expect(screen.queryByText("updates.fw.current")).toBeNull();
    const badge = screen.getAllByText("updates.notReadYet").find((el) => el.className.includes("tone-neutral"));
    expect(badge).toBeDefined();
  });

  it("keeps 'Up to date' for a card that was read (a check time exists)", async () => {
    api.hostMaintenance.mockResolvedValue(read(state({ firmware_status: "unknown", last_check: "2026-12-22T10:00:00Z", packages: {} })));
    render(<UpdatesPage />);
    expect(await screen.findByText("updates.fw.current")).toBeInTheDocument();
  });
});
