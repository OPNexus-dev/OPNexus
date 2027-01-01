import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { setViewport } from "@/test/viewport";

// U3a: the backup block of the firewall page - Back up now and Restore are locked with the reason for an account without the right to prepare host changes
// (they answered 403 after the click), and two backups can be chosen and compared (the row button only compares with the previous one).
const m = vi.hoisted(() => ({
  me: vi.fn(), getHost: vi.fn(), listRules: vi.fn(), listAliases: vi.fn(), getLiveRules: vi.fn(), getHostAliases: vi.fn(), listHostBackups: vi.fn(), listRestoreOperations: vi.fn(),
  triggerHostBackup: vi.fn(), getBackupDiff: vi.fn(),
}));
const lang = vi.hoisted(() => ({
  t: (key: string, params?: Record<string, unknown>) => (params ? `${key} ${JSON.stringify(params)}` : key),
  ts: (text: string) => text, locale: "en-GB", language: "en", setLanguage: () => {},
  errorMessage: (e: unknown) => `err:${(e as { code?: string }).code ?? (e as Error).message}`,
}));
vi.mock("next/link", () => ({ default: ({ href, children, ...rest }: { href: string; children: React.ReactNode }) => <a href={href} {...rest}>{children}</a> }));
vi.mock("next/navigation", () => ({ useRouter: () => ({ push: vi.fn() }), useParams: () => ({ id: "h1" }), usePathname: () => "/hosts/h1/backups" }));
vi.mock("@/lib/api", async () => ({ ...(await vi.importActual<typeof import("@/lib/api")>("@/lib/api")), api: m }));
const toastShow = vi.hoisted(() => vi.fn());
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: toastShow }) }));
vi.mock("@/components/LanguageProvider", () => ({ useLanguage: () => lang }));
vi.mock("@/components/HostMaintenance", () => ({ HostMaintenance: () => null }));
vi.mock("@/components/HostResourceUsage", () => ({ HostResourceUsage: () => null }));
vi.mock("@/components/HostCapacity", () => ({ HostCapacity: () => null }));
vi.mock("@/components/HostServices", () => ({ HostServices: () => null }));
vi.mock("@/components/HostAlarms", () => ({ HostAlarms: () => null }));
vi.mock("@/components/OpenFirewallUi", () => ({ OpenFirewallUi: () => null }));
vi.mock("@/components/HostVariables", () => ({ HostVariables: () => null }));
vi.mock("@/components/GatewayStatus", () => ({ HostGateways: () => null }));
vi.mock("@/components/BlueprintHostBits", () => ({ BlueprintRunHint: () => null }));
vi.mock("@/components/baselines/HostBaselineLink", () => ({ HostBaselineLink: () => null }));
vi.mock("@/components/RestoreWizard", () => ({ RestoreWizard: ({ backupId }: { backupId: string }) => <div data-testid="restore-wizard">{backupId}</div> }));

import { HostShell } from "@/components/host/HostShell";
import BackupsPage from "../backups/page";
import { forgetPermissions } from "@/lib/usePermissions";

const backups = [
  { id: "b3.xml", created_at: "2026-12-21T03:00:00Z", size: 3000 },
  { id: "b2.xml", created_at: "2026-12-21T02:00:00Z", size: 2000 },
  { id: "b1.xml", created_at: "2026-12-21T01:00:00Z", size: 1000 },
];
const diff = { a: "b1.xml", b: "b3.xml", identical: false, added: 1, removed: 1, truncated: false, lines: ["--- old", "+++ new", "-a", "+b"] };
const held = (permissions: string[]) => m.me.mockResolvedValue({ authenticated: true, role: "custom", permissions, read_only: false });

beforeEach(() => {
  Object.values(m).forEach((fn) => fn.mockReset());
  forgetPermissions(); setViewport(1440);
  held(["hosts.read", "hosts.prepare", "hosts.manage", "backups.read"]);
  m.getHost.mockResolvedValue({ id: "h1", name: "fw-a", base_url: "https://192.0.2.1", status: "online", enabled: true, cluster_name: null, carp_status: null });
  m.listRules.mockResolvedValue([]); m.listAliases.mockResolvedValue([]); m.getLiveRules.mockResolvedValue([]); m.getHostAliases.mockResolvedValue([]);
  m.listHostBackups.mockResolvedValue(backups); m.listRestoreOperations.mockResolvedValue([]);
  m.triggerHostBackup.mockResolvedValue({ id: "b4.xml", created_at: "2026-12-21T04:00:00Z", size: 4000 });
  m.getBackupDiff.mockResolvedValue(diff);
});

describe("backups on the firewall page", () => {
  it("an account without the right to prepare host changes sees Back up now and Restore locked, with the reason", async () => {
    held(["hosts.read", "backups.read"]);
    render(<HostShell><BackupsPage /></HostShell>);
    expect(await screen.findAllByRole("group", { name: /hostDetail.lockBackup/ })).toHaveLength(1);      // the account's rights arrive with their own answer
    const backupNow = screen.getByRole("button", { name: "hostDetail.backupNow" });
    expect(backupNow).toBeDisabled();
    const restores = screen.getAllByRole("button", { name: "hostDetail.restore" });
    expect(restores).toHaveLength(3);
    restores.forEach((b) => expect(b).toBeDisabled());
    expect(screen.getAllByRole("group", { name: /hostDetail.lockRestore/ })).toHaveLength(3);
    fireEvent.click(backupNow);
    expect(m.triggerHostBackup).not.toHaveBeenCalled();
  });

  it("with the right both work", async () => {
    render(<HostShell><BackupsPage /></HostShell>);
    fireEvent.click(await screen.findByRole("button", { name: "hostDetail.backupNow" }));
    await waitFor(() => expect(m.triggerHostBackup).toHaveBeenCalledWith("h1"));
    fireEvent.click(screen.getAllByRole("button", { name: "hostDetail.restore" })[0]);
    expect(await screen.findByTestId("restore-wizard")).toBeInTheDocument();
  });

  it("RV7: a finished Back up now says so in a toast (the new row is far below the button); a failed one does not", async () => {
    toastShow.mockReset();
    render(<HostShell><BackupsPage /></HostShell>);
    fireEvent.click(await screen.findByRole("button", { name: "hostDetail.backupNow" }));
    await waitFor(() => expect(toastShow).toHaveBeenCalledWith("hostDetail.backupDone", "success"));
    toastShow.mockReset();
    m.triggerHostBackup.mockRejectedValueOnce(new Error("boom"));
    fireEvent.click(screen.getByRole("button", { name: "hostDetail.backupNow" }));
    expect(await screen.findByText("err:boom")).toBeInTheDocument();
    expect(toastShow).not.toHaveBeenCalled();
  });

  it("two chosen backups are compared, older first whatever the order they were picked in", async () => {
    render(<HostShell><BackupsPage /></HostShell>);
    fireEvent.click(await screen.findByRole("button", { name: "hostDetail.compare" }));
    const dialog = await screen.findByRole("dialog");
    const [first, second] = within(dialog).getAllByRole("combobox");
    fireEvent.change(first, { target: { value: "b3.xml" } });          // the newer one chosen first
    fireEvent.change(second, { target: { value: "b1.xml" } });
    fireEvent.click(within(dialog).getByRole("button", { name: "backupDiff.pickGo" }));
    await waitFor(() => expect(m.getBackupDiff).toHaveBeenCalledWith("h1", "b1.xml", "b3.xml"));
    expect(await screen.findByText("backupDiff.titleChosen")).toBeInTheDocument();
  });

  it("the same backup twice cannot be compared", async () => {
    render(<HostShell><BackupsPage /></HostShell>);
    fireEvent.click(await screen.findByRole("button", { name: "hostDetail.compare" }));
    const dialog = await screen.findByRole("dialog");
    const [first, second] = within(dialog).getAllByRole("combobox");
    fireEvent.change(first, { target: { value: "b2.xml" } });
    fireEvent.change(second, { target: { value: "b2.xml" } });
    expect(within(dialog).getByRole("alert")).toHaveTextContent("backupDiff.pickSame");
    expect(within(dialog).getByRole("button", { name: "backupDiff.pickGo" })).toBeDisabled();
  });

  it("the row button still compares with the previous backup", async () => {
    render(<HostShell><BackupsPage /></HostShell>);
    fireEvent.click((await screen.findAllByRole("button", { name: "hostDetail.changes" }))[0]);
    await waitFor(() => expect(m.getBackupDiff).toHaveBeenCalledWith("h1", "b2.xml", "b3.xml"));
    expect(await screen.findByText("backupDiff.title")).toBeInTheDocument();
  });

  it("offers no comparison for a single backup", async () => {
    m.listHostBackups.mockResolvedValue([backups[0]]);
    render(<HostShell><BackupsPage /></HostShell>);
    await screen.findByRole("button", { name: "hostDetail.backupNow" });
    expect(screen.queryByRole("button", { name: "hostDetail.compare" })).toBeNull();
  });
});
