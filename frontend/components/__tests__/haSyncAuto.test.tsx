import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// 1.46: "sync with the partner automatically after changes". With the setting on for the cluster the change answer carries `auto` per hint: a green line when the
// partner has it, the warning with the reason (and the button) when it was not carried over. The system settings page offers one tick per cluster. The server is mocked.
const held = vi.hoisted(() => ({ operate: true }));
const previewHaSync = vi.hoisted(() => vi.fn());
const m = vi.hoisted(() => ({ systemSettings: vi.fn(), saveSystemSettings: vi.fn(), listHosts: vi.fn() }));

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return { ...actual, api: { ...m, previewHaSync: (...a: unknown[]) => previewHaSync(...a), approvalSummary: () => Promise.resolve({ enabled: false, mode: "off", applies_to: "everyone", exempt: false, host_ids: [], open: 0, waiting_for_me: 0, mine_open: 0 }), listApprovals: () => Promise.resolve([]), me: () => Promise.resolve({ authenticated: true, permissions: [] }) } };
});
vi.mock("@/lib/usePermissions", () => ({ useHolds: () => held.operate, useCan: () => true, usePermissions: () => ({ loaded: true, permissions: new Set<string>(), readOnly: false }) }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));

import { HaSyncNotice } from "@/components/network/HaSyncNow";
import { SystemSettingsSection } from "@/components/SystemSettingsSection";
import type { HaSyncEffect } from "@/lib/haSync";
import { translate } from "@/lib/i18n";

const effect = (arrived: boolean | null): HaSyncEffect => ({ arrived, remaining: [], remaining_count: 0, answers: [], reasons: arrived === false ? ["still_different"] : [] });

beforeEach(() => {
  document.body.replaceChildren();
  held.operate = true;
  previewHaSync.mockReset();
  previewHaSync.mockResolvedValue({ token: "t".repeat(64), item: "unbound", service: "unbound", host_id: "h1", host_name: "fw-a", receivers: ["fw-b"], ticked: [], pending: null, risks: [], warnings: [], blocks: [], requires_acknowledgement: false, can_execute: false });
  Object.values(m).forEach((fn) => fn.mockReset());
});

describe("the note after a change with the automatic sync", () => {
  it("says that OPNexus synced, shows whether it arrived, and offers no button and no warning", () => {
    render(<HaSyncNotice hostId="h1" hostName="fw-a" hints={[{ item: "unbound", receivers: ["fw-b"], auto: { status: "applied", reason: null, effect: effect(true) } }]} />);
    expect(screen.getByTestId("hasync-auto-unbound")).toHaveTextContent("hasync.auto.done");
    expect(screen.getByTestId("hasync-effect")).toHaveTextContent("hasync.effect.arrived");
    expect(screen.queryByTestId("hasync-notice")).toBeNull();
    expect(screen.queryByRole("button")).toBeNull();
  });

  it.each([
    ["skipped", "maintenance"],
    ["skipped", "approval"],
    ["skipped", "running"],
    ["skipped", "needs_review"],
    ["skipped", "HOST_REQUEST_FAILED"],
    ["failed", "NETWORK_BACKUP_FAILED"],
  ] as const)("a sync that is %s (%s) keeps the warning, tells the reason and keeps the button", async (status, reason) => {
    render(<HaSyncNotice hostId="h1" hostName="fw-a" hints={[{ item: "unbound", receivers: ["fw-b"], auto: { status, reason } }]} />);
    expect(screen.getByTestId("hasync-notice")).toHaveTextContent("hasync.notice.title");
    expect(screen.getByTestId("hasync-auto-problem-unbound")).toHaveTextContent("hasync.auto.notDone");
    expect(screen.queryByTestId("hasync-auto-done")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "hasync.syncNow" }));
    await waitFor(() => expect(previewHaSync).toHaveBeenCalledWith("h1", "unbound"));
  });

  it("an unclear outcome of the trigger has its own head, names the backup of the partner and is not 'not done'", () => {
    render(<HaSyncNotice hostId="h1" hostName="fw-a" hints={[{ item: "unbound", receivers: ["fw-b"], auto: { status: "failed", reason: "NETWORK_APPLY_UNCERTAIN", backup_id: "b-20261217.xml" } }]} />);
    const problem = screen.getByTestId("hasync-auto-problem-unbound");
    expect(problem).toHaveTextContent("hasync.auto.uncertain");
    expect(problem).toHaveTextContent("hasync.auto.uncertainBackup");
    expect(problem).not.toHaveTextContent("hasync.auto.notDone");
    expect(screen.getByRole("button", { name: "hasync.syncNow" })).toBeInTheDocument();
  });

  it("a sync that needs a review shows the warnings and the list of what it would carry along, like the dialog of the button, and keeps the button", () => {
    render(<HaSyncNotice hostId="h1" hostName="fw-a" hints={[{ item: "dhcrelay", receivers: ["fw-b"], auto: {
      status: "skipped", reason: "needs_review",
      warnings: [{ code: "hasync_relay_stale", params: { count: "1" } }],
      pending: { readable: true, areas: [{ item: "dnsresolver", pending: 0, overdue: 0, other: 1, rows: [{ category: "dns_hosts", key: "hand.example.com|A", status: "missing" }], more: 0 }], unlisted: [] },
    } }]} />);
    expect(screen.getByTestId("hasync-auto-problem-dhcrelay")).toHaveTextContent("hasync.auto.notDone");
    expect(screen.getByTestId("hasync-auto-warnings")).toHaveTextContent("network.warnings.hasync_relay_stale");
    expect(screen.getByTestId("hasync-area-dnsresolver")).toHaveTextContent("hand.example.com (network.compare.fmt.typeOf, hasync.pending.status.missing)");
    expect(screen.queryByTestId("hasync-auto-done")).toBeNull();
    expect(screen.getByRole("button", { name: "hasync.syncNow" })).toBeInTheDocument();
  });

  it("a sync that ran shows its warnings in the green box too", () => {
    render(<HaSyncNotice hostId="h1" hostName="fw-a" hints={[{ item: "unbound", receivers: ["fw-b"], auto: { status: "applied", reason: null, effect: effect(true), warnings: [{ code: "hasync_copies_all_dns", params: { items: "rules" } }] } }]} />);
    expect(screen.getByTestId("hasync-auto-done")).toHaveTextContent("network.warnings.hasync_copies_all_dns");
  });

  it("an unverified relay sync names a relay the partner does not list and a relay the partner keeps, in the box of the automatic sync too (H-fixes F-H1, F-H5)", () => {
    render(<HaSyncNotice hostId="h1" hostName="fw-a" hints={[{ item: "dhcrelay", receivers: ["fw-b"], auto: { status: "unverified", reason: null, partner_state: { "fw-b": "running" }, mismatches: ["dhcrelay_not_listed", "dhcrelay_stale_on_partner"] } }]} />);
    const box = screen.getByTestId("hasync-notice-dhcrelay");
    expect(within(box).getByTestId("hasync-not-listed")).toHaveTextContent("hasync.relay.notListed");
    expect(within(box).getByTestId("hasync-stale-on-partner")).toHaveTextContent("hasync.relay.staleOnPartner");
    expect(screen.getByTestId("hasync-auto-problem-dhcrelay")).toHaveTextContent("hasync.auto.unverified");
    expect(screen.getByRole("button", { name: "hasync.syncNow" })).toBeInTheDocument();
  });

  it("the box of an automatic dnsmasq sync that could not remove the last entries says what to do and shows the warning of the preview (H-fixes F-I1)", () => {
    const effectLeft = { arrived: false, remaining: [], remaining_count: 1, left_on_partner: 1, answers: [], reasons: ["still_different"] } as unknown as HaSyncEffect;
    render(<HaSyncNotice hostId="h1" hostName="fw-a" hints={[{ item: "dnsmasq", receivers: ["fw-b"], auto: { status: "unverified", reason: null, effect: effectLeft, partner_state: { "fw-b": "running" },
      mismatches: ["sync_not_arrived", "last_entries_on_partner"], warnings: [{ code: "hasync_last_entries_stay", params: { what: "dhcp_hosts", count: "1" } }] } }]} />);
    const box = screen.getByTestId("hasync-notice-dnsmasq");
    expect(within(box).getByTestId("hasync-last-entries")).toHaveTextContent("hasync.lastEntries");
    expect(within(box).getByTestId("hasync-auto-warnings")).toHaveTextContent("network.warnings.hasync_last_entries_stay");
    expect(screen.queryByTestId("hasync-auto-done")).toBeNull();
  });

  it("a relay sync without those findings shows neither text", () => {
    render(<HaSyncNotice hostId="h1" hostName="fw-a" hints={[{ item: "dhcrelay", receivers: ["fw-b"], auto: { status: "unverified", reason: null, partner_state: { "fw-b": "stopped" }, mismatches: ["dhcrelay_stopped:fw-b"] } }]} />);
    expect(screen.queryByTestId("hasync-not-listed")).toBeNull();
    expect(screen.queryByTestId("hasync-stale-on-partner")).toBeNull();
  });

  it("the carrier warning of the preview is not repeated in the box of a sync that has run (it reads like a contradiction)", () => {
    render(<HaSyncNotice hostId="h1" hostName="fw-a" hints={[{ item: "dhcrelay", receivers: ["fw-b"], auto: { status: "applied", reason: null, effect: null, warnings: [{ code: "hasync_carrier", params: { service: "dhcrelay", carrier: "ntpd" } }, { code: "hasync_copies_all_relay", params: { items: "rules" } }] } }]} />);
    const box = screen.getByTestId("hasync-auto-done");
    expect(box).not.toHaveTextContent("hasync_carrier");
    expect(box).toHaveTextContent("network.warnings.hasync_copies_all_relay");
  });

  it("a sync that was not started keeps the carrier warning (it is still what the sync would do)", () => {
    render(<HaSyncNotice hostId="h1" hostName="fw-a" hints={[{ item: "dhcrelay", receivers: ["fw-b"], auto: { status: "skipped", reason: "needs_review", warnings: [{ code: "hasync_carrier", params: { service: "dhcrelay", carrier: "ntpd" } }] } }]} />);
    expect(screen.getByTestId("hasync-auto-warnings")).toHaveTextContent("network.warnings.hasync_carrier");
  });

  it("an unverified sync does not say that something unexpected went wrong, and a stopped service of the partner is named", () => {
    render(<HaSyncNotice hostId="h1" hostName="fw-a" hints={[{ item: "unbound", receivers: ["fw-b"], auto: { status: "unverified", reason: null, partner_state: { "fw-b": "stopped" }, mismatches: ["unbound_stopped:fw-b"] } }]} />);
    expect(screen.getByTestId("hasync-auto-problem-unbound")).not.toHaveTextContent("hasync.auto.reason.error");
    expect(screen.getByTestId("hasync-auto-mismatch-unbound")).toHaveTextContent("hasync.unbound.mismatch");
  });

  it("an unverified sync shows the verdict and the effect and keeps the button", () => {
    render(<HaSyncNotice hostId="h1" hostName="fw-a" hints={[{ item: "unbound", receivers: ["fw-b"], auto: { status: "unverified", reason: null, effect: effect(false), mismatches: ["sync_not_arrived"] } }]} />);
    expect(screen.getByTestId("hasync-auto-problem-unbound")).toHaveTextContent("hasync.auto.unverified");
    expect(screen.getByTestId("hasync-effect")).toHaveTextContent("hasync.effect.notArrived");
    expect(screen.getByRole("button", { name: "hasync.syncNow" })).toBeInTheDocument();
  });

  it("two items: the one that was carried over is green, the other keeps its warning", () => {
    render(<HaSyncNotice hostId="h1" hostName="fw-a" hints={[
      { item: "kea", receivers: ["fw-b"], auto: { status: "applied", reason: null, effect: effect(null) } },
      { item: "unbound", receivers: ["fw-b"], auto: { status: "skipped", reason: "blocked" } },
    ]} />);
    expect(screen.getByTestId("hasync-auto-kea")).toBeInTheDocument();
    expect(screen.queryByTestId("hasync-notice-kea")).toBeNull();
    expect(screen.getByTestId("hasync-notice-unbound")).toBeInTheDocument();
  });

  it("without the right to operate there is no button, the reason is still shown", () => {
    held.operate = false;
    render(<HaSyncNotice hostId="h1" hostName="fw-a" hints={[{ item: "unbound", receivers: ["fw-b"], auto: { status: "skipped", reason: "approval" } }]} />);
    expect(screen.getByTestId("hasync-auto-problem-unbound")).toBeInTheDocument();
    expect(screen.queryByRole("button")).toBeNull();
  });

  it("a hint without `auto` is the old note", () => {
    render(<HaSyncNotice hostId="h1" hostName="fw-a" hints={[{ item: "unbound", receivers: ["fw-b"] }]} />);
    expect(screen.getByTestId("hasync-notice")).toBeInTheDocument();
    expect(screen.queryByTestId("hasync-auto-problem-unbound")).toBeNull();
  });
});

describe("the setting among the system settings", () => {
  const answer = (value: string[]) => ({
    version: "v1",
    settings: [{ key: "ha_auto_sync_clusters", group: "operation", kind: "list", unit: "", min: null, max: null, value, default: [], source: value.length ? "ui" : "default", env: null }],
  });

  it("offers one tick per cluster, saves the chosen names as a list, and sends nothing when nothing changed", async () => {
    m.listHosts.mockResolvedValue([{ cluster_name: "pair-b" }, { cluster_name: "pair-a" }, { cluster_name: "pair-a" }, { cluster_name: null }]);
    m.systemSettings.mockResolvedValue(answer([]));
    m.saveSystemSettings.mockResolvedValue(answer(["pair-b"]));
    render(<SystemSettingsSection groups={["operation"]} />);
    const a = (await screen.findByRole("checkbox", { name: "pair-a" })) as HTMLInputElement;
    const b = screen.getByRole("checkbox", { name: "pair-b" }) as HTMLInputElement;
    expect([a.checked, b.checked]).toEqual([false, false]);
    expect(screen.getByRole("button", { name: "common.save" })).toBeDisabled();
    fireEvent.click(b);
    fireEvent.click(screen.getByRole("button", { name: "common.save" }));
    await waitFor(() => expect(m.saveSystemSettings).toHaveBeenCalledWith({ ha_auto_sync_clusters: ["pair-b"] }, "v1"));
    await waitFor(() => expect((screen.getByRole("checkbox", { name: "pair-b" }) as HTMLInputElement).checked).toBe(true));
  });

  it("shows a saved cluster that no longer exists and can take it off again", async () => {
    m.listHosts.mockResolvedValue([{ cluster_name: "pair-a" }]);
    m.systemSettings.mockResolvedValue(answer(["gone"]));
    m.saveSystemSettings.mockResolvedValue(answer([]));
    render(<SystemSettingsSection groups={["operation"]} />);
    const gone = (await screen.findByRole("checkbox", { name: "gone" })) as HTMLInputElement;
    expect(gone.checked).toBe(true);
    fireEvent.click(gone);
    fireEvent.click(screen.getByRole("button", { name: "common.save" }));
    await waitFor(() => expect(m.saveSystemSettings).toHaveBeenCalledWith({ ha_auto_sync_clusters: [] }, "v1"));
  });

  it("says so when there is no cluster", async () => {
    m.listHosts.mockResolvedValue([{ cluster_name: null }]);
    m.systemSettings.mockResolvedValue(answer([]));
    render(<SystemSettingsSection groups={["operation"]} />);
    await screen.findByText("settings.system.noClusters");
  });
});

describe("the texts", () => {
  it("every reason the server can give has a sentence, in both languages, and the setting warns about the unchecked direct changes", () => {
    for (const lang of ["de", "en"] as const) {
      for (const reason of ["approval", "blocked", "needs_review", "running", "maintenance", "error", "NETWORK_BACKUP_FAILED", "NETWORK_APPLY_UNCERTAIN", "UPSTREAM_REJECTED",
        "NETWORK_ACK_STALE", "ENTWURF_ODER_ZIELE_WURDEN_GEAENDERT_VORSCHAU_ERNEUT_OEFFNEN", "HOST_REQUEST_FAILED", "NETWORK_CHANGE_BLOCKED"]) {
        const key = `hasync.auto.reason.${reason}`;
        expect(translate(lang, key)).not.toBe(key);
      }
      for (const key of ["hasync.auto.uncertain", "hasync.auto.uncertainBackup", "hasync.relay.notListed", "hasync.relay.staleOnPartner", "hasync.lastEntries", "network.warnings.hasync_last_entries_stay", "leaseDelete.otherDevice", "leaseDelete.localNotChecked", "leaseDelete.partnerOtherDevice", "errors.NETWORK_RELAY_OFF_NOT_DELETED", "errors.NETWORK_RELAY_OFF_APPLY_UNCERTAIN"]) {
        expect(translate(lang, key)).not.toBe(key);
      }
      expect(translate(lang, "settings.system.field.ha_auto_sync_clusters.warning")).toMatch(lang === "de" ? /direkt in OPNsense/ : /directly in OPNsense/);
    }
  });
});
