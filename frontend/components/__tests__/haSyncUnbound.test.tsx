import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// 1.46: the sync trigger for Unbound and Dnsmasq. The dialog lists what the sync carries along and says whether it arrived; after a change the result says that the
// partner does not have it yet (HaSyncNotice); the DNS page and the comparison keep a line with the button while rows wait (HaSyncBanner). The server is mocked.
const held = vi.hoisted(() => ({ operate: true }));
const server = vi.hoisted(() => ({ plan: {} as Record<string, unknown>, result: {} as Record<string, unknown> }));
const previewHaSync = vi.hoisted(() => vi.fn());
const executeHaSync = vi.hoisted(() => vi.fn());

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const api = {
    previewHaSync: (...a: unknown[]) => previewHaSync(...a),
    executeHaSync: (...a: unknown[]) => executeHaSync(...a),
    approvalSummary: () => Promise.resolve({ enabled: false, mode: "off", applies_to: "everyone", exempt: false, host_ids: [], open: 0, waiting_for_me: 0, mine_open: 0 }),
    listApprovals: () => Promise.resolve([]),
    me: () => Promise.resolve({ authenticated: true, permissions: [] }),
  };
  return { ...actual, api };
});
vi.mock("@/lib/usePermissions", () => ({ useHolds: () => held.operate }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));

import { HaSyncBanner, HaSyncNotice, SyncDialog } from "@/components/network/HaSyncNow";
import { ITEM_OF_CATEGORY, blockText, syncKey, waitingForSync } from "@/lib/haSync";
import { translate, translateCount } from "@/lib/i18n";

const plan = (over: Record<string, unknown> = {}) => ({
  token: "t".repeat(64), item: "unbound", service: "unbound", host_id: "h1", host_name: "fw-a", receivers: ["fw-b"], ticked: ["dnsresolver", "kea", "rules"],
  pending: {
    readable: true, unlisted: ["rules"],
    areas: [
      { item: "dnsresolver", pending: 1, overdue: 1, other: 0, more: 2, rows: [{ category: "dns_hosts", key: "app.example.com|A", status: "sync_pending" }, { category: "dns_hosts", key: "old.example.com|A", status: "sync_overdue" }] },
      { item: "kea", pending: 1, overdue: 0, other: 0, more: 0, rows: [{ category: "kea_reservations", key: "192.0.2.50", status: "sync_pending" }] },
    ],
  },
  risks: [{ code: "hasync_partner_restarts_dns", params: { service: "unbound", receivers: "fw-b" } }],
  warnings: [{ code: "hasync_copies_all_dns", params: { items: "kea, rules" } }], blocks: [], requires_acknowledgement: true, can_execute: true, ...over,
});
const result = (over: Record<string, unknown> = {}) => ({
  status: "applied", item: "unbound", service: "unbound", receivers: ["fw-b"], partner_state: { "fw-b": "running" }, backup_ids: { "fw-b": "b.xml" }, verified: true, mismatches: [],
  effect: { arrived: true, remaining: [], remaining_count: 0, answers: [{ host: "fw-b", name: "app.example.com", type: "A", answered: true }], reasons: [] }, ...over,
});

beforeEach(() => {
  document.body.replaceChildren();
  held.operate = true;
  previewHaSync.mockReset();
  executeHaSync.mockReset();
  server.plan = plan();
  server.result = result();
  previewHaSync.mockImplementation(() => Promise.resolve(server.plan));
  executeHaSync.mockImplementation(() => Promise.resolve(server.result));
});

async function run() {
  render(<SyncDialog hostId="h1" hostName="fw-a" item="unbound" onClose={() => {}} />);
  await screen.findByRole("button", { name: "hasync.apply" });
  fireEvent.click(screen.getByRole("checkbox"));
  fireEvent.change(screen.getByRole("textbox"), { target: { value: "fw-a" } });
  fireEvent.click(screen.getByRole("button", { name: "hasync.apply" }));
  return await screen.findByTestId("hasync-result");
}

describe("the Unbound sync dialog", () => {
  it("asks for the unbound item, uses its own wording and names what is pending per area, keys only", async () => {
    render(<SyncDialog hostId="h1" hostName="fw-a" item="unbound" onClose={() => {}} />);
    const dialog = await screen.findByTestId("hasync-dialog");
    await within(dialog).findByTestId("hasync-pending");
    expect(previewHaSync).toHaveBeenCalledWith("h1", "unbound");
    expect(dialog).toHaveTextContent("hasync.unbound.intro");
    const dns = screen.getByTestId("hasync-area-dnsresolver");
    expect(dns).toHaveTextContent("app.example.com (network.compare.fmt.typeOf, hasync.pending.status.sync_pending)");
    expect(dns).toHaveTextContent("old.example.com (network.compare.fmt.typeOf, hasync.pending.status.sync_overdue)");
    expect(dns).toHaveTextContent("hasync.pending.status.sync_overdue");
    expect(dns).toHaveTextContent("hasync.pending.more");
    expect(screen.getByTestId("hasync-area-kea")).toHaveTextContent("192.0.2.50");
    expect(screen.getByTestId("hasync-pending")).toHaveTextContent("hasync.pending.unlisted");
    expect(dialog).toHaveTextContent("network.risks.hasync_partner_restarts_dns");
    expect(dialog).toHaveTextContent("network.warnings.hasync_copies_all_dns");
  });

  it("says when the comparison could not be read, and when nothing waits", async () => {
    server.plan = plan({ pending: { readable: false, areas: [], unlisted: [] } });
    const first = render(<SyncDialog hostId="h1" hostName="fw-a" item="unbound" onClose={() => {}} />);
    expect(await screen.findByTestId("hasync-pending")).toHaveTextContent("hasync.pending.unreadable");
    first.unmount();
    server.plan = plan({ pending: { readable: true, areas: [], unlisted: [] } });
    render(<SyncDialog hostId="h1" hostName="fw-a" item="unbound" onClose={() => {}} />);
    // RV33: the green box says it once; the list line "nothing waiting" (and the box around it) is gone
    expect(await screen.findByTestId("hasync-matches")).toHaveTextContent("hasync.matches");
    expect(screen.queryByTestId("hasync-pending")).toBeNull();
    expect(screen.queryByText("hasync.pending.none")).toBeNull();
  });

  it("shows no pending box when the server sent none (Kea and the relay before this version)", async () => {
    server.plan = plan({ pending: undefined });
    render(<SyncDialog hostId="h1" hostName="fw-a" item="unbound" onClose={() => {}} />);
    await screen.findByRole("button", { name: "hasync.apply" });
    expect(screen.queryByTestId("hasync-pending")).toBeNull();
  });

  it("says that the change arrived, with the answer of the partner's resolver", async () => {
    const out = await run();
    expect(executeHaSync).toHaveBeenCalledWith("h1", "unbound", "t".repeat(64), true, ["hasync_partner_restarts_dns"]);
    expect(out).toHaveTextContent("hasync.unbound.verified");
    expect(screen.getByTestId("hasync-effect")).toHaveTextContent("hasync.effect.arrived");
    expect(screen.getByTestId("hasync-effect-answers")).toHaveTextContent("hasync.effect.answer.yes");
    expect(screen.queryByTestId("hasync-effect-remaining")).toBeNull();
    expect(out).not.toHaveTextContent("hasync.unbound.mismatch");
  });

  it("says that it did not arrive, names the rows that still differ and the name that is not answered", async () => {
    server.result = result({
      status: "unverified", verified: false, mismatches: ["sync_not_arrived"],
      effect: { arrived: false, remaining: [{ category: "dns_hosts", key: "app.example.com|A", status: "sync_pending" }], remaining_count: 1,
        answers: [{ host: "fw-b", name: "app.example.com", type: "A", answered: false }, { host: "fw-b", name: "b.example.com", type: "A", answered: null }], reasons: ["still_different", "not_answered"] },
    });
    const out = await run();
    expect(screen.getByTestId("hasync-effect")).toHaveTextContent("hasync.effect.notArrived");
    expect(screen.getByTestId("hasync-effect-remaining")).toHaveTextContent("app.example.com (network.compare.fmt.typeOf)");
    const answers = screen.getByTestId("hasync-effect-answers");
    expect(answers).toHaveTextContent("hasync.effect.answer.no");
    expect(answers).toHaveTextContent("hasync.effect.answer.unknown");
    expect(out).toHaveTextContent("hasync.unbound.notVerified");
    expect(out).not.toHaveTextContent("hasync.unbound.mismatch");      // the service runs: the text about a stopped service would be wrong
  });

  it("an unreadable comparison is 'not checked', not a failure; a stopped service has its own text", async () => {
    server.result = result({ effect: { arrived: null, remaining: [], remaining_count: 0, answers: [], reasons: ["drift_unreadable"] } });
    const out = await run();
    expect(screen.getByTestId("hasync-effect")).toHaveTextContent("hasync.effect.unknown");
    expect(screen.getByTestId("hasync-effect")).toHaveTextContent("hasync.effect.unreadable");
    expect(out).toHaveTextContent("hasync.unbound.verified");
  });

  it("a stopped resolver on the partner shows the service text", async () => {
    server.result = result({ status: "unverified", verified: false, partner_state: { "fw-b": "stopped" }, mismatches: ["unbound_stopped:fw-b"] });
    const out = await run();
    expect(out).toHaveTextContent("hasync.unbound.mismatch");
  });

  it("the block of a receiver names the item (Unbound, Dnsmasq) and the texts exist for both", async () => {
    const t = (k: string, p?: Record<string, string>) => (p ? `${k}:${JSON.stringify(p)}` : k);
    const b = (code: string, params: Record<string, unknown>) => ({ code, params }) as never;
    expect(blockText(t, b("hasync_not_source", { role: "none", item: "unbound" }))).toBe("network.blocks.hasync_not_source_unbound");
    expect(blockText(t, b("hasync_not_source", { role: "unknown", item: "dnsmasq" }))).toBe("network.blocks.hasync_not_source_unknown_dnsmasq");
    expect(blockText(t, b("hasync_not_source", { role: "receiver", source: "fw-b", item: "unbound" }))).toContain("network.blocks.hasync_not_source_receiver_unbound");
    expect(blockText(t, b("hasync_no_receiver", { item: "dnsmasq" }))).toBe("network.blocks.hasync_no_receiver_dnsmasq");
    expect(syncKey("unbound", "title")).toBe("hasync.unbound.title");
    expect(syncKey("dnsmasq", "state.running")).toBe("hasync.dnsmasq.state.running");
  });
});

describe("the note after a change", () => {
  it("names the partner and what it lacks, and the button opens the sync dialog of that item", async () => {
    render(<HaSyncNotice hostId="h1" hostName="fw-a" hints={[{ item: "unbound", receivers: ["fw-b"] }]} />);
    const note = screen.getByTestId("hasync-notice");
    expect(note).toHaveTextContent("hasync.notice.title");
    expect(note).toHaveTextContent("hasync.notice.text");
    fireEvent.click(screen.getByRole("button", { name: "hasync.syncNow" }));
    await screen.findByTestId("hasync-dialog");
    expect(previewHaSync).toHaveBeenCalledWith("h1", "unbound");
  });

  it("one button per item, nothing without a hint, no button without the right to operate", () => {
    const { unmount } = render(<HaSyncNotice hostId="h1" hostName="fw-a" hints={[{ item: "unbound", receivers: ["fw-b"] }, { item: "kea", receivers: ["fw-b"] }]} />);
    expect(screen.getAllByRole("button", { name: "hasync.syncNow" })).toHaveLength(2);
    unmount();
    held.operate = false;
    render(<HaSyncNotice hostId="h1" hostName="fw-a" hints={[{ item: "unbound", receivers: ["fw-b"] }]} />);
    expect(screen.getByTestId("hasync-notice")).toBeInTheDocument();
    expect(screen.queryByRole("button")).toBeNull();
  });

  it.each([[null], [undefined], [[]]])("shows nothing for %j", (hints) => {
    render(<HaSyncNotice hostId="h1" hostName="fw-a" hints={hints as never} />);
    expect(screen.queryByTestId("hasync-notice")).toBeNull();
  });
});

describe("RV18a: the note and the dialogs around the sync", () => {
  it("F-8: an entry the sync will REMOVE from the partner says so instead of 'waiting'", async () => {
    server.plan = plan({ pending: { readable: true, unlisted: [], areas: [{ item: "dnsresolver", pending: 2, overdue: 0, other: 0, more: 0, rows: [
      { category: "dns_hosts", key: "gone.example.com|A", status: "sync_pending", removed: true }, { category: "dns_hosts", key: "new.example.com|A", status: "sync_pending", removed: false }] }] } });
    render(<SyncDialog hostId="h1" hostName="fw-a" item="unbound" onClose={() => {}} />);
    const area = await screen.findByTestId("hasync-area-dnsresolver");
    expect(area).toHaveTextContent("gone.example.com (network.compare.fmt.typeOf, hasync.pending.toRemove)");
    expect(area).toHaveTextContent("new.example.com (network.compare.fmt.typeOf, hasync.pending.status.sync_pending)");
    expect(area).not.toHaveTextContent("gone.example.com (network.compare.fmt.typeOf, hasync.pending.status");
  });

  it("F-7: the note tells the dialog around it whether a sync is still waiting, so the line 'use the button in the note above' can go after the sync", async () => {
    const onWaiting = vi.fn();
    render(<HaSyncNotice hostId="h1" hostName="fw-a" hints={[{ item: "unbound", receivers: ["fw-b"] }]} onWaiting={onWaiting} />);
    expect(onWaiting).toHaveBeenLastCalledWith(true);
    fireEvent.click(screen.getByRole("button", { name: "hasync.syncNow" }));
    await screen.findByRole("button", { name: "hasync.apply" });
    fireEvent.click(screen.getByRole("checkbox"));
    fireEvent.change(screen.getByRole("textbox"), { target: { value: "fw-a" } });
    fireEvent.click(screen.getByRole("button", { name: "hasync.apply" }));
    await screen.findByTestId("hasync-result");
    await waitFor(() => expect(onWaiting).toHaveBeenLastCalledWith(false));
  });

  it("F-7: a change the automatic sync already carried over is not 'waiting' either", () => {
    const onWaiting = vi.fn();
    render(<HaSyncNotice hostId="h1" hostName="fw-a" hints={[{ item: "unbound", receivers: ["fw-b"], auto: { status: "applied", reason: null } } as never]} onWaiting={onWaiting} />);
    expect(onWaiting).toHaveBeenLastCalledWith(false);
  });
});

describe("the standing line on the DNS page and in the comparison", () => {
  const row = (category: string, status: string, receivers: string[] = ["fw-b"]) => ({ category, key: `${category}-k`, status, sync_receivers: receivers });

  it("counts the rows per item that wait on the source, overdue ones separately", () => {
    const rows = [row("dns_hosts", "sync_pending"), row("dns_forwards", "sync_overdue"), row("kea_subnets", "sync_pending"), row("dhcp_hosts", "sync_pending")];
    const areas = waitingForSync(rows, "fw-a");
    expect(areas.map((a) => [a.item, a.count, a.overdue, a.receivers])).toEqual([["unbound", 2, 1, ["fw-b"]], ["kea", 1, 0, ["fw-b"]], ["dnsmasq", 1, 0, ["fw-b"]]]);
  });

  it("is empty for the receiver, for rows that are not waiting and for categories no item carries", () => {
    expect(waitingForSync([row("dns_hosts", "sync_pending")], "fw-b")).toEqual([]);
    expect(waitingForSync([row("dns_hosts", "missing"), row("dns_hosts", "different")], "fw-a")).toEqual([]);
    expect(waitingForSync([row("interfaces", "sync_pending"), row("vlans", "sync_overdue")], "fw-a")).toEqual([]);
    expect(waitingForSync([row("dns_hosts", "sync_pending", [])], "fw-a")).toEqual([]);
    expect(Object.keys(ITEM_OF_CATEGORY).sort()).toEqual(["dhcp_hosts", "dhcp_ranges", "dns_forwards", "dns_hosts", "kea_ha", "kea_reservations", "kea_subnets"]);
  });

  it("the banner has one line and one button per item; it is red when something is overdue and silent without rows", async () => {
    const { unmount } = render(<HaSyncBanner hostId="h1" hostName="fw-a" areas={[{ item: "unbound", count: 2, overdue: 1, receivers: ["fw-b"] }, { item: "kea", count: 1, overdue: 0, receivers: ["fw-b"] }]} />);
    const banner = screen.getByTestId("hasync-banner");
    expect(banner.className).toContain("red");
    expect(screen.getByTestId("hasync-banner-unbound")).toHaveTextContent("hasync.banner.text");
    expect(screen.getByTestId("hasync-banner-unbound")).toHaveTextContent("hasync.banner.overdue");
    expect(screen.getByTestId("hasync-banner-kea")).not.toHaveTextContent("hasync.banner.overdue");
    fireEvent.click(within(screen.getByTestId("hasync-banner-kea")).getByRole("button", { name: "hasync.syncNow" }));
    await screen.findByTestId("hasync-dialog");
    expect(previewHaSync).toHaveBeenCalledWith("h1", "kea");
    unmount();
    render(<HaSyncBanner hostId="h1" hostName="fw-a" areas={[{ item: "unbound", count: 1, overdue: 0, receivers: ["fw-b"] }]} />);
    expect(screen.getByTestId("hasync-banner").className).toContain("amber");
    document.body.replaceChildren();
    render(<HaSyncBanner hostId="h1" hostName="fw-a" areas={[]} />);
    expect(screen.queryByTestId("hasync-banner")).toBeNull();
  });

  it("on a read-only page the line is shown but has no button (review 1.46 K8)", () => {
    render(<HaSyncBanner hostId="h1" hostName="fw-a" readOnly areas={[{ item: "unbound", count: 1, overdue: 0, receivers: ["fw-b"] }]} />);
    expect(screen.getByTestId("hasync-banner-unbound")).toHaveTextContent("hasync.banner.text");
    expect(screen.queryByRole("button")).toBeNull();
  });
});

describe("the texts exist in both languages", () => {
  const keys = [
    "hasync.syncNow", "hasync.what.unbound", "hasync.what.dnsmasq", "hasync.what.kea", "hasync.what.dhcrelay", "hasync.notice.title", "hasync.notice.text", "hasync.banner.text", "hasync.banner.overdue",
    "hasync.pending.title", "hasync.pending.none", "hasync.pending.unreadable", "hasync.pending.counts", "hasync.pending.more", "hasync.pending.unlisted",
    "hasync.pending.status.sync_pending", "hasync.pending.status.sync_overdue", "hasync.pending.status.missing", "hasync.pending.status.different",
    "hasync.effect.arrived", "hasync.effect.notArrived", "hasync.effect.unknown", "hasync.effect.unreadable", "hasync.effect.answer.yes", "hasync.effect.answer.no", "hasync.effect.answer.unknown",
    "network.service.unbound", "network.risks.hasync_partner_restarts_dns", "network.warnings.hasync_copies_all_dns",
    ...["unbound", "dnsmasq"].flatMap((i) => [
      ...["title", "button", "buttonHint", "intro", "ack", "verified", "notVerified", "partnerState", "mismatch", "state.running", "state.stopped", "state.disabled", "state.unknown"].map((k) => `hasync.${i}.${k}`),
      ...["hasync_not_source", "hasync_not_source_receiver", "hasync_not_source_unknown", "hasync_no_receiver"].map((k) => `network.blocks.${k}_${i}`),
    ]),
  ];
  it.each(["en", "de"] as const)("every new key has a text (%s)", (language) => {
    const missing = keys.filter((k) => translate(language, k) === k);
    expect(missing).toEqual([]);
  });

  it.each(["en", "de"] as const)("the plural texts are singular for one (%s)", (language) => {
    const one = translateCount(language, "hasync.banner.text", 1, { count: "1", what: "x", partners: "y", host: "z" });
    const many = translateCount(language, "hasync.banner.text", 3, { count: "3", what: "x", partners: "y", host: "z" });
    expect(one).not.toBe(many);
    expect(one).not.toContain("(n)");
    expect(translateCount(language, "hasync.effect.stillDifferent", 1, { count: "1" })).not.toBe(translateCount(language, "hasync.effect.stillDifferent", 2, { count: "2" }));
  });

  it("the new texts use no dash as a style device", () => {
    for (const language of ["en", "de"] as const) {
      for (const k of keys) {
        const text = translate(language, k);
        expect(text).not.toMatch(/ — | – /);
      }
    }
  });
});
