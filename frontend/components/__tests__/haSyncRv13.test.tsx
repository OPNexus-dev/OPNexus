import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

// RV13 (found on prod): several DNS records one after the other on a CARP pair. After "Sync now" in the amber box of the result dialog and a positive confirmation, the
// box said "not synced yet" again, and the standing line at the top of the DNS page stayed until something else read the rows again. The server is mocked.
const held = vi.hoisted(() => ({ operate: true }));
const server = vi.hoisted(() => ({ result: {} as Record<string, unknown> }));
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

import { DROP_HIDE_MS, HaSyncBanner, HaSyncNotice, RECHECK_MS } from "@/components/network/HaSyncNow";

const plan = () => ({
  token: "t".repeat(64), item: "unbound", service: "unbound", host_id: "h1", host_name: "fw-a", receivers: ["fw-b"], ticked: ["dnsresolver"], pending: null,
  risks: [], warnings: [], blocks: [], requires_acknowledgement: false, can_execute: true,
});
const result = (over: Record<string, unknown> = {}) => ({
  status: "applied", item: "unbound", service: "unbound", receivers: ["fw-b"], partner_state: { "fw-b": "running" }, backup_ids: {}, verified: true, mismatches: [],
  effect: { arrived: true, remaining: [], remaining_count: 0, answers: [], reasons: [] }, ...over,
});
const unverified = () => result({
  status: "unverified", verified: false, mismatches: ["still_different"],
  effect: { arrived: false, remaining: [{ category: "dns_hosts", key: "b.example.com|A" }], remaining_count: 1, answers: [], reasons: ["still_different"] },
});
const hints = [{ item: "unbound" as const, receivers: ["fw-b"] }];

beforeEach(() => {
  document.body.replaceChildren();
  held.operate = true;
  previewHaSync.mockReset();
  executeHaSync.mockReset();
  previewHaSync.mockImplementation(() => Promise.resolve(plan()));
  server.result = result();
  executeHaSync.mockImplementation(() => Promise.resolve(server.result));
});
afterEach(() => vi.useRealTimers());

function closeResult() {
  fireEvent.click(within(screen.getByTestId("hasync-result")).getByRole("button", { name: "common.close" }));
}

async function syncFromNotice() {
  fireEvent.click(screen.getByRole("button", { name: "hasync.syncNow" }));
  const apply = await screen.findByRole("button", { name: "hasync.apply" });
  await waitFor(() => expect(apply).not.toBeDisabled());
  fireEvent.click(apply);
  await screen.findByTestId("hasync-result");
}

describe("the amber box after a sync that was started from it", () => {
  it("is replaced by the green line when the sync was verified, and the button is gone", async () => {
    render(<HaSyncNotice hostId="h1" hostName="fw-a" hints={hints} />);
    expect(screen.getByTestId("hasync-notice")).toBeInTheDocument();
    await syncFromNotice();
    closeResult();
    expect(screen.queryByTestId("hasync-notice")).toBeNull();
    expect(screen.getByTestId("hasync-synced-unbound")).toHaveTextContent("hasync.notice.syncedNow");
    expect(screen.getByTestId("hasync-effect")).toHaveTextContent("hasync.effect.arrived");
    expect(screen.queryByRole("button", { name: "hasync.syncNow" })).toBeNull();
  });

  it("is already green while the result dialog is still open (the result stays until the person closes it)", async () => {
    render(<HaSyncNotice hostId="h1" hostName="fw-a" hints={hints} />);
    await syncFromNotice();
    expect(screen.getByTestId("hasync-result")).toBeInTheDocument();
    expect(screen.queryByTestId("hasync-notice")).toBeNull();
    expect(screen.getByTestId("hasync-synced-unbound")).toBeInTheDocument();
  });

  it("stays amber after an unverified sync, names the new outcome instead of the old text and offers the button again", async () => {
    server.result = unverified();
    render(<HaSyncNotice hostId="h1" hostName="fw-a" hints={hints} />);
    expect(screen.getByTestId("hasync-notice")).toHaveTextContent("hasync.notice.text");
    await syncFromNotice();
    closeResult();
    const box = screen.getByTestId("hasync-notice");
    expect(box).not.toHaveTextContent("hasync.notice.text");
    expect(screen.getByTestId("hasync-ran-problem-unbound")).toHaveTextContent("hasync.notice.notVerifiedNow");
    expect(screen.getByTestId("hasync-effect-remaining")).toHaveTextContent("hasync.effect.stillDifferent");
    expect(screen.queryByTestId("hasync-synced-unbound")).toBeNull();
    expect(screen.getByRole("button", { name: "hasync.syncNow" })).not.toBeDisabled();
  });

  it("a second sync that is verified turns an amber box green", async () => {
    server.result = unverified();
    render(<HaSyncNotice hostId="h1" hostName="fw-a" hints={hints} />);
    await syncFromNotice();
    closeResult();
    server.result = result();
    await syncFromNotice();
    closeResult();
    expect(screen.queryByTestId("hasync-notice")).toBeNull();
    expect(screen.getByTestId("hasync-synced-unbound")).toBeInTheDocument();
  });

  it("the button cannot be pressed twice: it is not offered after a verified sync and is disabled while the dialog is open", async () => {
    render(<HaSyncNotice hostId="h1" hostName="fw-a" hints={hints} />);
    fireEvent.click(screen.getByRole("button", { name: "hasync.syncNow" }));
    expect(screen.getByRole("button", { name: "hasync.syncNow" })).toBeDisabled();
    await screen.findByRole("button", { name: "hasync.apply" });
  });

  it("tells the page behind it to read again when the sync returns and when its dialog is closed", async () => {
    const onSynced = vi.fn();
    render(<HaSyncNotice hostId="h1" hostName="fw-a" hints={hints} onSynced={onSynced} />);
    await syncFromNotice();
    expect(onSynced).toHaveBeenCalledTimes(1);
    closeResult();
    expect(onSynced).toHaveBeenCalledTimes(2);
  });

  it("a note without a sync from the box says nothing to the page", () => {
    const onSynced = vi.fn();
    render(<HaSyncNotice hostId="h1" hostName="fw-a" hints={hints} onSynced={onSynced} />);
    expect(onSynced).not.toHaveBeenCalled();
  });
});

describe("the standing line (HaSyncBanner) after a sync", () => {
  const areas = [{ item: "unbound" as const, count: 2, overdue: 0, receivers: ["fw-b"] }];

  async function runBanner(onDone: () => void) {
    render(<HaSyncBanner hostId="h1" hostName="fw-a" areas={areas} onDone={onDone} />);
    await syncFromNotice();
  }

  it("reads the rows again at once, when the dialog is closed, and once more after a pause when the sync was verified", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const onDone = vi.fn();
    await runBanner(onDone);
    expect(onDone).toHaveBeenCalledTimes(1);
    closeResult();
    expect(onDone).toHaveBeenCalledTimes(2);
    expect(screen.queryByTestId("hasync-result")).toBeNull();
    await act(async () => { vi.advanceTimersByTime(RECHECK_MS + 50); });
    expect(onDone).toHaveBeenCalledTimes(3);
  });

  it("drops the amber line of the item at once when the verified result says everything arrived, without waiting for the next read (RV18b F-1)", async () => {
    const onDone = vi.fn();      // the page's own read is slow or still shows the old rows: the prop does not change
    await runBanner(onDone);
    expect(screen.queryByTestId("hasync-banner")).toBeNull();
    expect(screen.getByTestId("hasync-result")).toBeInTheDocument();
  });

  it("drops the line also while the partner's resolver does not answer for the new names yet: the rows that waited for the sync are gone (RV21a F-1)", async () => {
    server.result = result({ effect: { arrived: false, remaining: [], remaining_count: 0, answers: [{ host: "fw-b", name: "b.example.com", type: "A", answered: false }], reasons: ["not_answered"] } });
    await runBanner(vi.fn());
    expect(screen.queryByTestId("hasync-banner")).toBeNull();
  });

  it("reads again 1.2 s after a verified sync, not 3 s (RV21a F-1)", () => {
    expect(RECHECK_MS).toBeLessThanOrEqual(1500);
  });

  it("keeps the line when the result is verified but rows are left (RV18b F-1)", async () => {
    server.result = result({ effect: { arrived: true, remaining: [{ category: "dns_hosts", key: "b.example.com|A", status: "sync_pending" }], remaining_count: 1, answers: [], reasons: [] } });
    await runBanner(vi.fn());
    expect(screen.getByTestId("hasync-banner")).toBeInTheDocument();
  });

  it("keeps the line after a sync that could not be verified (RV18b F-1)", async () => {
    server.result = unverified();
    await runBanner(vi.fn());
    expect(screen.getByTestId("hasync-banner")).toBeInTheDocument();
  });

  it("shows the line again after the hiding time when the reads still find rows waiting (new changes) (RV18b F-1)", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    await runBanner(vi.fn());
    expect(screen.queryByTestId("hasync-banner")).toBeNull();
    await act(async () => { vi.advanceTimersByTime(DROP_HIDE_MS + 50); });
    expect(screen.getByTestId("hasync-banner")).toBeInTheDocument();
  });

  it("does not read again after a pause when the sync was not verified", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    server.result = unverified();
    const onDone = vi.fn();
    await runBanner(onDone);
    closeResult();
    await act(async () => { vi.advanceTimersByTime(RECHECK_MS + 50); });
    expect(onDone).toHaveBeenCalledTimes(2);
  });

  it("closing a dialog in which nothing ran reads nothing", async () => {
    const onDone = vi.fn();
    render(<HaSyncBanner hostId="h1" hostName="fw-a" areas={areas} onDone={onDone} />);
    fireEvent.click(screen.getByRole("button", { name: "hasync.syncNow" }));
    fireEvent.click(await screen.findByRole("button", { name: "common.cancel" }));
    expect(onDone).not.toHaveBeenCalled();
  });

  it("keeps the result dialog when the line goes (F-K1)", async () => {
    const { rerender } = render(<HaSyncBanner hostId="h1" hostName="fw-a" areas={areas} onDone={() => {}} />);
    await syncFromNotice();
    rerender(<HaSyncBanner hostId="h1" hostName="fw-a" areas={[]} onDone={() => {}} />);
    expect(screen.queryByTestId("hasync-banner")).toBeNull();
    expect(screen.getByTestId("hasync-result")).toBeInTheDocument();
  });
});

describe("RV23 F-1: a sync started from the notice in the result dialog takes the standing line of the page behind it away at once", () => {
  const areas = [{ item: "unbound" as const, count: 2, overdue: 0, receivers: ["fw-b"] }];

  async function syncFromBox() {
    fireEvent.click(within(screen.getByTestId("hasync-notice")).getByRole("button", { name: "hasync.syncNow" }));
    const apply = await screen.findByRole("button", { name: "hasync.apply" });
    await waitFor(() => expect(apply).not.toBeDisabled());
    fireEvent.click(apply);
    await screen.findByTestId("hasync-result");
  }

  it("drops the line when the verified result says everything arrived (no read of the page needed)", async () => {
    render(<><HaSyncBanner hostId="h1" hostName="fw-a" areas={areas} onDone={vi.fn()} /><HaSyncNotice hostId="h1" hostName="fw-a" hints={hints} /></>);
    expect(screen.getByTestId("hasync-banner")).toBeInTheDocument();
    await syncFromBox();
    expect(screen.queryByTestId("hasync-banner")).toBeNull();
  });

  it("keeps the line after a sync that did not check out", async () => {
    server.result = unverified();
    render(<><HaSyncBanner hostId="h1" hostName="fw-a" areas={areas} onDone={vi.fn()} /><HaSyncNotice hostId="h1" hostName="fw-a" hints={hints} /></>);
    await syncFromBox();
    expect(screen.getByTestId("hasync-banner")).toBeInTheDocument();
  });

  it("does not touch the line of another firewall", async () => {
    render(<><HaSyncBanner hostId="other" hostName="fw-z" areas={areas} onDone={vi.fn()} /><HaSyncNotice hostId="h1" hostName="fw-a" hints={hints} /></>);
    await syncFromBox();
    expect(screen.getByTestId("hasync-banner")).toBeInTheDocument();
  });
});

describe("the footer of the sync dialog (RV35)", () => {
  it("is pinned to the bottom of the scrolling dialog body, so Cancel and Copy now stay in view on a long dialog", async () => {
    render(<HaSyncNotice hostId="h1" hostName="fw-a" hints={hints} />);
    fireEvent.click(screen.getByRole("button", { name: "hasync.syncNow" }));
    const apply = await screen.findByRole("button", { name: "hasync.apply" });
    const footer = screen.getByTestId("hasync-footer");
    expect(footer.className).toContain("sticky");
    expect(footer.className).toContain("bottom-0");
    expect(within(footer).getByRole("button", { name: "common.cancel" })).toBeInTheDocument();
    expect(footer).toContainElement(apply);
  });
});
