import { render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { IdsFleet, IdsState } from "@/lib/plugins";

// RV39: the IDS overview shows how old its read is and reads the firewalls again once when the cached read is older than a few minutes or than a finished roll-out.
const getIdsFleet = vi.fn();
const listIdsRollouts = vi.fn();
vi.mock("@/lib/api", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/api")>()),
  api: {
    getIdsFleet: (...a: unknown[]) => getIdsFleet(...a),
    listIdsProfiles: () => Promise.resolve([]),
    listIdsRollouts: (...a: unknown[]) => listIdsRollouts(...a),
    me: () => Promise.resolve({ permissions: [] }),
  },
}));
vi.mock("@/components/LanguageProvider", () => ({
  useLanguage: () => ({
    language: "en", locale: "en-GB", setLanguage: () => {},
    t: (key: string, params?: Record<string, string | number>) => (params ? `${key} ${Object.values(params).join("|")}` : key),
    ts: (s: string) => s,
    errorMessage: (_e: unknown, fallback = "common.requestFailed") => fallback,
  }),
}));
vi.mock("next/navigation", () => ({ useRouter: () => ({ push: vi.fn(), replace: vi.fn() }), usePathname: () => "/ids" }));

import IdsOverviewPage from "@/app/ids/page";
import { idsReadIsStale } from "@/lib/plugins";

const minutesAgo = (n: number) => new Date(Date.now() - n * 60_000).toISOString();
const state = (fetched_at: string | null): IdsState => ({
  host_id: "a", host_name: "fw-a", cluster_name: null, status: "ok", privilege: null, fetched_at,
  sections: { service: "ok", settings: "ok", rulesets: "ok", policies: "ok", rules: "ok" }, partial: false, reasons: {}, service: "running", enabled: true, mode: "ids", mode_name: "pcap",
  interfaces: ["WAN"], promiscuous: false, pattern_matcher: "Vectorscan", detect_profile: "Medium", update_scheduled: true, rulesets: [], rulesets_total: 3, rulesets_enabled: 1, rulesets_not_downloaded: 0,
  rules_updated: null, rules_age_days: null, rules_enabled: 0, policies_total: 0, policies_enabled: 0, policies_drop: 0,
});
const fleet = (fetched_at: string | null): IdsFleet => ({ hosts: [state(fetched_at)], findings: [], privilege: "page-services-ids", stale_days: 7 });
const finished = (finished_at: string | null) => ({ jobs: [{ id: "j1", status: "done", finished_at, profile_name: "p", items: [] }] });

beforeEach(() => {
  getIdsFleet.mockReset();
  listIdsRollouts.mockReset();
  listIdsRollouts.mockResolvedValue({ jobs: [] });
});

describe("idsReadIsStale", () => {
  const now = Date.parse("2026-12-24T12:00:00Z");
  it("is true for a read older than a few minutes, or older than the newest finished roll-out", () => {
    expect(idsReadIsStale("2026-12-24T11:50:00Z", null, now)).toBe(true);
    expect(idsReadIsStale("2026-12-24T11:59:00Z", "2026-12-24T11:59:30Z", now)).toBe(true);
  });
  it("is false for a recent read, for a roll-out that finished before it, and when nothing was read", () => {
    expect(idsReadIsStale("2026-12-24T11:59:00Z", null, now)).toBe(false);
    expect(idsReadIsStale("2026-12-24T11:59:00Z", "2026-12-24T11:58:00Z", now)).toBe(false);
    expect(idsReadIsStale(null, "2026-12-24T11:58:00Z", now)).toBe(false);
  });
});

describe("IDS overview: age of the read", () => {
  it("shows how old the read is", async () => {
    getIdsFleet.mockResolvedValue(fleet(minutesAgo(1)));
    render(<IdsOverviewPage />);
    expect(await screen.findByTestId("ids-last-read")).toHaveTextContent("ids.overview.lastRead dashboard.minutesAgo");
    expect(getIdsFleet).toHaveBeenCalledTimes(1);
    expect(getIdsFleet).toHaveBeenCalledWith(undefined, false);
  });

  it("reads again once, fresh, when the cached read is older than the finished roll-out", async () => {
    listIdsRollouts.mockResolvedValue(finished(minutesAgo(1)));
    getIdsFleet.mockResolvedValueOnce(fleet(minutesAgo(2))).mockResolvedValue(fleet(minutesAgo(0)));
    render(<IdsOverviewPage />);
    await waitFor(() => expect(getIdsFleet).toHaveBeenCalledTimes(2));
    expect(getIdsFleet).toHaveBeenNthCalledWith(1, undefined, false);
    expect(getIdsFleet).toHaveBeenNthCalledWith(2, undefined, true);
    await waitFor(() => expect(screen.getByTestId("ids-last-read")).toHaveTextContent("dashboard.justNow"));
    expect(getIdsFleet).toHaveBeenCalledTimes(2);
  });

  it("reads again when the cached read is several minutes old, but never more than once on its own", async () => {
    getIdsFleet.mockResolvedValue(fleet(minutesAgo(9)));            // the server keeps answering with the old read (its refresh is throttled)
    render(<IdsOverviewPage />);
    await waitFor(() => expect(getIdsFleet).toHaveBeenCalledTimes(2));
    await new Promise((r) => setTimeout(r, 50));
    expect(getIdsFleet).toHaveBeenCalledTimes(2);
  });

  it("does not read twice when the read is recent and no roll-out finished after it", async () => {
    listIdsRollouts.mockResolvedValue(finished(minutesAgo(30)));
    getIdsFleet.mockResolvedValue(fleet(minutesAgo(1)));
    render(<IdsOverviewPage />);
    await screen.findByTestId("ids-last-read");
    await new Promise((r) => setTimeout(r, 50));
    expect(getIdsFleet).toHaveBeenCalledTimes(1);
  });
});
