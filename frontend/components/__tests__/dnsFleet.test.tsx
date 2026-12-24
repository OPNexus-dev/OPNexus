import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { setViewport } from "@/test/viewport";
import type { DnsFleetRow, DnsRecordRow } from "@/lib/dns";

const getDnsFleet = vi.fn();
const getDnsRecords = vi.fn();
const getDnsConsistency = vi.fn();
vi.mock("@/lib/api", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/api")>()),
  api: { getDnsFleet: (...a: unknown[]) => getDnsFleet(...a), getDnsRecords: (...a: unknown[]) => getDnsRecords(...a), getDnsConsistency: (...a: unknown[]) => getDnsConsistency(...a) },
}));
vi.mock("@/components/LanguageProvider", () => ({
  useLanguage: () => ({
    language: "en", locale: "en-GB", setLanguage: () => {},
    t: (key: string, params?: Record<string, string | number>) => (params ? `${key} ${Object.values(params).join("|")}` : key),
    ts: (s: string) => s,
    errorMessage: (_e: unknown, fallback = "common.requestFailed") => fallback,
  }),
}));

import { DnsFleet } from "@/components/network/DnsFleet";
import { ApiError } from "@/lib/api";

const row = (over: Partial<DnsFleetRow> = {}): DnsFleetRow => ({
  host_id: "h1", host_name: "fw-a", cluster_name: "pair-1", fetched_at: new Date(Date.now() - 5 * 60_000).toISOString(),
  counts: { overrides: 7, aliases: 2, forwards: 1, dot: 1, acls: 6, blocklists: 0 }, unbound_enabled: true, acl_default_action: "deny", error: null, ...over,
});
const record = (over: Partial<DnsRecordRow["override"]> = {}, host: [string, string] = ["h1", "fw-a"]): DnsRecordRow => ({
  host_id: host[0], host_name: host[1],
  override: { uuid: "o1", enabled: true, hostname: "host-a", domain: "example.test", rr: "A", server: "192.0.2.10", mx: "", mxprio: null, ttl: null, txtdata: "", addptr: false, description: "web", aliases: [], ...over },
});

beforeEach(() => {
  setViewport(1440);
  getDnsFleet.mockReset();
  getDnsRecords.mockReset();
  getDnsConsistency.mockReset();
  getDnsConsistency.mockResolvedValue({ findings: [], checked: [], unchecked: [] });
  getDnsFleet.mockResolvedValue([row(), row({ host_id: "h2", host_name: "fw-b", cluster_name: null, unbound_enabled: null, acl_default_action: null, fetched_at: null, error: "unreachable", counts: { overrides: 0, aliases: 0, forwards: 0, dot: 0, acls: 0, blocklists: 0 } })]);
  getDnsRecords.mockResolvedValue([record(), record({ uuid: "o2", hostname: "mail", server: "198.51.100.7" }, ["h2", "fw-b"])]);
});

describe("DnsFleet: consistency card", () => {
  it("shows the consistency card between the firewalls and the entries of all firewalls", async () => {
    getDnsConsistency.mockResolvedValue({ findings: [], checked: [{ host_id: "h1", host_name: "fw-a" }], unchecked: [] });
    const { container } = render(<DnsFleet onOpenHost={vi.fn()} />);
    expect(await screen.findByTestId("dns-consistency-none")).toBeInTheDocument();
    const ids = Array.from(container.querySelectorAll("[id^='dns-']")).map((el) => el.id);
    expect(ids.indexOf("dns-fleet")).toBeLessThan(ids.indexOf("dns-consistency"));
    expect(ids.indexOf("dns-consistency")).toBeLessThan(ids.indexOf("dns-records"));
  });
});

describe("DnsFleet: firewalls", () => {
  it("shows one row per firewall with its counts, the state of Unbound and when it was read", async () => {
    render(<DnsFleet onOpenHost={vi.fn()} />);
    const table = await screen.findByRole("table", { name: "network.dns.fleet.title" });
    const rows = within(table).getAllByRole("row");
    expect(rows).toHaveLength(3);   // header + two firewalls
    expect(within(rows[1]).getByText("fw-a")).toBeInTheDocument();
    expect(within(rows[1]).getByText("7")).toBeInTheDocument();
    expect(within(rows[1]).getByText("pair-1")).toBeInTheDocument();
    expect(within(rows[1]).getByText("network.dns.age.minutes 5")).toBeInTheDocument();
    expect(within(rows[2]).getByText("network.dns.fleet.unknown")).toBeInTheDocument();
    expect(within(rows[2]).getByText("network.dns.neverRead")).toBeInTheDocument();
    expect(within(rows[2]).getByText("network.dns.lastFailed")).toBeInTheDocument();
  });

  it("opens one firewall from its row action", async () => {
    const onOpenHost = vi.fn();
    render(<DnsFleet onOpenHost={onOpenHost} />);
    const table = await screen.findByRole("table", { name: "network.dns.fleet.title" });
    fireEvent.click(within(within(table).getAllByRole("row")[1]).getByRole("button", { name: "network.dns.fleet.open" }));
    expect(onOpenHost).toHaveBeenCalledWith("h1");
  });

  it("says so when there is no active firewall", async () => {
    getDnsFleet.mockResolvedValue([]);
    render(<DnsFleet onOpenHost={vi.fn()} />);
    expect(await screen.findByText("network.dns.fleet.noHosts")).toBeInTheDocument();
  });

  it("answers 403 and another failure with their own note", async () => {
    getDnsFleet.mockRejectedValue(new ApiError(403, "no", "PERMISSION_MISSING"));
    getDnsRecords.mockRejectedValue(new ApiError(403, "no", "PERMISSION_MISSING"));
    const view = render(<DnsFleet onOpenHost={vi.fn()} />);
    expect(await screen.findByTestId("dns-fleet-forbidden")).toBeInTheDocument();
    expect(await screen.findByTestId("dns-records-forbidden")).toBeInTheDocument();
    view.unmount();
    getDnsFleet.mockRejectedValue(new ApiError(500, "boom"));
    getDnsRecords.mockRejectedValue(new ApiError(500, "boom"));
    render(<DnsFleet onOpenHost={vi.fn()} />);
    expect(await screen.findByTestId("dns-fleet-failed")).toBeInTheDocument();
    expect(await screen.findByTestId("dns-records-failed")).toBeInTheDocument();
  });

  it("keeps working on a phone", async () => {
    setViewport(375, { coarse: true });
    render(<DnsFleet onOpenHost={vi.fn()} />);
    expect(await screen.findByText("fw-a")).toBeInTheDocument();
    expect(await screen.findByText("mail.example.test")).toBeInTheDocument();
  });
});

describe("DnsFleet: records of all firewalls", () => {
  it("lists the entries of all firewalls with their firewall and a count", async () => {
    render(<DnsFleet onOpenHost={vi.fn()} />);
    expect(await screen.findByText("host-a.example.test")).toBeInTheDocument();
    expect(screen.getByText("mail.example.test")).toBeInTheDocument();
    expect(screen.getByTestId("dns-records-count")).toHaveTextContent("network.dns.fleet.recordCount 2");
    expect(getDnsRecords).toHaveBeenCalledWith("");
  });

  it("shows alias names under the record", async () => {
    getDnsRecords.mockResolvedValue([record({ aliases: [{ uuid: "a1", enabled: true, hostname: "www", domain: "example.test", description: "" }] })]);
    render(<DnsFleet onOpenHost={vi.fn()} />);
    expect(await screen.findByText("network.dns.aliasLine www.example.test")).toBeInTheDocument();
  });

  it("asks the server with the search text and shows the hits", async () => {
    render(<DnsFleet onOpenHost={vi.fn()} />);
    await screen.findByText("host-a.example.test");
    getDnsRecords.mockResolvedValue([record({ uuid: "o2", hostname: "mail", server: "198.51.100.7" }, ["h2", "fw-b"])]);
    fireEvent.change(screen.getByRole("searchbox", { name: "network.dns.fleet.search" }), { target: { value: " mail " } });
    await waitFor(() => expect(getDnsRecords).toHaveBeenLastCalledWith("mail"));
    await waitFor(() => expect(screen.queryByText("host-a.example.test")).not.toBeInTheDocument());
    expect(screen.getByText("mail.example.test")).toBeInTheDocument();
  });

  it("says no entries were found for a search without hits, and a different text for an empty fleet", async () => {
    render(<DnsFleet onOpenHost={vi.fn()} />);
    await screen.findByText("host-a.example.test");
    getDnsRecords.mockResolvedValue([]);
    fireEvent.change(screen.getByRole("searchbox", { name: "network.dns.fleet.search" }), { target: { value: "zzz" } });
    expect(await screen.findByText("network.dns.fleet.noMatch")).toBeInTheDocument();
  });

  it("says there are no entries yet when nothing was searched for", async () => {
    getDnsRecords.mockResolvedValue([]);
    render(<DnsFleet onOpenHost={vi.fn()} />);
    expect(await screen.findByText("network.dns.fleet.noRecords")).toBeInTheDocument();
  });

  it("warns when the server's limit of 500 is reached", async () => {
    getDnsRecords.mockResolvedValue(Array.from({ length: 500 }, (_, i) => record({ uuid: `o${i}`, hostname: `h${i}` })));
    render(<DnsFleet onOpenHost={vi.fn()} />);
    expect(await screen.findByTestId("dns-records-limit")).toHaveTextContent("network.dns.fleet.limit 500");
  });
});

describe("DnsFleet: a sub-page of its own (1.47, A-16; it replaced the switch 'This firewall / All firewalls')", () => {
  it("is a named section with its three cards and no heading with the tab's name", async () => {
    render(<DnsFleet onOpenHost={vi.fn()} />);
    const page = screen.getByTestId("dns-page-fleet");
    expect(page).toHaveAccessibleName("network.subpages.dns.fleet");
    expect(screen.queryByRole("heading", { name: "network.subpages.dns.fleet" })).not.toBeInTheDocument();
    await screen.findByText("fw-b");
    expect(["dns-fleet", "dns-consistency", "dns-records"].every((id) => page.querySelector(`#${id}`))).toBe(true);
  });
});
