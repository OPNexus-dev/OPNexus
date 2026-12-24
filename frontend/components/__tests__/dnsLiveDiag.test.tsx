import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { DnsLiveDiag } from "@/components/network/DnsLiveDiag";
import type { HostNetwork } from "@/lib/api";
import type { HostDns } from "@/lib/dns";
import { liveCheckBase, liveCheckKey } from "@/lib/dnsDiag";
import type { DnsLiveCheck, DnsLocalData, DnsUpstreams } from "@/lib/dnsDiag";
import { forgetPermissions } from "@/lib/usePermissions";

let held: string[];
const getDnsUpstreams = vi.fn();
const getDnsLocalData = vi.fn();
vi.mock("@/lib/api", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/api")>()),
  api: {
    me: () => Promise.resolve({ authenticated: true, role: "custom", permissions: held, read_only: true }),
    getDnsUpstreams: (...a: unknown[]) => getDnsUpstreams(...a),
    getDnsLocalData: (...a: unknown[]) => getDnsLocalData(...a),
  },
}));

const network = { host_id: "h1", host_name: "fw" } as unknown as HostNetwork;
const dns = { host_id: "h1", host_name: "fw", overrides: [], forwards: [], error: null } as unknown as HostDns;
const props = { network, onChange: vi.fn(), readOnly: false, dns, reloadKey: 0 };

const upstreams = (over: Partial<DnsUpstreams> = {}): DnsUpstreams => ({
  host_id: "h1", status: "ok",
  rows: [
    { address: "198.51.100.53", kind: "dot", domain: "", known: true, state: "ok", rtt_ms: 40, ttl_s: 300 },
    { address: "203.0.113.53", kind: "forward", domain: "", known: true, state: "lame", rtt_ms: 75, ttl_s: 120 },
    { address: "192.0.2.77", kind: "dot", domain: "", known: false, state: "unknown", rtt_ms: null, ttl_s: null },
  ],
  ...over,
});

beforeEach(() => {
  forgetPermissions();
  held = ["hosts.read"];
  getDnsUpstreams.mockReset();
  getDnsLocalData.mockReset();
});

describe("DnsLiveDiag upstreams", () => {
  it("lists the configured upstreams with state, round trip and TTL, and says when a DoT server was not seen", async () => {
    getDnsUpstreams.mockResolvedValue(upstreams());
    render(<DnsLiveDiag {...props} />);
    const rows = await screen.findAllByTestId("dns-upstream");
    expect(getDnsUpstreams).toHaveBeenCalledWith("h1");
    expect(rows[0]).toHaveTextContent("198.51.100.53");
    expect(rows[0]).toHaveTextContent("network.dns.live.upstreams.states.ok");
    expect(rows[0]).toHaveTextContent("network.dns.live.upstreams.ms");        // the units come from the language table, not from the component
    expect(rows[0]).toHaveTextContent("network.dns.live.upstreams.seconds");
    expect(rows[2]).not.toHaveTextContent("network.dns.live.upstreams.ms");    // nothing measured: a dash and no unit
    expect(rows[1]).toHaveTextContent("network.dns.live.upstreams.states.lame");
    expect(rows[2]).toHaveTextContent("network.dns.live.upstreams.states.unknown");
    expect(rows[2]).toHaveTextContent("network.dns.live.upstreams.dotNotSeen");
    expect(rows[1]).not.toHaveTextContent("network.dns.live.upstreams.dotNotSeen");     // only a DoT server gets the hint
  });

  it("keeps the wide table inside a scrolling frame, so a narrow phone does not get a sideways page (LE-6, live test B F12)", async () => {
    getDnsUpstreams.mockResolvedValue(upstreams());
    render(<DnsLiveDiag {...props} />);
    const [row] = await screen.findAllByTestId("dns-upstream");
    expect(screen.getByTestId("dns-upstreams-scroll")).toContainElement(row.closest("table"));
    expect(row.closest("table")?.parentElement?.className).toContain("overflow-x-auto");      // the scrolling frame (ScrollRow: keyboard reachable while it scrolls)
  });

  it("shows a server that never answers as no answer, with the number of timed-out queries (LE-1)", async () => {
    getDnsUpstreams.mockResolvedValue(upstreams({ rows: [{ address: "192.0.2.53", kind: "forward", domain: "", known: true, state: "timeout", timeouts: 3, rtt_ms: 376, ttl_s: 120 }] }));
    render(<DnsLiveDiag {...props} />);
    const [row] = await screen.findAllByTestId("dns-upstream");
    expect(row).toHaveTextContent("network.dns.live.upstreams.states.timeout");
    expect(row).toHaveTextContent("network.dns.live.upstreams.timeouts");
    expect(row).not.toHaveTextContent("network.dns.live.upstreams.states.ok");
  });

  it("says none or unavailable instead of an empty table", async () => {
    getDnsUpstreams.mockResolvedValue(upstreams({ status: "none", rows: [] }));
    const { unmount } = render(<DnsLiveDiag {...props} />);
    expect(await screen.findByText("network.dns.live.upstreams.none")).toBeInTheDocument();
    unmount();
    getDnsUpstreams.mockResolvedValue(upstreams({ status: "unavailable", rows: [] }));
    render(<DnsLiveDiag {...props} />);
    expect(await screen.findByText("network.dns.live.upstreams.unavailable")).toBeInTheDocument();
  });

  it("shows an error line when the call fails, and does not ask while the inventory is not readable", async () => {
    getDnsUpstreams.mockRejectedValue(new Error("boom"));
    const { unmount } = render(<DnsLiveDiag {...props} />);
    expect(await screen.findByTestId("dns-upstreams-error")).toBeInTheDocument();
    unmount();
    getDnsUpstreams.mockClear();
    render(<DnsLiveDiag {...props} dns={null} />);
    expect(getDnsUpstreams).not.toHaveBeenCalled();
  });
});

describe("DnsLiveDiag inventory error", () => {
  it("says the inventory could not be read instead of loading forever, and asks nothing", () => {
    render(<DnsLiveDiag {...props} dns={{ ...dns, error: "boom" } as unknown as HostDns} />);
    expect(screen.getByTestId("dns-upstreams-inventory-failed")).toHaveTextContent("network.dns.live.upstreams.inventoryFailed");
    expect(screen.queryByText("common.loading")).toBeNull();
    expect(getDnsUpstreams).not.toHaveBeenCalled();
  });

  it("still says loading while the inventory itself loads", () => {
    render(<DnsLiveDiag {...props} dns={null} />);
    expect(screen.getByText("common.loading")).toBeInTheDocument();
    expect(screen.queryByTestId("dns-upstreams-inventory-failed")).toBeNull();
  });
});

describe("DnsLiveDiag effective names", () => {
  it("is neither shown nor asked without hosts.leases", async () => {
    getDnsUpstreams.mockResolvedValue(upstreams());
    render(<DnsLiveDiag {...props} />);
    await screen.findAllByTestId("dns-upstream");
    expect(screen.queryByTestId("dns-localdata")).not.toBeInTheDocument();
    expect(getDnsLocalData).not.toHaveBeenCalled();
  });

  it("searches only on a click with a text, and says when the answer was cut", async () => {
    held = ["hosts.read", "hosts.leases"];
    getDnsUpstreams.mockResolvedValue(upstreams());
    const answer: DnsLocalData = { rows: [{ name: "host-a.example.test.", ttl: "3600", rrtype: "A", value: "192.0.2.10" }], total: 450, truncated: true };
    getDnsLocalData.mockResolvedValue(answer);
    render(<DnsLiveDiag {...props} />);
    const box = await screen.findByTestId("dns-localdata-q");
    expect(getDnsLocalData).not.toHaveBeenCalled();                                   // nothing is read before the person asks
    const button = screen.getByRole("button", { name: "network.dns.live.local.search" });
    expect(button).toBeDisabled();                                                    // no text, no search
    fireEvent.change(box, { target: { value: " host-a " } });
    fireEvent.click(button);
    await waitFor(() => expect(getDnsLocalData).toHaveBeenCalledWith("h1", "host-a"));
    expect(await screen.findByTestId("dns-localdata-row")).toHaveTextContent("host-a.example.test.");
    expect(screen.getByText("network.dns.live.local.truncated")).toBeInTheDocument();
  });

  it("drops the effective names of the old firewall when another one is shown", async () => {
    held = ["hosts.read", "hosts.leases"];
    getDnsUpstreams.mockResolvedValue(upstreams());
    getDnsLocalData.mockResolvedValue({ rows: [{ name: "host-a.example.test.", ttl: "3600", rrtype: "A", value: "192.0.2.10" }], total: 1, truncated: false });
    const { rerender } = render(<DnsLiveDiag {...props} />);
    fireEvent.change(await screen.findByTestId("dns-localdata-q"), { target: { value: "host-a" } });
    fireEvent.click(screen.getByRole("button", { name: "network.dns.live.local.search" }));
    await screen.findByTestId("dns-localdata-row");
    rerender(<DnsLiveDiag {...props} network={{ host_id: "h2", host_name: "fw2" } as unknown as HostNetwork} />);
    expect(screen.queryByTestId("dns-localdata-row")).toBeNull();
    expect((screen.getByTestId("dns-localdata-q") as HTMLInputElement).value).toBe("");
  });

  it("shows the error of a refused search", async () => {
    held = ["hosts.read", "hosts.leases"];
    getDnsUpstreams.mockResolvedValue(upstreams());
    getDnsLocalData.mockRejectedValue(new Error("429"));
    render(<DnsLiveDiag {...props} />);
    fireEvent.change(await screen.findByTestId("dns-localdata-q"), { target: { value: "x" } });
    fireEvent.click(screen.getByRole("button", { name: "network.dns.live.local.search" }));
    expect(await screen.findByTestId("dns-localdata-error")).toBeInTheDocument();
  });
});

describe("liveCheckKey", () => {
  const check = (match: boolean | null): DnsLiveCheck => ({ name: "host-a.example.test", record_type: "A", expected: "192.0.2.10", answered: [], match });
  it("maps the three outcomes", () => {
    expect([liveCheckKey(check(true)), liveCheckKey(check(false)), liveCheckKey(check(null))]).toEqual(["works", "differs", "unchecked"]);
  });
});

describe("liveCheckBase", () => {
  it("takes the texts of the blocklist test for a blocklist check and the lookup texts otherwise (P2-18)", () => {
    const base = { name: "x.example.test", record_type: "A", expected: "192.0.2.10", answered: [], match: true };
    expect(liveCheckBase(base)).toBe("network.change.liveCheck");
    expect(liveCheckBase({ ...base, check: "lookup" })).toBe("network.change.liveCheck");
    expect(liveCheckBase({ ...base, check: "blocklist" })).toBe("network.change.blocklistCheck");
  });
});
