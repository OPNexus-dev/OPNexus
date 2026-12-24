import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { DhcpMoreServices } from "@/components/network/DhcpMoreServices";
import type { HostNetwork } from "@/lib/api";
import type { DhcpMore } from "@/lib/dhcpMore";
import { zoneText } from "@/lib/dhcpMore";

const getDhcpMore = vi.fn();
vi.mock("@/lib/api", async (importOriginal) => ({ ...(await importOriginal<typeof import("@/lib/api")>()), api: { getDhcpMore: (...a: unknown[]) => getDhcpMore(...a) } }));

const network = { host_id: "h1", host_name: "fw" } as unknown as HostNetwork;
const open = () => fireEvent.click(screen.getByRole("button", { name: "network.dhcp.more.show" }));
const props = { network, onChange: vi.fn(), readOnly: false, services: null };
const zone = { forward_zone: "example.test.", reverse_zone: "", dns_server: "198.51.100.53", dns_port: 53 };
const FULL: DhcpMore = {
  host_id: "h1",
  ra: { status: "ok", rows: [{ enabled: true, interface: "LAN", mode: "stateless", rdnss: "2001:db8:1::53", dnssl: "example.test", preference: "medium", min_interval: "200", max_interval: "600" }] },
  relay: { status: "ok", rows: [{ enabled: true, interface: "LAN", destination: "central-dhcp", agent_info: false }], destinations: [{ name: "central-dhcp", servers: ["192.0.2.10", "192.0.2.11"] }] },
  kea_v6: { status: "ok", enabled: true, interfaces: ["lan"], subnets: [{ subnet: "2001:db8:1::/64", pools: "2001:db8:1::1000-2001:db8:1::2000", interface: "LAN", description: "", ddns: zone }] },
  kea_ddns: { status: "ok", enabled: false, server_ip: "127.0.0.1", server_port: 53001 },
  kea_v4_ddns: { status: "ok", rows: [{ subnet: "198.51.100.0/24", ddns: zone }] },
  dnsmasq_ra: { status: "ok", rows: [{ interface: "LAN", start_addr: "::1000", end_addr: "::2000", constructor: "LAN", mode: "", prefix_len: "", ra_mode: "slaac" }] },
};

// Braces on purpose: a hook that RETURNS the mock makes vitest call it as the cleanup after each test, and with a rejecting mock that call is an unhandled rejection
beforeEach(() => {
  getDhcpMore.mockReset();
});

describe("DhcpMoreServices", () => {
  it("is closed and asks nothing until it is opened", () => {
    render(<DhcpMoreServices {...props} />);
    expect(screen.getByTestId("dhcp-more")).toHaveTextContent("network.dhcp.more.title");
    expect(screen.queryByTestId("dhcp-more-ra")).toBeNull();
    expect(getDhcpMore).not.toHaveBeenCalled();
  });

  it("shows every section read only and asks once", async () => {
    getDhcpMore.mockResolvedValue(FULL);
    render(<DhcpMoreServices {...props} />);
    open();
    expect(await screen.findByTestId("dhcp-more-ra-row")).toHaveTextContent("LAN · stateless");
    expect(screen.getByTestId("dhcp-more-relay-row")).toHaveTextContent("LAN → central-dhcp");
    expect(screen.getByText("central-dhcp: 192.0.2.10, 192.0.2.11")).toBeInTheDocument();
    expect(screen.getByTestId("dhcp-more-v6-state")).toHaveTextContent("network.dhcp.more.on · lan");
    expect(screen.getByTestId("dhcp-more-v6-subnet")).toHaveTextContent("DDNS example.test. → 198.51.100.53:53");
    expect(screen.getByTestId("dhcp-more-ddns-state")).toHaveTextContent("network.dhcp.more.off · 127.0.0.1:53001");
    expect(screen.getByTestId("dhcp-more-v4-ddns")).toHaveTextContent("198.51.100.0/24");
    expect(screen.getByTestId("dhcp-more-dnsmasq-row")).toHaveTextContent("RA slaac");
    expect(getDhcpMore).toHaveBeenCalledTimes(1);
    expect(getDhcpMore).toHaveBeenCalledWith("h1");
    expect(screen.getAllByRole("button")).toHaveLength(1);       // read only: the one button opens and closes the card, nothing changes a firewall
  });

  it("names a section the firewall did not deliver instead of showing it empty", async () => {
    getDhcpMore.mockResolvedValue({ ...FULL, ra: { status: "unavailable", rows: [] }, kea_ddns: { status: "unavailable", enabled: null, server_ip: "", server_port: null } });
    render(<DhcpMoreServices {...props} />);
    open();
    await screen.findByTestId("dhcp-more-relay-row");
    expect(screen.getAllByText("network.dhcp.more.unavailable")).toHaveLength(2);
    expect(screen.queryByTestId("dhcp-more-ra-row")).toBeNull();
    expect(screen.queryByTestId("dhcp-more-ddns-state")).toBeNull();
  });

  it("says 'none' for an empty section", async () => {
    getDhcpMore.mockResolvedValue({ ...FULL, ra: { status: "ok", rows: [] } });
    render(<DhcpMoreServices {...props} />);
    open();
    await screen.findByTestId("dhcp-more-relay-row");
    expect(screen.getAllByText("network.dhcp.more.none").length).toBeGreaterThan(0);
  });

  it("shows an error line when the call fails", async () => {
    getDhcpMore.mockRejectedValue(new Error("x"));
    render(<DhcpMoreServices {...props} />);
    open();
    expect(await screen.findByTestId("dhcp-more-error")).toBeInTheDocument();
    expect(getDhcpMore).toHaveBeenCalledTimes(1);
  });

  it("hides the error line when the card is closed again and tries again on the next opening", async () => {
    getDhcpMore.mockRejectedValueOnce(new Error("x")).mockResolvedValue(FULL);
    render(<DhcpMoreServices {...props} />);
    open();
    expect(await screen.findByTestId("dhcp-more-error")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "network.dhcp.more.hide" }));
    expect(screen.queryByTestId("dhcp-more-error")).toBeNull();
    open();
    expect(await screen.findByTestId("dhcp-more-ra-row")).toBeInTheDocument();
    expect(screen.queryByTestId("dhcp-more-error")).toBeNull();
    expect(getDhcpMore).toHaveBeenCalledTimes(2);
  });

  it("does not read the firewall again when a card that holds an answer is reopened", async () => {
    getDhcpMore.mockResolvedValue(FULL);
    render(<DhcpMoreServices {...props} />);
    open();
    await screen.findByTestId("dhcp-more-ra-row");
    fireEvent.click(screen.getByRole("button", { name: "network.dhcp.more.hide" }));
    open();
    expect(await screen.findByTestId("dhcp-more-ra-row")).toBeInTheDocument();
    expect(getDhcpMore).toHaveBeenCalledTimes(1);
  });

  it("drops what it read when another firewall is shown and reads that one on the next look", async () => {
    getDhcpMore.mockResolvedValue(FULL);
    const { rerender } = render(<DhcpMoreServices {...props} />);
    open();
    await screen.findByTestId("dhcp-more-ra-row");
    rerender(<DhcpMoreServices {...props} network={{ host_id: "h2", host_name: "fw2" } as unknown as HostNetwork} />);
    await waitFor(() => expect(getDhcpMore).toHaveBeenLastCalledWith("h2"));          // the read starts in a promise chain, one tick after the render
    expect(getDhcpMore).toHaveBeenCalledTimes(2);
    expect(await screen.findByTestId("dhcp-more-ra-row")).toBeInTheDocument();         // the answer of h2 is shown, the one of h1 was dropped in between
  });
});

describe("zoneText", () => {
  it("joins the zones and the server and leaves empty parts out", () => {
    expect(zoneText(zone)).toBe("example.test. → 198.51.100.53:53");
    expect(zoneText({ forward_zone: "a.test.", reverse_zone: "b.arpa.", dns_server: "", dns_port: null })).toBe("a.test. / b.arpa.");
    expect(zoneText({ forward_zone: "", reverse_zone: "", dns_server: "2001:db8::53", dns_port: null })).toBe("→ 2001:db8::53");
  });

  it("reads again after a change on the page (the reload counter moves), also for a card that was closed meanwhile", async () => {
    getDhcpMore.mockResolvedValue(FULL);
    const view = render(<DhcpMoreServices {...props} reloadKey={0} />);
    open();
    await screen.findByTestId("dhcp-more-ra-row");
    expect(getDhcpMore).toHaveBeenCalledTimes(1);
    view.rerender(<DhcpMoreServices {...props} reloadKey={1} />);
    await waitFor(() => expect(getDhcpMore).toHaveBeenCalledTimes(2));
    fireEvent.click(screen.getByRole("button", { name: "network.dhcp.more.hide" }));
    view.rerender(<DhcpMoreServices {...props} reloadKey={2} />);
    expect(getDhcpMore).toHaveBeenCalledTimes(2);
    open();
    await waitFor(() => expect(getDhcpMore).toHaveBeenCalledTimes(3));
  });
});
