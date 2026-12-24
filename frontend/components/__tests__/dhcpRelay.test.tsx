import { render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { DhcpRelay } from "@/components/network/DhcpRelay";
import type { HostNetwork } from "@/lib/api";

// 1.46 V3a: the card of the DHCP relay on Netzwerk > DHCP. The generic lists and the sync button are tested on their own: here the card only has to mount
// the two lists in the right order (a relay names a destination), say what a relay is, and show the copy button for a firewall of a cluster only.
const getHost = vi.hoisted(() => vi.fn());
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return { ...actual, api: { ...actual.api, getHost: (...a: unknown[]) => getHost(...a) } };
});
vi.mock("@/components/NetworkObjectSection", () => ({
  NetworkObjectSection: (p: { kind: string; title: string; reloadKey: number; readOnly: boolean }) => (
    <div data-testid={`section-${p.kind}`} data-reload={p.reloadKey} data-readonly={String(p.readOnly)}>{p.title}</div>
  ),
}));
vi.mock("@/components/network/HaSyncNow", () => ({
  HaSyncNow: (p: { item?: string; readOnly?: boolean }) => <div data-testid="sync-button" data-item={p.item} data-readonly={String(p.readOnly)} />,
}));

const network = { host_id: "h1", host_name: "fw-a" } as unknown as HostNetwork;
const props = (over = {}) => ({ network, onChange: vi.fn(), readOnly: false, reloadKey: 4, ...over });

beforeEach(() => {
  document.body.replaceChildren();
  getHost.mockReset();
  getHost.mockResolvedValue({ id: "h1", cluster_name: null });
});

describe("DhcpRelay", () => {
  it("lists the destinations first and the relays after them, with the explanation behind the info tip", () => {
    render(<DhcpRelay {...props()} />);
    expect(screen.getAllByTestId(/^section-/).map((e) => e.getAttribute("data-testid"))).toEqual(["section-dhcrelay_dest", "section-dhcrelay_relay"]);
    expect(screen.getByTestId("section-dhcrelay_dest")).toHaveTextContent("network.kinds.dhcrelay_dest");
    expect(screen.getByTestId("section-dhcrelay_relay")).toHaveAttribute("data-reload", "4");
    // the explanation sits behind the "?" next to the title (a button with the text as its name, so keyboard and screen readers get it)
    expect(screen.getByRole("button", { name: "network.dhcp.relay.hint" })).toBeInTheDocument();
  });

  it("passes read only through, so a reader gets no add buttons", () => {
    render(<DhcpRelay {...props({ readOnly: true })} />);
    expect(screen.getByTestId("section-dhcrelay_relay")).toHaveAttribute("data-readonly", "true");
  });

  it("offers the copy button for a firewall of a cluster, for the relay item", async () => {
    getHost.mockResolvedValue({ id: "h1", cluster_name: "pair" });
    render(<DhcpRelay {...props()} />);
    const button = await screen.findByTestId("sync-button");
    expect(button).toHaveAttribute("data-item", "dhcrelay");
    expect(getHost).toHaveBeenCalledWith("h1");
  });

  it("offers no copy button on a single firewall, or when the host cannot be read", async () => {
    const first = render(<DhcpRelay {...props()} />);
    await waitFor(() => expect(getHost).toHaveBeenCalled());
    expect(screen.queryByTestId("sync-button")).toBeNull();
    first.unmount();
    getHost.mockRejectedValue(new Error("no"));
    render(<DhcpRelay {...props()} />);
    await waitFor(() => expect(getHost).toHaveBeenCalledTimes(2));
    expect(screen.queryByTestId("sync-button")).toBeNull();
  });
});
