import { render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { DhcpKeaPeers } from "@/components/network/DhcpKeaPeers";
import { DhcpOptions } from "@/components/network/DhcpOptions";
import type { HostNetwork } from "@/lib/api";
import type { DhcpServices } from "@/lib/dhcp";

// The generic list is tested on its own (networkObjectSection.test.tsx): here it only has to be mounted for the right kinds.
vi.mock("@/components/NetworkObjectSection", () => ({
  NetworkObjectSection: (p: { kind: string; title: string; reloadKey: number; readOnly: boolean }) => (
    <div data-testid={`section-${p.kind}`} data-reload={p.reloadKey} data-readonly={String(p.readOnly)}>{p.title}</div>
  ),
}));

const state = (installed: boolean | null) => ({ installed, enabled: installed, running: installed, interfaces: [] });
const services = (dnsmasq: boolean | null, kea: boolean | null): DhcpServices => ({ backend: "kea", dnsmasq: state(dnsmasq), kea: state(kea), isc: state(false), unavailable: [] });
const network = { host_id: "h1", host_name: "fw" } as unknown as HostNetwork;
const props = (s: DhcpServices | null, over = {}) => ({ network, onChange: vi.fn(), readOnly: false, reloadKey: 3, services: s, ...over });
const kinds = () => screen.queryAllByTestId(/^section-/).map((e) => e.getAttribute("data-testid"));

describe("DhcpOptions", () => {
  it("lists the options of Kea, and the options, boot entries and tags of dnsmasq, when both are installed", () => {
    render(<DhcpOptions {...props(services(true, true))} />);
    expect(kinds()).toEqual(["section-kea_option", "section-dnsmasq_option", "section-dnsmasq_boot", "section-dnsmasq_tag"]);
    expect(screen.getByTestId("section-kea_option")).toHaveAttribute("data-reload", "3");
  });

  it("has no list for a service that is not installed, and none at all when neither is", () => {
    const first = render(<DhcpOptions {...props(services(true, false))} />);
    expect(kinds()).toEqual(["section-dnsmasq_option", "section-dnsmasq_boot", "section-dnsmasq_tag"]);
    first.unmount();
    const second = render(<DhcpOptions {...props(services(false, true))} />);
    expect(kinds()).toEqual(["section-kea_option"]);
    second.unmount();
    const third = render(<DhcpOptions {...props(services(false, false))} />);
    expect(third.container).toBeEmptyDOMElement();
  });

  it("keeps the lists of a service whose state is unknown (not 'not installed') and of one that is only switched off", () => {
    const off = { ...services(true, true), kea: { installed: true, enabled: false, running: false, interfaces: [] } };
    render(<DhcpOptions {...props(off)} />);
    expect(screen.getByTestId("section-kea_option")).toBeInTheDocument();
  });

  it("has no list of the Kea HA peers any more: it moved to High availability (1.47, A-16), where the HA card is", () => {
    render(<DhcpOptions {...props(services(true, true))} />);
    expect(screen.queryByTestId("section-kea_peer")).toBeNull();
    expect(screen.queryByTestId("dhcp-kea-peer-hint")).toBeNull();
  });

  it("passes read only through, so a reader gets no buttons", () => {
    render(<DhcpOptions {...props(services(true, true), { readOnly: true })} />);
    expect(screen.getByTestId("section-dnsmasq_tag")).toHaveAttribute("data-readonly", "true");
  });

  it("shows lists for unknown state (services not loaded yet)", () => {
    render(<DhcpOptions {...props(null)} />);
    expect(kinds()).toHaveLength(4);
  });
});

describe("DhcpKeaPeers (the list of the HA peers, on High availability since 1.47)", () => {
  it("lists the peers of Kea and explains them under the list, once", () => {
    render(<DhcpKeaPeers {...props(services(true, true))} />);
    expect(screen.getByTestId("section-kea_peer")).toHaveAttribute("data-reload", "3");
    expect(screen.getAllByTestId("dhcp-kea-peer-hint")).toHaveLength(1);
  });

  it("has nothing for a firewall without Kea, and still shows the list while the services are not known yet", () => {
    const without = render(<DhcpKeaPeers {...props(services(true, false))} />);
    expect(without.container).toBeEmptyDOMElement();
    without.unmount();
    render(<DhcpKeaPeers {...props(null)} />);
    expect(screen.getByTestId("section-kea_peer")).toBeInTheDocument();
  });

  it("passes read only through", () => {
    render(<DhcpKeaPeers {...props(services(false, true), { readOnly: true })} />);
    expect(screen.getByTestId("section-kea_peer")).toHaveAttribute("data-readonly", "true");
  });
});
