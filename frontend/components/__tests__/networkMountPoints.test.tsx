import { render } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { DhcpCsv } from "@/components/network/DhcpCsv";
import { DhcpKeaHa } from "@/components/network/DhcpKeaHa";
import { DhcpMigrationCard } from "@/components/network/DhcpMigrationCard";
import { DhcpPoolUsage } from "@/components/network/DhcpPoolUsage";
import { DnsBlocklists } from "@/components/network/DnsBlocklists";
import type { HostNetwork } from "@/lib/api";

// The mount points of 1.44 Phase 2 (P2-00): empty until their package brings its part. The pages DhcpPanel and DnsPanel render them already; that
// they show nothing is pinned by the tests of those panels (networkPanels, dnsPanel), which did not change.
const network: HostNetwork = {
  host_id: "h1", host_name: "fw", interfaces: [], vlans: [], vips: [], gateways: [], routes: [],
  dns_hosts: [], dhcp_hosts: [], kea_subnets: [], kea_reservations: [], dhcp_ranges: [],
  management_device: null, can_configure_interfaces: true, unavailable: [],
};
const common = { network, onChange: vi.fn(), readOnly: false };

describe("mount points of the DHCP and DNS pages", () => {
  it.each([
    ["DhcpPoolUsage", DhcpPoolUsage], ["DhcpKeaHa", DhcpKeaHa], ["DhcpMigrationCard", DhcpMigrationCard], ["DhcpCsv", DhcpCsv],
  ])("%s renders nothing yet", (_name, Component) => {
    const { container } = render(<Component {...common} services={null} />);
    expect(container).toBeEmptyDOMElement();
  });

  it.each([
    ["DnsBlocklists", DnsBlocklists],
  ])("%s renders nothing yet", (_name, Component) => {
    const { container } = render(<Component {...common} dns={null} reloadKey={0} />);
    expect(container).toBeEmptyDOMElement();
  });
});
