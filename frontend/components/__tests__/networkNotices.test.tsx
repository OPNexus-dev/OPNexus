import { render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import type { HostNetwork } from "@/lib/api";

vi.mock("@/components/LanguageProvider", () => ({
  useLanguage: () => ({ t: (key: string, p?: Record<string, string | number>) => (p ? `${key} ${Object.values(p).join("|")}` : key) }),
}));

import { NetworkNotices } from "@/components/network/NetworkNotices";

const net = (over: Partial<HostNetwork> = {}) => ({ host_id: "h1", host_name: "fw", management_device: "vtnet0", can_configure_interfaces: true, unavailable: [], ...over }) as unknown as HostNetwork;

// 1.47: the management note belongs to the pages where a change can touch the way OPNexus reaches the firewall; on DNS and DHCP it was noise.
describe("NetworkNotices", () => {
  it("shows the management note by default and when asked to", () => {
    const { unmount } = render(<NetworkNotices network={net()} />);
    expect(screen.getByText("network.managementNote vtnet0")).toBeInTheDocument();
    unmount();
    render(<NetworkNotices network={net()} showManagement />);
    expect(screen.getByText("network.managementNote vtnet0")).toBeInTheDocument();
  });

  it("shows neither the management note nor the 'not known' line with showManagement={false}", () => {
    const { container, unmount } = render(<NetworkNotices network={net()} showManagement={false} />);
    expect(screen.queryByText(/network.managementNote/)).toBeNull();
    expect(container).toBeEmptyDOMElement();
    unmount();
    render(<NetworkNotices network={net({ management_device: null })} showManagement={false} />);
    expect(screen.queryByText("network.managementUnknown")).toBeNull();
  });

  it("keeps the 'not available' note on every page, and the 'too old to change interface IPs' note on the interfaces page", () => {
    render(<NetworkNotices network={net({ unavailable: ["dns"] as never, can_configure_interfaces: false })} showManagement={false} />);
    expect(screen.getByText(/network.unavailable/)).toBeInTheDocument();
    expect(screen.getByText("network.cannotConfigure")).toBeInTheDocument();
  });

  it("RV18a U3: the interface-IP note is not shown on the pages where no interface IP is changed (DNS, DHCP)", () => {
    const { container, unmount } = render(<NetworkNotices network={net({ can_configure_interfaces: false })} showManagement={false} showInterfaceNote={false} />);
    expect(screen.queryByText("network.cannotConfigure")).toBeNull();
    expect(container).toBeEmptyDOMElement();
    unmount();
    render(<NetworkNotices network={net({ can_configure_interfaces: false, unavailable: ["dns"] as never })} showManagement={false} showInterfaceNote={false} />);
    expect(screen.queryByText("network.cannotConfigure")).toBeNull();
    expect(screen.getByText(/network.unavailable/)).toBeInTheDocument();
  });
});
