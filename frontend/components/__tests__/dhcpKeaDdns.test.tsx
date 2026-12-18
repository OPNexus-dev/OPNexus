import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { DhcpKeaDdns } from "@/components/network/DhcpKeaDdns";
import type { HostNetwork } from "@/lib/api";
import type { DhcpServices } from "@/lib/dhcp";

// 1.46 V2a: the card "Kea DDNS agent" reads one object of the firewall and opens the change dialog; it never writes.
const getNetworkItem = vi.fn();
vi.mock("@/lib/api", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/api")>()),
  api: { getNetworkItem: (...a: unknown[]) => getNetworkItem(...a) },
}));

const state = (installed: boolean | null) => ({ installed, enabled: installed, running: installed, interfaces: [] });
const services = (kea: boolean | null): DhcpServices => ({ backend: "kea", dnsmasq: state(false), kea: state(kea), isc: state(false), unavailable: [] });
const network = { host_id: "h1", host_name: "fw", interfaces: [] } as unknown as HostNetwork;
const agent = { "general.enabled": "1", "general.server_ip": "127.0.0.1", "general.server_port": "53001" };
const props = (kea: boolean | null, over = {}) => ({ network, onChange: vi.fn(), readOnly: false, services: services(kea), reloadKey: 0, ...over });

beforeEach(() => {
  getNetworkItem.mockReset();
  getNetworkItem.mockResolvedValue(agent);
});

describe("DhcpKeaDdns", () => {
  it("shows on or off, the address and the port of the agent", async () => {
    render(<DhcpKeaDdns {...props(true)} />);
    expect(await screen.findByTestId("kea-ddns-port")).toHaveTextContent("53001");
    expect(getNetworkItem).toHaveBeenCalledWith("h1", "kea_ddns", "settings");
    expect(screen.getByTestId("kea-ddns-enabled")).toHaveTextContent("network.dhcp.keaSettings.on");
    expect(screen.getByTestId("kea-ddns-host")).toHaveTextContent("127.0.0.1");
  });

  it("says off for a switched-off agent", async () => {
    getNetworkItem.mockResolvedValue({ ...agent, "general.enabled": "0" });
    render(<DhcpKeaDdns {...props(true)} />);
    await waitFor(() => expect(screen.getByTestId("kea-ddns-enabled")).toHaveTextContent("network.dhcp.keaSettings.off"));
  });

  it("opens the change dialog of the kind, without a uuid", async () => {
    const onChange = vi.fn();
    render(<DhcpKeaDdns {...props(true, { onChange })} />);
    await screen.findByTestId("kea-ddns-port");
    fireEvent.click(screen.getByRole("button", { name: /network.dhcp.keaSettings.change/ }));
    expect(onChange).toHaveBeenCalledWith({ kind: "kea_ddns", action: "set" });
  });

  it("gives a reader no way to change it, and does not ask before the values are there", async () => {
    getNetworkItem.mockReturnValue(new Promise(() => {}));
    render(<DhcpKeaDdns {...props(true)} />);
    expect(screen.getByRole("button", { name: /network.dhcp.keaSettings.change/ })).toBeDisabled();
  });

  it("is disabled for a read-only account even when the values are there", async () => {
    render(<DhcpKeaDdns {...props(true, { readOnly: true })} />);
    await screen.findByTestId("kea-ddns-port");
    expect(screen.getByRole("button", { name: /network.dhcp.keaSettings.change/ })).toBeDisabled();
  });

  it("is not rendered and not requested where Kea is not installed or not known", async () => {
    for (const kea of [false, null]) {
      const view = render(<DhcpKeaDdns {...props(kea)} />);
      await new Promise((r) => setTimeout(r, 20));
      expect(screen.queryByTestId("dhcp-kea-ddns")).toBeNull();
      view.unmount();
    }
    expect(getNetworkItem).not.toHaveBeenCalled();
  });

  it("shows the error and no values when the object cannot be read", async () => {
    getNetworkItem.mockRejectedValue(new Error("x"));
    render(<DhcpKeaDdns {...props(true)} />);
    expect(await screen.findByTestId("dhcp-kea-ddns-error")).toBeInTheDocument();
    expect(screen.queryByTestId("kea-ddns-port")).toBeNull();
  });
});
