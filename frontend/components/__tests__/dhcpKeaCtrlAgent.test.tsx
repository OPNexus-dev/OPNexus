import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { DhcpKeaCtrlAgent } from "@/components/network/DhcpKeaCtrlAgent";
import type { HostNetwork } from "@/lib/api";
import type { DhcpServices } from "@/lib/dhcp";

// 1.46 K5: the card "Kea Control Agent" reads one object of the firewall and opens the change dialog; it never writes.
const getNetworkItem = vi.fn();
vi.mock("@/lib/api", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/api")>()),
  api: { getNetworkItem: (...a: unknown[]) => getNetworkItem(...a) },
}));

const state = (installed: boolean | null) => ({ installed, enabled: installed, running: installed, interfaces: [] });
const services = (kea: boolean | null): DhcpServices => ({ backend: "kea", dnsmasq: state(false), kea: state(kea), isc: state(false), unavailable: [] });
const network = { host_id: "h1", host_name: "fw", interfaces: [] } as unknown as HostNetwork;
const agent = { "general.enabled": "1", "general.http_host": "127.0.0.1", "general.http_port": "8000" };
const props = (kea: boolean | null, over = {}) => ({ network, onChange: vi.fn(), readOnly: false, services: services(kea), reloadKey: 0, ...over });

beforeEach(() => {
  getNetworkItem.mockReset();
  getNetworkItem.mockResolvedValue(agent);
});

describe("DhcpKeaCtrlAgent", () => {
  it("shows on or off, the address and the port of the agent", async () => {
    render(<DhcpKeaCtrlAgent {...props(true)} />);
    expect(await screen.findByTestId("kea-agent-port")).toHaveTextContent("8000");
    expect(getNetworkItem).toHaveBeenCalledWith("h1", "kea_ctrl_agent", "settings");
    expect(screen.getByTestId("kea-agent-enabled")).toHaveTextContent("network.dhcp.keaSettings.on");
    expect(screen.getByTestId("kea-agent-host")).toHaveTextContent("127.0.0.1");
  });

  it("says off for a switched-off agent", async () => {
    getNetworkItem.mockResolvedValue({ ...agent, "general.enabled": "0" });
    render(<DhcpKeaCtrlAgent {...props(true)} />);
    await waitFor(() => expect(screen.getByTestId("kea-agent-enabled")).toHaveTextContent("network.dhcp.keaSettings.off"));
  });

  it("opens the change dialog of the kind, without a uuid", async () => {
    const onChange = vi.fn();
    render(<DhcpKeaCtrlAgent {...props(true, { onChange })} />);
    await screen.findByTestId("kea-agent-port");
    fireEvent.click(screen.getByRole("button", { name: /network.dhcp.keaSettings.change/ }));
    expect(onChange).toHaveBeenCalledWith({ kind: "kea_ctrl_agent", action: "set" });
  });

  it("gives a reader no way to change it, and does not ask before the values are there", async () => {
    getNetworkItem.mockReturnValue(new Promise(() => {}));
    render(<DhcpKeaCtrlAgent {...props(true)} />);
    expect(screen.getByRole("button", { name: /network.dhcp.keaSettings.change/ })).toBeDisabled();
  });

  it("is not rendered and not requested where Kea is not installed or not known", async () => {
    for (const kea of [false, null]) {
      const view = render(<DhcpKeaCtrlAgent {...props(kea)} />);
      await new Promise((r) => setTimeout(r, 20));
      expect(screen.queryByTestId("dhcp-kea-ctrl-agent")).toBeNull();
      view.unmount();
    }
    expect(getNetworkItem).not.toHaveBeenCalled();
  });

  it("shows the error and no values when the object cannot be read", async () => {
    getNetworkItem.mockRejectedValue(new Error("x"));
    render(<DhcpKeaCtrlAgent {...props(true)} />);
    expect(await screen.findByTestId("dhcp-kea-ctrl-agent-error")).toBeInTheDocument();
    expect(screen.queryByTestId("kea-agent-port")).toBeNull();
  });
});
