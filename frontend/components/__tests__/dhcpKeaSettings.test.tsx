import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { DhcpKeaSettings } from "@/components/network/DhcpKeaSettings";
import type { HostNetwork } from "@/lib/api";
import type { DhcpServices } from "@/lib/dhcp";

const getNetworkItem = vi.fn();
vi.mock("@/lib/api", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/api")>()),
  api: { getNetworkItem: (...a: unknown[]) => getNetworkItem(...a) },
}));

const state = (installed: boolean | null) => ({ installed, enabled: installed, running: installed, interfaces: [] });
const services = (kea: boolean | null): DhcpServices => ({ backend: "kea", dnsmasq: state(false), kea: state(kea), isc: state(false), unavailable: [] });
const network = {
  host_id: "h1", host_name: "fw",
  interfaces: [{ identifier: "lan", description: "LAN" }, { identifier: "opt1", description: "" }],
} as unknown as HostNetwork;
const settings = { "general.enabled": "1", "general.interfaces": "lan,opt1", "general.valid_lifetime": "7200", "general.fwrules": "1" };
const props = (kea: boolean | null, over = {}) => ({ network, onChange: vi.fn(), readOnly: false, services: services(kea), reloadKey: 0, ...over });

beforeEach(() => {
  getNetworkItem.mockReset();
  getNetworkItem.mockResolvedValue(settings);
});

describe("DhcpKeaSettings", () => {
  it("shows the four settings of the firewall, the networks by their names", async () => {
    render(<DhcpKeaSettings {...props(true)} />);
    expect(await screen.findByTestId("kea-settings-lifetime")).toHaveTextContent("7200");
    expect(getNetworkItem).toHaveBeenCalledWith("h1", "kea_settings", "settings");
    expect(screen.getByTestId("kea-settings-enabled")).toHaveTextContent("network.dhcp.keaSettings.on");
    expect(screen.getByTestId("kea-settings-interfaces")).toHaveTextContent("LAN, opt1");
    expect(screen.getByTestId("kea-settings-fwrules")).toHaveTextContent("network.dhcp.keaSettings.rulesOn");
  });

  it("shows the high availability (1.45 K1): off as off, on with the name of this node or the note that the host name is used, and no row for an answer without it", async () => {
    const first = render(<DhcpKeaSettings {...props(true)} />);
    await screen.findByTestId("kea-settings-lifetime");
    expect(screen.queryByTestId("kea-settings-ha")).toBeNull();      // an older answer without the fields
    first.unmount();
    getNetworkItem.mockResolvedValue({ ...settings, "ha.enabled": "0", "ha.this_server_name": "", "ha.max_unacked_clients": "2" });
    const off = render(<DhcpKeaSettings {...props(true)} />);
    await waitFor(() => expect(screen.getByTestId("kea-settings-ha")).toHaveTextContent("dhcp.kea.ha.off"));
    expect(screen.queryByTestId("kea-settings-ha-name")).toBeNull();
    off.unmount();
    getNetworkItem.mockResolvedValue({ ...settings, "ha.enabled": "1", "ha.this_server_name": "", "ha.max_unacked_clients": "2" });
    render(<DhcpKeaSettings {...props(true)} />);
    await waitFor(() => expect(screen.getByTestId("kea-settings-ha-name")).toHaveTextContent("dhcp.kea.ha.nameEmpty"));
  });

  it("says off, none and own rules for the values that mean it", async () => {
    getNetworkItem.mockResolvedValue({ ...settings, "general.enabled": "0", "general.interfaces": "", "general.fwrules": "0" });
    render(<DhcpKeaSettings {...props(true)} />);
    await waitFor(() => expect(screen.getByTestId("kea-settings-enabled")).toHaveTextContent("network.dhcp.keaSettings.off"));
    expect(screen.getByTestId("kea-settings-interfaces")).toHaveTextContent("network.dhcp.keaSettings.none");
    expect(screen.getByTestId("kea-settings-fwrules")).toHaveTextContent("network.dhcp.keaSettings.rulesOff");
  });

  it("opens the change dialog for the settings of the kind, without a uuid", async () => {
    const onChange = vi.fn();
    render(<DhcpKeaSettings {...props(true, { onChange })} />);
    await screen.findByTestId("kea-settings-lifetime");
    fireEvent.click(screen.getByRole("button", { name: /network.dhcp.keaSettings.change/ }));
    expect(onChange).toHaveBeenCalledWith({ kind: "kea_settings", action: "set" });
  });

  it("gives a reader no way to change it, and does not ask before the values are there", async () => {
    getNetworkItem.mockReturnValue(new Promise(() => {}));
    render(<DhcpKeaSettings {...props(true)} />);
    expect(screen.getByRole("button", { name: /network.dhcp.keaSettings.change/ })).toBeDisabled();
    const reader = render(<DhcpKeaSettings {...props(true, { readOnly: true })} />);
    expect(reader.getAllByRole("button", { name: /network.dhcp.keaSettings.change/ }).every((b) => (b as HTMLButtonElement).disabled)).toBe(true);
  });

  it("is not there, and asks nothing, without Kea (not installed, or not known yet)", async () => {
    const off = render(<DhcpKeaSettings {...props(false)} />);
    expect(off.container).toBeEmptyDOMElement();
    off.unmount();
    const unknown = render(<DhcpKeaSettings {...props(null)} />);
    expect(unknown.container).toBeEmptyDOMElement();
    unknown.unmount();
    const loading = render(<DhcpKeaSettings {...props(true, { services: null })} />);
    expect(loading.container).toBeEmptyDOMElement();
    await new Promise((r) => setTimeout(r, 20));
    expect(getNetworkItem).not.toHaveBeenCalled();
  });

  it("shows the reason when the firewall cannot be read and keeps the button off", async () => {
    getNetworkItem.mockRejectedValue(new Error("boom"));
    render(<DhcpKeaSettings {...props(true)} />);
    expect(await screen.findByTestId("dhcp-kea-settings-error")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /network.dhcp.keaSettings.change/ })).toBeDisabled();
  });

  it("reads again when the page reloads its lists", async () => {
    const view = render(<DhcpKeaSettings {...props(true)} />);
    await screen.findByTestId("kea-settings-lifetime");
    view.rerender(<DhcpKeaSettings {...props(true, { reloadKey: 1 })} />);
    await waitFor(() => expect(getNetworkItem).toHaveBeenCalledTimes(2));
  });
});
