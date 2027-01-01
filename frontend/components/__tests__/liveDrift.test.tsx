import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// RV15b M13: the live comparisons of aliases and NAT never say "no differences" about a firewall they could not read, and they read again on request.
const api = vi.hoisted(() => ({ listHosts: vi.fn(), getHostAliases: vi.fn(), getHostPortForwards: vi.fn(), getHostOneToOne: vi.fn(), getHostNpt: vi.fn(), getHostOutboundNat: vi.fn() }));
vi.mock("@/lib/api", async (original) => ({ ...(await original<typeof import("@/lib/api")>()), api }));
const lang = vi.hoisted(() => ({
  t: (key: string, params?: Record<string, unknown>) => (params ? `${key} ${JSON.stringify(params)}` : key),
  ts: (text: string) => text, locale: "en-GB", language: "en", setLanguage: () => {}, errorMessage: (_e: unknown, key?: string) => key ?? "err",
}));
vi.mock("@/components/LanguageProvider", () => ({ useLanguage: () => lang }));
vi.mock("next/link", () => ({ default: ({ children, href }: { children: React.ReactNode; href: string }) => <a href={href}>{children}</a> }));

import { LiveAliasesDrift } from "@/components/LiveAliasesDrift";
import { LiveNatDrift } from "@/components/LiveNatDrift";

const hosts = [
  { id: "a", name: "fw-a", enabled: true, cluster_name: "ha" },
  { id: "b", name: "fw-b", enabled: true, cluster_name: "ha" },
];
const alias = (name: string, content: string) => ({ name, type: "host", content });
const fail = () => Promise.reject(new Error("unreachable"));

beforeEach(() => {
  Object.values(api).forEach((m) => m.mockReset());
  api.listHosts.mockResolvedValue(hosts);
  for (const m of [api.getHostPortForwards, api.getHostOneToOne, api.getHostNpt, api.getHostOutboundNat]) m.mockResolvedValue({ rules: [] });
});

describe("alias drift", () => {
  it("names the firewall it could not read and does not say 'no differences'", async () => {
    api.getHostAliases.mockImplementation((id: string) => (id === "a" ? Promise.resolve([alias("ADMINS", "192.0.2.1")]) : fail()));
    render(<LiveAliasesDrift />);
    expect(await screen.findByTestId("drift-unreachable")).toHaveTextContent("fw-b");
    expect(screen.queryByText("drift.noDiffs")).toBeNull();
    expect(screen.getByTitle("drift.unknownCell")).toBeInTheDocument();      // the column of fw-b says "unknown", not a red "missing"
  });

  it("says 'no differences' when every firewall answered and agrees", async () => {
    api.getHostAliases.mockResolvedValue([alias("ADMINS", "192.0.2.1")]);
    render(<LiveAliasesDrift />);
    expect(await screen.findByText("drift.noDiffs")).toBeInTheDocument();
    expect(screen.queryByTestId("drift-unreachable")).toBeNull();
  });

  it("does not call the same entries in another order a difference (GitHub issue #9)", async () => {
    api.getHostAliases.mockImplementation((id: string) => Promise.resolve([alias("PORTS", id === "a" ? "1024:65535\n319:320" : "319:320\n1024:65535")]));
    render(<LiveAliasesDrift />);
    expect(await screen.findByText("drift.noDiffs")).toBeInTheDocument();
  });

  it("reads again on 'Reload' and shows when it was read", async () => {
    api.getHostAliases.mockResolvedValueOnce([alias("ADMINS", "192.0.2.1")]).mockResolvedValueOnce([alias("ADMINS", "192.0.2.1")])
      .mockResolvedValueOnce([alias("ADMINS", "192.0.2.1")]).mockResolvedValueOnce([alias("ADMINS", "192.0.2.99")]);
    render(<LiveAliasesDrift />);
    await screen.findByText("drift.noDiffs");
    await screen.findByTestId("drift-read-at");
    fireEvent.click(screen.getByRole("button", { name: /rules\.local\.refresh/ }));
    await waitFor(() => expect(api.getHostAliases).toHaveBeenCalledTimes(4));
    await waitFor(() => expect(screen.queryByText("drift.noDiffs")).toBeNull());
  });
});

describe("NAT drift", () => {
  it("RV23: the headings of the NAT types come from the catalogue (German in the German UI), not as English words in the code", async () => {
    render(<LiveNatDrift />);
    for (const key of ["port_forward", "one_to_one", "npt", "outbound_nat"]) expect(await screen.findByText(`nat.tab.${key}`)).toBeInTheDocument();
    expect(screen.queryByText("Port Forward")).toBeNull();
  });

  it("does not say 'no differences' for a type whose firewall could not be read", async () => {
    api.getHostPortForwards.mockImplementation((id: string) => (id === "a" ? Promise.resolve({ rules: [] }) : fail()));
    render(<LiveNatDrift />);
    expect(await screen.findByTestId("drift-unreachable")).toHaveTextContent("fw-b");
    // RV21b F-5: nothing to compare is said as such (no "no differences", no "0 of 0 identical"), for the three types that read fine and the one that could not be read
    await waitFor(() => expect(screen.getAllByText("drift.natNone")).toHaveLength(4));
    expect(screen.queryByText("drift.noDiffs")).toBeNull();
  });

  it("reads again on 'Reload'", async () => {
    render(<LiveNatDrift />);
    await screen.findByTestId("drift-read-at");
    const reads = api.getHostPortForwards.mock.calls.length;
    fireEvent.click(screen.getByRole("button", { name: /rules\.local\.refresh/ }));
    await waitFor(() => expect(api.getHostPortForwards.mock.calls.length).toBe(reads + 2));
  });
});

describe("RV18b B4: unread firewalls are named and nothing is called identical on all hosts", () => {
  it("aliases: an unread cluster member changes the headline from 'identical on all hosts' to the hosts that could be read", async () => {
    api.getHostAliases.mockImplementation((id: string) => (id === "a" ? Promise.resolve([alias("ADMINS", "192.0.2.1")]) : fail()));
    render(<LiveAliasesDrift />);
    await screen.findByTestId("drift-unreachable");
    expect(screen.getByText(/drift\.aliasesIdenticalPartial/)).toBeInTheDocument();
    expect(screen.queryByText(/drift\.aliasesIdentical \{/)).toBeNull();
  });

  it("aliases: with every member read the headline stays 'identical on all hosts'", async () => {
    api.getHostAliases.mockResolvedValue([alias("ADMINS", "192.0.2.1")]);
    render(<LiveAliasesDrift />);
    await screen.findByText("drift.noDiffs");
    expect(screen.getByText(/drift\.aliasesIdentical \{/)).toBeInTheDocument();
  });

  it("NAT: the same for an unread member", async () => {
    api.getHostPortForwards.mockImplementation((id: string) => (id === "a" ? Promise.resolve({ rules: [{ descr: "web", interface: "wan", protocol: "tcp" }] }) : fail()));
    render(<LiveNatDrift />);
    await screen.findByTestId("drift-unreachable");
    expect(screen.getAllByText(/drift\.identicalPartial/).length).toBe(1);
  });

  it("aliases and NAT: firewalls without a cluster show their state, and an unreachable one is named", async () => {
    api.listHosts.mockResolvedValue([
      { id: "x", name: "solo-ok", enabled: true, cluster_name: null, status: "online" },
      { id: "y", name: "solo-down", enabled: true, cluster_name: null, status: "offline" },
      { id: "z", name: "solo-off", enabled: false, cluster_name: null, status: "disabled" },
    ]);
    api.getHostAliases.mockResolvedValue([]);
    for (const View of [LiveAliasesDrift, LiveNatDrift]) {
      const view = render(<View />);
      const note = await screen.findByTestId("solo-unreachable");
      expect(note).toHaveTextContent("solo-down");
      expect(note).not.toHaveTextContent("solo-ok");
      expect(note).not.toHaveTextContent("solo-off");
      const tags = screen.getAllByTestId("solo-host-tag").map((n) => n.textContent);
      expect(tags).toEqual(["(drift.soloOffline)", "(drift.soloDisabled)"]);      // the healthy firewall has no tag
      view.unmount();
    }
  });
});
