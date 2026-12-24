import { fireEvent, render, screen } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { setViewport } from "@/test/viewport";
import type { ClusterNetworkDrift } from "@/lib/api";

const tSpy = vi.hoisted(() => vi.fn<(key: string, params?: Record<string, unknown>) => string>((key) => key));
vi.mock("@/components/LanguageProvider", () => ({
  useLanguage: () => ({ locale: "en-US", t: tSpy, errorMessage: (_e: unknown, key: string) => key }),
}));
const getNetworkDrift = vi.fn();
vi.mock("@/lib/api", async (importOriginal) => ({ ...(await importOriginal<typeof import("@/lib/api")>()), api: { getNetworkDrift: () => getNetworkDrift() } }));

import { NetworkCompare } from "@/components/NetworkCompare";

const cluster = (differences: ClusterNetworkDrift["differences"]): ClusterNetworkDrift => ({
  name: "ha", hosts: ["fw-a", "fw-b"], compared: ["fw-a", "fw-b"], unreachable: [], differences,
});

describe("NetworkCompare", () => {
  beforeEach(() => setViewport(1440));

  it("links a DHCP range difference to the DHCP page and names the category", async () => {
    getNetworkDrift.mockResolvedValue({
      clusters: [cluster([{ category: "dhcp_ranges", key: "lan|198.51.100.41|198.51.100.245", status: "missing", present_on: ["fw-a"], missing_from: ["fw-b"], signatures: { "fw-a": "|" } }])],
    });
    render(<NetworkCompare />);
    const link = await screen.findByRole("link", { name: "network.compare.categories.dhcp_ranges" });
    expect(link).toHaveAttribute("href", "/network/dhcp/assignments");
    expect(screen.getByText("lan: network.compare.fmt.rangeTo")).toBeInTheDocument();      // the key is written out (F-H8a), not shown as `lan|...|...`
    expect(tSpy).toHaveBeenCalledWith("network.compare.fmt.rangeTo", { start: "198.51.100.41", end: "198.51.100.245" });
  });

  it("writes the name, type and value of a DNS entry out instead of `192.0.2.152|True` and `name|A` (F-H8a)", async () => {
    getNetworkDrift.mockResolvedValue({
      clusters: [cluster([{ category: "dns_hosts", key: "h146d.example.com|A", status: "different", present_on: ["fw-a", "fw-b"], missing_from: [], signatures: { "fw-a": "192.0.2.152|True", "fw-b": "192.0.2.153|False" } }])],
    });
    render(<NetworkCompare />);
    expect(await screen.findByText("h146d.example.com (network.compare.fmt.typeOf)")).toBeInTheDocument();
    expect(screen.getByText("192.0.2.152")).toBeInTheDocument();
    expect(screen.getByText("192.0.2.153 (network.compare.fmt.off)")).toBeInTheDocument();
    expect(screen.queryByText(/\|True/)).not.toBeInTheDocument();
  });

  it("shows the DHCP service difference in words", async () => {
    getNetworkDrift.mockResolvedValue({
      clusters: [cluster([{ category: "dhcp_service", key: "isc", status: "different", present_on: ["fw-a", "fw-b"], missing_from: [], signatures: { "fw-a": "1|1", "fw-b": "0|0" } }])],
    });
    render(<NetworkCompare />);
    expect(await screen.findByText("network.compare.dhcpService.11")).toBeInTheDocument();
    expect(screen.getByText("network.compare.dhcpService.00")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "network.compare.categories.dhcp_service" })).toHaveAttribute("href", "/network/dhcp/service");
  });

  const pending = (key: string): ClusterNetworkDrift["differences"][number] => ({
    category: "dns_forwards", key, status: "sync_pending", present_on: ["fw-a"], missing_from: ["fw-b"], signatures: { "fw-a": "True|" }, sync_receivers: ["fw-b"],
  });

  it("links a DNS forward difference to the DNS page", async () => {
    getNetworkDrift.mockResolvedValue({
      clusters: [cluster([{ category: "dns_forwards", key: "forward:internal|192.0.2.53@53", status: "missing", present_on: ["fw-a"], missing_from: ["fw-b"], signatures: { "fw-a": "True|" } }])],
    });
    render(<NetworkCompare />);
    expect(await screen.findByRole("link", { name: "network.compare.categories.dns_forwards" })).toHaveAttribute("href", "/network/dns/forwards");
  });

  it("shows a difference on the sync receiver as pending, not as a difference, and counts it apart", async () => {
    getNetworkDrift.mockResolvedValue({ clusters: [cluster([pending("forward:internal|192.0.2.53@53")])] });
    render(<NetworkCompare />);
    expect(await screen.findByText("network.compare.pending")).toBeInTheDocument();
    expect(screen.getByText("network.compare.pendingCount")).toBeInTheDocument();
    expect(screen.queryByText("network.compare.count")).not.toBeInTheDocument();      // no red count: nothing needs a person
    expect(screen.queryByText("network.compare.missing")).not.toBeInTheDocument();
    expect(screen.queryByText("network.compare.same")).not.toBeInTheDocument();
    fireEvent.focus(screen.getByText("network.compare.pending"));
    expect(await screen.findByRole("tooltip")).toHaveTextContent("network.compare.pendingHint");
  });

  it("keeps the red count for a real difference next to a pending one", async () => {
    const real = { category: "routes", key: "10.9.0.0/16", status: "missing" as const, present_on: ["fw-a"], missing_from: ["fw-b"], signatures: { "fw-a": "gw|false" } };
    getNetworkDrift.mockResolvedValue({ clusters: [cluster([pending("forward:internal|192.0.2.53@53"), real])] });
    render(<NetworkCompare />);
    expect(await screen.findByText("network.compare.count")).toBeInTheDocument();
    expect(screen.getByText("network.compare.pendingCount")).toBeInTheDocument();
    expect(screen.getByText("network.compare.missing")).toBeInTheDocument();
    expect(screen.getByText("network.compare.pending")).toBeInTheDocument();
  });

  const overdue = (key: string): ClusterNetworkDrift["differences"][number] => ({
    ...pending(key), status: "sync_overdue", since: "2026-12-07T08:00:00Z",
  });

  it("names a delete on the sync source as such (P2-02/H-1) and still counts it as pending", async () => {
    getNetworkDrift.mockResolvedValue({ clusters: [cluster([{
      category: "dns_hosts", key: "host-a.example.test|A", status: "sync_pending", reason: "deleted_on_source",
      present_on: ["fw-b"], missing_from: ["fw-a"], signatures: { "fw-b": "192.0.2.10|True" }, sync_receivers: ["fw-b"],
    }])] });
    render(<NetworkCompare />);
    expect(await screen.findByText("network.compare.pendingDeleted")).toBeInTheDocument();
    expect(screen.queryByText("network.compare.pending")).not.toBeInTheDocument();
    expect(screen.getByText("network.compare.pendingCount")).toBeInTheDocument();
    expect(screen.queryByText("network.compare.count")).not.toBeInTheDocument();
    fireEvent.focus(screen.getByText("network.compare.pendingDeleted"));
    const tip = await screen.findByRole("tooltip");
    expect(tip).toHaveTextContent("network.compare.pendingDeletedHint");
    expect(tSpy).toHaveBeenCalledWith("network.compare.pendingDeletedHint", { hosts: "fw-b", source: "fw-a" });
  });

  it("shows an overdue sync as a real difference with the red count, the date and the grace period", async () => {
    getNetworkDrift.mockResolvedValue({ clusters: [{ ...cluster([overdue("forward:internal|192.0.2.53@53")]), grace_hours: 24 }] });
    render(<NetworkCompare />);
    expect(await screen.findByText("network.compare.overdue")).toBeInTheDocument();
    expect(screen.getByText("network.compare.count")).toBeInTheDocument();                 // it raises the alarm: counted as a difference
    expect(screen.queryByText("network.compare.pendingCount")).not.toBeInTheDocument();
    expect(screen.queryByText("network.compare.pending")).not.toBeInTheDocument();
    fireEvent.focus(screen.getByText("network.compare.overdue"));
    const tip = await screen.findByRole("tooltip");
    expect(tip).toHaveTextContent("network.compare.overdueHint");
    const [, params] = tSpy.mock.calls.filter(([key]) => key === "network.compare.overdueHint").at(-1)!;
    expect(params).toMatchObject({ hours: 24 });
    expect(String(params?.since)).toContain("2026");                                         // the date since when it has been waiting
  });

  it("leads each DHCP category to the sub-page that shows it (1.47, A-16)", async () => {
    getNetworkDrift.mockResolvedValue({
      clusters: [cluster([
        { category: "kea_ha", key: "ha", status: "different", present_on: ["fw-a", "fw-b"], missing_from: [], signatures: { "fw-a": "1", "fw-b": "0" } },
        { category: "kea_subnets", key: "192.0.2.0/24", status: "missing", present_on: ["fw-a"], missing_from: ["fw-b"], signatures: { "fw-a": "|" } },
        { category: "dhcp_hosts", key: "host-a", status: "missing", present_on: ["fw-a"], missing_from: ["fw-b"], signatures: { "fw-a": "|" } },
      ])],
    });
    render(<NetworkCompare />);
    expect(await screen.findByRole("link", { name: "network.compare.categories.kea_ha" })).toHaveAttribute("href", "/network/dhcp/ha");
    expect(screen.getByRole("link", { name: "network.compare.categories.kea_subnets" })).toHaveAttribute("href", "/network/dhcp/assignments");
    expect(screen.getByRole("link", { name: "network.compare.categories.dhcp_hosts" })).toHaveAttribute("href", "/network/dhcp/assignments");
  });
});
