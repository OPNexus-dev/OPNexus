import { act, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import en from "@/lib/i18n/en.json";
import type { ClusterHa, HaNode } from "@/lib/api";

// 1.47 A-10: the HA readiness panel of the cluster page. Read only: the one call it makes is api.clusterHa, nothing else exists on the mocked api.
const clusterHa = vi.hoisted(() => vi.fn());
const enTexts = vi.hoisted(() => ({ value: {} as unknown }));

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return { ...actual, api: { clusterHa: (...a: unknown[]) => clusterHa(...a) } };
});

// Real English texts with {placeholders} filled, so a missing key or a wrong parameter shows up as text.
const lang = vi.hoisted(() => ({
  t: (key: string, params?: Record<string, string>) => {
    const text = key.split(".").reduce<unknown>((o, k) => (o as Record<string, unknown> | undefined)?.[k], enTexts.value);
    if (typeof text !== "string") return `MISSING:${key}`;
    return text.replace(/\{(\w+)\}/g, (_, p) => params?.[p] ?? `{${p}}`);
  },
  errorMessage: (_e: unknown, key: string) => key,  // one stable function, like the real provider (the panel lists it as an effect dependency)
  locale: "en",
}));
vi.mock("@/components/LanguageProvider", () => ({ useLanguage: () => lang }));

import { HaStatusPanel } from "@/components/cluster/HaStatusPanel";

const node = (over: Partial<HaNode>): HaNode => ({
  host_id: "h", host_name: "fw-a", reachable: true, role: "MASTER", firmware: "26.7.7", pfsync_interface: null, pfsync_peer_ip: null,
  pfsync_version: null, config_sync_target: null, config_sync_user: null, config_sync_password_set: false, sync_items: [], interfaces: {},
  carp_vips: [], unavailable: [], ...over,
});

const configured: ClusterHa = {
  cluster_name: "ha", state: "configured", ready_for_setup: true,
  nodes: [
    node({ host_id: "1", host_name: "fw-a", role: "MASTER", pfsync_interface: "lan", pfsync_peer_ip: "198.51.100.3", config_sync_target: "198.51.100.3", sync_items: ["users", "aliases"], config_sync_password_set: true }),
    node({ host_id: "2", host_name: "fw-b", role: "BACKUP", pfsync_interface: "lan", pfsync_peer_ip: "198.51.100.2" }),
  ],
  checks: [
    { code: "firmware_same", level: "ok", params: { version: "26.7.7" } },
    { code: "carp_roles_ok", level: "ok", params: {} },
    { code: "config_sync_active", level: "info", params: { host: "fw-a", target: "198.51.100.3", items: "aliases, users" } },
  ],
};

const fresh: ClusterHa = {
  cluster_name: "ha", state: "not_configured", ready_for_setup: true,
  nodes: [node({ host_id: "1", host_name: "fw-a" }), node({ host_id: "2", host_name: "fw-b", role: "BACKUP" })],
  checks: [
    { code: "firmware_same", level: "ok", params: { version: "26.7.7" } },
    { code: "pfsync_missing", level: "info", params: { hosts: "fw-a, fw-b" } },
  ],
};

const blocked: ClusterHa = {
  cluster_name: "ha", state: "partial", ready_for_setup: false,
  nodes: [node({ host_id: "1", host_name: "fw-a" }), node({ host_id: "2", host_name: "fw-b", reachable: false, role: null, firmware: null })],
  checks: [
    { code: "node_unreachable", level: "block", params: { host: "fw-b" } },
    { code: "carp_split_brain", level: "block", params: {} },
    { code: "config_sync_collides", level: "warn", params: { host: "fw-a", items: "aliases, rules" } },
  ],
};

beforeEach(() => {
  enTexts.value = en;
  document.body.replaceChildren();
  clusterHa.mockReset();
});

describe("HaStatusPanel", () => {
  it("asks for the cluster it is given, and nothing else", async () => {
    clusterHa.mockResolvedValue(fresh);
    render(<HaStatusPanel clusterName="ha cluster/1" />);
    await screen.findByText("High availability (pfsync / CARP)");
    expect(clusterHa).toHaveBeenCalledTimes(1);
    expect(clusterHa).toHaveBeenCalledWith("ha cluster/1");
  });

  it("shows a set-up pair collapsed, with role, version, pfsync and config sync per node", async () => {
    clusterHa.mockResolvedValue(configured);
    const { container } = render(<HaStatusPanel clusterName="ha" />);
    await screen.findByText("Set up");
    expect(container.querySelector("details")).not.toHaveAttribute("open");
    expect(screen.queryByText("Ready for setup")).toBeNull();
    expect(screen.queryByText("Not ready for setup")).toBeNull();
    const rows = screen.getAllByRole("row");
    const [a, b] = [rows[1], rows[2]];
    expect(a).toHaveTextContent("fw-a");
    expect(a).toHaveTextContent("MASTER");
    expect(a).toHaveTextContent("26.7.7");
    expect(a).toHaveTextContent("lan → 198.51.100.3");
    expect(a).toHaveTextContent("→ 198.51.100.3 (users, aliases)");
    expect(b).toHaveTextContent("BACKUP");
    expect(b).toHaveTextContent("none (this node only receives)");
    expect(screen.getByText("Both nodes run 26.7.7.")).toBeInTheDocument();
    expect(screen.getByText("One node is MASTER, the other BACKUP.")).toBeInTheDocument();
    expect(screen.getByText("fw-a pushes its configuration to 198.51.100.3 (synchronised: aliases, users).")).toBeInTheDocument();
  });

  it("opens a pair that is not set up and says it is ready", async () => {
    clusterHa.mockResolvedValue(fresh);
    const { container } = render(<HaStatusPanel clusterName="ha" />);
    await screen.findByText("Not set up");
    expect(container.querySelector("details")).toHaveAttribute("open");
    expect(screen.getByText("Ready for setup")).toBeInTheDocument();
    expect(screen.getAllByText("off")).toHaveLength(2);
    expect(screen.getByText("pfsync is not enabled on: fw-a, fw-b.")).toBeInTheDocument();
  });

  it("shows blocking findings, an unreachable node and 'not ready'", async () => {
    clusterHa.mockResolvedValue(blocked);
    render(<HaStatusPanel clusterName="ha" />);
    await screen.findByText("Partly set up");
    expect(screen.getByText("Not ready for setup")).toBeInTheDocument();
    expect(screen.getByText("not reachable")).toBeInTheDocument();
    expect(screen.getByText("fw-b is not reachable.")).toBeInTheDocument();
    expect(screen.getByText("Both nodes claim MASTER (split brain).")).toBeInTheDocument();
    expect(screen.getByText(/fw-a also synchronises aliases, rules\./)).toBeInTheDocument();
  });

  it("has a text for every finding code the backend can return, and never a button", async () => {
    const codes = [
      "node_unreachable", "node_incomplete", "needs_two_nodes", "more_than_two_nodes", "firmware_differs", "firmware_same", "interfaces_differ",
      "interfaces_match", "sync_interface_no_address", "sync_interface_differs", "peer_ip_unknown", "pfsync_missing", "carp_vhid_differs",
      "carp_vhid_match", "carp_same_advskew", "carp_roles_ok", "carp_split_brain", "carp_roles_unclear", "config_sync_active",
      "config_sync_collides", "config_sync_no_credentials",
    ];
    clusterHa.mockResolvedValue({ ...fresh, checks: codes.map((code) => ({ code, level: "info" as const, params: {} })) });
    render(<HaStatusPanel clusterName="ha" />);
    await screen.findByText("Not set up");
    expect(document.body.textContent).not.toContain("MISSING:");
    expect(screen.getAllByRole("listitem")).toHaveLength(codes.length);
    expect(screen.queryAllByRole("button")).toHaveLength(0);
  });

  it("shows the error when the state cannot be read", async () => {
    clusterHa.mockRejectedValue(new Error("boom"));
    render(<HaStatusPanel clusterName="ha" />);
    await waitFor(() => expect(screen.getByText("cluster.ha.haFailed")).toBeInTheDocument());
  });
});


describe("the node table on a narrow screen (U4 B6)", () => {
  it("sits in a scroll row with the fade and the line that says it scrolls sideways, instead of cutting the last column off silently", async () => {
    clusterHa.mockResolvedValue(configured);
    const { container } = render(<HaStatusPanel clusterName="ha" />);
    await screen.findByText("fw-a");
    const row = container.querySelector("div.overflow-x-auto")!;
    expect(row.querySelector("table")).not.toBeNull();
    Object.defineProperty(row, "scrollWidth", { configurable: true, value: 900 });
    Object.defineProperty(row, "clientWidth", { configurable: true, value: 300 });
    await act(async () => { row.dispatchEvent(new Event("scroll")); });
    expect(screen.getByTestId("scroll-hint")).toHaveTextContent(en.common.scrollHint);
    expect(container.querySelector('[data-fade="right"]')).not.toBeNull();
  });
});
