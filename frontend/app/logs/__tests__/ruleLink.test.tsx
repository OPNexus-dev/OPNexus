import { render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

const entry = (id: string, over: Record<string, unknown> = {}) => ({
  id, host_id: "h1", timestamp: "2026-11-28T10:00:00Z", action: "pass", interface: "lan", direction: "in", protocol: "tcp",
  source_net: "10.0.0.1", source_port: "5000", destination_net: "10.0.0.2", destination_port: "443", label: null, rule: null, ...over,
});
vi.mock("next/navigation", () => ({ useRouter: () => ({ replace: vi.fn(), push: vi.fn() }), useSearchParams: () => new URLSearchParams() }));
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const known: Record<string, unknown> = {
    listHosts: () => Promise.resolve([{ id: "h1", name: "fw1", status: "online", cluster_name: null, enabled: true }]),
    searchLogs: () => Promise.resolve({ total: 3, offset: 0, limit: 50, items: [
      entry("a", { rule: { kind: "rule", id: "rule-1", name: "Web in" } }),
      entry("b", { rule: { kind: "hierarchy", id: "hier-1", name: "From the top" } }),
      entry("c", { label: "anti-lockout rule" }),
    ] }),
    getLogStats: () => Promise.resolve({ by_action: { unknown: 2 }, by_interface: { unknown: 3 }, top_blocked_sources: [], top_destination_ports: [] }),
    getLogFilterOptions: () => Promise.resolve({ actions: [], interfaces: [], protocols: [] }),
    getLogSettings: () => Promise.resolve({}),
  };
  return { ...actual, api: new Proxy(known, { get: (t, k: string) => t[k] ?? (() => Promise.resolve([])) }) };
});

import { setViewport } from "@/test/viewport";
import LogsPage from "../page";

describe("Log lines and the rule behind them (R17)", () => {
  beforeEach(() => setViewport(1440));        // the table of a desktop, which has the rule column
  it("links a line to the OPNexus rule, and to the hierarchy for a hierarchy rule", async () => {
    render(<LogsPage />);
    const web = await screen.findByText("Web in");
    expect(web.closest("a")).toHaveAttribute("href", "/rules?rule=rule-1");
    expect(screen.getByText("From the top").closest("a")).toHaveAttribute("href", "/policy-hierarchy");
  });

  it("shows only the plain text of a line OPNexus knows no rule for", async () => {
    render(<LogsPage />);
    const plain = await screen.findByText("anti-lockout rule");
    expect(plain.closest("a")).toBeNull();
    await waitFor(() => expect(screen.getAllByRole("link").filter((l) => l.getAttribute("href")?.startsWith("/rules?rule="))).toHaveLength(1));
  });

  it("writes the stats of an entry without action or interface in the language of the page (the server sends the neutral word unknown)", async () => {
    render(<LogsPage />);
    await screen.findByText("Web in");
    expect(screen.getAllByText("logs.unknown")).toHaveLength(2);
  });
});
