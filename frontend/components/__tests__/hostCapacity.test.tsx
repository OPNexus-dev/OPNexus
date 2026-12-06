import { render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { HostCapacity as Capacity } from "@/lib/api";

vi.mock("@/components/LanguageProvider", () => ({
  useLanguage: () => ({ locale: "en-US", t: (key: string, params?: Record<string, unknown>) => (params ? `${key} ${JSON.stringify(params)}` : key) }),
}));
let hostCapacity: (...a: unknown[]) => Promise<Capacity>;
vi.mock("@/lib/api", () => ({ api: { hostCapacity: (...a: unknown[]) => hostCapacity(...a) } }));

import { HostCapacity, usageTone } from "@/components/HostCapacity";

const host = { id: "h1", name: "fw-a" } as never;
const ok: Capacity = {
  status: "ok", reason: null, tables: { used: 161_899, limit: 10_000_000, percent: 1.6 }, states: { current: 101, limit: 814_100 },
  largest: [{ name: "bogonsv6", count: 158_901 }, { name: "bogons", count: 2_994 }],
};
beforeEach(() => { hostCapacity = vi.fn(() => Promise.resolve(ok)); });

describe("HostCapacity card", () => {
  it("shows the numbers of the firewall: entries, states and the largest tables", async () => {
    render(<HostCapacity host={host} />);
    expect(await screen.findByText("161,899 / 10,000,000 · 1.6 %")).toBeInTheDocument();
    expect(screen.getByText("101 / 814,100 · 0 %")).toBeInTheDocument();
    expect(screen.getByText("bogonsv6")).toBeInTheDocument();
    expect(screen.getByText("158,901")).toBeInTheDocument();
    expect(hostCapacity).toHaveBeenCalledWith("h1");
    const bars = screen.getAllByRole("progressbar");
    expect(bars).toHaveLength(2);
    expect(bars[0]).toHaveAttribute("aria-valuenow", "1.6");
  });

  it("says so when the states cannot be read, and keeps the tables", async () => {
    hostCapacity = vi.fn(() => Promise.resolve({ ...ok, states: null }));
    render(<HostCapacity host={host} />);
    expect(await screen.findByText("hostCapacity.statesUnreadable")).toBeInTheDocument();
    expect(screen.getByText("161,899 / 10,000,000 · 1.6 %")).toBeInTheDocument();
  });

  it("explains a firewall that cannot be read", async () => {
    hostCapacity = vi.fn(() => Promise.resolve({ status: "unavailable", reason: "forbidden" } as Capacity));
    render(<HostCapacity host={host} />);
    const note = await screen.findByText(/hostCapacity\.unavailable/);
    expect(note.textContent).toContain("aliases.capacity.reason.forbidden");
    expect(screen.queryAllByRole("progressbar")).toHaveLength(0);
  });

  it("shows an error when the request fails", async () => {
    hostCapacity = () => Promise.reject(new Error("down"));
    render(<HostCapacity host={host} />);
    await waitFor(() => expect(screen.getByRole("alert")).toHaveTextContent("hostCapacity.loadFailed"));
  });

  it("colours the bar by how full it is", () => {
    expect(usageTone(1.6)).toContain("emerald");
    expect(usageTone(80)).toContain("flame");
    expect(usageTone(95)).toContain("red");
  });
});
