import { render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

let overview: unknown;
const getBaselines = vi.fn();

vi.mock("next/link", () => ({ default: ({ href, children, ...rest }: { href: string; children: React.ReactNode }) => <a href={href} {...rest}>{children}</a> }));
vi.mock("@/components/LanguageProvider", async () => {
  const { englishLanguage } = await import("@/test/language");
  return { useLanguage: () => englishLanguage() };
});
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return { ...actual, api: { getBaselines: () => { getBaselines(); return Promise.resolve(overview); } } };
});

import { BaselineDriftCard } from "@/components/dashboard/BaselineDriftCard";

const row = (over: Record<string, unknown>) => ({ host_id: "h", name: "fw", cluster_name: null, enabled: true, state: "clean", severity: null, baseline: { id: "b" }, ...over });
const counts = (over: Record<string, number>) => ({ high: 0, medium: 0, low: 0, clean: 0, no_baseline: 0, error: 0, other: 0, ...over });

beforeEach(() => { getBaselines.mockClear(); });

describe("the baseline deviations card (A-15, off ab Werk)", () => {
  it("lists the firewalls that deviate, the worst first, with a link to their baseline, and the numbers by level", async () => {
    overview = { alarm_level: "medium", counts: counts({ high: 1, low: 1, clean: 1 }), hosts: [
      row({ host_id: "a", name: "fw-low", state: "drift", severity: "low" }), row({ host_id: "b", name: "fw-clean" }),
      row({ host_id: "c", name: "fw-high", state: "drift", severity: "high" }), row({ host_id: "d", name: "fw-none", baseline: null, state: "no_baseline" })] };
    render(<BaselineDriftCard />);
    const links = await screen.findAllByRole("link", { name: /fw-/ });
    expect(links.map((l) => l.getAttribute("href"))).toEqual(["/baselines/c", "/baselines/a"]);
    expect(screen.getByText("2 firewalls deviate from their baseline")).toBeInTheDocument();
    expect(screen.getByText("1 high")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Open all baselines" })).toHaveAttribute("href", "/baselines");
    expect(getBaselines).toHaveBeenCalledTimes(1);
  });

  it("is a quiet line when nothing deviates, and another one when no firewall has a baseline", async () => {
    overview = { alarm_level: "high", counts: counts({ clean: 2 }), hosts: [row({ name: "a" }), row({ host_id: "x", name: "b" })] };
    const { unmount } = render(<BaselineDriftCard />);
    expect(await screen.findByText("2 firewalls match their baseline.")).toBeInTheDocument();
    unmount();
    overview = { alarm_level: "high", counts: counts({ no_baseline: 1 }), hosts: [row({ baseline: null, state: "no_baseline" })] };
    render(<BaselineDriftCard />);
    await waitFor(() => expect(screen.getByText("No firewall has a baseline yet.")).toBeInTheDocument());
  });
});
