import { renderHook } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// RV19 N1: the NAT, alias and category pages say it too when the window ran out and the server took the change back (one shared hook).
const shown = vi.hoisted(() => [] as [string, string?, number?][]);
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: (m: string, tone?: string, ms?: number) => shown.push([m, tone, ms]) }) }));
vi.mock("@/components/LanguageProvider", () => ({ useLanguage: () => ({ t: (k: string, p?: Record<string, string>) => `${k} ${JSON.stringify(p)}`, language: "en", locale: "en-GB" }) }));

import { useRolledBackToast } from "@/lib/useRolledBackToast";

type Row = { id: string; name: string; deployments: { host_id: string; host_name?: string; status: string }[] };
const row = (status: string | null, name = "web_servers"): Row => ({ id: "a1", name, deployments: status ? [{ host_id: "h1", host_name: "fw-1", status }] : [] });

beforeEach(() => { shown.length = 0; });

describe("useRolledBackToast", () => {
  it("is silent for the first list, for a roll-out that is confirmed and for one that is still waiting", () => {
    const { rerender } = renderHook(({ items }) => useRolledBackToast(items, (r: Row) => r.name), { initialProps: { items: [row("pending")] as Row[] | null } });
    rerender({ items: [row("pending")] });
    rerender({ items: [row("success")] });
    expect(shown).toEqual([]);
  });
  it("says it once, red, with the name and the firewall, when a pending roll-out is gone or reverted", () => {
    const { rerender } = renderHook(({ items }) => useRolledBackToast(items, (r: Row) => r.name), { initialProps: { items: [row("pending")] as Row[] | null } });
    rerender({ items: [row("reverted")] });
    expect(shown).toHaveLength(1);
    expect(shown[0][0]).toContain("rules.autoRolledBack");
    expect(shown[0][0]).toContain('"name":"web_servers"');
    expect(shown[0][0]).toContain('"hosts":"fw-1"');
    expect(shown[0][1]).toBe("danger");
    rerender({ items: [row("reverted")] });                         // the same list again: nothing new
    expect(shown).toHaveLength(1);
  });
  it("a list that has not loaded yet is nothing", () => {
    const { rerender } = renderHook(({ items }) => useRolledBackToast(items, (r: Row) => r.name), { initialProps: { items: null as Row[] | null } });
    rerender({ items: [row(null)] });
    expect(shown).toEqual([]);
  });
});
