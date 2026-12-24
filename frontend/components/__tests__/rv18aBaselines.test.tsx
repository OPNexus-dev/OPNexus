import { fireEvent, render, screen, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// RV17c B3: the baseline deviation table and the "Fix deviation" dialog read Yes/No (Ja/Nein) for a switch and name their fields in words, in both languages. The language is real.
const lang = vi.hoisted(() => ({ code: "en" as "en" | "de" }));
const m = vi.hoisted(() => ({ previewBaselineFix: vi.fn(), getBaselines: vi.fn() }));

vi.mock("@/components/LanguageProvider", async () => {
  const { translate, translateCount, translateServerText } = await import("@/lib/i18n");
  return {
    useLanguage: () => ({
      language: lang.code, locale: lang.code === "de" ? "de-DE" : "en-GB", setLanguage: () => {},
      t: (key: string, params?: Record<string, string | number>) => translate(lang.code, key, params),
      tn: (key: string, n: number, params?: Record<string, string | number>) => translateCount(lang.code, key, n, params),
      ts: (text: string) => translateServerText(lang.code, text),
      errorMessage: (_e: unknown, fallback = "common.requestFailed") => translate(lang.code, fallback),
    }),
  };
});
vi.mock("@/lib/api", async () => ({ ...(await vi.importActual<typeof import("@/lib/api")>("@/lib/api")), api: m }));
vi.mock("@/components/ApprovalRequestDialog", () => ({ useApproval: () => ({ requires: () => false, guard: (f: () => Promise<unknown>) => f().then((value) => ({ value })) }) }));

import { BaselineFixDialog } from "@/components/baselines/BaselineFixDialog";
import { BaselineSections } from "@/components/baselines/BaselineSections";
import type { BaselineDiff, DiffEntry } from "@/lib/baselines";

beforeEach(() => { document.body.replaceChildren(); lang.code = "en"; m.previewBaselineFix.mockReset(); });

const counts = (changed: number) => ({ changed, added: 0, removed: 0, reordered: 0, rekeyed: 0, expected: 0 });
const entry = (id: string, path: string, before: string, after: string, label = "pf1"): DiffEntry => ({ id, path, severity: "high", reason: "area_nat", before, after, label } as DiffEntry);
const diff = (): BaselineDiff => ({
  host_id: "h1", baseline: {} as never, snapshot_id: "s", clean: false, unknown: [], noise_fields: [], order: [],
  sections: { nat: { severity: "high", reason: "x", counts: counts(2), truncated: false, suppressed: 0, values_hidden: false, added: [], removed: [], reordered: [], rekeyed: [],
    changed: [entry("n1", "nat/rule[u1]/disabled", "1", "0"), entry("n2", "nat/rule[u1]/destination_port", "8443", "8444")] } },
});

describe("the deviation table", () => {
  it("shows a switch as Yes/No, a port as the number, and names the field in words (English)", () => {
    render(<BaselineSections diff={diff()} stored={[]} partnerName={null} />);
    fireEvent.click(screen.getByRole("button", { expanded: false }));
    const rowOf = (text: RegExp) => screen.getAllByRole("row").find((r) => text.test(r.textContent ?? ""))!;
    const disabled = rowOf(/disabled/i);
    expect(within(disabled).getByText("Yes")).toBeInTheDocument();
    expect(within(disabled).getByText("No")).toBeInTheDocument();
    expect(disabled.textContent).not.toMatch(/\b[01]\b/);
    const port = rowOf(/destination port/);
    expect(port.textContent).toContain("8443");
    expect(port.textContent).toContain("8444");
    expect(screen.queryByText(/destination_port/)).toBeNull();
  });

  it("German: Ja/Nein and German path words", () => {
    lang.code = "de";
    render(<BaselineSections diff={diff()} stored={[]} partnerName={null} />);
    fireEvent.click(screen.getByRole("button", { expanded: false }));
    expect(screen.getAllByText("Ja").length).toBeGreaterThan(0);
    expect(screen.getAllByText("Nein").length).toBeGreaterThan(0);
    expect(screen.getByText(/Zielport/)).toBeInTheDocument();
    expect(screen.getByText(/Deaktiviert/)).toBeInTheDocument();
  });
});

describe("the Fix deviation dialog", () => {
  const preview = () => ({ host_id: "h1", token: "t".repeat(64), needs_acknowledge: false, can_execute: true, actions: [{ id: "a1", kind: "port_forward", title: "rv17c pf1", entry_ids: ["n1"], risks: [], blocks: [],
    fields: [{ field: "disabled", live: "0", desired: "1" }, { field: "destination_port", live: "8444", desired: "8443" }, { field: "descr", live: "", desired: "web" }] }] });

  it("the names are words and a switch reads Yes/No while a port stays a number", async () => {
    m.previewBaselineFix.mockResolvedValue(preview());
    render(<BaselineFixDialog hostId="h1" hostName="fw-a" actionIds={["a1"]} onClose={() => {}} onDone={() => {}} />);
    const dialog = await screen.findByTestId("fix-dialog");
    await within(dialog).findByText("rv17c pf1");
    const rows = within(dialog).getAllByRole("row").map((r) => r.textContent ?? "");
    expect(rows.some((r) => /disabled/i.test(r) && /No/.test(r) && /Yes/.test(r))).toBe(true);
    expect(rows.some((r) => /destination port/i.test(r) && /8444/.test(r) && /8443/.test(r))).toBe(true);
    expect(dialog.textContent).not.toMatch(/destination_port/);
    expect(rows.some((r) => /description/i.test(r) && /—/.test(r) && /web/.test(r))).toBe(true);
  });

  it("German", async () => {
    lang.code = "de";
    m.previewBaselineFix.mockResolvedValue(preview());
    render(<BaselineFixDialog hostId="h1" hostName="fw-a" actionIds={["a1"]} onClose={() => {}} onDone={() => {}} />);
    const dialog = await screen.findByTestId("fix-dialog");
    await within(dialog).findByText("rv17c pf1");
    const rows = within(dialog).getAllByRole("row").map((r) => r.textContent ?? "");
    expect(rows.some((r) => /Deaktiviert/.test(r) && /Nein/.test(r) && /Ja/.test(r))).toBe(true);
    expect(rows.some((r) => /Zielport/.test(r))).toBe(true);
  });
});
