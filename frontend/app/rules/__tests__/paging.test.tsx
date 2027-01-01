import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

const mk = (n: number) => {
  const name = `Rule ${String(n).padStart(3, "0")}`;
  return {
    id: `r${n}`, description: name, interface: "lan", direction: "in", ipprotocol: "inet", protocol: "tcp", action: "pass", source_net: "any", source_port: null,
    destination_net: "any", destination_port: String(1000 + n), enabled: true, log: false, placement: "end", created_at: "c", updated_at: "u",
    target_host_ids: ["h1"], target_group_ids: [], workflow_state: "synced",
    workflow_counts: { targets: 1, active_targets: 1, changes: 0, pending: 0, errors: 0, retained: 0 }, effective_host_ids: ["h1"], deployments: [],
  };
};
let rules: ReturnType<typeof mk>[];
const lookups = vi.fn();

vi.mock("next/navigation", () => ({ usePathname: () => "/rules", useRouter: () => ({ replace: vi.fn(), push: vi.fn() }), useSearchParams: () => new URLSearchParams() }));
const lang = vi.hoisted(() => ({ value: null as unknown }));
vi.mock("@/components/LanguageProvider", () => ({ useLanguage: () => lang.value }));
vi.mock("@/lib/useReadOnly", () => ({ useReadOnly: () => false, useReadOnlyFor: () => false }));
vi.mock("@/lib/usePermissions", () => ({ useCan: () => true, useHolds: () => true, usePermissions: () => ({ loaded: true, permissions: new Set<string>(), readOnly: false }), forgetPermissions: () => {} }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: vi.fn() }) }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => () => Promise.resolve(true) }));
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const known: Record<string, unknown> = {
    listRules: () => Promise.resolve(rules),
    listHosts: () => Promise.resolve([{ id: "h1", name: "fw1", status: "online", enabled: true }]),
    getInterfaceRoles: () => Promise.resolve({ roles: [] }),
    getHostInterfaces: (id: string) => { lookups(id); return Promise.resolve([{ name: "lan", label: "LAN" }]); },
  };
  const api = new Proxy(known, { get: (t, k: string) => t[k] ?? (() => Promise.resolve([])) });
  return { ...actual, api };
});

import { setViewport } from "@/test/viewport";
import { englishLanguage } from "@/test/language";
import RulesPage from "../page";
lang.value = englishLanguage();

const press = (key: string) => act(() => { fireEvent.keyDown(window, { key }); });
const names = () => Array.from(document.querySelectorAll("tbody tr[data-row-id]")).map((tr) => tr.getAttribute("data-row-id"));
const current = () => document.querySelector('[aria-current="true"]')?.getAttribute("data-row-id");
const pager = () => screen.getByRole("navigation", { name: "Pages of the rule list" });
const goNext = () => fireEvent.click(within(pager()).getByRole("button", { name: "Next" }));
const search = (value: string) => fireEvent.change(screen.getByRole("searchbox"), { target: { value } });

async function ready(count = 120) {
  rules = Array.from({ length: count }, (_, i) => mk(i + 1));
  setViewport(1440);
  render(<RulesPage />);
  await screen.findByText("Rule 001");
}

describe("Rules page: one page of the list at a time", () => {
  beforeEach(() => { lookups.mockClear(); localStorage.clear(); });

  it("shows 50 rules and pages through the rest", async () => {
    await ready();
    expect(names()).toHaveLength(50);
    expect(pager().textContent).toMatch(/1–50 of 120 rules/);
    goNext();
    goNext();
    expect(names()).toEqual(Array.from({ length: 20 }, (_, i) => `r${101 + i}`));
    expect(within(pager()).getByRole("button", { name: "Next" })).toBeDisabled();
  }, 30_000);

  it("has no pager when everything fits", async () => {
    await ready(50);
    expect(screen.queryByRole("navigation", { name: "Pages of the rule list" })).toBeNull();
  });

  it("searches the whole list and starts at the first page again", async () => {
    await ready();
    goNext();
    search("Rule 11");
    expect(names()).toEqual(Array.from({ length: 10 }, (_, i) => `r${110 + i}`));
    search("");
    expect(names()[0]).toBe("r1");
  });

  it("orders the whole list, not only the page", async () => {
    await ready();
    fireEvent.click(screen.getByRole("button", { name: /^Rule$/ }));       // name: ascending was the default, now descending
    expect(names()[0]).toBe("r120");
  });

  it("the header checkbox selects the page; all rules can be selected from the bar; the selection stays when paging", async () => {
    await ready();
    const header = () => within(document.querySelector("thead") as HTMLElement).getByRole("checkbox");
    fireEvent.click(header());
    expect(screen.getByText("50 selected")).toBeInTheDocument();
    goNext();
    expect(header()).not.toBeChecked();
    fireEvent.click(header());
    expect(screen.getByText("100 selected")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Select all 120 rules" }));
    expect(screen.getByText("120 selected")).toBeInTheDocument();
    goNext();
    expect(header()).toBeChecked();
  });

  it("the keys walk over the page border, and a page turned by hand takes the cursor with it", async () => {
    await ready();
    for (let i = 0; i < 50; i++) await press("j");
    expect(current()).toBe("r50");
    await press("j");
    expect(current()).toBe("r51");
    expect(names()[0]).toBe("r51");
    await press("k");
    expect(current()).toBe("r50");
    goNext();
    expect(current()).toBeUndefined();
    await press("j");
    expect(current()).toBe("r51");
  }, 30_000);

  it("the cards view selects the page that is shown, not the first one", async () => {
    localStorage.setItem("opnexus-rules-view", "cards");
    await ready();
    goNext();
    fireEvent.click(screen.getByRole("checkbox", { name: "Select all shown rules" }));
    expect(screen.getByText("50 selected")).toBeInTheDocument();
    expect(screen.getByRole("checkbox", { name: /Rule 051/ })).toBeChecked();
  });

  it("asks the firewalls for the choices of the editor only once an editor is opened", async () => {
    await ready(3);
    await act(async () => {});
    expect(lookups).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "New rule" }));
    await waitFor(() => expect(lookups).toHaveBeenCalledWith("h1"));
  });
});
