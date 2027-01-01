import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// GitHub issue #9: after a take-over or a link the list stays on screen while it is read again (so the dialog keeps its scroll position), its actions are
// locked until the new answer is there, and another firewall chosen meanwhile never gets the old one's list.
const api = vi.hoisted(() => ({ listUnmanagedObjects: vi.fn(), adoptObject: vi.fn(), listUnmanagedRules: vi.fn(), adoptRule: vi.fn() }));
vi.mock("@/lib/api", async (original) => ({ ...(await original<typeof import("@/lib/api")>()), api }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));

import { AdoptObjectsModal } from "@/components/AdoptObjectsModal";
import { AdoptRulesModal } from "@/components/AdoptRulesModal";
import type { Host } from "@/lib/api";

const hosts = [{ id: "h1", name: "fw-a", enabled: true }, { id: "h2", name: "fw-b", enabled: true }] as unknown as Host[];
const object = (uuid: string) => ({ uuid, title: `alias ${uuid}`, enabled: true, adoptable: true, bulk_adoptable: true, reasons: [], reason_details: {}, kept: [],
  info: {}, matches: [], similar: [], linkable: false, interface_roles: [], bulk_action: "new" });
const rule = (uuid: string) => ({ uuid, description: `rule ${uuid}`, interface: "lan", interface_label: "LAN", interface_roles: [], direction: "in", action: "pass",
  protocol: "TCP", source_net: "any", source_port: "", destination_net: "any", destination_port: "22", enabled: true, log: false, adoptable: true, reasons: [],
  kept: [], matches: [], similar: [], linkable: false });

function held<T>() {
  let answer!: (value: T) => void;
  const promise = new Promise<T>((resolve) => { answer = resolve; });
  return { promise, answer };
}

const CASES = [
  { name: "objects", list: api.listUnmanagedObjects, take: api.adoptObject, row: object, label: "adopt.action", title: (u: string) => `alias ${u}`,
    open: () => render(<AdoptObjectsModal kind="aliases" hosts={hosts} onClose={() => {}} onAdopted={() => {}} />) },
  { name: "rules", list: api.listUnmanagedRules, take: api.adoptRule, row: rule, label: "rules.adopt.action", title: (u: string) => `rule ${u}`,
    open: () => render(<AdoptRulesModal hosts={hosts} onClose={() => {}} onAdopted={() => {}} />) },
];

vi.mock("@/components/LanguageProvider", () => {
  const lang = { t: (key: string) => key, ts: (text: string) => text, locale: "en-GB", language: "en", errorMessage: (_e: unknown, key?: string) => key ?? "err" };
  return { useLanguage: () => lang };
});

beforeEach(() => { Object.values(api).forEach((m) => m.mockReset()); });

describe.each(CASES)("take-over dialog ($name)", ({ list, take, row, label, title, open }) => {
  it("keeps the list, locked, while it is read again", async () => {
    const second = held<unknown[]>();
    list.mockResolvedValueOnce([row("u1"), row("u2")]).mockReturnValueOnce(second.promise);
    take.mockResolvedValue({ id: "c1", kept: [] });
    open();
    fireEvent.click((await screen.findAllByRole("button", { name: label }))[0]);
    await waitFor(() => expect(list).toHaveBeenCalledTimes(2));
    expect(screen.getByText(title("u2"))).toBeInTheDocument();
    expect(screen.queryByText("common.loading")).toBeNull();
    for (const button of screen.getAllByRole("button", { name: new RegExp(label) })) expect(button).toBeDisabled();
    await act(async () => second.answer([row("u2")]));
    expect(screen.queryByText(title("u1"))).toBeNull();
    expect(screen.getByRole("button", { name: label })).toBeEnabled();
  });

  it("does not put the old firewall's list under the one chosen meanwhile", async () => {
    const taking = held<unknown>();
    list.mockImplementation((...args: string[]) => Promise.resolve([row(args[args.length - 1] === "h1" ? "a" : "b")]));
    take.mockReturnValue(taking.promise);
    open();
    fireEvent.click(await screen.findByRole("button", { name: label }));
    fireEvent.change(screen.getByRole("combobox"), { target: { value: "h2" } });
    expect(await screen.findByText(title("b"))).toBeInTheDocument();
    await act(async () => taking.answer({ id: "c1", kept: [] }));
    expect(screen.getByText(title("b"))).toBeInTheDocument();
    expect(screen.queryByText(title("a"))).toBeNull();
    expect(list).toHaveBeenCalledTimes(2);
  });
});
