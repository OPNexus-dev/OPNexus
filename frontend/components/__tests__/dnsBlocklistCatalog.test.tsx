import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// The catalog of well-known blocklists (1.47 B-7) inside the dialog of a blocklist policy: choose several, search, the license is named, what the policy already
// holds cannot be chosen again, and the chosen addresses land in the field "lists" like typed ones (the dialog's own checks and preview do the rest).
const catalog = vi.hoisted(() => ({ rows: [] as unknown[], fail: false, asked: 0 }));
const template = vi.hoisted(() => ({ current: {} as Record<string, { value: string; options: null }> }));
const preview = vi.hoisted(() => ({ sent: [] as { fields: Record<string, string> }[] }));

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const api = {
    getDnsBlocklistCatalog: () => { catalog.asked += 1; return catalog.fail ? Promise.reject(new Error("x")) : Promise.resolve(catalog.rows); },
    getNetworkTemplate: () => Promise.resolve(template.current),
    getNetworkItem: () => Promise.resolve({}),
    previewNetworkChange: (_hostId: string, body: { fields: Record<string, string> }) => Promise.resolve(preview.sent.push(body)).then(() => ({ token: "n".repeat(64), can_execute: true, requires_acknowledgement: false, blocks: [], risks: [], warnings: [], changes: [] })),
    approvalSummary: () => Promise.resolve({ enabled: false, mode: "off", applies_to: "everyone", exempt: false, host_ids: [], open: 0, waiting_for_me: 0, mine_open: 0 }),
    listApprovals: () => Promise.resolve([]),
    me: () => Promise.resolve({ authenticated: true, permissions: [] }),
  };
  return { ...actual, api };
});
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));
vi.mock("@/components/LanguageProvider", () => ({
  useLanguage: () => ({ t: (key: string, params?: Record<string, unknown>) => (params ? `${key} ${JSON.stringify(params)}` : key), language: "en", locale: "en-GB", errorMessage: () => "err" }),
}));

import { DnsBlocklistCatalog, filterCatalog } from "@/components/network/DnsBlocklistCatalog";
import { NetworkChangeModal } from "@/components/NetworkChangeModal";
import { addCatalogUrls, DnsBlocklistCatalogEntry } from "@/lib/dns";

const row = (id: string, name: string, over: Partial<DnsBlocklistCatalogEntry> = {}): DnsBlocklistCatalogEntry => ({
  id, name, url: `https://lists.example.test/${id}.txt`, description: { en: `English ${name}`, de: `Deutsch ${name}` }, license: "GPL-3.0",
  license_url: "https://license.example.test/gpl", source_url: `https://project.example.test/${id}`, license_check: false, note: null, ...over,
});
const ROWS = [row("one", "Alpha List"), row("two", "Beta List"), row("nc", "Gamma Phish", { license: "CC BY-NC 4.0", license_check: true, note: { en: "Non-commercial only.", de: "Nur nicht-kommerziell." } })];

beforeEach(() => {
  document.body.replaceChildren();
  catalog.rows = ROWS;
  catalog.fail = false;
  catalog.asked = 0;
  preview.sent = [];
});

describe("addCatalogUrls", () => {
  it("keeps what is there, adds only what is new, once, comma separated without blanks", () => {
    expect(addCatalogUrls("", ["https://a.example/x", "https://b.example/y"])).toBe("https://a.example/x,https://b.example/y");
    expect(addCatalogUrls(" https://a.example/x , ", ["https://a.example/x", "https://c.example/z", "https://c.example/z"])).toBe("https://a.example/x,https://c.example/z");
  });
});

describe("filterCatalog", () => {
  it("matches every word in name, description of the shown language or license, any case", () => {
    expect(filterCatalog(ROWS, "beta", "en").map((e) => e.id)).toEqual(["two"]);
    expect(filterCatalog(ROWS, "deutsch gamma", "de").map((e) => e.id)).toEqual(["nc"]);
    expect(filterCatalog(ROWS, "deutsch", "en")).toEqual([]);
    expect(filterCatalog(ROWS, "cc by-nc", "en").map((e) => e.id)).toEqual(["nc"]);
    expect(filterCatalog(ROWS, "  ", "en")).toHaveLength(3);
  });
});

describe("the picker", () => {
  function mount(value = "", onChange = vi.fn()) {
    render(<DnsBlocklistCatalog value={value} onChange={onChange} />);
    return onChange;
  }

  it("asks the catalog only when opened and shows license, links and the license note", async () => {
    mount();
    expect(catalog.asked).toBe(0);
    fireEvent.click(screen.getByRole("button", { name: "network.dns.catalog.open" }));
    const first = await screen.findByTestId("catalog-one");
    expect(first.textContent).toContain("English Alpha List");
    expect(first.textContent).toContain("network.dns.catalog.license");
    expect(first.textContent).toContain("GPL-3.0");
    const links = within(first).getAllByRole("link");
    expect(links.map((l) => l.getAttribute("href"))).toEqual(["https://license.example.test/gpl", "https://project.example.test/one"]);
    expect(links.every((l) => l.getAttribute("rel") === "noopener noreferrer" && l.getAttribute("target") === "_blank")).toBe(true);
    const flagged = screen.getByTestId("catalog-nc");
    expect(flagged.textContent).toContain("Non-commercial only.");
    expect(flagged.textContent).toContain("network.dns.catalog.checkLicense");
    expect(first.textContent).not.toContain("network.dns.catalog.checkLicense");
    expect(catalog.asked).toBe(1);
  });

  it("chooses several lists at once and adds them to the field in one step", async () => {
    const onChange = mount("https://own.example.test/mine.txt");
    fireEvent.click(screen.getByRole("button", { name: "network.dns.catalog.open" }));
    await screen.findByTestId("catalog-one");
    expect((screen.getByRole("button", { name: /addNone/ }) as HTMLButtonElement).disabled).toBe(true);
    fireEvent.click(within(screen.getByTestId("catalog-one")).getByRole("checkbox"));
    fireEvent.click(within(screen.getByTestId("catalog-nc")).getByRole("checkbox"));
    fireEvent.click(screen.getByRole("button", { name: /network.dns.catalog.add \{"count":2\}/ }));
    expect(onChange).toHaveBeenCalledWith("https://own.example.test/mine.txt,https://lists.example.test/one.txt,https://lists.example.test/nc.txt");
    // the selection is cleared afterwards
    expect((within(screen.getByTestId("catalog-one")).getByRole("checkbox") as HTMLInputElement).checked).toBe(false);
  });

  it("shows what the policy already holds as chosen and disabled", async () => {
    const onChange = mount("https://lists.example.test/two.txt, https://own.example.test/mine.txt");
    fireEvent.click(screen.getByRole("button", { name: "network.dns.catalog.open" }));
    const two = await screen.findByTestId("catalog-two");
    const box = within(two).getByRole("checkbox") as HTMLInputElement;
    expect(box.checked).toBe(true);
    expect(box.disabled).toBe(true);
    expect(two.textContent).toContain("network.dns.catalog.chosen");
    expect((within(screen.getByTestId("catalog-one")).getByRole("checkbox") as HTMLInputElement).disabled).toBe(false);
    expect(onChange).not.toHaveBeenCalled();
  });

  it("searches by name and says so when nothing matches", async () => {
    mount();
    fireEvent.click(screen.getByRole("button", { name: "network.dns.catalog.open" }));
    await screen.findByTestId("catalog-one");
    const box = screen.getByLabelText("network.dns.catalog.search");
    fireEvent.change(box, { target: { value: "beta" } });
    expect(screen.queryByTestId("catalog-one")).toBeNull();
    expect(screen.getByTestId("catalog-two")).toBeTruthy();
    fireEvent.change(box, { target: { value: "zzz" } });
    expect(screen.getByText("network.dns.catalog.noMatch")).toBeTruthy();
  });

  it("says when the catalog cannot be loaded and can be closed again", async () => {
    catalog.fail = true;
    mount();
    fireEvent.click(screen.getByRole("button", { name: "network.dns.catalog.open" }));
    expect((await screen.findByRole("alert")).textContent).toBe("network.dns.catalog.loadFailed");
    fireEvent.click(screen.getByRole("button", { name: "network.dns.catalog.close" }));
    expect(screen.queryByRole("alert")).toBeNull();
  });
});

describe("in the dialog of a blocklist policy", () => {
  it("is offered next to the field of the addresses only, and the chosen addresses go through the normal preview", async () => {
    template.current = Object.fromEntries(["enabled", "description", "lists", "blocklists", "type"].map((n) => [n, { value: "", options: null }]));
    render(<NetworkChangeModal hostId="h1" hostName="fw-a" kind="dns_dnsbl" action="add" onClose={() => {}} onDone={() => {}} />);
    await screen.findByRole("button", { name: "network.change.toPreview" });
    expect(screen.getAllByTestId("dnsbl-catalog")).toHaveLength(1);
    fireEvent.click(screen.getByRole("button", { name: "network.dns.catalog.open" }));
    await screen.findByTestId("catalog-two");
    fireEvent.click(within(screen.getByTestId("catalog-two")).getByRole("checkbox"));
    fireEvent.click(screen.getByRole("button", { name: /network.dns.catalog.add \{"count":1\}/ }));
    const field = screen.getAllByRole("textbox").find((el) => (el as HTMLInputElement).value === "https://lists.example.test/two.txt");
    expect(field).toBeTruthy();
    fireEvent.change(screen.getAllByRole("textbox").find((el) => el !== field && (el as HTMLInputElement).value === "")!, { target: { value: "my list" } });
    fireEvent.click(screen.getByRole("button", { name: "network.change.toPreview" }));
    await waitFor(() => expect(preview.sent).toHaveLength(1));
    expect(preview.sent[0].fields.lists).toBe("https://lists.example.test/two.txt");
  });

  it("is not offered for any other kind", async () => {
    template.current = Object.fromEntries(["enabled", "name", "networks", "action", "description"].map((n) => [n, { value: "", options: null }]));
    render(<NetworkChangeModal hostId="h1" hostName="fw-a" kind="dns_acl" action="add" onClose={() => {}} onDone={() => {}} />);
    await screen.findByRole("button", { name: "network.change.toPreview" });
    expect(screen.queryByTestId("dnsbl-catalog")).toBeNull();
  });
});
