import { configure, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

configure({ asyncUtilTimeout: 1500 });

const apply = vi.fn();
const item = (over: Record<string, unknown> = {}) => ({
  uuid: "u1", title: "inner", enabled: true, adoptable: true, bulk_adoptable: true, reasons: [], reason_details: {}, kept: [], info: { type: "host", entries: "1" },
  matches: [], similar: [], linkable: false, interface_roles: [], choice: "new", link_to: null, why: null, ...over,
});
let sections: unknown[];

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const known: Record<string, unknown> = {
    adoptOverview: () => Promise.resolve({ host_id: "h1", host_name: "fw-b", cluster_name: "pair", peers: ["fw-a"], sections }),
    adoptApply: (...a: unknown[]) => apply(...a),
  };
  return { ...actual, api: new Proxy(known, { get: (t, k: string) => t[k] ?? (() => Promise.reject(new Error("not mocked: " + k))) }) };
});

import { AdoptAssistantModal } from "@/components/AdoptAssistantModal";

const onAdopted = vi.fn();
const open = () => render(<AdoptAssistantModal host={{ id: "h1", name: "fw-b" }} onClose={() => {}} onAdopted={onAdopted} />);

beforeEach(() => {
  apply.mockReset(); onAdopted.mockReset();
  sections = [
    { kind: "category", items: [], error_code: null, error_params: {} },
    { kind: "alias", error_code: null, error_params: {}, items: [
      item(),
      item({ uuid: "u2", title: "outer", reason_details: { references_unmanaged_alias: "inner" }, adoptable: false }),
      item({ uuid: "u3", title: "feed", adoptable: false, bulk_adoptable: false, reasons: ["unsupported_type"], choice: "skip" }),
    ] },
    { kind: "rule", error_code: null, error_params: {}, items: [
      item({ uuid: "r1", title: "Allow web", choice: "link", link_to: "c1", linkable: true, matches: [{ id: "c1", name: "Allow web", targets: ["fw-a"], diff: [], busy: false }] }),
    ] },
  ];
});

describe("AdoptAssistantModal", () => {
  it("sends the preselection in take-over order and reports what did not work", async () => {
    apply.mockResolvedValue({ results: [
      { kind: "alias", uuid: "u1", title: "inner", outcome: "adopted", reasons: [], reason_details: {}, error_code: null, error_params: {} },
      { kind: "alias", uuid: "u2", title: "outer", outcome: "failed", reasons: ["references_unmanaged_alias"], reason_details: {}, error_code: null, error_params: {} },
      { kind: "rule", uuid: "r1", title: "Allow web", outcome: "linked", reasons: [], reason_details: {}, error_code: null, error_params: {} },
    ] });
    open();
    fireEvent.click(await screen.findByRole("button", { name: "adopt.assistant.go" }));
    fireEvent.click(screen.getByRole("button", { name: "adopt.confirm.go" }));
    await waitFor(() => expect(apply).toHaveBeenCalledWith("h1", [
      { kind: "alias", uuid: "u1", action: "new" }, { kind: "alias", uuid: "u2", action: "new" },
      { kind: "rule", uuid: "r1", action: "link", link_to: "c1", description_from: undefined },
    ]));
    expect(await screen.findByText("adopt.assistant.failedTitle")).toBeInTheDocument();
    expect(screen.getByText("adopt.assistant.impossibleTitle")).toBeInTheDocument();
    expect(onAdopted).toHaveBeenCalled();
  });

  it("warns when an alias is left without the one it needs, and leaves a skipped object out", async () => {
    apply.mockResolvedValue({ results: [] });
    open();
    const selects = await screen.findAllByRole("combobox");
    fireEvent.change(selects[0], { target: { value: "skip" } });
    expect(screen.getByRole("alert")).toHaveTextContent("adopt.assistant.needs");
    fireEvent.click(screen.getByRole("button", { name: "adopt.assistant.go" }));
    fireEvent.click(screen.getByRole("button", { name: "adopt.confirm.go" }));
    await waitFor(() => expect(apply).toHaveBeenCalled());
    expect(apply.mock.calls[0][1].map((c: { uuid: string }) => c.uuid)).toEqual(["u2", "r1"]);
    expect(await screen.findByText("adopt.assistant.leftOut")).toBeInTheDocument();
  });

  it("names a kind that could not be read and still lists the others", async () => {
    sections = [...sections, { kind: "outbound_nat", items: [], error_code: "OUTBOUND_MODE_BLOCKS_ADOPT", error_params: { host: "fw-b", mode: "automatic" } }];
    open();
    expect(await screen.findByRole("alert")).toHaveTextContent("adopt.assistant.kind.outbound_nat");
    expect(screen.getAllByRole("combobox")).toHaveLength(3);
  });

  const onlyDescription = (uuid: string, twin: string) => item({
    uuid, title: uuid, adoptable: false, bulk_adoptable: false, reasons: ["name_exists"], choice: "skip", why: "description_only",
    similar: [{ id: twin, name: uuid, targets: ["fw-a"], diff: [{ field: "description", central: "a", live: "b" }], busy: false, choose: ["description"] }],
  });

  it("chooses the description for all aliases that differ only in it, and leaves the other rows alone", async () => {
    apply.mockResolvedValue({ results: [] });
    sections = [{ kind: "alias", error_code: null, error_params: {}, items: [onlyDescription("a1", "c1"), onlyDescription("a2", "c2"), item()] }];
    open();
    fireEvent.click(await screen.findByRole("button", { name: "adopt.assistant.forAll.central" }));
    fireEvent.click(screen.getByRole("button", { name: "adopt.assistant.go" }));
    fireEvent.click(screen.getByRole("button", { name: "adopt.confirm.go" }));
    await waitFor(() => expect(apply).toHaveBeenCalledWith("h1", [
      { kind: "alias", uuid: "a1", action: "link", link_to: "c1", description_from: "central" },
      { kind: "alias", uuid: "a2", action: "link", link_to: "c2", description_from: "central" },
      { kind: "alias", uuid: "u1", action: "new" },
    ]));
  });

  it("switches all of them to the firewall's descriptions and back to leaving them out", async () => {
    sections = [{ kind: "alias", error_code: null, error_params: {}, items: [onlyDescription("a1", "c1"), onlyDescription("a2", "c2")] }];
    open();
    fireEvent.click(await screen.findByRole("button", { name: "adopt.assistant.forAll.firewall" }));
    expect(screen.getAllByRole("combobox").map((s) => (s as HTMLSelectElement).value)).toEqual(["link:c1:firewall:", "link:c2:firewall:"]);
    fireEvent.click(screen.getByRole("button", { name: "adopt.assistant.forAll.skip" }));
    expect(screen.getAllByRole("combobox").map((s) => (s as HTMLSelectElement).value)).toEqual(["skip", "skip"]);
  });

  it("offers no choice for all when only one alias differs in its description", async () => {
    sections = [{ kind: "alias", error_code: null, error_params: {}, items: [onlyDescription("a1", "c1"), item()] }];
    open();
    await screen.findAllByRole("combobox");
    expect(screen.queryByRole("button", { name: "adopt.assistant.forAll.central" })).not.toBeInTheDocument();
  });

  const differing = (uuid: string, twin: string, choose: string[]) => item({
    uuid, title: uuid, adoptable: false, bulk_adoptable: false, reasons: ["name_exists"], choice: "skip", why: "description_categories",
    similar: [{ id: twin, name: uuid, targets: ["fw-a"], diff: [{ field: "categories", central: "a", live: "b" }], busy: false, choose }],
  });

  it("the one choice for all covers categories too, per alias only what differs", async () => {
    apply.mockResolvedValue({ results: [] });
    sections = [{ kind: "alias", error_code: null, error_params: {}, items: [differing("a1", "c1", ["categories"]), differing("a2", "c2", ["description", "categories"])] }];
    open();
    fireEvent.click(await screen.findByRole("button", { name: "adopt.assistant.forAll.firewall" }));
    expect(screen.getAllByRole("combobox").map((s) => (s as HTMLSelectElement).value)).toEqual(["link:c1::firewall", "link:c2:firewall:firewall"]);
    expect((screen.getAllByRole("combobox")[1] as HTMLSelectElement).options).toHaveLength(5);      // leave out and the four combinations
    fireEvent.click(screen.getByRole("button", { name: "adopt.assistant.go" }));
    fireEvent.click(screen.getByRole("button", { name: "adopt.confirm.go" }));
    await waitFor(() => expect(apply).toHaveBeenCalledWith("h1", [
      { kind: "alias", uuid: "a1", action: "link", link_to: "c1", categories_from: "firewall" },
      { kind: "alias", uuid: "a2", action: "link", link_to: "c2", description_from: "firewall", categories_from: "firewall" },
    ]));
  });
});
