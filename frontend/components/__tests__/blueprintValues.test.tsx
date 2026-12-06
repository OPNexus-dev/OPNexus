import "@/test/viewport";
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { lang, run, schema } from "@/test/blueprints";

// R20 WP4, step "Values": required and optional fields, interface roles chosen from the firewall's interfaces, and the example of a note that is
// ONLY a placeholder. Nothing is ever filled in for the person.
const m = vi.hoisted(() => ({ getBlueprintSchema: vi.fn(), getHostVariables: vi.fn(), setHostVariables: vi.fn(), getHostInterfaces: vi.fn() }));
vi.mock("next/link", () => ({ default: ({ href, children, ...rest }: { href: string; children: React.ReactNode }) => <a href={href} {...rest}>{children}</a> }));
vi.mock("@/lib/api", async () => ({ ...(await vi.importActual<typeof import("@/lib/api")>("@/lib/api")), api: m }));
vi.mock("@/components/LanguageProvider", () => ({ useLanguage: () => lang }));

import { BlueprintValuesForm } from "@/components/BlueprintValuesForm";

const interfaces = [{ name: "lan", label: "LAN (igb0)" }, { name: "opt1", label: "GUEST (igb1)" }];
let saved: () => void;

async function shown(existing: { name: string; value: string | null }[] = [], focusName: string | null = null) {
  m.getBlueprintSchema.mockResolvedValue(schema());
  m.getHostVariables.mockResolvedValue({ variables: existing.map((v) => ({ ...v, used_by: [], missing: !v.value, role: v.name.startsWith("IF_") })), version: "hv1" });
  m.getHostInterfaces.mockResolvedValue(interfaces);
  m.setHostVariables.mockResolvedValue({ variables: [], version: "hv2" });
  render(<BlueprintValuesForm run={run()} focusName={focusName} onSaved={saved} />);
  await screen.findByLabelText("LAN network");
  await act(async () => {});
}

beforeEach(() => { Object.values(m).forEach((fn) => fn.mockReset()); saved = vi.fn(); });

describe("values form", () => {
  it("marks required and optional fields with a word, and asks an interface role from the interfaces the firewall has", async () => {
    await shown();
    const form = screen.getByRole("form", { name: "blueprints.values.formLabel" });
    const lan = within(form).getByLabelText("LAN network");
    expect(lan).toHaveAttribute("aria-required", "true");
    const rowOf = (re: RegExp) => within(form).getByText(re).parentElement as HTMLElement;
    expect(within(rowOf(/^LAN network$/)).getByText("blueprints.values.required")).toBeInTheDocument();
    expect(within(rowOf(/^LAN interface$/)).getByText("blueprints.values.required")).toBeInTheDocument();
    expect(within(rowOf(/^Guest$/)).getByText("blueprints.values.optional")).toBeInTheDocument();
    const roleSelect = within(form).getByLabelText("LAN interface") as HTMLSelectElement;
    expect(roleSelect.tagName).toBe("SELECT");
    expect(within(roleSelect).getAllByRole("option").map((o) => o.textContent)).toEqual(["blueprints.values.chooseInterface", "LAN (igb0)", "GUEST (igb1)"]);
    // an optional role can be left out
    const guest = within(form).getByLabelText("Guest") as HTMLSelectElement;
    expect(within(guest).getAllByRole("option")[0].textContent).toBe("blueprints.values.notHere");
    expect(guest.value).toBe("");
  });

  it("shows the example of a note only as placeholder: the field itself is empty and nothing is sent for it", async () => {
    await shown();
    const input = screen.getByLabelText("LAN network") as HTMLInputElement;
    expect(input.placeholder).toBe("10.20.0.0/24");
    expect(input.value).toBe("");
    fireEvent.change(screen.getByLabelText("LAN interface"), { target: { value: "lan" } });
    fireEvent.click(screen.getByRole("button", { name: "blueprints.values.save" }));
    // the example never counts as an answer: the required network is still missing
    await screen.findByText("blueprints.values.missingTitle");
    expect(m.setHostVariables).not.toHaveBeenCalled();
    expect(saved).not.toHaveBeenCalled();
  });

  it("does not save while a required value is missing, names it in a list and puts the focus on the first one", async () => {
    await shown();
    fireEvent.click(screen.getByRole("button", { name: "blueprints.values.save" }));
    const alert = await screen.findByRole("alert");
    expect(within(alert).getAllByRole("listitem").map((li) => li.textContent)).toEqual(["LAN network", "LAN interface"]);
    expect(m.setHostVariables).not.toHaveBeenCalled();
    expect(screen.getByLabelText("LAN network")).toHaveFocus();
    expect(screen.getByLabelText("LAN network")).toHaveAttribute("aria-invalid", "true");
    expect(screen.getByLabelText("Guest")).not.toHaveAttribute("aria-invalid");
  });

  it("saves with the optional role left empty, keeps the values of other names and sends the version it loaded", async () => {
    await shown([{ name: "DNS_IP", value: "10.0.0.53" }, { name: "IF_GUEST", value: "" }]);
    fireEvent.change(screen.getByLabelText("LAN network"), { target: { value: " 10.20.0.0/24 " } });
    fireEvent.change(screen.getByLabelText("LAN interface"), { target: { value: "lan" } });
    fireEvent.click(screen.getByRole("button", { name: "blueprints.values.save" }));
    await waitFor(() => expect(saved).toHaveBeenCalled());
    expect(m.setHostVariables).toHaveBeenCalledWith("h1", { DNS_IP: "10.0.0.53", LAN_NET: "10.20.0.0/24", IF_LAN: "lan" }, "hv1");
  });

  it("starts with the value the host already has, and keeps an interface the firewall no longer lists visible", async () => {
    await shown([{ name: "LAN_NET", value: "10.1.0.0/24" }, { name: "IF_LAN", value: "opt9" }]);
    expect((screen.getByLabelText("LAN network") as HTMLInputElement).value).toBe("10.1.0.0/24");
    const select = screen.getByLabelText("LAN interface") as HTMLSelectElement;
    expect(select.value).toBe("opt9");
    expect(within(select).getByRole("option", { name: /unknownInterface/ })).toBeInTheDocument();
  });

  it("moves the focus to the field a blocker of the preview pointed at", async () => {
    await shown([], "IF_LAN");
    await waitFor(() => expect(screen.getByLabelText("LAN interface")).toHaveFocus());
  });

  it("a changed version on the server shows the conflict notice and keeps what was typed", async () => {
    await shown();
    m.setHostVariables.mockRejectedValue({ status: 409, code: "EDIT_CONFLICT_BY", params: { by: "olivia", at: "2026-12-05T08:00:00Z" } });
    fireEvent.change(screen.getByLabelText("LAN network"), { target: { value: "10.20.0.0/24" } });
    fireEvent.change(screen.getByLabelText("LAN interface"), { target: { value: "lan" } });
    fireEvent.click(screen.getByRole("button", { name: "blueprints.values.save" }));
    await screen.findByTestId("edit-conflict");
    expect((screen.getByLabelText("LAN network") as HTMLInputElement).value).toBe("10.20.0.0/24");
    expect(saved).not.toHaveBeenCalled();
  });
});
