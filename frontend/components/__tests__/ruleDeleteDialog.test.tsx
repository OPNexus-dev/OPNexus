import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { englishLanguage } from "@/test/language";

vi.mock("@/components/LanguageProvider", () => ({ useLanguage: () => englishLanguage() }));
import { RuleDeleteDialog } from "@/components/RuleDeleteDialog";

const open = (onChoose = vi.fn(), onCancel = vi.fn()) => { render(<RuleDeleteDialog name="Default allow LAN" firewalls={["fw-1", "fw-2"]} onChoose={onChoose} onCancel={onCancel} />); return { onChoose, onCancel }; };

describe("deleting a rule that is on firewalls (U1)", () => {
  it("RV21a U5: offers both answers with nothing selected, says so, and keeps the button grey until one is chosen", () => {
    const { onChoose } = open();
    const [keep, everywhere] = screen.getAllByRole("radio") as HTMLInputElement[];
    expect(keep.checked).toBe(false);
    expect(everywhere.checked).toBe(false);
    expect(screen.getByText(/The rule is on 2 firewalls\. What should happen to it there\?/)).toBeInTheDocument();
    expect(screen.getByText(/neither is selected for you/)).toBeInTheDocument();
    expect(screen.queryByText("the rule stays on the firewall as it is")).toBeNull();
    const go = screen.getByRole("button", { name: "Choose first" });
    expect(go).toBeDisabled();
    fireEvent.click(go);
    expect(onChoose).not.toHaveBeenCalled();
  });

  it("choosing 'stop managing' names what happens on each firewall and hands back 'keep'", () => {
    const { onChoose } = open();
    fireEvent.click(screen.getAllByRole("radio")[0]);
    expect(screen.getAllByText("the rule stays on the firewall as it is")).toHaveLength(2);
    fireEvent.click(screen.getByRole("button", { name: "Stop managing" }));
    expect(onChoose).toHaveBeenCalledWith("keep");
  });

  it("'delete everywhere' says per firewall that the rule is removed and hands back 'everywhere'", () => {
    const { onChoose } = open();
    fireEvent.click(screen.getAllByRole("radio")[1]);
    expect(screen.getAllByText("the rule is removed from the firewall")).toHaveLength(2);
    expect(screen.queryByText("the rule stays on the firewall as it is")).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Delete everywhere" }));
    expect(onChoose).toHaveBeenCalledWith("everywhere");
  });

  it("does not ask 'discard your changes' for Escape after picking a radio", () => {
    const { onCancel } = open();
    fireEvent.click(screen.getAllByRole("radio")[1]);
    fireEvent.keyDown(window, { key: "Escape" });
    expect(onCancel).toHaveBeenCalledTimes(1);
    expect(screen.queryByText("Discard your changes?")).toBeNull();
  });

  it("with a failed change still waiting for its automatic undo 'keep' is disabled, says why and 'everywhere' is preselected", () => {
    const onChoose = vi.fn();
    render(<RuleDeleteDialog name="Default allow LAN" firewalls={["fw-1"]} keepBlocked onChoose={onChoose} onCancel={vi.fn()} />);
    const [keep, everywhere] = screen.getAllByRole("radio") as HTMLInputElement[];
    expect(keep.disabled).toBe(true);
    expect(everywhere.checked).toBe(true);
    expect(screen.getByText(/waiting for its automatic undo/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Delete everywhere" }));
    expect(onChoose).toHaveBeenCalledWith("everywhere");
  });

  it("cancel hands back nothing", () => {
    const { onChoose, onCancel } = open();
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(onCancel).toHaveBeenCalled();
    expect(onChoose).not.toHaveBeenCalled();
  });
});
