import "@/test/viewport";
import { fireEvent, render, screen, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { setViewport } from "@/test/viewport";
import { Stepper } from "@/components/ui/Stepper";

// The step bar of the setup assistant and the blueprint wizard. These tests pin the accessible structure (a labelled list of buttons, aria-current on the
// current step, no colour-only information) and the phone variant (summary line and a native menu instead of a row of pills).
const steps = [{ key: "a", label: "Firewall" }, { key: "b", label: "Blueprint" }, { key: "c", label: "Values" }, { key: "d", label: "Preview", disabled: true }];

describe("Stepper (bar)", () => {
  it("is a navigation landmark with a name and one list item per step", () => {
    setViewport(1280);
    render(<Stepper steps={steps} step={1} onGo={() => {}} label="Steps of the set-up" />);
    const nav = screen.getByRole("navigation", { name: "Steps of the set-up" });
    expect(within(nav).getByRole("list")).toBeInTheDocument();
    expect(within(nav).getAllByRole("listitem")).toHaveLength(4);
    expect(within(nav).getAllByRole("button")).toHaveLength(4);
  });

  it("marks exactly the current step with aria-current=step and shows a check mark on finished steps instead of their number", () => {
    setViewport(1280);
    render(<Stepper steps={steps} step={2} onGo={() => {}} label="Steps" />);
    const buttons = screen.getAllByRole("button");
    expect(buttons.map((b) => b.getAttribute("aria-current"))).toEqual([null, null, "step", null]);
    expect(buttons[0].querySelector("svg")).not.toBeNull();
    expect(buttons[1].querySelector("svg")).not.toBeNull();
    expect(buttons[2].querySelector("svg")).toBeNull();
    expect(buttons[2]).toHaveTextContent("3Values");
    // the number is decoration for the eye: the name of the button is the step's name plus its number, nothing colour dependent
    expect(buttons[3]).toHaveTextContent("4Preview");
  });

  it("a click goes to the step; a disabled step (not reachable yet) cannot be clicked, but the current one never is disabled", () => {
    setViewport(1280);
    const onGo = vi.fn();
    render(<Stepper steps={steps} step={3} onGo={onGo} label="Steps" />);
    const buttons = screen.getAllByRole("button");
    expect(buttons[3]).not.toBeDisabled();   // disabled flag on the current step is ignored
    fireEvent.click(buttons[0]);
    expect(onGo).toHaveBeenCalledWith(0);
    const other = [{ ...steps[0] }, { ...steps[1], disabled: true }];
    onGo.mockClear();
    render(<Stepper steps={other} step={0} onGo={onGo} label="Other" />);
    const second = within(screen.getByRole("navigation", { name: "Other" })).getAllByRole("button")[1];
    expect(second).toBeDisabled();
    fireEvent.click(second);
    expect(onGo).not.toHaveBeenCalled();
  });

  it("all buttons are reachable by keyboard in reading order (native buttons, no tabindex tricks)", () => {
    setViewport(1280);
    render(<Stepper steps={steps.map((s) => ({ ...s, disabled: false }))} step={0} onGo={() => {}} label="Steps" />);
    for (const b of screen.getAllByRole("button")) {
      expect(b.tagName).toBe("BUTTON");
      expect(b).not.toHaveAttribute("tabindex");
      expect(b).toHaveAttribute("type", "button");
    }
  });

  it("stays a bar on a phone when the page gives no phone variant", () => {
    setViewport(375);
    render(<Stepper steps={steps} step={0} onGo={() => {}} label="Steps" />);
    expect(screen.queryByRole("combobox")).toBeNull();
    expect(screen.getAllByRole("button")).toHaveLength(4);
  });
});

describe("Stepper (phone variant)", () => {
  const phone = { summary: "Step 3 of 4 · Values", menuLabel: "Go to step" };

  it("shows the summary line and a menu of the steps instead of the bar", () => {
    setViewport(375);
    render(<Stepper steps={steps} step={2} onGo={() => {}} label="Steps" phone={phone} />);
    expect(screen.getByText("Step 3 of 4 · Values")).toBeInTheDocument();
    expect(screen.queryAllByRole("button")).toHaveLength(0);
    const menu = screen.getByRole("combobox", { name: "Go to step" });
    expect((menu as HTMLSelectElement).value).toBe("2");
    expect(within(menu).getAllByRole("option").map((o) => o.textContent)).toEqual(["1. Firewall", "2. Blueprint", "3. Values", "4. Preview"]);
    expect(within(menu).getByRole("option", { name: "4. Preview" })).toBeDisabled();
  });

  it("a choice in the menu goes to that step; the summary is a polite live region", () => {
    setViewport(375);
    const onGo = vi.fn();
    render(<Stepper steps={steps} step={2} onGo={onGo} label="Steps" phone={phone} />);
    fireEvent.change(screen.getByRole("combobox", { name: "Go to step" }), { target: { value: "0" } });
    expect(onGo).toHaveBeenCalledWith(0);
    expect(screen.getByText("Step 3 of 4 · Values")).toHaveAttribute("aria-live", "polite");
  });

  it("is the bar again on a desktop", () => {
    setViewport(1280);
    render(<Stepper steps={steps} step={2} onGo={() => {}} label="Steps" phone={phone} />);
    expect(screen.queryByRole("combobox")).toBeNull();
    expect(screen.getAllByRole("button")).toHaveLength(4);
  });
});
