import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { Input, InputWithActions } from "@/components/ui/Field";

// Live test 1.47 re-test R1-7: on a 390 px phone the "New password" field was squeezed to ~45 px by the eye, Generate and Copy buttons in one row.
describe("InputWithActions", () => {
  it("lets the buttons wrap under the field and gives the field a width of its own", () => {
    render(<InputWithActions input={<Input aria-label="pw" />} actions={<><button>Eye</button><button>Generate</button></>} />);
    const row = screen.getByTestId("input-with-actions");
    expect(row.className).toContain("flex-wrap");
    const fieldBox = screen.getByLabelText("pw").parentElement as HTMLElement;
    expect(fieldBox.className).toContain("basis-[12rem]");   // the field asks for 12 rem: the buttons wrap below as soon as they do not fit beside it
    expect(fieldBox.className).toContain("flex-1");
    expect(fieldBox.className).toContain("min-w-0");
    expect(screen.getByRole("button", { name: "Generate" }).parentElement?.className).toContain("flex-wrap");
  });

  it("keeps field and buttons in DOM order (field first), so Tab goes field, then buttons", () => {
    render(<InputWithActions input={<Input aria-label="pw" />} actions={<button>Copy</button>} />);
    const order = Array.from(screen.getByTestId("input-with-actions").querySelectorAll("input, button")).map((el) => el.tagName);
    expect(order).toEqual(["INPUT", "BUTTON"]);
  });
});
