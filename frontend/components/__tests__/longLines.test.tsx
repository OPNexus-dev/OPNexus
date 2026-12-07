import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { LongLines, LONG_LINES_SHOWN } from "@/components/LongLines";

const list = (n: number) => Array.from({ length: n }, (_, i) => `10.0.${Math.floor(i / 250)}.${i % 250}`).join("\n");

describe("LongLines (V-10)", () => {
  it("shows a short text unchanged, without a control", () => {
    const text = list(LONG_LINES_SHOWN);
    render(<LongLines text={text} />);
    expect(screen.queryByRole("button")).toBeNull();
    expect(document.body.textContent).toContain("10.0.0.7");
  });

  it("cuts a list of 700 entries to the first lines, says how many are hidden, and expands on request", () => {
    render(<LongLines text={list(700)} />);
    const shown = screen.getByTestId("long-lines").textContent ?? "";
    expect(shown.split("\n")).toHaveLength(LONG_LINES_SHOWN);
    expect(shown).not.toContain("10.0.2.");
    expect(screen.getByText("common.longLines.more")).toBeInTheDocument();
    const toggle = screen.getByRole("button", { name: "common.longLines.showAll" });
    expect(toggle).toHaveAttribute("aria-expanded", "false");
    fireEvent.click(toggle);
    expect((screen.getByTestId("long-lines").textContent ?? "").split("\n")).toHaveLength(700);
    expect(screen.getByRole("button", { name: "common.longLines.showFewer" })).toHaveAttribute("aria-expanded", "true");
    fireEvent.click(screen.getByRole("button", { name: "common.longLines.showFewer" }));
    expect((screen.getByTestId("long-lines").textContent ?? "").split("\n")).toHaveLength(LONG_LINES_SHOWN);
  });
});
