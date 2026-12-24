import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { Tabs } from "@/components/ui/Tabs";

const items = ["overview", "rights", "login", "keys", "history", "rollout"].map((key) => ({ key, label: key }));

describe("Tabs", () => {
  it("scrolls inside itself when the strip is wider than the screen and never widens the page (U1, phone)", () => {
    render(<Tabs items={items} active="overview" onChange={() => {}} />);
    const list = screen.getByRole("tablist");
    expect(list.className).toContain("overflow-x-auto");
    expect(list.className).toContain("max-w-full");
    for (const tab of screen.getAllByRole("tab")) expect(tab.className).toMatch(/shrink-0/);   // a tab keeps its words on one line
  });

  it("still switches with a click and with the arrow keys", () => {
    const onChange = vi.fn();
    render(<Tabs items={items} active="overview" onChange={onChange} />);
    fireEvent.click(screen.getByRole("tab", { name: "keys" }));
    expect(onChange).toHaveBeenLastCalledWith("keys");
    fireEvent.keyDown(screen.getByRole("tab", { name: "overview" }), { key: "ArrowLeft" });
    expect(onChange).toHaveBeenLastCalledWith("rollout");
  });
});
