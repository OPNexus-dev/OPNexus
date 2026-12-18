import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

vi.mock("@/components/LanguageProvider", () => ({ useLanguage: () => ({ t: (key: string) => key }) }));

import { FieldSections } from "@/components/network/FieldSections";
import type { FieldDef } from "@/lib/networkKinds";

const fields = [
  { name: "general.dnssec", type: "check", group: "general" },
  { name: "advanced.cachemaxttl", type: "text", group: "advanced" },
] as unknown as FieldDef[];

const render1 = (open: ReadonlySet<string>) => <FieldSections fields={fields} render={(f) => <input key={f.name} aria-label={f.name} />} open={open} />;

describe("FieldSections: the Advanced group", () => {
  it("starts closed, opens when told to and stays open when the reason goes away (typing the old value again must not fold it under the cursor)", () => {
    const view = render(render1(new Set()));
    const advanced = () => screen.getByTestId("field-group-advanced") as HTMLDetailsElement;
    expect(advanced().open).toBe(false);
    view.rerender(render1(new Set(["advanced"])));            // a value differs from its start value
    expect(advanced().open).toBe(true);
    view.rerender(render1(new Set()));                        // ... and is typed back to the start value
    expect(advanced().open).toBe(true);
    view.rerender(render1(new Set(["advanced"])));
    expect(advanced().open).toBe(true);
  });

  it("does not force a group the person opened or closed by hand", () => {
    render(render1(new Set()));
    const advanced = screen.getByTestId("field-group-advanced") as HTMLDetailsElement;
    advanced.open = true;                                       // opened by hand
    fireEvent.click(screen.getByLabelText("general.dnssec"));  // any re-render of the page
    expect(advanced.open).toBe(true);
    advanced.open = false;
    expect(advanced.open).toBe(false);
  });
});
