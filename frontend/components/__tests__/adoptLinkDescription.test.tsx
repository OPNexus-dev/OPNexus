import { describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";

import { AdoptLinkChoice } from "@/components/AdoptLinkChoice";

vi.mock("@/components/LanguageProvider", () => ({ useLanguage: () => ({ t: (key: string) => key }) }));

const similar = { id: "a1", name: "Infrapanel", targets: ["fw1"], diff: [{ field: "description", central: "", live: "Server" }] };
const props = { linkable: false, matches: [], canAdoptNew: false, busy: false, anyBusy: false, onAdoptNew: () => {} };

describe("AdoptLinkChoice with a description-only difference", () => {
  it("links with the chosen description", () => {
    const onLink = vi.fn();
    render(<AdoptLinkChoice {...props} similar={[{ ...similar, choose: ["description" as const] }]} onLink={onLink} />);
    fireEvent.click(screen.getByRole("button", { name: "adopt.link.useFirewallDescription" }));
    fireEvent.click(screen.getByRole("button", { name: "adopt.link.useCentralDescription" }));
    expect(onLink.mock.calls).toEqual([["a1", "firewall"], ["a1", "central"]]);
    expect(screen.queryByText("adopt.link.similarNext")).toBeNull();
  });

  it("offers no link for any other difference", () => {
    render(<AdoptLinkChoice {...props} similar={[similar]} onLink={() => {}} />);
    expect(screen.queryByRole("button")).toBeNull();
    expect(screen.getByText("adopt.link.similarNext")).toBeTruthy();
  });
});

describe("AdoptLinkChoice with other categories", () => {
  const cats = { ...similar, diff: [{ field: "categories", central: "Web", live: "Office" }] };

  it("links with the chosen categories", () => {
    const onLink = vi.fn();
    render(<AdoptLinkChoice {...props} similar={[{ ...cats, choose: ["categories"] }]} onLink={onLink} />);
    fireEvent.click(screen.getByRole("button", { name: "adopt.link.useFirewallCategories" }));
    fireEvent.click(screen.getByRole("button", { name: "adopt.link.useCentralCategories" }));
    expect(onLink.mock.calls).toEqual([["a1", undefined, "firewall"], ["a1", undefined, "central"]]);
    expect(screen.queryByText("adopt.link.similarNext")).toBeNull();
  });

  it("asks for both sides when description and categories differ, and links only then", () => {
    const onLink = vi.fn();
    render(<AdoptLinkChoice {...props} similar={[{ ...cats, choose: ["description", "categories"] }]} onLink={onLink} />);
    const link = screen.getByRole("button", { name: "adopt.link.action" });
    const [description, categories] = screen.getAllByRole("combobox");
    fireEvent.change(description, { target: { value: "central" } });
    expect(link).toBeDisabled();
    fireEvent.change(categories, { target: { value: "firewall" } });
    fireEvent.click(link);
    expect(onLink.mock.calls).toEqual([["a1", "central", "firewall"]]);
  });

  it("says why categories OPNexus cannot represent block the link", () => {
    render(<AdoptLinkChoice {...props} similar={[{ ...cats, choose: [], categories_blocked: ["web"] }]} onLink={() => {}} />);
    expect(screen.queryByRole("button")).toBeNull();
    expect(screen.getByText("adopt.link.categoriesBlocked")).toBeTruthy();
    expect(screen.queryByText("adopt.link.similarNext")).toBeNull();
  });
});
