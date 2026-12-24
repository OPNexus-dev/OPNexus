import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";

vi.mock("next/link", () => ({ default: ({ href, children, ...rest }: { href: string; children: React.ReactNode }) => <a href={href} {...rest}>{children}</a> }));

import { SubPageNav } from "@/components/ui/SubPageNav";
import { SUBPAGES, subPageHref } from "@/lib/networkSubpages";

const items = SUBPAGES.dns.map((p) => ({ key: p.slug, href: subPageHref("dns", p.slug), label: p.labelKey }));

describe("SubPageNav (1.47, A-16): a row of links, one address per sub-page", () => {
  it("is a navigation with a name, not a tab list", () => {
    render(<SubPageNav label="DNS sections" items={items} active="" />);
    const nav = screen.getByRole("navigation", { name: "DNS sections" });
    expect(within(nav).getAllByRole("link")).toHaveLength(items.length);
    expect(screen.queryByRole("tablist")).toBeNull();
    expect(screen.queryByRole("tab")).toBeNull();
  });

  it("lists the links in the order of the list, with the default one on the address of the page", () => {
    render(<SubPageNav label="DNS sections" items={items} active="" />);
    expect(screen.getAllByRole("link").map((a) => a.getAttribute("href"))).toEqual([
      "/network/dns", "/network/dns/forwards", "/network/dns/access", "/network/dns/settings", "/network/dns/diagnostics", "/network/dns/fleet",
    ]);
  });

  it("marks exactly one link as the current page, and not by colour alone", () => {
    const { rerender } = render(<SubPageNav label="DNS sections" items={items} active="access" />);
    const current = screen.getAllByRole("link").filter((a) => a.getAttribute("aria-current") === "page");
    expect(current).toHaveLength(1);
    expect(current[0]).toHaveTextContent("network.subpages.dns.access");
    expect(current[0].className).toMatch(/border-brand-500/);                 // an underline besides the colour
    rerender(<SubPageNav label="DNS sections" items={items} active="" />);
    expect(screen.getAllByRole("link").filter((a) => a.getAttribute("aria-current") === "page")).toHaveLength(1);
    expect(screen.getAllByRole("link")[0]).toHaveAttribute("aria-current", "page");
  });

  it("carries no ?host= (the page remembers its firewall itself)", () => {
    render(<SubPageNav label="DNS sections" items={items} active="" />);
    for (const a of screen.getAllByRole("link")) expect(a.getAttribute("href")).not.toContain("?");
  });

  it("is reached by Tab in the order of the row, every link once", async () => {
    const user = userEvent.setup();
    render(<SubPageNav label="DNS sections" items={items} active="forwards" />);
    const links = screen.getAllByRole("link");
    for (const link of links) {
      await user.tab();
      expect(link).toHaveFocus();
    }
  });
});
