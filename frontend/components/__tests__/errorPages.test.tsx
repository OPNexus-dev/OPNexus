import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

import PageError from "@/app/error";
import NotFound from "@/app/not-found";

// 1.48 S4: a page that throws says so, offers one action and keeps the technical text behind "details".
vi.mock("next/link", () => ({ default: ({ href, children }: { href: string; children: React.ReactNode }) => <a href={href}>{children}</a> }));
vi.mock("@/components/LanguageProvider", () => ({ useLanguage: () => ({ t: (key: string) => key }) }));

describe("error pages", () => {
  it("names the version and the error in the details and copies them", async () => {
    const writeText = vi.fn(() => Promise.resolve());
    Object.defineProperty(navigator, "clipboard", { value: { writeText }, configurable: true });
    render(<PageError error={new TypeError("x is undefined")} />);
    expect(screen.getByRole("button", { name: "errorPage.reload" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "errorPage.home" })).toHaveAttribute("href", "/dashboard");
    fireEvent.click(screen.getByText("errorPage.copy"));
    expect(writeText).toHaveBeenCalledWith(expect.stringMatching(/OPNexus \d+\.\d+\.\d+[\s\S]*TypeError: x is undefined/));
    expect(await screen.findByText("errorPage.copied")).toBeInTheDocument();
  });

  it("has a page of its own for an unknown address", () => {
    render(<NotFound />);
    expect(screen.getByRole("heading", { name: "errorPage.notFoundTitle" })).toBeInTheDocument();
  });
});
