import { render } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { PrintHeader, PrintLogo } from "@/components/PrintSheet";

vi.mock("@/components/LanguageProvider", () => ({ useLanguage: () => ({ t: (k: string) => k, locale: "en" }) }));

describe("The OPNexus logo on printed pages", () => {
  it("is in the print head of the reports, hidden on the screen and shown on paper", () => {
    const { container } = render(<PrintHeader title="Report" asked={new Date("2026-12-23T10:00:00Z")} />);
    const logo = container.querySelector("svg");
    expect(logo).not.toBeNull();
    const cls = logo?.getAttribute("class") ?? "";
    expect(cls).toContain("hidden");
    expect(cls).toContain("print:block");
    expect(cls).toContain("print-color-adjust");
  });

  it("is the same wordmark as the one in the menu", () => {
    const { container } = render(<PrintLogo />);
    expect(container.querySelector("svg title")?.textContent).toBe("OPNexus");
  });
});
