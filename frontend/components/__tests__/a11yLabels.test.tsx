// WCAG 2.5.3 (label in name) and 1.4.3 (contrast) findings of the live test B (axe-core): a control whose visible text is part of its accessible name,
// and a hint line that is not dimmed below the contrast limit by an opacity.
import { render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";

import de from "@/lib/i18n/de.json";
import en from "@/lib/i18n/en.json";

vi.mock("@/components/LanguageProvider", () => ({
  useLanguage: () => ({ t: (key: string, params?: Record<string, string>) => (params ? `${key} ${Object.values(params).join("|")}` : key), locale: "en-GB", language: "en" }),
}));

import { LoginInfoBanner } from "@/components/LoginInfoBanner";
import { LOGIN_INFO_STORAGE_KEY } from "@/lib/loginInfo";

describe("accessible names contain the visible text", () => {
  it("the search button of the header shows ⌘K, so both languages' tooltips contain it", () => {
    for (const nav of [en.nav, de.nav]) expect(nav.search).toContain("⌘K");
  });

  it("the search button has no aria-label that could differ from its visible text: its name comes from the content (axe label-content-name-mismatch)", () => {
    const source = readFileSync(join(__dirname, "..", "Nav.tsx"), "utf8");
    const button = source.slice(source.indexOf("OPEN_COMMAND_PALETTE_EVENT))"), source.indexOf("<PresentationToggle"));
    expect(button).not.toContain("aria-label");
    expect(button).toContain('t("nav.searchName")');
    for (const nav of [en.nav, de.nav]) expect(nav.searchName.length).toBeGreaterThan(2);
  });
});

describe("the line 'session valid until' of the login banner", () => {
  it("is not dimmed by an opacity (it was 4.49:1)", async () => {
    sessionStorage.setItem(LOGIN_INFO_STORAGE_KEY, JSON.stringify({ username: "a", session_expires_at: "2026-12-17T20:00:00Z", failed_attempts_since_last_login: 0 }));
    render(<LoginInfoBanner />);
    const line = await screen.findByText(/loginBanner\.sessionUntil/);
    expect(line.className).not.toMatch(/opacity/);
  });
});
