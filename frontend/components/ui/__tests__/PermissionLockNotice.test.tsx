import { render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { PermissionLockNotice } from "@/components/ui/PermissionLockNotice";

vi.mock("@/components/LanguageProvider", () => ({
  useLanguage: () => ({ t: (key: string, params?: Record<string, string>) => (params ? `${key}|${Object.values(params).join("|")}` : key) }),
}));

describe("PermissionLockNotice", () => {
  it("says what is locked and which permission is missing, as text and as an accessible name, with a decorative icon", () => {
    const { container } = render(<PermissionLockNotice permission="hosts.accounts" permissionName="Firewall accounts" what="Users" />);
    expect(screen.getByText("permissionLock.notice.title|Users")).toBeInTheDocument();
    expect(screen.getByText("permissionLock.notice.body|Firewall accounts")).toBeInTheDocument();
    // the accessible name names the right in words, never by its internal key
    expect(screen.getByRole("note")).toHaveAttribute("aria-label", expect.stringContaining("Firewall accounts"));
    expect(container.querySelector("svg")).toHaveAttribute("aria-hidden", "true");
    expect(screen.queryByText(/hosts\.accounts/)).toBeNull();                 // the internal key is not on the screen (U3b UX1)
  });

  it("names several rights in one sentence", () => {
    render(<PermissionLockNotice permission="a.read, b.read" permissionName="“A”, “B”" what="X, Y" count={2} />);
    expect(screen.getByText("permissionLock.notice.bodyMany|“A”, “B”|2")).toBeInTheDocument();
  });
});
