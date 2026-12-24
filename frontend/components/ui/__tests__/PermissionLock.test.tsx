import { render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { PermissionLock } from "@/components/ui/PermissionLock";

vi.mock("@/components/LanguageProvider", () => ({
  useLanguage: () => ({ t: (key: string, params?: Record<string, string>) => (params ? `${key}:${params.permission}:${params.text}` : key) }),
}));
vi.mock("@/lib/usePermissions", () => ({ usePermissions: () => ({ loaded: true, known: true, permissions: new Set<string>() }) }));

describe("PermissionLock", () => {
  it("shows the control as it is when nothing is missing", () => {
    render(<PermissionLock missing={null} text="why"><button>Deploy</button></PermissionLock>);
    expect(screen.getByRole("button", { name: "Deploy" })).toBeInTheDocument();
    expect(screen.queryByRole("group")).toBeNull();
  });

  it("names the missing permission and the reason for assistive technology and keeps the control", () => {
    render(<PermissionLock missing="policy.deploy" text="Your role may not roll out."><button disabled>Deploy</button></PermissionLock>);
    const group = screen.getByRole("group");
    expect(group).toHaveAttribute("aria-label", "permissionLock.label:policy.deploy:Your role may not roll out.");
    expect(screen.getByRole("button", { name: "Deploy" })).toBeDisabled();
    expect(group.querySelector("svg")).toHaveAttribute("aria-hidden", "true");
  });
});
