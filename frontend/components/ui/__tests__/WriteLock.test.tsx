import { render, screen } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { WriteLock, WriteLockNote } from "@/components/ui/WriteLock";

let held: { loaded: boolean; known: boolean; readOnly: boolean; permissions: Set<string> };

vi.mock("@/components/LanguageProvider", () => ({
  useLanguage: () => ({ t: (key: string, params?: Record<string, string>) => (params ? `${key}|${Object.values(params).join("|")}` : key) }),
}));
vi.mock("@/lib/usePermissions", () => ({ usePermissions: () => held }));

beforeEach(() => { held = { loaded: true, known: true, readOnly: true, permissions: new Set(["hosts.read"]) }; });

describe("WriteLock (U4 U1)", () => {
  it("shows the lock and the reason in words, never the internal key, for an account without the right", () => {
    render(<WriteLock permission="policy.write"><button disabled>New rule</button></WriteLock>);
    const group = screen.getByRole("group");
    expect(group.getAttribute("aria-label")).toContain("permissionLock.needs|policy.write");   // the (mocked) label of the right; the catalog turns it into words
    expect(screen.getByRole("button", { name: "New rule" })).toBeDisabled();
    expect(group.querySelector("svg")).toHaveAttribute("aria-hidden", "true");
  });

  it("shows the control as it is for an account that holds the right", () => {
    held = { loaded: true, known: true, readOnly: false, permissions: new Set(["policy.write"]) };
    render(<WriteLock permission="policy.write"><button>New rule</button></WriteLock>);
    expect(screen.queryByRole("group")).toBeNull();
  });

  it("locks for an account the server only calls read-only (no list of rights), and shows nothing while the answer is unknown", () => {
    held = { loaded: true, known: false, readOnly: true, permissions: new Set() };
    const { unmount } = render(<WriteLock permission="hosts.manage"><button disabled>Add</button></WriteLock>);
    expect(screen.getByRole("group")).toBeInTheDocument();
    unmount();
    held = { loaded: false, known: false, readOnly: false, permissions: new Set() };
    render(<WriteLock permission="hosts.manage"><button>Add</button></WriteLock>);
    expect(screen.queryByRole("group")).toBeNull();
  });
});

describe("WriteLockNote", () => {
  it("says once at the top of a page what is locked and which right is missing", () => {
    render(<WriteLockNote permission="hosts.manage" what="Firewalls" />);
    expect(screen.getByRole("note")).toBeInTheDocument();
    expect(screen.getByText("permissionLock.notice.title|Firewalls")).toBeInTheDocument();
  });
  it("is absent for an account that holds the right", () => {
    held = { loaded: true, known: true, readOnly: false, permissions: new Set(["hosts.manage"]) };
    render(<WriteLockNote permission="hosts.manage" what="Firewalls" />);
    expect(screen.queryByRole("note")).toBeNull();
  });
});
