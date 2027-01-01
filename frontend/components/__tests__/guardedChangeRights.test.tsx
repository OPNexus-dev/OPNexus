import { render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// Guarded Change's own rights: "Deploy guarded" of an OPNexus rule needs guarded_change.operate AND policy.deploy (the server checks the same).
const s = vi.hoisted(() => ({ permissions: [] as string[] }));
vi.mock("@/lib/api", () => ({
  api: { me: () => Promise.resolve({ authenticated: true, username: "x", role: "custom", permissions: s.permissions }) },
}));

import { GuardedDeployButton } from "@/components/guarded-change/GuardedDeploy";
import { forgetPermissions } from "@/lib/usePermissions";

beforeEach(() => { forgetPermissions(); document.body.replaceChildren(); });

describe("Deploy guarded needs both rights", () => {
  it("is offered with guarded_change.operate and policy.deploy", async () => {
    s.permissions = ["guarded_change.read", "guarded_change.operate", "policy.read", "policy.deploy"];
    render(<GuardedDeployButton ruleId="r" hostId="h" hostName="fw" />);
    await waitFor(() => expect(screen.getByRole("button", { name: "guarded_change.guarded.button" })).toBeTruthy());
  });

  it.each([[["guarded_change.operate"]], [["policy.deploy"]]])("is hidden with only %j", async (perms) => {
    s.permissions = perms as string[];
    const { container } = render(<GuardedDeployButton ruleId="r" hostId="h" hostName="fw" />);
    await new Promise((r) => setTimeout(r, 50));
    expect(container.querySelector("button")).toBeNull();
  });
});
