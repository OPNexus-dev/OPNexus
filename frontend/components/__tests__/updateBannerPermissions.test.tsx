import { render, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

let held: string[];
const versionCheck = vi.fn();
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return { ...actual, api: {
    me: () => Promise.resolve({ authenticated: true, role: "custom", permissions: held, read_only: false }),
    versionCheck: (...a: unknown[]) => versionCheck(...a),
  } };
});

import { UpdateBanner } from "@/components/UpdateBanner";
import { forgetPermissions } from "@/lib/usePermissions";

beforeEach(() => { forgetPermissions(); versionCheck.mockReset(); versionCheck.mockResolvedValue({ update_available: false }); });

describe("update notice asks only when the account could act on it (R29b)", () => {
  it("a role without system.read or system.update does not call GET /api/system/version-check", async () => {
    held = ["hosts.read", "system.read"];
    render(<UpdateBanner />);
    await new Promise((r) => setTimeout(r, 50));
    expect(versionCheck).not.toHaveBeenCalled();
  });

  it("an account with both asks", async () => {
    held = ["system.read", "system.update"];
    render(<UpdateBanner />);
    await waitFor(() => expect(versionCheck).toHaveBeenCalledTimes(1));
  });
});
