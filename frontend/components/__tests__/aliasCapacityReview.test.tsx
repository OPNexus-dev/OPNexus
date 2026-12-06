import { configure, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { CapacityCheck } from "@/lib/api";

configure({ asyncUtilTimeout: 5000 });

const plan = { token: "t".repeat(64), basis: "", warnings: [], can_deploy: true, hosts: [{ host_id: "h1", host_name: "fw-a", action: "update", changes: [], message: null, can_remove: false, can_retry_rollback: false }] };
const one = (risk: CapacityCheck["risk"]): CapacityCheck => ({ risk, hosts: [{ host_id: "h1", host_name: "fw-a", status: "ok", risk, limit: 3000, used: 2998, after_min: 3001, after_estimate: 3001, states: null, findings: [] }] });

let capacity: (...a: unknown[]) => Promise<CapacityCheck>;
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return { ...actual, api: {
    previewAlias: () => Promise.resolve(plan),
    aliasManagementCheck: () => Promise.resolve({ risk: "none", hosts: [] }),
    aliasCapacityCheck: (...a: unknown[]) => capacity(...a),
    deployAlias: () => Promise.resolve({}),
  } };
});
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => () => Promise.resolve(true) }));

import { AliasReview } from "@/components/AliasReview";

const common = { mode: "preview" as const, onClose: () => {}, onDeployed: () => {}, onChanged: () => {}, onRestore: () => {} };
const open = () => render(<AliasReview alias={{ id: "a1", name: "ADMINS", deployments: [] } as never} {...common} />);
beforeEach(() => { capacity = vi.fn(() => Promise.resolve(one("none"))); });

describe("alias preview with the capacity check", () => {
  it("asks the server and leaves the rollout button on when there is room", async () => {
    open();
    const button = await screen.findByRole("button", { name: "review.deployNow" });
    await waitFor(() => expect(capacity).toHaveBeenCalledWith("a1"));
    expect(button).toBeEnabled();
  });

  it("keeps the rollout button off for a sure overflow, with no tick that could lift it", async () => {
    capacity = vi.fn(() => Promise.resolve(one("exceeds")));
    open();
    expect(await screen.findByText("aliases.capacity.noOverride")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "review.deployNow" })).toBeDisabled();
    expect(screen.queryByRole("checkbox")).toBeNull();
  });

  it("only warns when the tables get tight", async () => {
    capacity = vi.fn(() => Promise.resolve(one("tight")));
    open();
    expect(await screen.findByText(/aliases\.capacity\.tight|capacity\.tight/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "review.deployNow" })).toBeEnabled();
  });

  it("does not break the preview when the check is missing or fails", async () => {
    capacity = () => Promise.reject(new Error("boom"));
    open();
    expect(await screen.findByRole("button", { name: "review.deployNow" })).toBeEnabled();
  });
});
