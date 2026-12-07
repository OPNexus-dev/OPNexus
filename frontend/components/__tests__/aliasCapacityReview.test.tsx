import { configure, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { CapacityCheck } from "@/lib/api";

configure({ asyncUtilTimeout: 5000 });

const longList = Array.from({ length: 700 }, (_, i) => `10.1.${Math.floor(i / 250)}.${i % 250}`).join("\n");
const plan = { token: "t".repeat(64), basis: "", warnings: [], can_deploy: true, hosts: [{ host_id: "h1", host_name: "fw-a", action: "update", changes: [{ field: "content", before: "10.9.9.9", after: longList }], message: null, can_remove: false, can_retry_rollback: false }] };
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

describe("alias preview with a long content list (V-10)", () => {
  it("puts the capacity warning above the change table and cuts the long list", async () => {
    capacity = vi.fn(() => Promise.resolve(one("tight")));
    open();
    const hint = await screen.findByTestId("capacity-hint");
    const table = await screen.findByRole("table");
    expect(hint.compareDocumentPosition(table) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    const cut = screen.getByTestId("long-lines").textContent ?? "";
    expect(cut.split("\n").length).toBeLessThan(20);
    expect(cut).not.toContain("10.1.2.");
    expect(screen.getByRole("button", { name: "common.longLines.showAll" })).toBeInTheDocument();
  });
});
