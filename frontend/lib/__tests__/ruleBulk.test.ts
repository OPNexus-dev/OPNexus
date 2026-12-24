import { describe, expect, it, vi } from "vitest";
import type { Rule } from "@/lib/api";
import { copyDescription, isRuleLocked, ruleToCreate, runPerRule } from "@/lib/ruleBulk";

const rule = (id: string, over: Partial<Rule> = {}): Rule => ({
  id, description: `Rule ${id}`, interface: "lan", direction: "in", ipprotocol: "inet", protocol: "tcp", action: "pass", source_net: "any", source_port: null,
  destination_net: "10.0.0.0/8", destination_port: "443", enabled: true, log: true, placement: "top", created_at: "c", updated_at: `u-${id}`,
  target_host_ids: ["h1"], target_group_ids: ["g1"], workflow_state: "synced",
  workflow_counts: { targets: 1, active_targets: 1, changes: 0, pending: 0, errors: 0, retained: 0 }, effective_host_ids: ["h1"], deployments: [], ...over,
}) as Rule;
const dep = (status: string) => ({ host_id: "h1", host_name: "fw", status }) as unknown as Rule["deployments"][number];

describe("ruleToCreate", () => {
  it("keeps exactly the editable fields and nothing server-side", () => {
    const out = ruleToCreate(rule("a"));
    expect(Object.keys(out).sort()).toEqual(["action", "category_ids", "description", "destination_net", "destination_port", "direction", "enabled", "interface", "ipprotocol", "log", "placement", "protocol", "source_net", "source_port", "target_group_ids", "target_host_ids"]);
    expect(out).toMatchObject({ description: "Rule a", destination_port: "443", placement: "top", log: true });
  });
  it("keeps a rule that does not manage categories unmanaged (null) and one that does with exactly its ids", () => {
    expect(ruleToCreate(rule("a")).category_ids).toBeNull();
    expect(ruleToCreate(rule("a", { categories_managed: false, category_ids: [] })).category_ids).toBeNull();
    const managed = rule("b", { categories_managed: true, category_ids: ["c1", "c2"] });
    const out = ruleToCreate(managed);
    expect(out.category_ids).toEqual(["c1", "c2"]);
    out.category_ids!.push("c3");
    expect(managed.category_ids).toEqual(["c1", "c2"]);
    expect(ruleToCreate(rule("c", { categories_managed: true, category_ids: [] })).category_ids).toEqual([]);
  });
  it("applies overrides and copies the target lists", () => {
    const r = rule("a");
    const out = ruleToCreate(r, { enabled: false });
    expect(out.enabled).toBe(false);
    out.target_host_ids.push("h2");
    expect(r.target_host_ids).toEqual(["h1"]);
  });
});

describe("copyDescription", () => {
  it("adds the suffix and stays within 255 characters", () => {
    expect(copyDescription("Web", " (copy)")).toBe("Web (copy)");
    const long = copyDescription("x".repeat(255), " (copy)");
    expect(long.length).toBe(255);
    expect(long.endsWith(" (copy)")).toBe(true);
  });
});

describe("isRuleLocked", () => {
  it("is locked while a deployment waits for confirmation or failed to roll back", () => {
    expect(isRuleLocked(rule("a", { deployments: [dep("pending")] }))).toBe(true);
    expect(isRuleLocked(rule("a", { deployments: [dep("success"), dep("revert_failed")] }))).toBe(true);
    expect(isRuleLocked(rule("a", { deployments: [dep("success"), dep("error")] }))).toBe(false);
    expect(isRuleLocked(rule("a"))).toBe(false);
  });
});

describe("runPerRule", () => {
  it("runs one rule after the other, in order", async () => {
    const order: string[] = [];
    let running = 0, peak = 0;
    const out = await runPerRule([rule("a"), rule("b"), rule("c")], async (r) => {
      running++; peak = Math.max(peak, running); order.push(r.id);
      await new Promise((resolve) => setTimeout(resolve, 5));
      running--;
    });
    expect(order).toEqual(["a", "b", "c"]);
    expect(peak).toBe(1);
    expect(out.done.map((r) => r.id)).toEqual(["a", "b", "c"]);
  });
  it("skips locked rules without calling for them", async () => {
    const run = vi.fn(() => Promise.resolve());
    const out = await runPerRule([rule("a"), rule("b", { deployments: [dep("pending")] })], run);
    expect(run).toHaveBeenCalledTimes(1);
    expect(out.skipped.map((r) => r.id)).toEqual(["b"]);
  });
  it("goes on after a failure and reports it with its error", async () => {
    const boom = new Error("refused");
    const out = await runPerRule([rule("a"), rule("b"), rule("c")], (r) => (r.id === "b" ? Promise.reject(boom) : Promise.resolve()));
    expect(out.done.map((r) => r.id)).toEqual(["a", "c"]);
    expect(out.failed).toEqual([{ rule: expect.objectContaining({ id: "b" }), error: boom }]);
  });
  it("takes its own rule for skipping (clones may copy a locked rule)", async () => {
    const run = vi.fn(() => Promise.resolve());
    const out = await runPerRule([rule("b", { deployments: [dep("pending")] })], run, () => false);
    expect(run).toHaveBeenCalledTimes(1);
    expect(out.done).toHaveLength(1);
  });
});
