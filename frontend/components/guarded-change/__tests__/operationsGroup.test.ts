import { describe, expect, it } from "vitest";
import { groupOps, needsAttention } from "@/components/guarded-change/OperationsTab";
import { runStep } from "@/components/guarded-change/common";
import type { GuardedChangeOperation } from "@/lib/api";

const op = (id: string, created: string, extra: Partial<GuardedChangeOperation> = {}) =>
  ({ id, created_at: created, rollout_id: null, rollout_step: null, state: "done", holds_lock: false, outcome: "confirmed", ...extra }) as GuardedChangeOperation;

describe("Guarded Change operations list", () => {
  it("one row per operation, the operations of one rollout (a CARP pair) as ONE row in step order, newest first", () => {
    const groups = groupOps([
      op("a", "2026-12-09T01:00:00Z"),
      op("b2", "2026-12-09T02:00:00Z", { rollout_id: "r1", rollout_step: 1 }),
      op("b1", "2026-12-09T02:00:00Z", { rollout_id: "r1", rollout_step: 0 }),
      op("c", "2026-12-09T03:00:00Z"),
    ]);
    expect(groups.map(g => g.key)).toEqual(["c", "r1", "a"]);
    expect(groups[1].ops.map(o => o.id)).toEqual(["b1", "b2"]);
  });

  it("an ended operation that still holds the lock, an overdue or a released one needs attention", () => {
    expect(needsAttention(op("x", "t", { holds_lock: true, outcome: "conflict" }))).toBe(true);
    expect(needsAttention(op("x", "t", { state: "overdue", holds_lock: true, outcome: null }))).toBe(true);
    expect(needsAttention(op("x", "t", { state: "released", holds_lock: true, outcome: null }))).toBe(true);
    expect(needsAttention(op("x", "t"))).toBe(false);
    expect(needsAttention(op("x", "t", { state: "posttest", holds_lock: true, outcome: null }))).toBe(false);
  });

  it("the five steps people follow map every engine state", () => {
    expect(["queued", "preflight", "pretest_wait", "applying", "linked_wait", "confirming"].map(runStep)).toEqual([0, 0, 1, 2, 3, 4]);
  });
});
