import type { Rule, RuleCreate } from "@/lib/api";
import { categoryIdsOf } from "@/lib/categoryAssign";

/** A rule with a change waiting for confirmation (or a failed rollback) cannot be edited: the server refuses it. */
export function isRuleLocked(rule: Rule): boolean {
  return rule.deployments.some((d) => ["pending", "revert_failed"].includes(d.status));
}

/** The editable part of a rule, as the create and update calls take it. */
export function ruleToCreate(rule: Rule, over: Partial<RuleCreate> = {}): RuleCreate {
  return {
    description: rule.description, interface: rule.interface, direction: rule.direction, ipprotocol: rule.ipprotocol, protocol: rule.protocol,
    action: rule.action, source_net: rule.source_net, source_port: rule.source_port, destination_net: rule.destination_net,
    destination_port: rule.destination_port, enabled: rule.enabled, log: rule.log, placement: rule.placement,
    target_host_ids: [...rule.target_host_ids], target_group_ids: [...rule.target_group_ids],
    category_ids: categoryIdsOf(rule), ...over,   // null stays null: a rule that does not manage its categories must not start to ("enable" in bulk changes nothing else)
  };
}

/** Description of a copy: the suffix is added, the whole stays within the 255 characters the server takes. */
export function copyDescription(description: string, suffix: string): string {
  return `${description.slice(0, Math.max(0, 255 - suffix.length))}${suffix}`;
}

export interface BulkOutcome { done: Rule[]; skipped: Rule[]; failed: { rule: Rule; error: unknown }[] }

/**
 * Runs one call per rule, one after the other (every rule goes through the same single-rule call, with its own checks; nothing is
 * sent as one big change). A rule that fails or is locked does not stop the others; the outcome lists what happened to each.
 */
export async function runPerRule(rules: Rule[], run: (rule: Rule) => Promise<unknown>, skip: (rule: Rule) => boolean = isRuleLocked): Promise<BulkOutcome> {
  const outcome: BulkOutcome = { done: [], skipped: [], failed: [] };
  for (const rule of rules) {
    if (skip(rule)) { outcome.skipped.push(rule); continue; }
    try { await run(rule); outcome.done.push(rule); } catch (error) { outcome.failed.push({ rule, error }); }
  }
  return outcome;
}
