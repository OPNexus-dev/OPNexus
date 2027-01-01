import type { ApprovalDetail, ApprovalRequest, ApprovalSummary } from "@/lib/api";

// Shapes as the server's routers/approvals.py sends them (ApprovalRead, ApprovalDetail, ApprovalSummary), for the tests of the approvals pages.
export const summary = (over: Partial<ApprovalSummary> = {}): ApprovalSummary => ({
  enabled: true, mode: "all", applies_to: "everyone", exempt: false, host_ids: [], open: 0, waiting_for_me: 0, mine_open: 0, ...over,
});

let counter = 0;
export function request(over: Partial<ApprovalRequest> = {}): ApprovalRequest {
  counter += 1;
  const id = over.id ?? `req-${counter}`;
  return {
    id, status: "open", route_key: "rules.deploy",
    summary: { code: "approvals.summary.rules.deploy", params: { name: `Rule ${counter}`, action: "deploy" } },
    comment: "please roll out", requested_by_name: "olivia", requested_at: "2026-12-05T08:00:00Z", expires_at: "2099-12-08T08:00:00Z",
    host_ids: ["h1"], items: [{ object_kind: "rule", object_id: `rule-${counter}`, action: "deploy", host_id: null }],
    call_method: "POST", call_path: `/api/rules/rule-${counter}/deploy`, requested_via_token: false, self_approved: false, result: {}, ...over,
  };
}

export const plan = () => ({
  token: "t".repeat(64), basis: "basis", warnings: [], can_deploy: true,
  hosts: [{ host_id: "h1", host_name: "fw-a", action: "update", message: null, can_remove: false, changes: [{ field: "descr", before: "old", after: "new" }, { field: "destination_net", before: "10.0.0.0/8", after: "10.1.0.0/16" }] }],
});

export function detail(over: Partial<ApprovalDetail> = {}): ApprovalDetail {
  return {
    ...request(), call_query: {}, call_body: { preview_token: "x" }, preview: plan(), live_preview: plan(), live_error: null, stale: false,
    can_decide: true, cannot_decide: null, missing_permission: null, can_withdraw: false, hierarchy_order: {}, ...over,
  } as ApprovalDetail;
}

export const ALL_PERMISSIONS = [
  "hosts.read", "policy.read", "vpn.read", "certificates.read", "logs.read", "security.read", "audit.read", "maintenance.read", "users.read",
  "config.export", "settings.read", "governance.read", "approvals.read", "guarded_change.read",
];
