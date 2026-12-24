"use client";

import { useCallback, useRef, useState } from "react";
import { AlertTriangle, CheckCircle2, XCircle } from "lucide-react";
import { useLanguage } from "@/components/LanguageProvider";
import { useNow, useSummaryText } from "@/components/ApprovalBits";
import { guardAcknowledged, guardPending, ManagementGuardHint, ManagementGuardState, NO_GUARD } from "@/components/ManagementGuardHint";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { useConfirm } from "@/components/ui/Confirm";
import { FieldGroup, Input } from "@/components/ui/Field";
import { Modal } from "@/components/ui/Modal";
import { api, ApprovalDecision, ApprovalDetail, ApprovalRequest, ManagementAction } from "@/lib/api";
import { refreshApprovals } from "@/lib/approval";
import { awaitingConfirmation, refusedByFirewall, takenBackAutomatically, changeSections, clock, deploymentsOf, isNetwork, isSecretTicket, isVpn, routeGroup, secondsUntil, windowRanOut } from "@/lib/approvalView";
import { withManagementAck } from "@/lib/managementAck";
import { usePollWhile } from "@/lib/usePollWhile";

type Guard = {
  kind: "rule" | "alias" | "nat" | "vpn" | "removal" | "move";
  strict: boolean;
  check?: () => ReturnType<typeof api.ruleManagementCheck>;
  checkKey?: string;
  ruleIds?: string[];
};

/**
 * Which read-only check of R12 belongs to a request (the one the review dialog of the object asks): the same endpoint, with the action and the
 * firewall of the stored call. Kinds without a check (certificates, outbound NAT, a network change, which has its own acknowledgement) get none:
 * the server still refuses an unacknowledged change and the dialog then asks.
 */
export function guardFor(request: ApprovalDetail): Guard | null {
  const items = request.items ?? [];
  const first = items[0];
  const id = first?.object_id ?? undefined;
  const action = (first?.action === "remove" || first?.action === "delete" ? first.action : "deploy") as ManagementAction;
  const hostId = first?.host_id ?? undefined;
  const removal = action !== "deploy";
  const key = `${request.id}:${request.route_key}`;
  const kindOf = (base: Guard["kind"]): Guard["kind"] => (removal ? "removal" : base);
  switch (routeGroup(request.route_key)) {
    case "rules":
      if (request.route_key === "rules.bulk_deploy") return { kind: "rule", strict: false, ruleIds: items.map((i) => i.object_id).filter((v): v is string => !!v), checkKey: key };
      return id ? { kind: kindOf("rule"), strict: removal, check: () => api.ruleManagementCheck(id, action, hostId), checkKey: key } : null;
    case "aliases": return id ? { kind: kindOf("alias"), strict: removal, check: () => api.aliasManagementCheck(id), checkKey: key } : null;
    case "port_forward": return id ? { kind: kindOf("nat"), strict: removal, check: () => api.portForwardManagementCheck(id), checkKey: key } : null;
    case "one_to_one": return id ? { kind: kindOf("nat"), strict: removal, check: () => api.oneToOneManagementCheck(id), checkKey: key } : null;
    case "npt": return id ? { kind: kindOf("nat"), strict: removal, check: () => api.nptManagementCheck(id), checkKey: key } : null;
    case "hierarchy":
      return id && request.route_key !== "hierarchy.reassert" ? { kind: kindOf("rule"), strict: removal, check: () => api.hierarchyRuleManagementCheck(id, action, hostId), checkKey: key } : null;
    case "ipsec": return id ? { kind: removal ? "removal" : "vpn", strict: true, check: () => api.ipsecManagementCheck(id, action, hostId), checkKey: key } : null;
    case "openvpn": return id ? { kind: removal ? "removal" : "vpn", strict: true, check: () => api.openVpnManagementCheck(id, action, hostId), checkKey: key } : null;
    case "wireguard": return id ? { kind: removal ? "removal" : "vpn", strict: true, check: () => api.wireguardManagementCheck(id, action, hostId), checkKey: key } : null;
    case "order": {
      const body = request.call_body ?? {};
      const rule = typeof body.rule_uuid === "string" ? body.rule_uuid : null;
      const before = typeof body.before_uuid === "string" ? body.before_uuid : null;
      return rule && hostId ? { kind: "move", strict: false, check: () => api.moveManagementCheck(hostId, rule, before), checkKey: key } : null;
    }
    default: return null;
  }
}

/** The call that confirms a roll-out whose window of the automatic revert is running; the kinds without such a window have none. */
export function confirmCall(request: ApprovalRequest): (() => Promise<unknown>) | null {
  const items = request.items ?? [];
  const id = items[0]?.object_id ?? null;
  const key = request.route_key;
  if (key === "rules.bulk_deploy") {
    const ids = items.map((i) => i.object_id).filter((v): v is string => !!v);
    return ids.length ? () => api.bulkConfirmRules(ids) : null;
  }
  switch (routeGroup(key)) {
    case "rules": return id ? () => api.confirmRule(id) : null;
    case "aliases": return id ? () => api.confirmAlias(id) : null;
    case "port_forward": return id ? () => api.confirmPortForward(id) : null;
    case "one_to_one": return id ? () => api.confirmOneToOne(id) : null;
    case "npt": return id ? () => api.confirmNpt(id) : null;
    case "categories": return id ? () => api.confirmCategory(id) : null;
    case "outbound_nat": return id ? () => api.confirmOutboundNat(id) : null;
    case "hierarchy": return id && key !== "hierarchy.reassert" ? () => api.confirmPolicyHierarchyRule(id) : null;
    case "order": { const host = items[0]?.host_id; return host ? () => api.confirmOrder(host) : null; }
    default: return null;
  }
}

const RESULT_TONE: Record<string, "success" | "warning" | "danger" | "neutral"> = { success: "success", pending: "warning", error: "danger", failed: "danger", skipped: "neutral", reverted: "warning", revert_failed: "danger" };

/**
 * What came of the roll-out: the answer, the firewalls, and for a running window the countdown and "Confirm now".
 *
 * Nothing here is remembered from a click (RV15a H1): "confirmed" is never a local flag. `onRefresh` reads the request again (the server's
 * `current_result` brings a pending firewall up to date: confirmed, taken back, still waiting); it is called after "Confirm now" and every 5 s
 * while a firewall is still pending, so a window that ran out shows "taken back", not a green "Confirmed". Once the countdown is at 0:00 the
 * button is gone: the confirm call answers 200 for a window that has run out and the change is reverted anyway.
 */
export function ApprovalResultView({ request, result, onRefresh }: { request: ApprovalRequest; result: ApprovalDecision["result"]; onRefresh?: () => unknown }) {
  const { t, ts, errorMessage } = useLanguage();
  const now = useNow(1000);
  const [confirming, setConfirming] = useState(false);
  const [error, setError] = useState("");
  const deployments = deploymentsOf(result);
  const confirm = confirmCall(request);
  const waiting = deployments.filter((d) => awaitingConfirmation(d, now));
  const ranOut = deployments.some((d) => windowRanOut(d, now));
  const takenBack = takenBackAutomatically(deployments);      // the window ran out and the firewall took the change back: not "rolled out" any more
  usePollWhile(!!onRefresh && deployments.some((d) => d.status === "pending"), () => onRefresh?.(), 5000);
  const failed = request.status === "failed";
  const refused = refusedByFirewall(deployments);   // rolled out, but a firewall did not take the change
  const code = result.error?.code;
  const ticket = isSecretTicket(request.route_key);   // a permission to run one action: nothing is rolled out by the approval, so the result is "Permission granted"

  async function confirmNow() {
    if (!confirm || confirming) return;
    setConfirming(true);
    setError("");
    try {
      await confirm();
      void refreshApprovals();
      try { await onRefresh?.(); } catch { /* the poll tries again */ }
    } catch (e) {
      setError(errorMessage(e, "approvals.result.confirmFailed"));
    } finally {
      setConfirming(false);
    }
  }

  return (
    <div className="space-y-4" aria-live="polite">
      {failed ? (
        <p role="alert" className="flex items-start gap-2 rounded-lg bg-red-50 p-3 text-sm text-red-800">
          <XCircle size={18} className="mt-0.5 shrink-0" aria-hidden="true" />
          <span>{t("approvals.result.failed")}{code && <> {errorMessage({ code, params: result.error?.params }, "approvals.result.failedNoCode")}</>}</span>
        </p>
      ) : refused ? (
        <p role="alert" className="flex items-start gap-2 rounded-lg bg-flame-50 p-3 text-sm font-medium text-flame-800">
          <XCircle size={18} className="mt-0.5 shrink-0" aria-hidden="true" />{t("approvals.result.executedWithError")}
        </p>
      ) : takenBack && !ticket ? (
        <p role="status" className="flex items-start gap-2 rounded-lg border border-amber-300 bg-amber-50 p-3 text-sm font-medium text-amber-900">
          <AlertTriangle size={18} className="mt-0.5 shrink-0" aria-hidden="true" />{t("approvals.result.takenBack")}
        </p>
      ) : (
        <p role="status" className="flex items-center gap-2 rounded-lg bg-emerald-50 p-3 text-sm font-medium text-emerald-800">
          <CheckCircle2 size={18} aria-hidden="true" />{t(ticket ? "approvals.result.ticketGranted" : "approvals.result.executed")}
        </p>
      )}
      {deployments.length > 0 && (
        <ul className="divide-y divide-slate-100 rounded-lg border border-slate-200 text-sm">
          {deployments.map((d, i) => {
            const left = awaitingConfirmation(d, now) ? secondsUntil(d.revertDeadline, now) : null;
            const label = `approvals.result.status.${d.status}`;
            const statusText = windowRanOut(d, now) ? t("approvals.result.status.ranOut") : (t(label) === label ? d.status : t(label));
            return (
              <li key={`${d.hostId ?? d.hostName}:${i}`} className="flex flex-wrap items-center justify-between gap-2 px-3 py-2">
                <span className="break-words font-medium">{d.hostName}</span>
                {d.message && (d.status === "error" || d.status === "failed") && <span className="w-full break-words text-xs text-red-700">{ts(d.message)}</span>}
                <span className="flex items-center gap-2">
                  {left !== null && <span className="tabular-nums text-xs text-slate-600">{t("approvals.result.revertIn", { time: clock(left) })}</span>}
                  <Badge tone={RESULT_TONE[d.status] ?? "neutral"}>
                    {statusText}
                  </Badge>
                </span>
              </li>
            );
          })}
        </ul>
      )}
      {ranOut && waiting.length === 0 && <p role="status" className="rounded-lg border border-amber-300 bg-amber-50 p-3 text-sm text-amber-900">{t("approvals.result.windowRanOut")}</p>}
      {waiting.length > 0 && (
        <div className="space-y-2 rounded-lg border border-amber-300 bg-amber-50 p-3 text-sm text-amber-900">
          <p>{t("approvals.result.windowOpen")}</p>
          {confirm
            ? <Button onClick={() => void confirmNow()} loading={confirming}>{t("approvals.result.confirmNow")}</Button>
            : <p className="text-xs">{t("approvals.result.confirmElsewhere")}</p>}
        </div>
      )}
      {error && <p role="alert" className="rounded-lg bg-red-50 p-3 text-sm text-red-700">{error}</p>}
    </div>
  );
}

const hostLabel = (request: ApprovalRequest, names: Record<string, string>) => request.host_ids.map((id) => names[id] ?? id.slice(0, 8)).join(", ");

/**
 * The decision about a request (R18, DESIGN-APPROVAL 4 and 9.3). "Approve and roll out" rolls the stored change out at once, with this session
 * (there is no "approved, not yet rolled out"): the finding of R12 is shown here and acknowledged by the approver, a network change asks for the
 * tick and the firewall's name, a VPN for the second step. "Reject" needs a comment. Whether the person MAY decide is the page's business
 * (the grey button with its reason); the server decides again.
 */
export function ApprovalDecisionDialog({ request, mode, hostNames, onClose, onDecided }: {
  request: ApprovalDetail; mode: "approve" | "reject"; hostNames: Record<string, string>;
  onClose: () => void; onDecided: (request: ApprovalRequest) => void;
}) {
  const { t, errorMessage } = useLanguage();
  const confirmAction = useConfirm();
  const summaryText = useSummaryText();
  const [comment, setComment] = useState("");
  // "A reason is required" only after the field was touched (left, typed in and emptied) or a decision was tried without it, not before anything was typed.
  const [commentTouched, setCommentTouched] = useState(false);
  const [guard, setGuard] = useState<ManagementGuardState>(NO_GUARD);
  const onGuard = useCallback((state: ManagementGuardState) => setGuard(state), []);
  const [armed, setArmed] = useState(false);
  const [networkAck, setNetworkAck] = useState(false);
  const [typedHost, setTypedHost] = useState("");
  const [serverWantsNetworkAck, setServerWantsNetworkAck] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [done, setDone] = useState<{ request: ApprovalRequest; result: ApprovalDecision["result"] } | null>(null);
  const sending = useRef(false);

  const approve = mode === "approve";
  const network = isNetwork(request.route_key);
  const vpn = isVpn(request.route_key);
  const sections = changeSections(request.live_preview ?? request.preview);
  const needsNetworkAck = network && (serverWantsNetworkAck || sections.some((s) => s.requiresAcknowledgement));
  const hostName = String(request.summary?.params?.name ?? hostNames[request.host_ids[0]] ?? request.host_ids[0] ?? "");
  const networkReady = !needsNetworkAck || (networkAck && typedHost === hostName);
  const guardProps = approve ? guardFor(request) : null;
  const hierarchy = Object.entries(request.hierarchy_order ?? {}).filter(([, order]) => order && typeof order === "object" && Object.keys(order as object).length > 0);

  const canSubmit = approve
    ? !busy && !guardPending(guard) && networkReady && (!vpn || armed)
    : !busy && comment.trim().length > 0;

  async function submit() {
    if (!approve && !comment.trim()) setCommentTouched(true);
    if (sending.current || !canSubmit || done) return;
    sending.current = true;
    setBusy(true);
    setError("");
    try {
      if (!approve) {
        const rejected = await api.rejectApproval(request.id, comment.trim());
        void refreshApprovals();
        onDecided(rejected);
        onClose();
        return;
      }
      const out = await withManagementAck(
        (ack) => api.approveApproval(request.id, {
          ...(comment.trim() ? { comment: comment.trim() } : {}),
          acknowledge_management_risk: ack || guardAcknowledged(guard),
          acknowledge_network_risk: needsNetworkAck && networkAck,
        }),
        (hosts) => confirmAction(t("approvals.decide.askAnyway", { hosts }), { danger: true }),
      );
      if (out.declined) return;
      void refreshApprovals();
      setDone({ request: out.value.request, result: out.value.result });
      onDecided(out.value.request);
    } catch (e) {
      // The request went back to "open" for these: the acknowledgement is asked for, then the decision is made again.
      if ((e as { code?: string } | null)?.code === "NETWORK_ACK_REQUIRED") setServerWantsNetworkAck(true);
      setError(errorMessage(e, approve ? "approvals.decide.failed" : "approvals.reject.failed"));
      onDecided(request);
    } finally {
      sending.current = false;
      setBusy(false);
    }
  }

  const ticket = isSecretTicket(request.route_key);
  const title = done ? t(ticket ? "approvals.result.ticketTitle" : "approvals.result.title") : t(approve ? (ticket ? "approvals.decide.ticketTitle" : "approvals.decide.title") : "approvals.reject.title");
  const close = () => { if (!busy) onClose(); };
  // The result is read again from the server (its `current_result` brings a pending firewall up to date), never kept from the click.
  const reloadResult = async () => {
    if (!done) return;
    const fresh = await api.getApproval(done.request.id);
    setDone({ request: fresh, result: fresh.result ?? done.result });
  };

  return (
    <Modal sheet wide title={title} onClose={close}>
      {done ? (
        <div className="space-y-4">
          <ApprovalResultView request={done.request} result={done.result} onRefresh={reloadResult} />
          <div className="flex justify-end"><Button onClick={onClose}>{t("common.close")}</Button></div>
        </div>
      ) : (
        <div className="space-y-4">
          <div className="space-y-1 text-sm">
            <p className="break-words font-medium text-slate-900">{summaryText(request)}</p>
            <p className="break-words text-slate-600">{t("approvals.decide.hosts", { hosts: hostLabel(request, hostNames) || "—" })} · {t("approvals.decide.by", { name: request.requested_by_name })}</p>
          </div>
          {approve && <p className="text-sm text-slate-600">{t(ticket ? "approvals.decide.ticketIntro" : "approvals.decide.intro")}</p>}
          {approve && request.stale && <p role="alert" className="rounded-lg bg-red-50 p-3 text-sm text-red-800">{t("approvals.decide.staleNote")}</p>}
          {!approve && <p className="text-sm text-slate-600">{t("approvals.reject.intro")}</p>}

          {approve && hierarchy.length > 0 && (
            <div className="space-y-1 rounded-lg border border-slate-200 bg-slate-50 p-3 text-sm text-slate-700" data-testid="hierarchy-hint">
              <p className="font-medium">{t("approvals.decide.hierarchy")}</p>
              <ul className="list-disc pl-5">
                {hierarchy.map(([host, order]) => (
                  <li key={host} className="break-words">{t("approvals.decide.hierarchyHost", { host: hostNames[host] ?? host.slice(0, 8), interfaces: Object.keys(order as object).join(", ") })}</li>
                ))}
              </ul>
            </div>
          )}

          {approve && guardProps && (
            <ManagementGuardHint kind={guardProps.kind} strict={guardProps.strict} check={guardProps.check} ruleIds={guardProps.ruleIds} checkKey={guardProps.checkKey} onChange={onGuard} />
          )}

          {approve && vpn && (
            <div role="alert" className="flex items-start gap-2 rounded-xl border-2 border-red-300 bg-red-50 p-3 text-sm font-medium text-red-800">
              <AlertTriangle size={18} className="mt-0.5 shrink-0" aria-hidden="true" />
              <span>{t("approvals.decide.vpnWarning")}</span>
            </div>
          )}

          {approve && needsNetworkAck && (
            <div className="space-y-2 rounded-lg border border-slate-200 p-3">
              <label className="flex items-start gap-2 text-sm">
                <input type="checkbox" className="mt-1" checked={networkAck} onChange={(e) => setNetworkAck(e.target.checked)} />
                <span>{t("network.change.ack", { host: hostName })}</span>
              </label>
              <FieldGroup label={t("network.change.typeHost", { host: hostName })}>
                <Input value={typedHost} onChange={(e) => setTypedHost(e.target.value)} autoComplete="off" />
              </FieldGroup>
            </div>
          )}

          <label className="block text-sm">
            <span className="font-medium text-slate-700">
              {t(approve ? "approvals.decide.commentLabel" : "approvals.reject.commentLabel")}{" "}
              <span className="font-normal text-slate-500">({t(approve ? "approvals.request.commentOptional" : "approvals.request.commentRequired")})</span>
            </span>
            <textarea
              className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm"
              rows={3} maxLength={2000} value={comment} disabled={busy} required={!approve}
              placeholder={t(approve ? "approvals.decide.commentPlaceholder" : "approvals.reject.commentPlaceholder")}
              onChange={(e) => { setComment(e.target.value); setCommentTouched(true); }}
              onBlur={() => setCommentTouched(true)}
              aria-invalid={(!approve && commentTouched && !comment.trim()) || undefined}
              onKeyDown={(e) => { if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); void submit(); } }}
            />
            {!approve && commentTouched && !comment.trim() && <span role="alert" className="mt-1 block text-xs text-red-700">{t("approvals.reject.commentNeeded")}</span>}
          </label>

          {error && <p role="alert" className="rounded-lg bg-red-50 p-3 text-sm text-red-700">{error}</p>}

          <div className="flex flex-wrap items-center justify-end gap-2">
            <span className="mr-auto hidden text-xs text-slate-500 md:inline [@media(pointer:coarse)]:hidden">{t("approvals.decide.shortcut")}</span>
            <Button variant="ghost" disabled={busy} onClick={close}>{t("common.cancel")}</Button>
            {!approve && <Button variant="danger" disabled={!canSubmit} loading={busy} onClick={() => void submit()}>{t("approvals.reject.submit")}</Button>}
            {approve && vpn && !armed && <Button variant="danger" disabled={busy || guardPending(guard)} onClick={() => setArmed(true)}>{t("review.armWarning")}</Button>}
            {approve && (!vpn || armed) && <Button disabled={!canSubmit} loading={busy} onClick={() => void submit()}>{t(ticket ? "approvals.decide.ticketSubmit" : "approvals.decide.submit")}</Button>}
          </div>
        </div>
      )}
    </Modal>
  );
}
