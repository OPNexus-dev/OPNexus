"use client";

import { Suspense, useCallback, useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { useParams, useSearchParams } from "next/navigation";
import { AlertTriangle, CheckCircle2, ClipboardCheck } from "lucide-react";
import { useLanguage } from "@/components/LanguageProvider";
import { ApprovalChangeTable } from "@/components/ApprovalChangeTable";
import { ApprovalExpiry, ApprovalStatusBadge, useSummaryText } from "@/components/ApprovalBits";
import { ApprovalDecisionDialog, ApprovalResultView } from "@/components/ApprovalDecisionDialog";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { useConfirm } from "@/components/ui/Confirm";
import { EmptyState } from "@/components/ui/EmptyState";
import { Loading } from "@/components/ui/Loading";
import { Skeleton } from "@/components/ui/Skeleton";
import { PageHeader } from "@/components/ui/PageHeader";
import { useToast } from "@/components/ui/Toast";
import { Tooltip } from "@/components/ui/Tooltip";
import { api, ApprovalDetail, Host } from "@/lib/api";
import { refreshApprovals } from "@/lib/approval";
import { cannotDecideKey, isSecretTicket, objectPage } from "@/lib/approvalView";
import { useBreakpoint } from "@/lib/useBreakpoint";
import { usePermissions } from "@/lib/usePermissions";
import { permissionLabel } from "@/lib/permissionLabel";

function Fact({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="min-w-0">
      <dt className="text-xs font-medium uppercase tracking-wide text-slate-500">{label}</dt>
      <dd className="mt-0.5 break-words text-sm text-slate-900">{children}</dd>
    </div>
  );
}

function ApprovalDetailContent() {
  const { t, errorMessage, locale } = useLanguage();
  const params = useParams<{ id: string }>();
  const search = useSearchParams();
  const id = params?.id as string;
  const toast = useToast();
  const confirmAction = useConfirm();
  const held = usePermissions();
  const summaryText = useSummaryText();
  const phone = useBreakpoint() === "phone";

  const [detail, setDetail] = useState<ApprovalDetail | null>(null);
  const [hosts, setHosts] = useState<Host[]>([]);
  const [hostsLoaded, setHostsLoaded] = useState(false);
  const [error, setError] = useState<{ status?: number; text: string } | null>(null);
  const [dialog, setDialog] = useState<"approve" | "reject" | null>(null);
  const [opened, setOpened] = useState(false);
  const [busy, setBusy] = useState(false);

  const holdsDecide = held.loaded && held.permissions.has("approvals.decide");

  const load = useCallback(async () => {
    try {
      setDetail(await api.getApproval(id));
      setError(null);
    } catch (e) {
      setError({ status: (e as { status?: number } | null)?.status, text: errorMessage(e, "approvals.detail.loadFailed") });
    }
  }, [id, errorMessage]);

  useEffect(() => { void load(); }, [load]);
  useEffect(() => { api.listHosts().then(setHosts).catch(() => {}).finally(() => setHostsLoaded(true)); }, []);

  // "Reject" in the list opens this page with ?reject=1: the dialog (a comment is required) opens once the request is here.
  useEffect(() => {
    if (opened || !detail || !holdsDecide) return;
    if (search?.get("reject") === "1" && detail.status === "open") { setDialog("reject"); setOpened(true); }
  }, [detail, holdsDecide, search, opened]);

  const hostNames = useMemo(() => Object.fromEntries(hosts.map((h) => [h.id, h.name])), [hosts]);

  async function withdraw() {
    if (!detail || busy) return;
    if (!(await confirmAction(t("approvals.list.withdrawConfirm", { name: summaryText(detail) })))) return;
    setBusy(true);
    try {
      await api.withdrawApproval(detail.id);
      toast.show(t("approvals.list.withdrawn"), "success");
      void refreshApprovals();
      await load();
    } catch (e) {
      toast.show(errorMessage(e, "approvals.list.withdrawFailed"), "danger");
    } finally {
      setBusy(false);
    }
  }

  if (error && !detail) {
    return (
      <div>
        <PageHeader title={t("approvals.title")} back={{ href: "/approvals", label: t("approvals.detail.back") }} />
        {error.status === 404
          ? <EmptyState icon={ClipboardCheck} title={t("approvals.detail.notFound")} description={t("approvals.detail.notFoundHint")} action={<Button href="/approvals" variant="outline">{t("approvals.detail.back")}</Button>} />
          : <p role="alert" className="rounded-lg bg-red-50 p-3 text-sm text-red-700">{error.text}</p>}
      </div>
    );
  }
  if (!detail) return <div><PageHeader title={t("approvals.title")} back={{ href: "/approvals", label: t("approvals.detail.back") }} /><Loading>{t("common.loading")}</Loading></div>;

  const open = detail.status === "open";
  const showDecision = open && holdsDecide;
  const reasonKey = cannotDecideKey(detail.cannot_decide);
  const permission = detail.missing_permission ? permissionLabel(t, detail.missing_permission) : "";
  const reason = !detail.can_decide ? t(reasonKey, { permission }) : "";
  const rejectLocked = !detail.can_decide && detail.cannot_decide === "permission";
  const stale = detail.stale || detail.status === "stale";
  const picture = stale || !detail.live_preview ? detail.preview : detail.live_preview;
  const finished = detail.status === "executed" || detail.status === "failed";
  const isTicket = isSecretTicket(detail.route_key);
  const date = (value: string) => new Date(value).toLocaleString(locale);
  const firstItem = detail.items?.[0];
  const page = firstItem ? objectPage(firstItem.object_kind) : null;
  const hostList = detail.host_ids.map((hid) => ({ id: hid, name: hostNames[hid] ?? hid.slice(0, 8) }));

  const decisionBar = (
    <div className={phone ? "fixed inset-x-0 bottom-0 z-40 border-t border-slate-200 bg-white p-3 shadow-[0_-2px_8px_rgba(0,0,0,0.08)]" : ""} data-testid="decision-bar">
      <div className={`flex flex-wrap items-center gap-2 ${phone ? "[&>*]:min-h-11 [&>*]:flex-1" : ""}`}>
        {showDecision && (
          <>
            <Tooltip content={reason} disabled={detail.can_decide} focusable={!detail.can_decide}>
              <Button disabled={!detail.can_decide} aria-describedby={detail.can_decide ? undefined : "approve-reason"} onClick={() => setDialog("approve")}>{t(isTicket ? "approvals.decide.ticketButton" : "approvals.decide.button")}</Button>
            </Tooltip>
            {/* RV21a A3: turning a request down needs the right of the stored call as well (the server refuses it otherwise): the button says so, with the same words as "Approve". */}
            <Tooltip content={reason} disabled={!rejectLocked} focusable={rejectLocked}>
              <Button variant="danger" disabled={rejectLocked} aria-describedby={rejectLocked ? "approve-reason" : undefined} onClick={() => setDialog("reject")}>{t("approvals.reject.button")}</Button>
            </Tooltip>
          </>
        )}
        {detail.can_withdraw && <Button variant="outline" disabled={busy} onClick={() => void withdraw()}>{t("approvals.list.withdraw")}</Button>}
      </div>
    </div>
  );
  const hasButtons = showDecision || detail.can_withdraw;

  const history: { key: string; text: string; at?: string | null; note?: string | null }[] = [
    { key: "requested", text: t("approvals.history.requested", { name: detail.requested_by_name }), at: detail.requested_at, note: detail.comment || null },
  ];
  if (detail.decided_by_name && detail.decided_at) {
    const verb = detail.status === "rejected" ? "approvals.history.rejected" : "approvals.history.approved";
    history.push({ key: "decided", text: t(verb, { name: detail.decided_by_name }) + (detail.self_approved ? ` ${t("approvals.history.self")}` : ""), at: detail.decided_at, note: detail.decision_comment });
  }
  if (["executed", "failed"].includes(detail.status)) history.push({ key: "outcome", text: t(isTicket && detail.status === "executed" ? "approvals.history.ticketGranted" : `approvals.history.${detail.status}`), at: detail.decided_at });
  if (["withdrawn", "expired", "stale"].includes(detail.status)) {
    history.push({ key: "closed", text: t(`approvals.history.${detail.status}`) + (detail.close_reason ? ` (${t(`approvals.closeReason.${detail.close_reason}`) === `approvals.closeReason.${detail.close_reason}` ? detail.close_reason : t(`approvals.closeReason.${detail.close_reason}`)})` : "") });
  }

  return (
    <div className={phone && hasButtons ? "pb-24" : ""}>
      <PageHeader
        title={summaryText(detail)}
        back={{ href: "/approvals", label: t("approvals.detail.back") }}
        meta={<span className="flex flex-wrap items-center gap-2"><ApprovalStatusBadge status={detail.status} routeKey={detail.route_key} result={detail.result} />{detail.self_approved && <Badge tone="warning">{t("approvals.list.selfApproved")}</Badge>}</span>}
        actions={!phone && hasButtons ? decisionBar : undefined}
      />

      {!detail.can_decide && showDecision && (
        <p id="approve-reason" role="note" className="mb-4 flex items-start gap-2 rounded-lg bg-slate-50 p-3 text-sm text-slate-700">
          <AlertTriangle size={16} className="mt-0.5 shrink-0" aria-hidden="true" />{reason}
        </p>
      )}
      {stale && (
        <p role="alert" className="mb-4 flex items-start gap-2 rounded-lg border border-red-300 bg-red-50 p-3 text-sm text-red-800">
          <AlertTriangle size={16} className="mt-0.5 shrink-0" aria-hidden="true" />{t("approvals.detail.stale")}
        </p>
      )}
      {open && detail.live_error && (
        <p role="status" className="mb-4 rounded-lg bg-flame-50 p-3 text-sm text-flame-800">{t("approvals.detail.liveFailed")}{errorMessage({ code: detail.live_error.code, params: detail.live_error.params })}</p>
      )}

      <Card className="mb-6 p-5">
        <dl className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <Fact label={t("approvals.detail.requester")}>{detail.requested_by_name}{detail.requested_via_token && <> <Badge tone="neutral">{t("approvals.detail.viaToken")}</Badge></>}</Fact>
          <Fact label={t("approvals.detail.requestedAt")}>{date(detail.requested_at)}</Fact>
          <Fact label={t("approvals.detail.expires")}><ApprovalExpiry request={detail} />{open && <span className="block text-xs text-slate-500">{date(detail.expires_at)}</span>}</Fact>
          <Fact label={t("approvals.detail.hosts")}>
            {hostList.length === 0 ? "—" : !hostsLoaded ? <span role="status" aria-label={t("common.loading")}><Skeleton className="h-4 w-20" aria-hidden="true" /></span> : hostList.map((h, i) => <span key={h.id}>{i > 0 && ", "}<Link href={`/hosts/${h.id}`} className="text-brand-700 hover:underline">{h.name}</Link></span>)}
          </Fact>
        </dl>
        <div className="mt-4">
          <p className="text-xs font-medium uppercase tracking-wide text-slate-500">{t("approvals.detail.comment")}</p>
          {/* Plain text: no links, no markdown (the comment comes from another person). */}
          <p className="mt-0.5 whitespace-pre-wrap break-words text-sm text-slate-900" data-testid="request-comment">{detail.comment || t("approvals.detail.noComment")}</p>
        </div>
        {page && (detail.object_gone
          ? <p className="mt-3 text-sm text-slate-500" data-testid="object-gone">{t("approvals.detail.objectGone")}</p>
          : <p className="mt-3 text-sm"><Link href={page} className="text-brand-700 underline">{t("approvals.detail.openObject")}</Link></p>)}
      </Card>

      <section className="mb-6" aria-labelledby="approval-changes">
        <h2 id="approval-changes" className="mb-2 text-lg font-semibold text-slate-900">{t(isTicket ? "approvals.detail.ticketChanges" : "approvals.detail.changes")}</h2>
        {isTicket
          ? <p className="mb-3 text-sm text-slate-600" data-testid="ticket-note">{t("approvals.detail.ticketNote")}</p>
          : <>
              <p className="mb-3 text-sm text-slate-500">{t(stale ? "approvals.detail.changesStale" : open && detail.live_preview ? "approvals.detail.changesLive" : "approvals.detail.changesFiled")}</p>
              <ApprovalChangeTable preview={picture} routeKey={detail.route_key} />
            </>}
      </section>

      {finished && detail.result && (
        <section className="mb-6" aria-labelledby="approval-result">
          <h2 id="approval-result" className="mb-2 text-lg font-semibold text-slate-900">{t(isTicket ? "approvals.result.ticketTitle" : "approvals.result.title")}</h2>
          <ApprovalResultView request={detail} result={detail.result} onRefresh={load} />
        </section>
      )}

      <section className="mb-6" aria-labelledby="approval-history">
        <h2 id="approval-history" className="mb-2 text-lg font-semibold text-slate-900">{t("approvals.history.title")}</h2>
        <ol className="space-y-3 border-l-2 border-slate-200 pl-4 text-sm">
          {history.map((h) => (
            <li key={h.key}>
              <p className="flex flex-wrap items-center gap-2 text-slate-900">
                {h.key === "outcome" && detail.status === "executed" && <CheckCircle2 size={14} className="text-emerald-600" aria-hidden="true" />}
                {h.text}{h.at && <span className="text-xs text-slate-500">{date(h.at)}</span>}
              </p>
              {h.note && <p className="mt-0.5 whitespace-pre-wrap break-words text-slate-600">{h.note}</p>}
            </li>
          ))}
        </ol>
      </section>

      {phone && hasButtons && decisionBar}

      {dialog && (
        <ApprovalDecisionDialog
          request={detail}
          mode={dialog}
          hostNames={hostNames}
          onClose={() => { setDialog(null); void load(); }}
          onDecided={() => { void refreshApprovals(); void load(); }}
        />
      )}
    </div>
  );
}

export default function ApprovalDetailPage() {
  const { t } = useLanguage();
  return <Suspense fallback={<Loading>{t("common.loading")}</Loading>}><ApprovalDetailContent /></Suspense>;
}
