"use client";

import { createContext, ReactNode, useCallback, useContext, useMemo, useRef, useState } from "react";
import Link from "next/link";
import { CheckCircle2 } from "lucide-react";
import { useLanguage } from "@/components/LanguageProvider";
import { useDeployCommentRequired } from "@/components/DeployCommentField";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Modal } from "@/components/ui/Modal";
import { InfoTip } from "@/components/ui/Tooltip";
import { api, ApprovalRequest } from "@/lib/api";
import { isSecretTicket } from "@/lib/approvalView";
import { ApprovalNeeded, ApprovalOutcome, AreaArg, AskApproval, refreshApprovals, useApprovalSummary, useOpenApproval, withApproval } from "@/lib/approval";

/**
 * The dialog "Request approval" (R18). It opens when a rollout was refused with APPROVAL_REQUIRED: it files the refused call as a
 * request with a comment, and says who decides and what happens next. It never shows or stores the call itself (a network change may
 * carry a password); the server keeps what it needs. The request is not carried out here and not repeated: the approver does that.
 */
export function ApprovalRequestDialog({ needed, onDone }: { needed: ApprovalNeeded; onDone: (request: ApprovalRequest | null) => void }) {
  const { t, errorMessage, locale } = useLanguage();
  const required = useDeployCommentRequired();
  // A comment that came with the rollout (the rollout dialogs have a comment field) is the natural start for the request's own.
  const withCall = needed.call.body?.comment;
  const [comment, setComment] = useState(typeof withCall === "string" ? withCall : "");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<(Error & { code?: string; params?: Record<string, string> }) | null>(null);
  const [filed, setFiled] = useState<ApprovalRequest | null>(null);
  const sending = useRef(false);

  async function submit() {
    // A double click or Ctrl+Enter held down files one request, not several.
    if (sending.current || filed || !needed.canRequest) return;
    if (required && !comment.trim()) return;
    sending.current = true;
    setBusy(true);
    setError(null);
    try {
      const request = await api.requestApproval(needed.call, comment.trim());
      setFiled(request);
      void refreshApprovals();
    } catch (e) {
      setError(e instanceof Error ? e : new Error(String(e)));
    } finally {
      sending.current = false;
      setBusy(false);
    }
  }

  const close = () => { if (!busy) onDone(filed); };
  const existing = error?.code === "APPROVAL_ALREADY_OPEN" ? error.params?.id : undefined;
  const missingComment = required && !comment.trim();

  return (
    <Modal sheet title={t("approvals.request.title")} onClose={close}>
      {filed ? (
        <div className="space-y-4" role="status">
          <p className="flex items-center gap-2 font-medium text-emerald-800"><CheckCircle2 size={18} aria-hidden="true" />{t("approvals.request.doneTitle")}</p>
          <p className="text-sm text-slate-700">{t("approvals.request.done")}</p>
          {filed.expires_at && <p className="text-sm text-slate-500">{t("approvals.request.expires", { date: new Date(filed.expires_at).toLocaleString(locale) })}</p>}
          <div className="flex flex-wrap items-center justify-end gap-2">
            <Link className="text-sm text-sky-700 underline" href={`/approvals/${filed.id}`} onClick={close}>{t("approvals.request.view")}</Link>
            <Button onClick={close}>{t("common.close")}</Button>
          </div>
        </div>
      ) : (
        <div className="space-y-4">
          <p className="break-words text-sm text-slate-700">
            {isSecretTicket(needed.routeKey) ? t("approvals.request.ticketIntro", { hosts: needed.hosts || "—" }) : needed.hosts ? t("approvals.request.intro", { hosts: needed.hosts }) : t("approvals.request.introNoHosts")}
            <InfoTip text={t("approvals.request.who")} size={13} className="ml-1 align-middle" />
          </p>
          <p className="text-sm text-slate-500">{t("approvals.request.guardNote")}</p>
          {!needed.canRequest && <p role="alert" className="rounded-lg bg-flame-50 p-3 text-sm text-flame-800">{t("approvals.request.cannot")}</p>}
          {needed.canRequest && (
            <label className="block text-sm">
              <span className="font-medium text-slate-700">{t("approvals.request.commentLabel")} <span className="font-normal text-slate-500">({t(required ? "approvals.request.commentRequired" : "approvals.request.commentOptional")})</span></span>
              <textarea
                className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm"
                rows={3} maxLength={2000} value={comment} disabled={busy} required={required}
                placeholder={t("approvals.request.commentPlaceholder")}
                onChange={(e) => setComment(e.target.value)}
                onKeyDown={(e) => { if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); void submit(); } }}
              />
              {missingComment && <span className="text-xs text-slate-500">{t("approvals.request.commentNeeded")}</span>}
            </label>
          )}
          {error && (
            <p role="alert" className="rounded-lg bg-red-50 p-3 text-sm text-red-700">
              {errorMessage(error, "approvals.request.failed")}
              {existing && <> <Link className="underline" href={`/approvals/${existing}`} onClick={close}>{t("approvals.request.openExisting")}</Link></>}
            </p>
          )}
          <div className="flex flex-wrap items-center justify-end gap-2">
            {needed.canRequest && <span className="mr-auto hidden text-xs text-slate-500 md:inline [@media(pointer:coarse)]:hidden">{t("approvals.request.shortcut")}</span>}
            <Button variant="ghost" disabled={busy} onClick={close}>{needed.canRequest ? t("common.cancel") : t("common.close")}</Button>
            {needed.canRequest && <Button loading={busy} disabled={busy || missingComment} onClick={() => void submit()}>{t("approvals.request.submit")}</Button>}
          </div>
        </div>
      )}
    </Modal>
  );
}

// The host of the dialog: mounted once near the root (app/layout.tsx), next to the confirmation dialog it is modelled on.
const AskContext = createContext<AskApproval | null>(null);

export function ApprovalProvider({ children }: { children: ReactNode }) {
  const [open, setOpen] = useState<ApprovalNeeded | null>(null);
  const resolver = useRef<((request: ApprovalRequest | null) => void) | null>(null);
  const pending = useRef<Promise<ApprovalRequest | null> | null>(null);

  const ask = useCallback<AskApproval>((needed) => {
    // One dialog at a time: a second refusal while it is open (a double click that got through) joins the first.
    if (pending.current) return pending.current;
    const promise = new Promise<ApprovalRequest | null>((resolve) => { resolver.current = resolve; });
    pending.current = promise;
    setOpen(needed);
    return promise;
  }, []);

  function done(request: ApprovalRequest | null) {
    resolver.current?.(request);
    resolver.current = null;
    pending.current = null;
    setOpen(null);
  }

  return (
    <AskContext.Provider value={ask}>
      {children}
      {open && <ApprovalRequestDialog needed={open} onDone={done} />}
    </AskContext.Provider>
  );
}

export interface ApprovalHelper {
  /** Runs a rollout; a refusal for want of an approval opens the request dialog (``pending``) instead of failing. Never repeats the call. */
  guard: <T>(run: () => Promise<T>) => Promise<ApprovalOutcome<T>>;
  /** Would a rollout to these firewalls need an approval for this account? ``area``: the kind of change (Q-1; none or unknown = strict). A label hint, the server decides. */
  requires: (hostIds?: readonly string[], area?: AreaArg) => boolean;
}

/** What a rollout button needs: the guard around its call and the label hint. Works without the provider (the refusal is then an ordinary error). */
export function useApproval(options?: { onAsk?: () => void }): ApprovalHelper {
  const baseAsk = useContext(AskContext);
  const { requires } = useApprovalSummary();
  // RV3-V4: the refusal has arrived, the call is over: the button must not go on showing "Requesting..." behind the request dialog. ``onAsk`` (usually
  // ``() => setBusy(false)``) runs right before the dialog opens; kept in a ref so the guard stays the same function between renders.
  const onAsk = useRef(options?.onAsk);
  onAsk.current = options?.onAsk;
  const ask = useMemo<AskApproval | null>(() => (baseAsk ? (needed) => { onAsk.current?.(); return baseAsk(needed); } : null), [baseAsk]);
  const guard = useCallback(<T,>(run: () => Promise<T>) => withApproval(run, ask), [ask]);
  return useMemo(() => ({ guard, requires }), [guard, requires]);
}

/** "Request open" at an object that has an open request; nothing at all when there is none or the duty is off. */
export function ApprovalBadge({ kind, id, hint = false, className }: { kind: string; id: string | null | undefined; hint?: boolean; className?: string }) {
  const { t } = useLanguage();
  const request = useOpenApproval(kind, id);
  if (!request) return null;
  return (
    <div className={`flex flex-wrap items-center gap-2 ${className ?? ""}`.trim()}>
      <Link href={`/approvals/${request.id}`} title={t("approvals.badge.title")}><Badge tone="warning">{t("approvals.badge.open")}</Badge></Link>
      {hint && <span className="text-xs text-slate-500">{t("approvals.badge.editHint")}</span>}
    </div>
  );
}
