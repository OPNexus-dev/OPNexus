"use client";

import { useEffect, useId, useRef, useState } from "react";
import { ExpiryReason, ExpiryStateBadge, useLifecycleFormat } from "@/components/RuleLifecycleBits";
import { useLanguage } from "@/components/LanguageProvider";
import { Button } from "@/components/ui/Button";
import { useConfirm } from "@/components/ui/Confirm";
import { ConflictNotice } from "@/components/ui/ConflictNotice";
import { Input } from "@/components/ui/Field";
import { Loading } from "@/components/ui/Loading";
import { Modal } from "@/components/ui/Modal";
import { useToast } from "@/components/ui/Toast";
import { InfoTip, Tooltip } from "@/components/ui/Tooltip";
import { api, RuleAction, RuleLifecycle } from "@/lib/api";
import { useEditConflict } from "@/lib/editConflict";
import {
  canRetryExpiry, draftChanged, draftOf, draftProblem, earliestExpiry, isActiveState, LifecycleDraft, LifecycleConfig, LifecyclePermissions, saveLifecycleDraft,
} from "@/lib/ruleLifecycle";
import { useCan } from "@/lib/usePermissions";

/** The current time, renewed while the form is open: "at least 5 minutes ahead" moves on while somebody fills in the fields. */
function useNow(everyMs = 15_000): Date {
  const [now, setNow] = useState(() => new Date());
  useEffect(() => { const id = setInterval(() => setNow(new Date()), everyMs); return () => clearInterval(id); }, [everyMs]);
  return now;
}
import { CalendarCheck, ChevronDown, ChevronRight, RotateCcw, Trash2 } from "lucide-react";

/**
 * The fields of the lifecycle (owner, ticket, review date, expiry with automatic switch-off). Controlled: the rule editor keeps the draft of a NEW rule
 * (saved right after the rule exists), the panel keeps it for an existing one. Owner, ticket and review date follow `policy.write`; the expiry, also a
 * mere reminder, goes through the route that needs `policy.deploy` (the server decides again).
 */
export function LifecycleFields({ draft, onChange, can, ruleAction, expiryRunning = false, base }: {
  draft: LifecycleDraft; onChange: (next: LifecycleDraft) => void; can: LifecyclePermissions; ruleAction: RuleAction; expiryRunning?: boolean;
  /** What is stored now: decides when a typed date counts as a problem (a date left as it is is not). */
  base?: LifecycleDraft;
}) {
  const { t, locale } = useLanguage();
  const now = useNow();
  const ids = { owner: useId(), ticket: useId(), review: useId(), expires: useId(), auto: useId(), problem: useId() };
  const problem = draftProblem(draft, base ?? draftOf(null), now);
  const earliest = earliestExpiry(now).toLocaleTimeString(locale, { hour: "2-digit", minute: "2-digit" });
  const expiryLocked = !can.deploy || expiryRunning;
  const set = (patch: Partial<LifecycleDraft>) => onChange({ ...draft, ...patch });
  const lockTip = !can.deploy ? t("ruleLifecycle.field.needsDeploy") : expiryRunning ? t("ruleLifecycle.field.expiryRunning") : "";
  return (
    <div className="space-y-4">
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
        <div className="text-sm">
          <span className="mb-1 flex items-center gap-1"><label htmlFor={ids.owner} className="font-medium text-slate-700">{t("ruleLifecycle.field.owner")}</label><InfoTip text={t("ruleLifecycle.field.ownerHint")} size={13} /></span>
          <Input id={ids.owner} value={draft.owner} maxLength={150} disabled={!can.write} onChange={(e) => set({ owner: e.target.value })} autoComplete="off" />
        </div>
        <div className="text-sm">
          <label htmlFor={ids.ticket} className="mb-1 block font-medium text-slate-700">{t("ruleLifecycle.field.ticket")}</label>
          <Input id={ids.ticket} value={draft.ticket} maxLength={100} disabled={!can.write} onChange={(e) => set({ ticket: e.target.value })} autoComplete="off" />
        </div>
      </div>
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
        <div className="text-sm">
          <span className="mb-1 flex items-center gap-1"><label htmlFor={ids.review} className="font-medium text-slate-700">{t("ruleLifecycle.field.reviewOn")}</label><InfoTip text={t("ruleLifecycle.field.reviewOnHint")} size={13} /></span>
          <Input id={ids.review} type="date" value={draft.reviewOn} disabled={!can.write} onChange={(e) => set({ reviewOn: e.target.value })} />
        </div>
        <div className="text-sm">
          <span className="mb-1 flex items-center gap-1"><label htmlFor={ids.expires} className="font-medium text-slate-700">{t("ruleLifecycle.field.expiresAt")}</label><InfoTip text={t("ruleLifecycle.field.expiresHint")} size={13} /></span>
          <Tooltip content={lockTip} disabled={!expiryLocked} focusable={expiryLocked} className="block">
            <Input id={ids.expires} type="datetime-local" value={draft.expiresLocal} disabled={expiryLocked}
              aria-invalid={problem === "expiryPast" || problem === "needsDate" || problem === "expiryInvalid"} aria-describedby={problem ? ids.problem : undefined}
              onChange={(e) => set({ expiresLocal: e.target.value, ...(e.target.value ? {} : { autoDisable: false }) })} />
          </Tooltip>
        </div>
      </div>
      <div className="space-y-1">
        <Tooltip content={lockTip} disabled={!expiryLocked} focusable={expiryLocked} className="inline-flex">
          <label className="flex items-center gap-2 text-sm" htmlFor={ids.auto}>
            <input id={ids.auto} type="checkbox" checked={draft.autoDisable} disabled={expiryLocked} onChange={(e) => set({ autoDisable: e.target.checked })} />
            {t("ruleLifecycle.field.autoDisable")}
          </label>
        </Tooltip>
        <p className="text-xs text-slate-500">{t("ruleLifecycle.field.autoDisableHint")}</p>
        {draft.autoDisable && ruleAction !== "pass" && <p className="text-xs text-amber-700" role="note">{t("ruleLifecycle.field.blockWarning")}</p>}
      </div>
      {problem && <p id={ids.problem} role="alert" className="text-sm text-red-700">{t(`ruleLifecycle.invalid.${problem}`, { time: earliest })}</p>}
    </div>
  );
}

/**
 * The lifecycle of ONE existing rule: the fields with their own "Save" (own version mark, never the rule's: a rule waiting for confirmation can be changed here),
 * how it stands (last review, state of the automatic expiry with its reason, "try again"), "mark as reviewed" and "remove". Used in the rule editor and in the dialog.
 */
export function RuleLifecyclePanel({ ruleId, ruleName, ruleAction, lifecycle, seed, config, embedded = false, onPendingSave, onChanged, onLifecycle }: {
  ruleId: string; ruleName: string; ruleAction: RuleAction; lifecycle: RuleLifecycle | null; config: LifecycleConfig;
  /** Inside the rule editor's own <form>: no form of its own (forms do not nest), "Save" is a plain button. */
  embedded?: boolean;
  /** What was typed for a rule that was just created and whose lifecycle could not be saved with it: shown instead of the stored values. */
  seed?: LifecycleDraft | null;
  /** Something was stored (the list behind shows it). */
  onChanged?: () => void;
  onLifecycle?: (lc: RuleLifecycle) => void;
  /** Inside the rule editor: told whenever the panel holds unsaved changes (a function that stores them) or not (null), so the editor's own Save stores them too. */
  onPendingSave?: (store: (() => Promise<boolean>) | null) => void;
}) {
  const { t, errorMessage, locale } = useLanguage();
  const toast = useToast();
  const confirmAction = useConfirm();
  const fmt = useLifecycleFormat();
  const can = { write: useCan("policy.write"), deploy: useCan("policy.deploy") };
  const mayRecertify = useCan("policy.recertify");
  const [base, setBase] = useState<RuleLifecycle | null>(lifecycle);
  const [draft, setDraft] = useState<LifecycleDraft>(seed ?? draftOf(lifecycle));
  const [busy, setBusy] = useState<"save" | "recertify" | "retry" | "clear" | null>(null);
  const [error, setError] = useState("");
  const [comment, setComment] = useState("");
  const { conflict, capture, clear: clearConflict } = useEditConflict();
  const commentId = useId();

  const now = useNow();
  const baseDraft = draftOf(base);
  const dirty = draftChanged(draft, baseDraft);
  const problem = draftProblem(draft, baseDraft, now);
  const state = base?.expiry_state ?? "none";
  const stored = !!base?.updated_at;
  const active = isActiveState(state);

  function apply(lc: RuleLifecycle | null) {
    clearConflict();
    setBase(lc);
    setDraft(draftOf(lc));
    if (lc) onLifecycle?.(lc);
  }

  /** Stores the fields; true when they are stored (or there was nothing to store), false when something stopped it (the reason is on the panel). */
  async function save(e?: React.FormEvent): Promise<boolean> {
    e?.preventDefault();
    // Asked again with the time of this click: the form may have stood open past the point where its expiry was still far enough ahead.
    if (!dirty) return true;
    if (problem || busy) return false;
    const fresh = draftProblem(draft, baseDraft);
    if (fresh) { setError(t(`ruleLifecycle.invalid.${fresh}`, { time: earliestExpiry().toLocaleTimeString(locale, { hour: "2-digit", minute: "2-digit" }) })); return false; }
    setBusy("save");
    setError("");
    try {
      const result = await saveLifecycleDraft(ruleId, draft, base, can, (lc) => { setBase(lc); onLifecycle?.(lc); });
      apply(result);
      toast.show(t("ruleLifecycle.saved"), "success");
      onChanged?.();
      return true;
    } catch (err) {
      if (!capture(err)) setError(errorMessage(err, "ruleLifecycle.saveFailed"));
      onChanged?.();      // the first of two calls may have gone through
      return false;
    } finally {
      setBusy(null);
    }
  }
  const saveRef = useRef(save);
  saveRef.current = save;
  const reportPending = useRef(onPendingSave);
  reportPending.current = onPendingSave;
  useEffect(() => {
    reportPending.current?.(dirty ? () => saveRef.current() : null);
    return () => reportPending.current?.(null);
  }, [dirty]);

  async function recertify() {
    setBusy("recertify");
    setError("");
    try {
      const lc = await api.recertifyRule(ruleId, comment.trim() ? { comment: comment.trim() } : {});
      setBase(lc);
      setDraft((d) => ({ ...d, reviewOn: lc.review_on ?? "" }));      // what else was typed stays
      setComment("");
      onLifecycle?.(lc);
      toast.show(t("ruleLifecycle.recertified", { days: config.reviewIntervalDays }), "success");
      onChanged?.();
    } catch (err) {
      setError(errorMessage(err, "ruleLifecycle.recertifyFailed"));
    } finally {
      setBusy(null);
    }
  }

  async function retry() {
    setBusy("retry");
    setError("");
    try {
      const lc = await api.retryRuleExpiry(ruleId);
      setBase(lc);
      onLifecycle?.(lc);
      toast.show(t("ruleLifecycle.retried"), "success");
      onChanged?.();
    } catch (err) {
      setError(errorMessage(err, "ruleLifecycle.retryFailed"));
    } finally {
      setBusy(null);
    }
  }

  async function removeAll() {
    if (!(await confirmAction(t("ruleLifecycle.clearConfirm", { name: ruleName }), { danger: true }))) return;
    setBusy("clear");
    setError("");
    try {
      apply(await api.clearRuleLifecycle(ruleId, base?.updated_at ?? null));
      toast.show(t("ruleLifecycle.cleared"), "success");
      onChanged?.();
    } catch (err) {
      if (!capture(err)) setError(errorMessage(err, "ruleLifecycle.clearFailed"));
    } finally {
      setBusy(null);
    }
  }

  // An automatic expiry is a decision about the firewall: taking it away needs the right to deploy, like setting it did.
  const clearLocked = !can.write || active || (!!base?.auto_disable && base.expires_at !== null && !can.deploy);

  const Root = embedded ? "div" : "form";
  return (
    <Root {...(embedded ? {} : { onSubmit: save, noValidate: true })} className="space-y-4" data-testid="lifecycle-panel">
      <LifecycleFields draft={draft} onChange={setDraft} can={can} ruleAction={ruleAction} expiryRunning={active} base={baseDraft} />

      <div className="space-y-1 rounded-lg bg-slate-50 p-3 text-sm text-slate-700" data-testid="lifecycle-status">
        <p>{base?.reviewed_at ? t("ruleLifecycle.lastReviewed", { at: fmt.instant(base.reviewed_at), by: base.reviewed_by ?? "?" }) : t("ruleLifecycle.neverReviewed")}</p>
        {state !== "none" && (
          <p className="flex flex-wrap items-center gap-2">
            <span>{t("ruleLifecycle.expiryState")}</span>
            <ExpiryStateBadge state={state} />
            <ExpiryReason lifecycle={base ?? { expiry_state: "none", expiry_detail: null }} />
            {canRetryExpiry(base) && (
              <Tooltip content={t("ruleLifecycle.field.needsDeploy")} disabled={can.deploy} focusable={!can.deploy}>
                <Button type="button" variant="outline" disabled={!can.deploy || busy !== null} loading={busy === "retry"} onClick={retry}>
                  <RotateCcw size={14} />{t("ruleLifecycle.retry")}
                </Button>
              </Tooltip>
            )}
          </p>
        )}
        {base?.updated_by && base.updated_at && <p className="text-xs text-slate-500">{t("ruleLifecycle.lastChange", { by: base.updated_by, at: fmt.instant(base.updated_at) })}</p>}
      </div>

      {mayRecertify && (
        <div className="flex flex-wrap items-end gap-2">
          <label className="block min-w-0 flex-1 basis-56 text-sm" htmlFor={commentId}>
            <span className="mb-1 block font-medium text-slate-700">{t("ruleLifecycle.recertifyComment")}</span>
            <Input id={commentId} value={comment} maxLength={500} onChange={(e) => setComment(e.target.value)} autoComplete="off" />
          </label>
          <Button type="button" variant="outline" disabled={busy !== null} loading={busy === "recertify"} onClick={recertify}>
            <CalendarCheck size={14} />{t("ruleLifecycle.recertify")}
          </Button>
        </div>
      )}

      {embedded && dirty && !error && <p role="status" className="text-sm text-amber-800" data-testid="lifecycle-dirty">{t("ruleLifecycle.editor.dirtyNote")}</p>}
      {error && <p role="alert" className="text-sm text-red-600">{error}</p>}
      {conflict && <ConflictNotice conflict={conflict} onReload={async () => { setError(""); apply(await api.getRuleLifecycle(ruleId)); }} />}

      <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-100 pt-3">
        {stored ? (
          <Button type="button" variant="dangerSubtle" disabled={clearLocked || busy !== null} loading={busy === "clear"} onClick={removeAll}>
            <Trash2 size={14} />{t("ruleLifecycle.clear")}
          </Button>
        ) : <span />}
        <Button type={embedded ? "button" : "submit"} onClick={embedded ? () => void save() : undefined} disabled={!dirty || !!problem || busy !== null} loading={busy === "save"}>{t("ruleLifecycle.save")}</Button>
      </div>
    </Root>
  );
}

/**
 * The section "Lifecycle" of the rule editor (R22, B9): closed at first. For an existing rule it is the panel with its own save and version mark; for a NEW rule
 * only the fields (the rule editor stores them with a second request once the rule exists), and a duplicate starts empty on purpose.
 */
export function LifecycleEditorSection({ rule, config, draft, onDraftChange, seed, action, can, onChanged, onPendingSave }: {
  rule: { id: string; description: string; lifecycle?: RuleLifecycle | null } | null; config: LifecycleConfig;
  draft: LifecycleDraft; onDraftChange: (next: LifecycleDraft) => void; seed?: LifecycleDraft | null; action: RuleAction; can: LifecyclePermissions; onChanged?: () => void;
  onPendingSave?: (store: (() => Promise<boolean>) | null) => void;
}) {
  const { t } = useLanguage();
  const [open, setOpen] = useState(!!seed);
  const panelId = useId();
  return (
    <section aria-label={t("ruleLifecycle.editor.title")} className="rounded-lg border border-slate-200">
      <button type="button" aria-expanded={open} aria-controls={panelId} onClick={() => setOpen((v) => !v)}
        className="flex w-full items-center gap-2 rounded-lg px-3 py-2 text-left text-sm font-medium text-slate-800 hover:bg-slate-50 focus-visible:outline focus-visible:outline-2 focus-visible:outline-brand-500 [@media(pointer:coarse)]:min-h-11">
        {open ? <ChevronDown size={16} aria-hidden="true" /> : <ChevronRight size={16} aria-hidden="true" />}
        {t("ruleLifecycle.editor.title")}
      </button>
      {open && (
        <div id={panelId} className="space-y-3 border-t border-slate-100 p-3">
          {rule ? (
            <RuleLifecyclePanel key={rule.id} embedded ruleId={rule.id} ruleName={rule.description} ruleAction={action} lifecycle={rule.lifecycle ?? null} seed={seed} config={config} onChanged={onChanged} onPendingSave={onPendingSave} />
          ) : (
            <>
              <p className="text-xs text-slate-500">{t("ruleLifecycle.editor.newNote")}</p>
              <LifecycleFields draft={draft} onChange={onDraftChange} can={can} ruleAction={action} />
            </>
          )}
        </div>
      )}
    </section>
  );
}

/** Dialog of one rule's lifecycle (row action in the list and in the report). Opens with what the caller knows, or reads it when it does not. */
export function RuleLifecycleDialog({ rule, initial, config, onClose, onChanged }: {
  rule: { id: string; description: string; action: RuleAction }; initial?: RuleLifecycle | null; config: LifecycleConfig;
  onClose: () => void; onChanged?: () => void;
}) {
  const { t, errorMessage } = useLanguage();
  const [lifecycle, setLifecycle] = useState<RuleLifecycle | null | undefined>(initial);
  const [error, setError] = useState("");

  useEffect(() => {
    if (initial !== undefined) return;
    let active = true;
    api.getRuleLifecycle(rule.id).then((lc) => { if (active) setLifecycle(lc.updated_at ? lc : null); }).catch((e) => { if (active) setError(errorMessage(e, "ruleLifecycle.loadFailed")); });
    return () => { active = false; };
  }, [rule.id, initial, errorMessage]);

  return (
    <Modal title={t("ruleLifecycle.dialogTitle", { name: rule.description })} onClose={onClose}>
      {error ? <p role="alert" className="text-sm text-red-600">{error}</p>
        : lifecycle === undefined ? <Loading>{t("common.loading")}</Loading>
        : <RuleLifecyclePanel ruleId={rule.id} ruleName={rule.description} ruleAction={rule.action} lifecycle={lifecycle} config={config} onChanged={onChanged} />}
    </Modal>
  );
}
