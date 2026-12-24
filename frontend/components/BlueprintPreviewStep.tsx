"use client";

import { AlertTriangle, CheckCircle2, RefreshCw, XCircle } from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import { useApproval } from "@/components/ApprovalRequestDialog";
import { useReasonText, VerdictBadge } from "@/components/BlueprintBits";
import { useLanguage } from "@/components/LanguageProvider";
import { DeployCommentField, useDeployCommentRequired } from "@/components/DeployCommentField";
import { ManagementGuardHint, ManagementGuardState } from "@/components/ManagementGuardHint";
import { Button } from "@/components/ui/Button";
import { Column, DataTable } from "@/components/ui/DataTable";
import { FieldGroup, Input } from "@/components/ui/Field";
import { Loading } from "@/components/ui/Loading";
import { SegmentedControl } from "@/components/ui/SegmentedControl";
import { StatChip } from "@/components/ui/StatChip";
import { api } from "@/lib/api";
import {
  BLOCKING_VERDICTS, BlueprintPreview, BlueprintRun, canStartRun, KIND_ORDER, managementAsCheck, nameMatches, PreviewItem, previewBlockers, SKIPPED_VERDICTS, startBody,
} from "@/lib/blueprints";
import { useCan } from "@/lib/usePermissions";
import { reviewValue } from "@/lib/reviewValue";

type Filter = "all" | "create" | "link" | "skipped" | "conflicts" | "blockers";

const matchesFilter = (item: PreviewItem, filter: Filter): boolean => {
  switch (filter) {
    case "all": return true;
    case "create": return item.verdict === "create";
    case "link": return item.verdict === "link";
    case "skipped": return (SKIPPED_VERDICTS as string[]).includes(item.verdict);
    case "conflicts": return item.verdict === "conflict";
    case "blockers": return (BLOCKING_VERDICTS as string[]).includes(item.verdict) && item.verdict !== "conflict";
  }
};

/** The name of the variable or role a blocker is about (so the page can jump to its field), or null. */
export function blockerField(blocker: { code: string; params?: Record<string, string> }): string | null {
  const p = blocker.params ?? {};
  if (blocker.code === "BLUEPRINT_VARIABLE_MISSING" || blocker.code === "BLUEPRINT_VARIABLE_KIND") return p.variable ?? null;
  if (blocker.code === "BLUEPRINT_ROLE_MISSING") return p.role ?? null;
  if (blocker.code === "ROLE_INTERFACE_UNKNOWN") return p.interface ?? null;
  return null;
}

/**
 * Step 4: the overall preview. Reads the database and the firewall, writes nothing. On top the blockers (with a jump to the field that fixes them),
 * then the preconditions, the counters, the objects per kind with their verdict and the resolved values of this firewall, and the check of the
 * way into the firewall for the FINISHED set-up. A sure finding there needs the tick AND the typed name of the firewall before the run starts.
 */
export function BlueprintPreviewStep({ run, hostName, onGoValues, onPreviewed, onStarted }: {
  run: BlueprintRun;
  hostName: string;
  onGoValues: (name: string | null) => void;
  onPreviewed: () => void;
  onStarted: (run: BlueprintRun) => void;
}) {
  const { t, errorMessage } = useLanguage();
  const reasonText = useReasonText();
  const approval = useApproval();
  const mayDeploy = useCan("policy.deploy");
  const mayManage = useCan("hosts.manage");
  const commentRequired = useDeployCommentRequired();
  const [preview, setPreview] = useState<BlueprintPreview | null>(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);
  const [kind, setKind] = useState<string>("all");
  const [filter, setFilter] = useState<Filter>("all");
  const [ticked, setTicked] = useState(false);
  const [typed, setTyped] = useState("");
  const [comment, setComment] = useState("");
  const [starting, setStarting] = useState(false);
  const [requested, setRequested] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      setPreview(await api.previewBlueprintRun(run.id));
      onPreviewed();
    } catch (e) {
      setPreview(null);
      setError(errorMessage(e, "blueprints.preview.failed"));
    } finally {
      setLoading(false);
    }
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [run.id, errorMessage]);

  useEffect(() => { void load(); }, [load]);

  const kinds = useMemo(() => {
    const present = new Set((preview?.items ?? []).map((i) => i.kind));
    return KIND_ORDER.filter((k) => present.has(k));
  }, [preview]);

  const shown = useMemo(
    () => (preview?.items ?? []).filter((i) => (kind === "all" || i.kind === kind) && matchesFilter(i, filter)),
    [preview, kind, filter]
  );

  const onGuard = useCallback((state: ManagementGuardState) => setTicked(state.acknowledged), []);
  const check = useCallback(() => Promise.resolve(managementAsCheck(preview as BlueprintPreview)), [preview]);

  async function start() {
    if (!preview) return;
    setStarting(true);
    setError("");
    try {
      const outcome = await approval.guard(() => api.startBlueprintRun(run.id, startBody(preview, guard, typed, comment)));
      if (outcome.pending) setRequested(true);
      else onStarted(outcome.value);
    } catch (e) {
      setError(errorMessage(e, "blueprints.preview.startFailed"));
    } finally {
      setStarting(false);
    }
  }

  const columns: Column<PreviewItem>[] = [
    { key: "label", header: t("blueprints.preview.col.object"), priority: "primary", isTitle: true, cell: (i) => <span className="break-words font-medium">{i.label}</span> },
    { key: "verdict", header: t("blueprints.preview.col.verdict"), priority: "primary", cell: (i) => <VerdictBadge verdict={i.verdict} /> },
    { key: "kind", header: t("blueprints.preview.col.kind"), priority: "high", cell: (i) => t(`blueprints.kinds.${i.kind}`) },
    { key: "stage", header: t("blueprints.preview.col.stage"), priority: "medium", cell: (i) => (i.stage === null ? "—" : t(`blueprints.stage.${i.stage}`)) },
    { key: "reason", header: t("blueprints.preview.col.reason"), priority: "high", cell: (i) => <span className="break-words text-slate-600">{reasonText(i.reason) || "—"}</span> },
  ];

  if (loading && !preview) return <Loading>{t("blueprints.preview.loading")}</Loading>;
  if (!preview) {
    return (
      <div className="space-y-3">
        <p role="alert" className="text-sm text-red-600">{error}</p>
        <Button type="button" variant="outline" onClick={() => void load()}><RefreshCw size={14} aria-hidden="true" />{t("blueprints.preview.again")}</Button>
      </div>
    );
  }

  const { blockers, items: blockedItems } = previewBlockers(preview);
  // A sure finding of the check of the finished set-up asks for the tick AND the typed name; "required" comes from the answer itself, not from the
  // hint's own loading state, so the button cannot be live for a moment before the hint has appeared.
  const guard = { required: preview.management.risk === "blocks", acknowledged: ticked };
  const typedOk = nameMatches(typed, hostName);
  const canStart = canStartRun(preview, guard, typed, hostName) && mayDeploy && mayManage && !requested;
  const needsName = guard.required;

  return (
    <div className="space-y-6">
      {(blockers.length > 0 || blockedItems.length > 0) && (
        <section aria-labelledby="bp-blockers" role="alert" className="space-y-2 rounded-xl border border-red-200 bg-red-50 p-4 text-sm text-red-900">
          <h3 id="bp-blockers" className="flex items-center gap-2 font-semibold"><XCircle size={16} aria-hidden="true" />{t("blueprints.preview.blockersTitle")}</h3>
          <ul className="list-disc space-y-1 pl-5">
            {blockers.map((b, index) => {
              const field = blockerField(b);
              return (
                <li key={`${b.code}-${index}`}>
                  {errorMessage({ code: b.code, params: b.params })}{" "}
                  {field && <button type="button" className="font-medium underline" onClick={() => onGoValues(field)}>{t("blueprints.preview.goToField", { name: field })}</button>}
                </li>
              );
            })}
            {blockedItems.map((i) => <li key={i.id}><strong>{i.label}</strong>: {reasonText(i.reason)}</li>)}
          </ul>
        </section>
      )}

      <section aria-labelledby="bp-pre" className="space-y-2">
        <h3 id="bp-pre" className="text-base font-semibold text-slate-900">{t("blueprints.preview.preconditions")}</h3>
        <ul className="space-y-1 text-sm">
          {preview.preconditions.map((p) => (
            <li key={p.id} className="flex items-start gap-2">
              {p.status === "ok" ? <CheckCircle2 size={16} className="mt-0.5 shrink-0 text-emerald-600" aria-hidden="true" /> : <XCircle size={16} className="mt-0.5 shrink-0 text-red-600" aria-hidden="true" />}
              <span><span className="sr-only">{t(p.status === "ok" ? "blueprints.preview.ok" : "blueprints.preview.blocked")}: </span>{t(`blueprints.precond.${p.id}${p.status === "ok" ? "" : "Blocked"}`, { version: String(p.detail?.version ?? ""), mode: String(p.detail?.mode ?? "") })}</span>
            </li>
          ))}
        </ul>
        {preview.hints.length > 0 && (
          <ul className="space-y-1 text-sm text-slate-600">
            {preview.hints.map((h, index) => <li key={`${h.code}-${index}`} className="flex items-start gap-2"><AlertTriangle size={16} className="mt-0.5 shrink-0 text-amber-600" aria-hidden="true" />{reasonText(h)}</li>)}
          </ul>
        )}
      </section>

      <section aria-labelledby="bp-objects" className="space-y-3">
        <h3 id="bp-objects" className="text-base font-semibold text-slate-900">{t("blueprints.preview.objects")}</h3>
        <div className="flex flex-wrap items-center gap-2" role="group" aria-label={t("blueprints.preview.counters")}>
          <StatChip count={preview.items.length} label={t("blueprints.preview.chip.all")} onClick={() => setFilter("all")} active={filter === "all"} />
          <StatChip count={preview.counters.create} label={t("blueprints.preview.chip.create")} tone="success" onClick={() => setFilter("create")} active={filter === "create"} />
          <StatChip count={preview.counters.link} label={t("blueprints.preview.chip.link")} tone="info" onClick={() => setFilter("link")} active={filter === "link"} />
          <StatChip count={preview.counters.skipped} label={t("blueprints.preview.chip.skipped")} onClick={() => setFilter("skipped")} active={filter === "skipped"} />
          <StatChip count={preview.counters.conflicts} label={t("blueprints.preview.chip.conflicts")} tone="danger" onClick={() => setFilter("conflicts")} active={filter === "conflicts"} />
          <StatChip count={preview.counters.blockers} label={t("blueprints.preview.chip.blockers")} tone="danger" onClick={() => setFilter("blockers")} active={filter === "blockers"} />
        </div>
        {kinds.length > 1 && (
          <SegmentedControl
            label={t("blueprints.preview.kindLabel")}
            value={kind}
            onChange={setKind}
            options={[{ value: "all", label: t("blueprints.preview.kindAll") }, ...kinds.map((k) => ({ value: k, label: t(`blueprints.kinds.${k}`) }))]}
          />
        )}
        <DataTable
          label={t("blueprints.preview.tableLabel")}
          rows={shown}
          rowKey={(i) => i.id}
          columns={columns}
          detail={{
            render: (i) => (
              <dl className="grid gap-1 text-xs sm:grid-cols-[12rem_1fr]">
                {i.changes.length === 0 && <dd className="text-slate-500">{t("blueprints.preview.noValues")}</dd>}
                {i.changes.map((c) => (
                  <div key={c.field} className="contents">
                    <dt className="font-mono text-slate-500">{c.field}</dt>
                    <dd className="break-words font-mono text-slate-800">{reviewValue(t, c.field, c.after, typeof c.after === "string" ? c.after : JSON.stringify(c.after))}</dd>
                  </div>
                ))}
              </dl>
            ),
          }}
          empty={<p className="p-4 text-sm text-slate-500">{t("blueprints.preview.noObjects")}</p>}
        />
      </section>

      <section aria-labelledby="bp-way" className="space-y-3">
        <h3 id="bp-way" className="text-base font-semibold text-slate-900">{t("blueprints.preview.wayTitle")}</h3>
        <p className="text-sm text-slate-600">{t("blueprints.preview.wayIntro")}</p>
        {preview.management.carrying.length > 0 && (
          <div className="text-sm text-slate-700">
            <p className="font-medium">{t("blueprints.preview.carrying")}</p>
            <ul className="list-disc pl-5">
              {preview.management.carrying.map((c) => <li key={c.uuid} className="break-words">{c.description || t("blueprints.preview.automaticRule")}{c.automatic ? ` (${t("blueprints.preview.automatic")})` : ""}</li>)}
            </ul>
          </div>
        )}
        <ManagementGuardHint kind="blueprint" check={check} checkKey={preview.token} onChange={onGuard} />
        {needsName && (
          <div className="max-w-md space-y-1 rounded-lg border border-red-200 bg-red-50 p-3">
            <FieldGroup label={t("blueprints.preview.typeName", { name: hostName })}>
              <Input value={typed} autoComplete="off" aria-invalid={typed !== "" && !typedOk ? true : undefined} aria-describedby="bp-name-hint" onChange={(e) => setTyped(e.target.value)} placeholder={hostName} />
            </FieldGroup>
            <p id="bp-name-hint" className="text-xs text-red-800">{t("blueprints.preview.typeNameHint")}</p>
          </div>
        )}
        {preview.management.effects.length > 0 && (
          <div className="space-y-1 text-sm">
            <p className="font-medium text-slate-800">{t("blueprints.preview.effectsTitle")}</p>
            <ul className="list-disc space-y-1 pl-5 text-slate-600">
              {preview.management.effects.map((e, index) => (
                <li key={`${e.object.id}-${index}`}>
                  {t("blueprints.preview.effect", { object: e.object.label, by: e.by.description || t("blueprints.preview.automaticRule") })}
                  {e.suggest.length > 0 && ` ${t("blueprints.preview.suggest", { how: e.suggest.map((s) => t(`blueprints.preview.suggestion.${s}`)).join(` ${t("blueprints.preview.or")} `) })}`}
                </li>
              ))}
            </ul>
          </div>
        )}
      </section>

      <div className="space-y-3 border-t border-slate-100 pt-4">
        <DeployCommentField value={comment} onChange={setComment} required={commentRequired} />
        {requested && <p role="status" className="rounded-lg bg-slate-50 p-3 text-sm text-slate-700">{t("blueprints.preview.requested")}</p>}
        {!mayDeploy || !mayManage ? <p className="text-sm text-slate-500">{t("blueprints.noRight")}</p> : null}
        {error && <p role="alert" className="text-sm text-red-600">{error}</p>}
        <div className="flex flex-wrap items-center gap-3">
          <Button type="button" onClick={() => void start()} loading={starting} disabled={!canStart || (commentRequired && !comment.trim())}>{t("blueprints.preview.start")}</Button>
          <Button type="button" variant="outline" onClick={() => void load()} loading={loading}><RefreshCw size={14} aria-hidden="true" />{t("blueprints.preview.again")}</Button>
          {!preview.can_start && <span className="text-sm text-slate-600">{t("blueprints.preview.cannotStart")}</span>}
        </div>
      </div>
    </div>
  );
}
