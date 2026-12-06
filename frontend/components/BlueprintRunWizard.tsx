"use client";

import { ArrowLeft, ArrowRight } from "lucide-react";
import { useRouter, useSearchParams } from "next/navigation";
import { useCallback, useEffect, useRef, useState } from "react";
import { BlueprintDoneStep } from "@/components/BlueprintDoneStep";
import { BlueprintHostStep } from "@/components/BlueprintHostStep";
import { BlueprintPickStep } from "@/components/BlueprintPickStep";
import { BlueprintPreviewStep } from "@/components/BlueprintPreviewStep";
import { BlueprintRolloutStep } from "@/components/BlueprintRolloutStep";
import { BlueprintValuesForm } from "@/components/BlueprintValuesForm";
import { useLanguage } from "@/components/LanguageProvider";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { useConfirm } from "@/components/ui/Confirm";
import { EmptyState } from "@/components/ui/EmptyState";
import { Loading } from "@/components/ui/Loading";
import { PageHeader } from "@/components/ui/PageHeader";
import { Stepper } from "@/components/ui/Stepper";
import { api, Host } from "@/lib/api";
import { BlueprintRun, canStepBack, RUN_STEPS, stepOfStatus } from "@/lib/blueprints";
import { usePermissions } from "@/lib/usePermissions";

type HostRef = Pick<Host, "id" | "name">;

/** The furthest step a person may open from the bar: the steps ahead of the state of the run are not there yet. */
export function reachableStep(run: BlueprintRun | null, host: HostRef | null): number {
  if (!run) return host ? 1 : 0;
  switch (run.status) {
    case "draft": case "ready": return 3;
    case "running": case "awaiting_confirm": case "verifying": case "cancelled": case "failed": return 4;
    case "succeeded": return 5;
  }
}

/**
 * "Set up a firewall": host, blueprint, values, preview, roll-out, done. The state lives on the server (the run), so the page can be left and
 * opened again at any time: the step is derived from the status. Up to the preview every step can be revisited (it only changes the database);
 * from the roll-out on there is only "Cancel set-up".
 */
export function BlueprintRunWizard({ runId }: { runId: string }) {
  const { t, errorMessage } = useLanguage();
  const router = useRouter();
  const search = useSearchParams();
  const confirmAction = useConfirm();
  const held = usePermissions();
  const isNew = runId === "new";
  const allowed: boolean | null = !held.loaded ? null : !held.known || held.permissions.has("policy.read");

  const [run, setRun] = useState<BlueprintRun | null>(null);
  const [host, setHost] = useState<HostRef | null>(null);
  const [step, setStep] = useState(0);
  const [loading, setLoading] = useState(!isNew);
  const [error, setError] = useState("");
  const [focusName, setFocusName] = useState<string | null>(null);
  const [windowSeconds, setWindowSeconds] = useState<number | undefined>(undefined);
  const headingRef = useRef<HTMLHeadingElement>(null);
  const mounted = useRef(false);
  const runRef = useRef<BlueprintRun | null>(null);
  runRef.current = run;

  useEffect(() => { api.settings().then((s) => setWindowSeconds(s.deploy_confirm_window_seconds)).catch(() => {}); }, []);

  // Open a run from the address: the step follows from its status.
  useEffect(() => {
    if (!allowed) return;
    if (isNew) {
      if (runRef.current && runRef.current.id !== runId) { setRun(null); setHost(null); setStep(0); }
      setLoading(false);
      return;
    }
    if (runRef.current?.id === runId) { setLoading(false); return; }
    let active = true;
    setLoading(true);
    api.getBlueprintRun(runId)
      .then((r) => { if (!active) return; setRun(r); setHost(r.host_id ? { id: r.host_id, name: r.host_name } : null); setStep(stepOfStatus(r.status)); setError(""); })
      .catch((e) => { if (active) setError(errorMessage(e, "blueprints.wizard.loadFailed")); })
      .finally(() => { if (active) setLoading(false); });
    return () => { active = false; };
  }, [runId, isNew, allowed, errorMessage]);

  // The focus goes to the heading of the new step so a screen reader says where the person is; not on the very first render.
  useEffect(() => {
    if (!mounted.current) { mounted.current = true; return; }
    headingRef.current?.focus();
  }, [step]);

  const adopt = useCallback((next: BlueprintRun) => setRun(next), []);
  const refreshRun = useCallback(() => { const id = runRef.current?.id; if (id) api.getBlueprintRun(id).then(setRun).catch(() => {}); }, []);

  function afterRun(created: BlueprintRun) {
    setRun(created);
    setStep(2);
    router.replace(`/blueprints/run/${created.id}`);
  }

  async function cancelDraft() {
    if (!run) return;
    if (!(await confirmAction(t("blueprints.wizard.cancelDraftConfirm", { host: run.host_name }), { danger: true, confirmLabel: t("blueprints.abort.button") }))) return;
    try {
      adopt(await api.abortBlueprintRun(run.id, "keep"));
      setStep(4);
    } catch (e) {
      setError(errorMessage(e, "blueprints.abort.failed"));
    }
  }

  const reach = reachableStep(run, host);
  const key = RUN_STEPS[step];
  const steps = RUN_STEPS.map((k, index) => ({
    key: k,
    label: t(`blueprints.steps.${k}`),
    disabled: index > reach || (run !== null && !canStepBack(run.status) && index < 4),
  }));

  if (allowed === null) return <div><PageHeader title={t("blueprints.wizard.title")} /><Loading>{t("common.loading")}</Loading></div>;
  if (!allowed) return <div><PageHeader title={t("blueprints.wizard.title")} /><EmptyState title={t("blueprints.forbidden")} description={t("blueprints.forbiddenHint")} /></div>;
  if (loading) return <div><PageHeader title={t("blueprints.wizard.title")} back={{ href: "/blueprints", label: t("blueprints.editor.back") }} /><Loading>{t("common.loading")}</Loading></div>;
  if (error && !run) {
    return (
      <div>
        <PageHeader title={t("blueprints.wizard.title")} back={{ href: "/blueprints", label: t("blueprints.editor.back") }} />
        <p role="alert" className="text-sm text-red-600">{error}</p>
      </div>
    );
  }

  const preselect = search?.get("blueprint") ?? null;

  return (
    <div className="mx-auto max-w-4xl space-y-5">
      <PageHeader
        title={t("blueprints.wizard.title")}
        back={{ href: "/blueprints", label: t("blueprints.editor.back") }}
        meta={run ? t("blueprints.wizard.meta", { host: run.host_name, blueprint: run.blueprint_name }) : host ? t("blueprints.wizard.metaHost", { host: host.name }) : undefined}
        className="mb-0"
      />

      <Stepper
        steps={steps}
        step={step}
        onGo={setStep}
        label={t("blueprints.wizard.stepsLabel")}
        phone={{ summary: t("blueprints.wizard.stepOf", { current: step + 1, total: RUN_STEPS.length, name: t(`blueprints.steps.${key}`) }), menuLabel: t("blueprints.wizard.stepsMenu") }}
      />

      <Card className="space-y-5 p-4 sm:p-6">
        <h2 ref={headingRef} tabIndex={-1} className="text-xl font-semibold text-slate-900 outline-none">{t(`blueprints.stepTitle.${key}`)}</h2>

        {key === "firewall" && (
          run
            ? <StepSummary text={t("blueprints.wizard.hostFixed", { host: run.host_name })} onCancel={run.status === "draft" || run.status === "ready" ? () => void cancelDraft() : undefined} />
            : <BlueprintHostStep host={host} onHost={(h) => { setHost(h); setStep(1); }} />
        )}
        {key === "blueprint" && (
          run
            ? <StepSummary text={t("blueprints.wizard.blueprintFixed", { blueprint: run.blueprint_name })} onCancel={run.status === "draft" || run.status === "ready" ? () => void cancelDraft() : undefined} />
            : host
              ? <BlueprintPickStep host={host} preselect={preselect} onRun={afterRun} />
              : <p className="text-sm text-slate-600">{t("blueprints.wizard.needHost")}</p>
        )}
        {key === "values" && run && <BlueprintValuesForm run={run} focusName={focusName} onSaved={() => { setFocusName(null); setStep(3); }} />}
        {key === "preview" && run && (
          <BlueprintPreviewStep
            run={run}
            hostName={run.host_name}
            onGoValues={(name) => { setFocusName(name); setStep(2); }}
            onPreviewed={refreshRun}
            onStarted={(started) => { adopt(started); setStep(4); }}
          />
        )}
        {key === "rollout" && run && <BlueprintRolloutStep run={run} windowSeconds={windowSeconds} onRun={(next) => { adopt(next); if (next.status === "succeeded") setStep(5); }} />}
        {key === "done" && run && <BlueprintDoneStep run={run} />}
        {(key === "values" || key === "preview" || key === "rollout" || key === "done") && !run && <p className="text-sm text-slate-600">{t("blueprints.wizard.needRun")}</p>}
      </Card>

      {error && <p role="alert" className="text-sm text-red-600">{error}</p>}

      {run && canStepBack(run.status) && (
        <div className="flex items-center justify-between gap-3">
          <Button type="button" variant="outline" disabled={step <= 2} onClick={() => setStep(step - 1)}><ArrowLeft size={16} aria-hidden="true" />{t("setup.back")}</Button>
          {step === 2 && <Button type="button" variant="outline" onClick={() => setStep(3)}>{t("setup.next")}<ArrowRight size={16} aria-hidden="true" /></Button>}
        </div>
      )}
    </div>
  );
}

function StepSummary({ text, onCancel }: { text: string; onCancel?: () => void }) {
  const { t } = useLanguage();
  return (
    <div className="space-y-3">
      <p className="text-sm text-slate-700">{text}</p>
      {onCancel && (
        <div className="space-y-1">
          <Button type="button" variant="outline" onClick={onCancel}>{t("blueprints.wizard.cancelDraft")}</Button>
          <p className="text-xs text-slate-500">{t("blueprints.wizard.cancelDraftHint")}</p>
        </div>
      )}
    </div>
  );
}
