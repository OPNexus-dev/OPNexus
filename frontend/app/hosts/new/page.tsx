"use client";

import { useLanguage } from "@/components/LanguageProvider";
import { TlsPinControl, TlsPinValue } from "@/components/TlsPinControl";
import { Badge, BadgeTone } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { FieldGroup, Input, Select } from "@/components/ui/Field";
import { PageHeader } from "@/components/ui/PageHeader";
import { Spinner } from "@/components/ui/Spinner";
import { useToast } from "@/components/ui/Toast";
import { WriteLockNote } from "@/components/ui/WriteLock";
import { api, HostConnectionTest, PolicyHierarchyGroup } from "@/lib/api";
import { parseApiKeyFile } from "@/lib/apiKeyFile";
import { docsUrl } from "@/lib/docs";
import { mayRead } from "@/lib/mayRead";
import { useCan } from "@/lib/usePermissions";
import clsx from "clsx";
import { ExternalLink, Upload } from "lucide-react";
import { useRouter } from "next/navigation";
import { useEffect, useRef, useState } from "react";

type Step = 1 | 2 | 3;

const emptyForm = { name: "", base_url: "", api_key: "", api_secret: "", cluster_name: "", policy_hierarchy_group_id: "" };
const noPin: TlsPinValue = { pem: null, insecure: false, clear: false };

const TONES: Record<string, BadgeTone> = { ok: "success", failed: "danger", missing: "warning", unknown: "warning", unchecked: "warning", skipped: "neutral" };

/** Adding a firewall (1.48 A3): three steps - which firewall, its API key, try it and save. */
export default function AddHostPage() {
  const { t, errorMessage, language } = useLanguage();
  const toast = useToast();
  const router = useRouter();
  const readOnly = !useCan("hosts.manage");
  const [step, setStep] = useState<Step>(1);
  const [form, setForm] = useState(emptyForm);
  const [pin, setPin] = useState<TlsPinValue>(noPin);
  const [groups, setGroups] = useState<PolicyHierarchyGroup[]>([]);
  const [test, setTest] = useState<HostConnectionTest | null>(null);
  const [testing, setTesting] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [createAnyway, setCreateAnyway] = useState(false);
  const [fileNote, setFileNote] = useState<{ ok: boolean } | null>(null);
  const fileInput = useRef<HTMLInputElement>(null);
  const run = useRef(0); // the answer of a test that was left behind must not show up under new values

  useEffect(() => {
    mayRead("policy.read").then((may) => (may ? api.listPolicyHierarchyGroups() : [])).then(setGroups).catch(() => setGroups([]));
  }, []);

  const set = (patch: Partial<typeof emptyForm>) => setForm((current) => ({ ...current, ...patch }));

  function goTo(next: Step) {
    run.current += 1;
    setTesting(false);
    setError(null);
    setCreateAnyway(false);
    setStep(next);
  }

  function connection() {
    return { base_url: form.base_url.trim(), api_key: form.api_key.trim(), api_secret: form.api_secret.trim(), verify_tls: !pin.insecure, tls_ca_pem: pin.pem };
  }

  async function check() {
    goTo(3);
    const mine = run.current;
    setTest(null);
    setTesting(true);
    try {
      const result = await api.testHostConnection(connection());
      if (mine === run.current) setTest(result);
    } catch (e) {
      if (mine === run.current) setError(errorMessage(e, "hosts.createFailed"));
    } finally {
      if (mine === run.current) setTesting(false);
    }
  }

  async function create(e: React.FormEvent) {
    e.preventDefault();
    if (saving || (!test?.can_connect && !createAnyway)) return;
    setSaving(true);
    setError(null);
    try {
      const created = await api.createHost({
        ...connection(),
        name: form.name.trim(),
        enabled: true,
        cluster_name: form.cluster_name.trim() || null,
        policy_hierarchy_group_id: form.policy_hierarchy_group_id || null,
        verify_connection: !createAnyway,
      });
      toast.show(t("hosts.created", { name: form.name.trim() }), "success");
      // The list offers to take over what is on a firewall that answered.
      router.push(createAnyway || !created?.id ? "/hosts" : `/hosts?added=${created.id}`);
    } catch (e) {
      setError(errorMessage(e, "hosts.createFailed"));
      setSaving(false);
    }
  }

  async function importFile(file: File | undefined) {
    if (!file) return;
    // apikey.txt is two lines; anything large is the wrong file.
    const parsed = file.size <= 10_000 ? parseApiKeyFile(await file.text()) : null;
    if (parsed) set({ api_key: parsed.key, api_secret: parsed.secret });
    setFileNote({ ok: parsed !== null });
  }

  const steps: [Step, string][] = [[1, t("hosts.new.stepFirewall")], [2, t("hosts.new.stepKey")], [3, t("hosts.new.stepCheck")]];

  const row = (label: string, state: string) => (
    <li key={label} className="flex items-center justify-between gap-3 px-4 py-2.5">
      <span className="min-w-0 break-words">{label}</span>
      <Badge tone={TONES[state]}>{t(`hosts.new.state.${state}`)}</Badge>
    </li>
  );

  return (
    <div className="mx-auto w-full max-w-2xl">
      <PageHeader title={t("hosts.add")} back={{ href: "/hosts", label: t("hosts.new.backToList") }} />
      <WriteLockNote permission="hosts.manage" what={t("permissionLock.what.hosts")} />

      <ol aria-label={t("hosts.new.steps")} className="mb-4 flex flex-wrap gap-x-5 gap-y-1 text-sm">
        {steps.map(([number, label]) => (
          <li key={number} aria-current={step === number ? "step" : undefined} className={clsx("flex items-center gap-2", step === number ? "font-semibold text-slate-900" : "text-slate-500")}>
            <span className={clsx("flex h-6 w-6 items-center justify-center rounded-full border text-xs", step === number ? "border-brand-500 bg-brand-500 text-white" : "border-slate-300")}>{number}</span>
            {label}
          </li>
        ))}
      </ol>

      <Card className="p-4 sm:p-5">
        <fieldset disabled={readOnly} className="contents">
          {step === 1 && (
            <form onSubmit={(e) => { e.preventDefault(); goTo(2); }} className="space-y-4">
              <FieldGroup label="Name" hint={t("setup.firewall.nameHint")}>
                <Input required maxLength={120} value={form.name} onChange={(e) => set({ name: e.target.value })} placeholder="fw-primary" />
              </FieldGroup>
              <FieldGroup label={t("hosts.baseUrl")} hint={t("setup.firewall.urlHint")}>
                <Input required value={form.base_url} onChange={(e) => set({ base_url: e.target.value })} placeholder="https://192.168.1.1" />
              </FieldGroup>
              <TlsPinControl baseUrl={form.base_url} value={pin} onChange={setPin} />
              <div className="flex justify-end pt-1">
                <Button type="submit">{t("hosts.new.next")}</Button>
              </div>
            </form>
          )}

          {step === 2 && (
            <form onSubmit={(e) => { e.preventDefault(); void check(); }} className="space-y-4">
              <details className="rounded-lg border border-slate-200 p-3 text-sm">
                <summary className="cursor-pointer font-medium text-slate-700">{t("setup.firewall.keyTitle")}</summary>
                <ol className="mt-2 list-decimal space-y-1.5 pl-5 text-slate-700">
                  {(["menu", "user", "key", "rights"] as const).map((key) => <li key={key}>{t(`setup.firewall.keySteps.${key}`)}</li>)}
                </ol>
                <a href={docsUrl(language, "/firewalls/adding-a-host/")} target="_blank" rel="noopener noreferrer" className="mt-2 inline-flex items-center gap-1 text-sky-700 hover:underline">
                  {t("hosts.new.docs")} <ExternalLink size={13} aria-hidden="true" />
                </a>
              </details>
              <div className="flex flex-wrap items-center gap-3">
                <Button type="button" variant="outline" onClick={() => fileInput.current?.click()}>
                  <Upload size={15} aria-hidden="true" />
                  {t("hosts.new.importFile")}
                </Button>
                <input ref={fileInput} type="file" accept=".txt,text/plain" className="sr-only" tabIndex={-1} aria-label={t("hosts.new.importFile")}
                  onChange={(e) => { void importFile(e.target.files?.[0]); e.target.value = ""; }} />
                {fileNote && <p role="status" className={clsx("text-sm", fileNote.ok ? "text-slate-600" : "text-red-600")}>{t(fileNote.ok ? "hosts.new.imported" : "hosts.new.importFailed")}</p>}
              </div>
              <FieldGroup label="API-Key">
                <Input required autoComplete="off" value={form.api_key} onChange={(e) => set({ api_key: e.target.value })} />
              </FieldGroup>
              <FieldGroup label="API-Secret">
                <Input required type="password" autoComplete="new-password" value={form.api_secret} onChange={(e) => set({ api_secret: e.target.value })} />
              </FieldGroup>
              <div className="flex justify-between gap-2 pt-1">
                <Button type="button" variant="ghost" onClick={() => goTo(1)}>{t("hosts.new.back")}</Button>
                <Button type="submit">{t("hosts.new.check")}</Button>
              </div>
            </form>
          )}

          {step === 3 && (
            <form onSubmit={create} className="space-y-4">
              <p className="break-words text-sm text-slate-500">{form.name} · {form.base_url}</p>
              {testing && <p role="status" className="flex items-center gap-2 text-sm text-slate-600"><Spinner />{t("hosts.new.checking")}</p>}
              {test && (
                <>
                  {test.reason && <p role="alert" className="text-sm text-red-600">{t("errors.HOST_CONNECTION_FAILED", { reason: t(`hosts.connection.${test.reason}`) })}</p>}
                  <ul className="divide-y divide-slate-100 rounded-lg border border-slate-200 text-sm">
                    {row(t("hosts.new.reachable"), test.reachable)}
                    {row(t("hosts.new.certificate"), test.certificate)}
                    {row(t("hosts.new.credentials"), test.credentials)}
                  </ul>
                  {test.rights.length > 0 && (
                    // Everything granted: one line is enough. Something missing: the list opens by itself.
                    <details className="rounded-lg border border-slate-200 text-sm" open={test.rights.some((r) => r.state !== "ok")}>
                      <summary className="flex cursor-pointer items-center justify-between gap-3 px-4 py-2.5">
                        <span className="font-medium text-slate-700">{t("hosts.new.rights")}</span>
                        <Badge tone={test.rights.every((r) => r.state === "ok") ? "success" : "warning"}>{test.rights.filter((r) => r.state === "ok").length}/{test.rights.length}</Badge>
                      </summary>
                      <ul className="divide-y divide-slate-100 border-t border-slate-100">{test.rights.map((r) => row(r.name, r.state))}</ul>
                      <p className="border-t border-slate-100 px-4 py-2 text-xs text-slate-500">{t("hosts.new.rightsNote")}</p>
                    </details>
                  )}
                </>
              )}
              {error && <p role="alert" className="text-sm text-red-600">{error}</p>}
              <details className="rounded-lg border border-slate-200 p-3 text-sm">
                <summary className="cursor-pointer font-medium text-slate-700">{t("hosts.new.optional")}</summary>
                <div className="mt-3 space-y-3">
                  <FieldGroup label={t("hosts.clusterOptional")}>
                    <Input value={form.cluster_name} onChange={(e) => set({ cluster_name: e.target.value })} placeholder={t("hosts.clusterShortPlaceholder")} />
                  </FieldGroup>
                  <FieldGroup label={t("hosts.policyGroupOptional")}>
                    <Select value={form.policy_hierarchy_group_id} onChange={(e) => set({ policy_hierarchy_group_id: e.target.value })}>
                      <option value="">{t("hosts.none")}</option>
                      {groups.map((g) => <option key={g.id} value={g.id}>{g.name}</option>)}
                    </Select>
                  </FieldGroup>
                </div>
              </details>
              {!testing && !test?.can_connect && (
                <label className="flex items-start gap-2 text-sm text-slate-700">
                  <input type="checkbox" className="mt-1" checked={createAnyway} onChange={(e) => setCreateAnyway(e.target.checked)} />
                  <span>{t("hosts.createAnyway")}</span>
                </label>
              )}
              <div className="flex flex-wrap justify-between gap-2 pt-1">
                <Button type="button" variant="ghost" onClick={() => goTo(2)}>{t("hosts.new.back")}</Button>
                <div className="flex flex-wrap gap-2">
                  <Button type="button" variant="outline" disabled={testing} onClick={() => void check()}>{t("hosts.new.checkAgain")}</Button>
                  <Button type="submit" loading={saving} disabled={testing || (!test?.can_connect && !createAnyway)}>{t("hosts.create")}</Button>
                </div>
              </div>
            </form>
          )}
        </fieldset>
      </Card>
    </div>
  );
}
