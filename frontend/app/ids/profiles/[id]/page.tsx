"use client";

// IDS/IPS profile editor (1.47, B-3): sections as tabs (each shows at most three cards), save as a draft, "Roll out" opens the review, below the firewalls the
// profile was rolled out to. /ids/profiles/new creates a profile.
import { Deployments } from "@/components/ids/Deployments";
import { IdsReview } from "@/components/ids/IdsReview";
import { ProfileForm } from "@/components/ids/ProfileForm";
import { useLanguage } from "@/components/LanguageProvider";
import { Button } from "@/components/ui/Button";
import { ConflictNotice } from "@/components/ui/ConflictNotice";
import { Loading } from "@/components/ui/Loading";
import { PageHeader } from "@/components/ui/PageHeader";
import { PermissionLock, useMissingPermission } from "@/components/ui/PermissionLock";
import { Tabs } from "@/components/ui/Tabs";
import { Tooltip } from "@/components/ui/Tooltip";
import { useToast } from "@/components/ui/Toast";
import { useConfirm } from "@/components/ui/Confirm";
import type { EditConflict } from "@/lib/editConflict";
import { api, DeviceGroup, Host, IdsProfile, IdsProfileCreate, IdsRevision } from "@/lib/api";
import { IDS_SECTIONS, IdsSection, emptyIdsProfile, problemText, profileProblems, toCreate } from "@/lib/ids";
import { useParams, useRouter } from "next/navigation";
import { useCallback, useEffect, useMemo, useState } from "react";

export default function IdsProfilePage() {
  const { id } = useParams<{ id: string }>();
  const isNew = id === "new";
  const { t, errorMessage } = useLanguage();
  const router = useRouter();
  const toast = useToast();
  const confirmAction = useConfirm();
  const lacksWrite = useMissingPermission("ids.write");
  const lacksDeploy = useMissingPermission("ids.deploy");
  const [profile, setProfile] = useState<IdsProfile | null>(null);
  const [form, setForm] = useState<IdsProfileCreate>(emptyIdsProfile());
  const [dirty, setDirty] = useState(false);
  const [section, setSection] = useState<IdsSection>("general");
  const [hosts, setHosts] = useState<Host[]>([]);
  const [groups, setGroups] = useState<DeviceGroup[]>([]);
  const [revisions, setRevisions] = useState<IdsRevision[]>([]);
  const [loading, setLoading] = useState(!isNew);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [conflict, setConflict] = useState<EditConflict | null>(null);
  const [reviewing, setReviewing] = useState(false);
  const [jobs, setJobs] = useState<Record<string, number>>({});
  const [planning, setPlanning] = useState(false);

  const apply = useCallback((p: IdsProfile) => { setProfile(p); setForm(toCreate(p)); setDirty(false); }, []);
  const load = useCallback(async () => {
    if (isNew) return;
    try { apply((await api.listIdsProfiles()).find((p) => p.id === id) ?? (() => { throw new Error("not found"); })()); setError(null); }
    catch (e) { setError(errorMessage(e, "common.requestFailed")); }
    finally { setLoading(false); }
  }, [id, isNew, apply, errorMessage]);

  useEffect(() => { void load(); }, [load]);
  // the number of waves of the roll-outs of this profile (a deployment says "wave 2 of 3")
  const stamp = profile?.deployments.map((d) => `${d.job_id ?? ""}:${d.status}`).join(",") ?? "";
  useEffect(() => {
    if (isNew || !stamp.includes(":")) return;
    api.listIdsRollouts().then((r) => setJobs(Object.fromEntries(r.jobs.filter((j) => j.profile_id === id).map((j) => [j.id, j.waves.length])))).catch(() => setJobs({}));
  }, [id, isNew, stamp]);
  useEffect(() => { api.listHosts().then(setHosts).catch(() => setHosts([])); api.listGroups().then(setGroups).catch(() => setGroups([])); }, []);
  useEffect(() => { if (!isNew && section === "history") api.idsProfileRevisions(id).then(setRevisions).catch(() => setRevisions([])); }, [id, isNew, section, profile?.updated_at]);
  // While a firewall is being watched the page follows it.
  const watching = !!profile?.deployments.some((d) => d.status === "pending");
  useEffect(() => { if (!watching) return; const timer = setInterval(() => { void load(); }, 5000); return () => clearInterval(timer); }, [watching, load]);

  const openDeployments = (profile?.deployments ?? []).filter((d) => d.status === "pending" || d.status === "revert_failed");
  const open = openDeployments.length > 0;
  const locked = !!lacksWrite || open;
  // every target already follows the profile (and none was taken back): a wave plan would end "already there" everywhere (RV30, audit 7)
  const allInSync = profile?.workflow_state === "synced" && !profile.deployments.some((d) => !!d.rolled_back_reason);
  const problems = profileProblems(form, groups);
  const change = (patch: Partial<IdsProfileCreate>) => { setForm((f) => ({ ...f, ...patch })); setDirty(true); };
  const restore = (snapshot: Partial<IdsProfileCreate>) => { setForm({ ...toCreate(form), ...snapshot }); setDirty(true); setSection("general"); };

  async function save() {
    setSaving(true); setError(null); setConflict(null);
    try {
      if (isNew) { const created = await api.createIdsProfile(form); toast.show(t("ids.editor.created"), "success"); router.replace(`/ids/profiles/${created.id}`); return; }
      if (!profile) return;
      apply(await api.updateIdsProfile(profile.id, form, profile.updated_at));
      toast.show(t("ids.editor.saved"), "success");
    } catch (e) {
      if ((e as { code?: string })?.code === "IDS_PROFILE_CHANGED") setConflict({ by: null, at: null }); else setError(errorMessage(e, "common.requestFailed"));
    } finally { setSaving(false); }
  }

  /** A roll-out in waves over all firewalls of the profile: the draft freezes the waves (nothing is written); the person checks and starts it on its own page. */
  async function planRollout() {
    if (!profile) return;
    setPlanning(true); setError(null);
    try { const job = await api.createIdsRollout(profile.id); router.push(`/ids/rollouts?job=${job.id}`); }
    catch (e) { setError(errorMessage(e, "common.requestFailed")); }
    finally { setPlanning(false); }
  }

  async function remove() {
    if (!profile || !(await confirmAction(t("ids.editor.deleteAsk", { name: profile.name }), { danger: true }))) return;
    try { await api.deleteIdsProfile(profile.id); router.push("/ids/profiles"); }
    catch (e) { setError(errorMessage(e, "common.requestFailed")); }
  }

  const tabs = useMemo(() => IDS_SECTIONS.filter((s) => !(isNew && s === "history")).map((s) => ({ key: s, label: t(`ids.section.${s}`) })), [t, isNew]);
  if (loading) return <Loading>{t("common.loading")}</Loading>;
  return (
    <div>
      <PageHeader
        title={isNew ? t("ids.editor.newTitle") : form.name || t("ids.title")} info={t("ids.editor.info")} back={{ href: "/ids/profiles", label: t("ids.nav.profiles") }}
        actions={<>
          {!isNew && (
            <PermissionLock missing={lacksWrite} text={t("ids.lock.write")}>
              <Tooltip content={(profile?.deployments.length ?? 0) > 0 && !lacksWrite ? t("ids.editor.deleteBlocked") : ""} focusable>
                <Button variant="dangerSubtle" disabled={!!lacksWrite || (profile?.deployments.length ?? 0) > 0} onClick={remove}>{t("ids.editor.delete")}</Button>
              </Tooltip>
            </PermissionLock>
          )}
          <PermissionLock missing={lacksWrite} text={t("ids.lock.write")}><Button variant="outline" loading={saving} disabled={locked || (!dirty && !isNew) || problems.length > 0} onClick={save}>{t("ids.editor.save")}</Button></PermissionLock>
          {!isNew && (profile?.effective_host_ids.length ?? 0) > 1 && (
            <PermissionLock missing={lacksWrite} text={t("ids.lock.write")}>
              <Tooltip content={allInSync && !lacksWrite && !dirty && !open ? t("ids.editor.planWavesSynced") : ""} focusable>
                <Button variant="outline" loading={planning} disabled={!!lacksWrite || dirty || open || allInSync} onClick={() => void planRollout()}>{t("ids.editor.planWaves")}</Button>
              </Tooltip>
            </PermissionLock>
          )}
          {!isNew && <PermissionLock missing={lacksDeploy} text={t("ids.lock.deploy")}><Button disabled={!!lacksDeploy || dirty || open} onClick={() => setReviewing(true)}>{t("ids.editor.rollout")}</Button></PermissionLock>}
        </>}
        tabs={<Tabs items={tabs} active={section} onChange={(k) => setSection(k as IdsSection)} />}
      />
      {error && <p role="alert" className="mb-4 rounded-lg bg-red-50 p-3 text-sm text-red-700">{error}</p>}
      {conflict && <ConflictNotice conflict={conflict} className="mb-4" onReload={async () => { await load(); setConflict(null); }} />}
      {open && (
        <div className="mb-4 rounded-lg bg-flame-50 p-3 text-sm text-flame-800" data-testid="ids-open-locked">
          <p>{t("ids.editor.openLocked")}</p>
          <ul className="mt-1 list-disc pl-5">
            {openDeployments.map((d) => (
              <li key={d.host_id}>{t("ids.editor.openFirewall", { host: d.host_name, state: t(`ids.deployments.state.${d.status === "pending" ? (d.observe_state === "passed" ? "passed" : "watching") : d.status}`) })}</li>
            ))}
          </ul>
          {section !== "targets" && <button type="button" className="mt-1 underline" onClick={() => setSection("targets")}>{t("ids.editor.openShow")}</button>}
        </div>
      )}
      {dirty && !isNew && <p className="mb-4 text-sm text-slate-500">{t("ids.editor.saveFirst")}</p>}
      {problems.length > 0 && (
        <div role="alert" className="mb-4 rounded-lg bg-red-50 p-3 text-sm text-red-700" data-testid="ids-problems">
          <p>{t("ids.editor.problems", { count: problems.length })}</p>
          <ul className="mt-1 list-disc pl-5">{problems.map((p) => <li key={`${p.field}:${p.reason}`}>{problemText(t, p)}</li>)}</ul>
        </div>
      )}
      <div className="space-y-6">
        <ProfileForm section={section} value={form} onChange={change} disabled={locked} hosts={hosts} groups={groups} revisions={revisions} onRestore={restore} profile={profile} onProfile={setProfile} />
        {!isNew && profile && section === "targets" && (
          <section className="rounded-xl border border-slate-200 p-4">
            <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
              <h2 className="font-medium text-slate-900">{t("ids.editor.deployments")}</h2>
            </div>
            <Deployments profile={profile} hosts={hosts} jobs={jobs} onShowHistory={() => setSection("history")} onChanged={(p) => { if (p) apply(p); else void load(); }} />
          </section>
        )}
      </div>
      {reviewing && profile && <IdsReview profile={profile} onClose={() => setReviewing(false)} onChanged={() => { setReviewing(false); void load(); }} />}
    </div>
  );
}
