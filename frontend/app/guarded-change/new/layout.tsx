"use client";

// A new guarded change in four steps, each with its own address: type, details, test, review. This layout keeps what was
// entered while the steps change; after a reload the assistant starts at the first step again.
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { ReactNode, useEffect, useMemo, useRef, useState } from "react";
import { Loading } from "@/components/ui/Loading";
import { Stepper } from "@/components/ui/Stepper";
import { useLanguage } from "@/components/LanguageProvider";
import { useReadOnlyFor } from "@/lib/useReadOnly";
import { useGuardedChangeNav } from "@/lib/guardedChangeNav";
import { api, GuardedChangeCapability, GuardedChangeProfile, GuardedChangeProtection, Host } from "@/lib/api";
import { GC_ROOT, operationHref } from "@/lib/guardedChangeSubpages";
import { CarpPair, CHANGE_STEPS, ChangeStep, ChangeTab } from "@/components/guarded-change/ChangeTab";
import { HostPicker, queryParam, useHostChoice } from "@/components/guarded-change/pages";

export default function NewChangeLayout({ children }: { children: ReactNode }) {
  const { t, errorMessage } = useLanguage();
  const router = useRouter();
  const last = (usePathname() ?? "").split("/").filter(Boolean).pop() ?? "type";
  const carp = last === "carp";
  const step: ChangeStep = (CHANGE_STEPS as readonly string[]).includes(last) ? last as ChangeStep : "type";
  const readOnly = useReadOnlyFor("guarded_change.operate");
  const profileReadOnly = useReadOnlyFor("guarded_change.write");
  const { experimental } = useGuardedChangeNav();
  const [hosts, setHosts] = useState<Host[] | null>(null);
  const { hostId, search, pick } = useHostChoice(hosts);
  const [profiles, setProfiles] = useState<GuardedChangeProfile[]>([]);
  const [cap, setCap] = useState<GuardedChangeCapability | null>(null);
  const [protection, setProtection] = useState<GuardedChangeProtection | null>(null);
  const [error, setError] = useState<string | null>(null);
  const reached = useRef<Set<ChangeStep>>(new Set(["type"]));
  const address = (s: string, host = hostId) => `${GC_ROOT}/new/${s}${host ? `?host=${host}` : ""}`;

  const loadProfiles = () => api.guardedChangeProfiles().then(setProfiles).catch(e => setError(errorMessage(e, "guarded_change.loadFailed")));
  useEffect(() => {
    const want = queryParam("host");
    // a later step after a reload: the entries are gone, begin again
    if (step !== "type" && !carp) router.replace(want ? `${GC_ROOT}/new/type?host=${want}` : `${GC_ROOT}/new/type`);
    api.listHosts().then(setHosts)
      .catch(e => { setHosts([]); setError(errorMessage(e, "guarded_change.loadFailed")); });
    loadProfiles();
  }, []);
  useEffect(() => {
    if (!hostId) return;
    setCap(null); setProtection(null);
    let live = true;
    api.guardedChangeCapability(hostId).then(c => { if (live) setCap(c); }).catch(() => { if (live) setCap({ reachable: false, supported: false, problems: [t("guarded_change.capUnreachable")] }); });
    api.guardedChangeProtection(hostId).then(p => { if (live) setProtection(p); }).catch(() => { /* the form then offers both */ });
    return () => { live = false; };
  }, [hostId]);
  const hostProfiles = useMemo(() => profiles.filter(p => p.host_id === hostId), [profiles, hostId]);
  const disabled = readOnly || !cap?.supported;
  if (!hosts) return <Loading className="py-8">{t("guarded_change.loading")}</Loading>;
  return <div className="space-y-4">
    {error && <p role="alert" className="text-sm text-red-600">{error}</p>}
    <HostPicker hosts={hosts} value={hostId} search={search} onChange={id => { pick(id); reached.current = new Set(["type"]); router.replace(address("type", id)); }} />
    {cap && !cap.supported && <p className="rounded-lg bg-amber-50 p-3 text-sm text-amber-900">{t("guarded_change.startDisabled")}{" "}
      <Link className="underline" href={`${GC_ROOT}/setup/${hostId}/check`}>{t("guarded_change.hostAction.check")}</Link></p>}
    {carp && protection?.rules_only ? <p className="rounded-lg bg-amber-50 p-3 text-sm text-amber-900">{t("guarded_change.ui.rulesOnly", { version: protection.opnsense_version ?? "?" })}</p>
      : carp
      ? experimental && hostId && <CarpPair hostId={hostId} hosts={hosts} profiles={profiles} disabled={disabled} onStarted={() => router.push(`${GC_ROOT}/history`)} />
      : <>
        <Stepper label={t("guarded_change.basic.changeSteps")} step={CHANGE_STEPS.indexOf(step)} onGo={i => router.push(address(CHANGE_STEPS[i]))}
          steps={CHANGE_STEPS.map(s => ({ key: s, label: t(`guarded_change.basic.changeStep.${s}`), disabled: !reached.current.has(s) }))} />
        {hostId && <ChangeTab key={hostId} hostId={hostId} profiles={hostProfiles} disabled={disabled} readOnlyProfiles={profileReadOnly} protection={protection}
          step={step} onGo={s => { reached.current.add(s); router.push(address(s)); }} onProfilesChanged={loadProfiles} onStarted={op => router.push(operationHref(op.id))} />}
        {step === "type" && experimental && !protection?.rules_only && <p><Link className="text-sm font-medium text-sky-700 underline" href={address("carp")}>{t("guarded_change.ui.tabCarp")} ({t("guarded_change.ui.experimental")})</Link></p>}
      </>}
    {children}
  </div>;
}
