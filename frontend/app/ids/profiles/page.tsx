"use client";

// IDS/IPS profiles (1.47, B-3): the list, "New" and "Adopt from a firewall" (reads the firewall, writes nothing to it).
import { IdsSubNav } from "@/components/ids/IdsSubNav";
import { useLanguage } from "@/components/LanguageProvider";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { EmptyState } from "@/components/ui/EmptyState";
import { FieldGroup, Input, Select } from "@/components/ui/Field";
import { Loading } from "@/components/ui/Loading";
import { Modal } from "@/components/ui/Modal";
import { PageHeader } from "@/components/ui/PageHeader";
import { PermissionLock, useMissingPermission } from "@/components/ui/PermissionLock";
import { api, Host, IdsProfile } from "@/lib/api";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";

function AdoptDialog({ hosts, onClose, onDone }: { hosts: Host[]; onClose: () => void; onDone: (profile: IdsProfile) => void }) {
  const { t, errorMessage } = useLanguage();
  const [hostId, setHostId] = useState(hosts[0]?.id ?? "");
  const [name, setName] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  async function submit() {
    setBusy(true); setError(null);
    try { onDone(await api.adoptIdsProfile(hostId, name.trim())); }
    catch (e) { setError(errorMessage(e, "common.requestFailed")); }
    finally { setBusy(false); }
  }
  return (
    <Modal title={t("ids.profiles.adoptTitle")} onClose={() => { if (!busy) onClose(); }}>
      <div className="space-y-3">
        <p className="text-sm text-slate-500">{t("ids.profiles.adoptInfo")}</p>
        <FieldGroup label={t("ids.profiles.adoptFirewall")}><Select value={hostId} onChange={(e) => setHostId(e.target.value)}>{hosts.map((h) => <option key={h.id} value={h.id}>{h.name}</option>)}</Select></FieldGroup>
        <FieldGroup label={t("ids.field.name")}><Input value={name} maxLength={120} onChange={(e) => setName(e.target.value)} /></FieldGroup>
        {error && <p role="alert" className="rounded-lg bg-red-50 p-3 text-sm text-red-700">{error}</p>}
        <Button disabled={!hostId || name.trim() === ""} loading={busy} onClick={submit}>{t("ids.profiles.adopt")}</Button>
      </div>
    </Modal>
  );
}

export default function IdsProfilesPage() {
  const { t, errorMessage } = useLanguage();
  const router = useRouter();
  const lacksWrite = useMissingPermission("ids.write");
  const [profiles, setProfiles] = useState<IdsProfile[] | null>(null);
  const [hosts, setHosts] = useState<Host[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [adopting, setAdopting] = useState(false);

  useEffect(() => {
    api.listIdsProfiles().then(setProfiles).catch((e) => { setError(errorMessage(e, "common.requestFailed")); setProfiles([]); });
    api.listHosts().then(setHosts).catch(() => setHosts([]));
  }, [errorMessage]);

  return (
    <div>
      <PageHeader
        title={t("ids.title")} info={t("ids.info")} tabs={<IdsSubNav active="profiles" />}
        actions={<>
          <PermissionLock missing={lacksWrite} text={t("ids.lock.write")}><Button variant="outline" disabled={!!lacksWrite || hosts.length === 0} onClick={() => setAdopting(true)}>{t("ids.profiles.adopt")}</Button></PermissionLock>
          <PermissionLock missing={lacksWrite} text={t("ids.lock.write")}><Button disabled={!!lacksWrite} onClick={() => router.push("/ids/profiles/new")}>{t("ids.profiles.new")}</Button></PermissionLock>
        </>}
      />
      {error && <p role="alert" className="mb-4 rounded-lg bg-red-50 p-3 text-sm text-red-700">{error}</p>}
      {profiles === null && <Loading>{t("common.loading")}</Loading>}
      {profiles && profiles.length === 0 && <EmptyState title={t("ids.profiles.empty")} />}
      <div className="grid gap-4 md:grid-cols-2">
        {(profiles ?? []).map((p) => (
          <Card key={p.id} className="p-5" data-testid={`ids-profile-${p.name}`}>
            <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
              <Link className="font-medium text-sky-700 underline" href={`/ids/profiles/${p.id}`}>{p.name}</Link>
              <Badge tone={p.mode === "ips" ? "warning" : "info"}>{t(`ids.mode.${p.mode}`)}</Badge>
            </div>
            {p.description && <p className="mb-2 text-sm text-slate-500">{p.description}</p>}
            <p className="text-sm text-slate-600">{t("ids.profiles.counts", { rulesets: p.rulesets.length, policies: p.policies.length, targets: p.effective_host_ids.length })}</p>
            <p className="mt-1 text-xs text-slate-500">{p.workflow_state === "draft" && p.deployments.length > 0 ? t("ids.state.draftPartial", { changes: p.workflow_counts.changes, targets: p.workflow_counts.active_targets }) : t(`ids.state.${p.workflow_state}`)}</p>
          </Card>
        ))}
      </div>
      {adopting && <AdoptDialog hosts={hosts} onClose={() => setAdopting(false)} onDone={(p) => router.push(`/ids/profiles/${p.id}`)} />}
    </div>
  );
}
