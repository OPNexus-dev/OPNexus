"use client";

import { DataTable } from "@/components/ui/DataTable";
import { AreaNav } from "@/components/AreaNav";
import { PageHeader } from "@/components/ui/PageHeader";
import { useConfirm } from "@/components/ui/Confirm";
import { useLanguage } from "@/components/LanguageProvider";
import { NetworkChangeModal } from "@/components/NetworkChangeModal";
import { NetworkObjectSection, ObjectChange } from "@/components/NetworkObjectSection";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { EmptyState } from "@/components/ui/EmptyState";
import { FieldGroup, Input, Select } from "@/components/ui/Field";
import { Modal } from "@/components/ui/Modal";
import { Skeleton } from "@/components/ui/Skeleton";
import { useToast } from "@/components/ui/Toast";
import { api, Host, HostSnapshot, NetworkKind } from "@/lib/api";
import { useReadOnly } from "@/lib/useReadOnly";
import { HostDiagnostics } from "@/components/HostDiagnostics";
import { HardDrive, Plus, Trash2 } from "lucide-react";
import { useParams } from "next/navigation";
import { useEffect, useState } from "react";
import { WriteLock, WriteLockNote } from "@/components/ui/WriteLock";
import { useRequestSeq } from "@/lib/useRequestSeq";

const HOST_KEY = "opnexus-network-host"; // shared with the network pages: one firewall stays selected
const KIND_BY_TAB: Record<string, NetworkKind> = { tunables: "tunable", cron: "cron_job", syslog: "syslog_destination" };

/** Settings that live on the firewall itself: tunables, cron jobs, remote syslog targets and ZFS snapshots. */
export default function HostSystemPage() {
  const { t, errorMessage } = useLanguage();
  const { tab } = useParams<{ tab: string }>();
  const section = ["tunables", "cron", "syslog", "snapshots", "diagnostics"].includes(tab) ? tab : "tunables";
  const readOnly = useReadOnly();
  const [hosts, setHosts] = useState<Host[] | null>(null);
  const [hostId, setHostId] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [change, setChange] = useState<ObjectChange | null>(null);
  const [reloadKey, setReloadKey] = useState(0);

  useEffect(() => {
    api
      .listHosts()
      .then((list) => {
        setHosts(list);
        let remembered = "";
        try { remembered = sessionStorage.getItem(HOST_KEY) ?? ""; } catch { /* storage may be blocked */ }
        // A firewall is chosen on purpose (U-T2 F7): the remembered one, or the only one there is. With several and none remembered nothing is preselected, so a click on a row never writes to a firewall nobody meant.
        setHostId(list.find((h) => h.id === remembered)?.id ?? (list.length === 1 ? list[0].id : ""));
      })
      .catch((e) => setError(errorMessage(e, "network.loadFailed")));
  }, [errorMessage]);

  const areaNav = KIND_BY_TAB[section] ? <AreaNav area="base" active={section} /> : undefined;      // tunables, cron, syslog: basic settings (snapshots and diagnostics are menu entries)

  if (hosts && hosts.length === 0) {
    return (
      <div>
        <PageHeader title={t(`nav.items.hostsystem-${section}`)} tabs={areaNav} />
        <EmptyState icon={HardDrive} title={t("drift.noHosts")} />
      </div>
    );
  }
  const host = hosts?.find((h) => h.id === hostId);
  const kind = KIND_BY_TAB[section];

  return (
    <div>
      <PageHeader
        title={t(`nav.items.hostsystem-${section}`)}
        tabs={areaNav}
        actions={hosts ? (
          <label className="flex items-center gap-2 text-sm text-slate-600">
            {t("network.host")}
            <Select
              value={hostId}
              onChange={(e) => {
                setHostId(e.target.value);
                try { sessionStorage.setItem(HOST_KEY, e.target.value); } catch { /* ignore */ }
              }}
              className="!min-h-0 !w-auto !py-1.5"
            >
              {!hostId && <option value="">{t("hostsystem.chooseHost")}</option>}
              {hosts.map((h) => (
                <option key={h.id} value={h.id}>{h.name}</option>
              ))}
            </Select>
          </label>
        ) : undefined}
      />

      <WriteLockNote permission="hosts.operate" what={t("permissionLock.what.hostsystem")} />
      {error && <p className="mb-4 text-sm text-red-600">{error}</p>}
      {!hostId && !error && (hosts ? <p role="status" className="text-sm text-slate-600" data-testid="hostsystem-choose-host">{t("hostsystem.chooseHostHint")}</p> : <Skeleton className="h-48 w-full" />)}
      {hostId && (
        <Card className="overflow-hidden">
          {kind ? (
            <NetworkObjectSection
              hostId={hostId}
              kind={kind}
              title={t(`nav.items.hostsystem-${section}`)}
              reloadKey={reloadKey}
              readOnly={readOnly}
              onChange={setChange}
            />
          ) : section === "diagnostics" ? (
            <HostDiagnostics key={hostId} hostId={hostId} readOnly={readOnly} />
          ) : (
            <Snapshots key={hostId} hostId={hostId} readOnly={readOnly} />
          )}
        </Card>
      )}
      {change && host && (
        <NetworkChangeModal
          key={`${hostId}:${change.kind}:${change.action}:${change.uuid ?? ""}`}
          hostId={hostId}
          hostName={host.name}
          kind={change.kind}
          action={change.action}
          uuid={change.uuid}
          preset={change.preset}
          subject={change.subject}
          onClose={() => setChange(null)}
          onDone={() => setReloadKey((k) => k + 1)}
        />
      )}
    </div>
  );
}

function Snapshots({ hostId, readOnly }: { hostId: string; readOnly: boolean }) {
  const { t, errorMessage } = useLanguage();
  const confirmAction = useConfirm();
  const toast = useToast();
  const [data, setData] = useState<{ supported: boolean; rows: HostSnapshot[] } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [showCreate, setShowCreate] = useState(false);
  const [name, setName] = useState("");
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);

  const begin = useRequestSeq();
  function load() {
    const current = begin();
    setData(null);
    setError(null);
    api.listSnapshots(hostId).then((d) => { if (current()) setData(d); }).catch((e) => { if (current()) setError(errorMessage(e, "network.loadFailed")); });
  }
  useEffect(load, [hostId]); // eslint-disable-line react-hooks/exhaustive-deps

  async function create(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setFormError(null);
    try {
      await api.createSnapshot(hostId, name.trim(), note.trim());
      toast.show(t("hostsystem.snapshots.created", { name: name.trim() }), "success");
      setShowCreate(false);
      setName("");
      setNote("");
      load();
    } catch (err) {
      setFormError(errorMessage(err, "hostsystem.snapshots.createFailed"));
    } finally {
      setBusy(false);
    }
  }

  async function remove(row: HostSnapshot) {
    if (!(await confirmAction(t("hostsystem.snapshots.deleteConfirm", { name: row.name }), { danger: true }))) return;
    try {
      await api.deleteSnapshot(hostId, row.uuid);
      toast.show(t("hostsystem.snapshots.deleted", { name: row.name }), "success");
      load();
    } catch (err) {
      toast.show(errorMessage(err, "hostsystem.snapshots.deleteFailed"), "danger");
    }
  }

  return (
    <div>
      <div className="flex items-center justify-between border-b border-slate-200 px-5 py-3">
        <h2 className="text-sm font-semibold text-slate-700">{t("nav.items.hostsystem-snapshots")}</h2>
        <Button variant="outline" disabled={readOnly || data?.supported === false} onClick={() => setShowCreate(true)}>
          <Plus size={16} />
          {t("hostsystem.snapshots.create")}
        </Button>
      </div>
      {error && <p className="px-5 py-3 text-sm text-red-600">{error}</p>}
      {!data && !error && <p className="px-5 py-4 text-sm text-slate-500">{t("common.loading")}</p>}
      {data && !data.supported && <p className="px-5 py-4 text-sm text-slate-500">{t("hostsystem.snapshots.unsupported")}</p>}
      {data && data.supported && (
        <DataTable
          bare
          label={t("nav.items.hostsystem-snapshots")}
          rows={data.rows}
          rowKey={(row) => row.uuid}
          empty={<p className="px-5 py-4 text-sm text-slate-500">{t("network.empty")}</p>}
          columns={[
            { key: "name", header: t("hostsystem.snapshots.name"), priority: "primary", isTitle: true, mono: true, cell: (row) => row.name },
            { key: "state", header: t("hostsystem.snapshots.state"), priority: "primary", cell: (row) => (row.active.includes("N") ? t("hostsystem.snapshots.activeNow") : row.active.includes("R") ? t("hostsystem.snapshots.activeNext") : "–") },
            { key: "size", header: t("hostsystem.snapshots.size"), priority: "high", cell: (row) => row.size || "–" },
            { key: "created", header: t("hostsystem.snapshots.createdAt"), priority: "high", cell: (row) => row.created || "–" },
          ]}
          // Only an inactive snapshot can be deleted; read-only accounts see the action disabled.
          actions={(row) => (row.active === "-" || row.active === "")
            ? [{ key: "delete", label: t("network.rowDelete"), icon: Trash2, tone: "danger", disabled: readOnly, onSelect: () => remove(row) }]
            : []}
        />
      )}
      {showCreate && (
        <Modal title={t("hostsystem.snapshots.create")} onClose={() => setShowCreate(false)}>
          <form onSubmit={create} className="space-y-4">
            <p className="text-sm text-slate-600">{t("hostsystem.snapshots.createHint")}</p>
            <FieldGroup label={t("hostsystem.snapshots.name")} hint={t("hostsystem.snapshots.nameHint")}>
              <Input required value={name} onChange={(e) => setName(e.target.value)} pattern="[A-Za-z0-9][A-Za-z0-9._\-]{0,63}" autoComplete="off" />
            </FieldGroup>
            <FieldGroup label={t("hostsystem.snapshots.note")}>
              <Input value={note} onChange={(e) => setNote(e.target.value)} maxLength={200} />
            </FieldGroup>
            {formError && <p role="alert" className="text-sm text-red-600">{formError}</p>}
            <div className="flex justify-end gap-2">
              <Button type="button" variant="ghost" onClick={() => setShowCreate(false)}>{t("common.cancel")}</Button>
              <Button type="submit" disabled={busy} loading={busy}>{t("hostsystem.snapshots.create")}</Button>
            </div>
          </form>
        </Modal>
      )}
    </div>
  );
}
