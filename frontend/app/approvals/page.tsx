"use client";

import { LoadError } from "@/components/ui/LoadError";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { ClipboardCheck, Eye, Keyboard, Undo2, XCircle } from "lucide-react";
import { useLanguage } from "@/components/LanguageProvider";
import { ApprovalExpiry, ApprovalStatusBadge, useSummaryText } from "@/components/ApprovalBits";
import { Skeleton } from "@/components/ui/Skeleton";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { useConfirm } from "@/components/ui/Confirm";
import { Column, DataTable } from "@/components/ui/DataTable";
import { EmptyState } from "@/components/ui/EmptyState";
import { FilterBar } from "@/components/ui/FilterBar";
import { Loading } from "@/components/ui/Loading";
import { Modal } from "@/components/ui/Modal";
import { PageHeader } from "@/components/ui/PageHeader";
import { SegmentedControl } from "@/components/ui/SegmentedControl";
import { StatChip } from "@/components/ui/StatChip";
import { useToast } from "@/components/ui/Toast";
import { api, ApprovalRequest, Host } from "@/lib/api";
import { refreshApprovals, useApprovalRaw } from "@/lib/approval";
import { APPROVAL_SHORTCUTS, ApprovalShortcut, useApprovalShortcuts } from "@/lib/approvalShortcuts";
import { ApprovalView, isOwnRequest, objectPage } from "@/lib/approvalView";
import { CURSOR_CLASS, moveCursor } from "@/lib/ruleShortcuts";
import { useBreakpoint } from "@/lib/useBreakpoint";
import { usePermissions } from "@/lib/usePermissions";
import { useRequestSeq } from "@/lib/useRequestSeq";

const STATUSES = ["open", "approved", "executed", "failed", "rejected", "withdrawn", "expired", "stale"] as const;
const WEEK_MS = 7 * 24 * 3600 * 1000;

export default function ApprovalsPage() {
  const { t, errorMessage, locale } = useLanguage();
  const router = useRouter();
  const toast = useToast();
  const confirmAction = useConfirm();
  const held = usePermissions();
  const summaryText = useSummaryText();
  const phone = useBreakpoint() === "phone";
  const { raw } = useApprovalRaw();

  // Nothing is asked before the permissions are known (a limited account would only get a refusal for it); a server that does not list them is asked anyway.
  const allowed: boolean | null = !held.loaded ? null : !held.known || held.permissions.has("approvals.read");
  const canDecide = held.loaded && held.permissions.has("approvals.decide");
  const canRequest = held.loaded && held.permissions.has("approvals.request");

  const [username, setUsername] = useState<string | undefined>();
  const [view, setView] = useState<ApprovalView | null>(null);
  const [rows, setRows] = useState<ApprovalRequest[] | null>(null);
  const [hosts, setHosts] = useState<Host[]>([]);
  const [hostsLoaded, setHostsLoaded] = useState(false);       // until the firewall names are here the column shows a placeholder, not the start of an id (RV19 F-A4)
  const [error, setError] = useState("");
  const [status, setStatus] = useState("");
  const [search, setSearch] = useState("");
  const [cursor, setCursor] = useState<string | null>(null);
  const [showKeys, setShowKeys] = useState(false);
  const searchBox = useRef<HTMLDivElement>(null);

  // Whoever can decide starts at what waits for them; everybody else at their own requests.
  const active: ApprovalView = view ?? (canDecide ? "waiting" : "mine");

  useEffect(() => { api.me().then((s) => setUsername(s.username)).catch(() => {}); }, []);
  useEffect(() => { if (allowed) api.listHosts().then(setHosts).catch(() => {}).finally(() => setHostsLoaded(true)); }, [allowed]);

  const begin = useRequestSeq();      // the answer for "All" must not land after a switch to "Mine" (RV15a M12)
  const load = useCallback(async () => {
    if (!allowed) return;
    const current = begin();
    try {
      const list = await api.listApprovals(active === "mine" ? { mine: true, limit: 200 } : { limit: 200 });
      if (!current()) return;
      setRows(list);
      setError("");
    } catch (e) {
      if (!current()) return;
      setError(errorMessage(e, "approvals.list.loadFailed"));
      setRows((prev) => prev ?? []);
    }
  }, [active, allowed, errorMessage, begin]);

  useEffect(() => { setRows(null); void load(); }, [load]);
  // The list follows the summary: asked again every minute and when the window gets the focus again (as the number in the menu).
  useEffect(() => {
    const id = setInterval(() => void load(), 60_000);
    const onFocus = () => void load();
    window.addEventListener("focus", onFocus);
    return () => { clearInterval(id); window.removeEventListener("focus", onFocus); };
  }, [load]);

  const hostNames = useMemo(() => Object.fromEntries(hosts.map((h) => [h.id, h.name])), [hosts]);
  const hostLabel = useCallback((r: ApprovalRequest) => r.host_ids.map((id) => hostNames[id] ?? id.slice(0, 8)).join(", "), [hostNames]);

  const shown = useMemo(() => {
    const q = search.trim().toLowerCase();
    return (rows ?? []).filter((r) => {
      if (active === "waiting" && (r.status !== "open" || isOwnRequest(r, username))) return false;
      if (status && r.status !== status) return false;
      if (!q) return true;
      return [summaryText(r), r.requested_by_name, r.comment, hostLabel(r)].some((v) => v.toLowerCase().includes(q));
    });
  }, [rows, active, status, search, username, summaryText, hostLabel]);

  const counts = useMemo(() => {
    const all = rows ?? [];
    const now = Date.now();
    return {
      open: all.filter((r) => r.status === "open").length,
      // RV21a: like "expired", only what is recent: an outdated request of two weeks ago is history, not a current problem (the filter still lists it)
      stale: all.filter((r) => r.status === "stale" && now - new Date(r.decided_at ?? r.requested_at).getTime() < WEEK_MS).length,
      expired: all.filter((r) => r.status === "expired" && now - new Date(r.expires_at).getTime() < WEEK_MS).length,
    };
  }, [rows]);

  async function withdraw(r: ApprovalRequest) {
    if (!(await confirmAction(t("approvals.list.withdrawConfirm", { name: summaryText(r) })))) return;
    try {
      await api.withdrawApproval(r.id);
      toast.show(t("approvals.list.withdrawn"), "success");
      void refreshApprovals();
      await load();
    } catch (e) {
      toast.show(errorMessage(e, "approvals.list.withdrawFailed"), "danger");
    }
  }

  const ids = shown.map((r) => r.id);
  useApprovalShortcuts((action: ApprovalShortcut) => {
    if (action === "next" || action === "prev") {
      const next = moveCursor(ids, cursor, action);
      setCursor(next);
      if (next) requestAnimationFrame(() => document.querySelector(`[data-row-id="${next}"]`)?.scrollIntoView?.({ block: "nearest" }));
    } else if (action === "open") {
      if (cursor && ids.includes(cursor)) router.push(`/approvals/${cursor}`);
    } else if (action === "search") {
      searchBox.current?.querySelector<HTMLInputElement>("input[type=search]")?.focus();
    } else if (action === "help") {
      setShowKeys(true);
    }
  }, cursor !== null && ids.includes(cursor), allowed === true);

  const columns: Column<ApprovalRequest>[] = [
    {
      key: "change", header: t("approvals.list.col.change"), priority: "primary", isTitle: true, sortable: true, sortValue: (r) => summaryText(r),
      cell: (r) => {
        const kind = r.items?.[0]?.object_kind;
        const page = kind ? objectPage(kind) : null;
        return (
          <div className="min-w-0">
            <Link href={`/approvals/${r.id}`} className="break-words font-medium text-brand-700 hover:underline">{summaryText(r)}</Link>
            {page && <Link href={page} className="ml-2 text-xs text-slate-500 underline">{t("approvals.list.objectLink")}</Link>}
          </div>
        );
      },
    },
    {
      key: "status", header: t("approvals.list.col.status"), priority: "primary", sortable: true, sortValue: (r) => r.status,
      cell: (r) => (
        <span className="flex flex-wrap items-center gap-1">
          <ApprovalStatusBadge status={r.status} routeKey={r.route_key} result={r.result} />
          {r.self_approved && <Badge tone="warning">{t("approvals.list.selfApproved")}</Badge>}
        </span>
      ),
    },
    { key: "hosts", header: t("approvals.list.col.hosts"), priority: "high", cell: (r) => (hostsLoaded || r.host_ids.length === 0 ? <span className="break-words">{hostLabel(r) || "—"}</span> : <span role="status" aria-label={t("common.loading")}><Skeleton className="h-4 w-20" aria-hidden="true" /></span>) },
    {
      key: "by", header: t("approvals.list.col.requester"), priority: "high", sortable: true, sortValue: (r) => r.requested_by_name,
      cell: (r) => <span className="break-words">{r.requested_by_name}</span>,
    },
    {
      key: "at", header: t("approvals.list.col.requested"), priority: "medium", sortable: true, sortValue: (r) => new Date(r.requested_at).getTime(),
      cell: (r) => <span className="whitespace-nowrap text-slate-600">{new Date(r.requested_at).toLocaleString(locale)}</span>,
    },
    {
      key: "expires", header: t("approvals.list.col.expires"), priority: "medium", sortable: true, sortValue: (r) => new Date(r.expires_at).getTime(),
      cell: (r) => <span className="whitespace-nowrap text-slate-600"><ApprovalExpiry request={r} /></span>,
    },
    { key: "comment", header: t("approvals.list.col.comment"), priority: "low", cell: (r) => <span className="line-clamp-2 break-words text-slate-600">{r.comment || "—"}</span> },
  ];

  if (allowed === null) return <div><PageHeader title={t("approvals.title")} /><Loading>{t("common.loading")}</Loading></div>;
  if (!allowed) {
    return (
      <div>
        <PageHeader title={t("approvals.title")} />
        <EmptyState icon={ClipboardCheck} title={t("approvals.list.forbidden")} description={t("approvals.list.forbiddenHint")} />
      </div>
    );
  }

  const dutyOff = raw !== null && !raw.enabled;
  const empty = (
    <EmptyState
      icon={ClipboardCheck}
      title={t(rows && rows.length > 0 ? "approvals.list.noMatch" : `approvals.list.empty.${active}`)}
      description={rows && rows.length > 0 ? undefined : t("approvals.list.emptyHint")}
    />
  );

  return (
    <div>
      <PageHeader
        title={t("approvals.title")}
        info={t("approvals.info")}
        actions={!phone && <Button variant="ghost" aria-keyshortcuts="?" onClick={() => setShowKeys(true)}><Keyboard size={14} aria-hidden="true" />{t("approvals.keys.button")}</Button>}
      />
      {dutyOff && <p role="status" className="mb-4 rounded-lg bg-slate-50 p-3 text-sm text-slate-600">{t("approvals.list.dutyOff")}</p>}
      {error && <LoadError message={error} onRetry={() => void load()} />}

      <div className="mb-4 flex flex-wrap items-center gap-2" aria-label={t("approvals.list.counters")}>
        <StatChip count={counts.open} label={t("approvals.list.chip.open")} tone="warning" active={status === "open"} onClick={() => setStatus(status === "open" ? "" : "open")} />
        <StatChip count={raw?.waiting_for_me ?? 0} label={t("approvals.list.chip.waiting")} tone="warning" active={view === "waiting"} onClick={() => setView("waiting")} />
        <StatChip count={counts.stale} label={t("approvals.list.chip.stale")} tone="danger" active={status === "stale"} onClick={() => setStatus(status === "stale" ? "" : "stale")} />
        <StatChip count={counts.expired} label={t("approvals.list.chip.expired")} tone="neutral" active={status === "expired"} onClick={() => setStatus(status === "expired" ? "" : "expired")} />
      </div>

      <div ref={searchBox}>
        <FilterBar
          className="mb-4"
          search={{ value: search, onChange: setSearch, placeholder: t("approvals.list.searchPlaceholder"), label: t("approvals.list.search") }}
          filters={[{
            key: "status", label: t("approvals.list.col.status"), value: status, onChange: setStatus, allLabel: t("approvals.list.allStates"),
            options: STATUSES.map((s) => ({ value: s, label: t(`approvals.status.${s}`) })),
          }]}
          segment={(
            <SegmentedControl<ApprovalView>
              label={t("approvals.list.viewLabel")} value={active} onChange={setView}
              options={[
                ...(canDecide ? [{ value: "waiting" as const, label: t("approvals.list.view.waiting") }] : []),
                { value: "mine" as const, label: t("approvals.list.view.mine") },
                { value: "all" as const, label: t("approvals.list.view.all") },
              ]}
            />
          )}
          onReset={() => { setStatus(""); setSearch(""); }}
        />
      </div>

      {rows === null ? <Loading>{t("common.loading")}</Loading> : (
        <DataTable<ApprovalRequest>
          rows={shown}
          rowKey={(r) => r.id}
          columns={columns}
          label={t("approvals.list.tableLabel")}
          mobile="cards"
          visibleActions={1}
          empty={empty}
          currentKey={cursor}
          rowClassName={(r) => (r.id === cursor ? CURSOR_CLASS : undefined)}
          actions={(r) => {
            const open = r.status === "open";
            const own = isOwnRequest(r, username);
            return [
              { key: "review", label: t("approvals.list.review"), icon: Eye, href: `/approvals/${r.id}` },
              ...(open && own && canRequest ? [{ key: "withdraw", label: t("approvals.list.withdraw"), icon: Undo2, onSelect: () => void withdraw(r) }] : []),
              ...(open && canDecide && !own ? [{ key: "reject", label: t("approvals.list.reject"), icon: XCircle, tone: "danger" as const, href: `/approvals/${r.id}?reject=1` }] : []),
            ];
          }}
        />
      )}

      {showKeys && (
        <Modal title={t("approvals.keys.title")} onClose={() => setShowKeys(false)}>
          <p className="mb-3 text-sm text-slate-600">{t("approvals.keys.intro")}</p>
          <dl className="divide-y divide-slate-100 text-sm">
            {APPROVAL_SHORTCUTS.map((s) => (
              <div key={s.action} className="flex items-center justify-between gap-4 py-2">
                <dt className="text-slate-800">{t(`approvals.keys.${s.action}`)}</dt>
                <dd className="flex shrink-0 gap-1">{s.keys.map((k) => <kbd key={k} className="rounded border border-slate-300 bg-slate-50 px-1.5 py-0.5 font-mono text-xs text-slate-700">{k}</kbd>)}</dd>
              </div>
            ))}
          </dl>
          <p className="mt-3 text-xs text-slate-500">{t("approvals.keys.note")}</p>
        </Modal>
      )}
    </div>
  );
}
