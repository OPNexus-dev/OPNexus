"use client";

// Address overview across all firewalls (1.44 Phase 2, P2-11): who has which address, from the caches of the server (nothing is asked of a firewall).
// Personal data: a MAC address and every ISC assignment come only with hosts.leases (the server decides, and audits that they were shown); the
// search runs on "Search", not on every keystroke, because showing them is audited. The live lease search (row action) reads the firewalls and keeps
// nothing: the answer lives in this component's state until the page is left, never in storage or in the URL.
import { useLanguage } from "@/components/LanguageProvider";
import { Badge, BadgeTone } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";
import { MenuAction } from "@/components/ui/ActionMenu";
import { Column, DataTable } from "@/components/ui/DataTable";
import { PageHeader } from "@/components/ui/PageHeader";
import { Skeleton } from "@/components/ui/Skeleton";
import { api } from "@/lib/api";
import {
  AddressConflict, AddressConflicts, AddressHit, AddressLeaseSearch, AddressSearch, FreeAddresses, KnownNetwork, hitHref, leaseQueryFor,
} from "@/lib/addresses";
import { useHolds } from "@/lib/usePermissions";
import { ExternalLink, Search as SearchIcon, Wifi } from "lucide-react";
import { useSearchParams } from "next/navigation";
import { Suspense, useEffect, useMemo, useState } from "react";
import { useRequestSeq } from "@/lib/useRequestSeq";

const SOURCE_TONE: Record<string, BadgeTone> = { firewall: "info", interface: "neutral", vip: "neutral", nat_target: "neutral", isc_staticmap: "warning" };
const dash = "–";
const inputClass =
  "min-h-[2.5rem] w-full rounded-lg border border-slate-300 px-3 py-2 text-sm text-slate-900 shadow-sm focus:border-brand-500 focus:outline-none focus:ring-1 focus:ring-brand-500 [@media(pointer:coarse)]:min-h-11";

function Section({ title, info, children, testId }: { title: string; info?: string; children: React.ReactNode; testId?: string }) {
  return (
    <Card className="mb-5" data-testid={testId}>
      <div className="border-b border-slate-200 px-5 py-3">
        <h2 className="text-sm font-semibold text-slate-700" title={info}>{title}</h2>
      </div>
      {children}
    </Card>
  );
}

function Note({ children, testId }: { children: React.ReactNode; testId?: string }) {
  return <p className="px-5 py-3 text-sm text-slate-500" data-testid={testId}>{children}</p>;
}

function Conflicts() {
  const { t, errorMessage } = useLanguage();
  const [data, setData] = useState<AddressConflicts | null>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    let cancelled = false;
    api.getAddressConflicts().then((d) => !cancelled && setData(d)).catch((e) => !cancelled && setError(errorMessage(e, "addresses.conflicts.loadFailed")));
    return () => { cancelled = true; };
    // the language changes only the wording
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  const text = (c: AddressConflict) => {
    const p = Object.fromEntries(Object.entries(c.params).map(([k, v]) => [k, Array.isArray(v) ? v.join(", ") : v]));
    return t(`addresses.conflicts.${c.id.replace(".", "_")}`, p as Record<string, string | number>);
  };
  return (
    <Section title={t("addresses.conflicts.title")} info={t("addresses.conflicts.info")} testId="addresses-conflicts">
      {error && <p role="alert" className="px-5 py-3 text-sm text-slate-700">{error}</p>}
      {!data && !error && <div className="px-5 py-3"><Skeleton className="h-8 w-full" /></div>}
      {data && data.conflicts.length === 0 && <Note testId="addresses-conflicts-none">{t("addresses.conflicts.none")}</Note>}
      {data && data.conflicts.length > 0 && (
        <ul className="divide-y divide-slate-100">
          {data.conflicts.map((c, i) => (
            <li key={i} className="flex flex-wrap items-center gap-2 px-5 py-2 text-sm text-slate-700" data-testid="addresses-conflict">
              <Badge tone={c.severity === "warning" ? "warning" : "info"}>{t(`addresses.conflicts.severity.${c.severity}`)}</Badge>
              <span>{text(c)}</span>
            </li>
          ))}
        </ul>
      )}
      {data && <Note>{t("addresses.conflicts.hint")}</Note>}
    </Section>
  );
}

function FreeAddressesCard() {
  const { t, errorMessage } = useLanguage();
  const [networks, setNetworks] = useState<KnownNetwork[] | null>(null);
  const [network, setNetwork] = useState("");
  const [result, setResult] = useState<FreeAddresses | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const begin = useRequestSeq();      // the free addresses of another network must never appear under the one that is chosen now (RV15a M12)
  const find = (net: string) => {
    if (!net) return;
    const current = begin();
    setBusy(true);
    setError(null);
    setResult(null);
    api.getFreeAddressesInNetwork(net, 10).then((r) => { if (current()) setResult(r); }).catch((err) => { if (current()) setError(errorMessage(err, "addresses.free.failed")); }).finally(() => { if (current()) setBusy(false); });
  };
  useEffect(() => {
    let cancelled = false;
    api.getKnownNetworks().then((d) => {
      if (cancelled) return;
      setNetworks(d.networks);
      if (d.networks.length > 0) { setNetwork(d.networks[0].network); find(d.networks[0].network); }
    }).catch((err) => !cancelled && (setNetworks([]), setError(errorMessage(err, "addresses.free.failed"))));
    return () => { cancelled = true; };
    // the first network is searched once, when the list arrives
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  return (
    <Section title={t("addresses.free.title")} info={t("addresses.free.info")} testId="addresses-free">
      <div className="flex flex-wrap items-center gap-3 px-5 py-3">
        <select aria-label={t("addresses.free.network")} value={network} disabled={!networks || networks.length === 0} className={`${inputClass} flex-1 basis-60 font-mono`}
          data-testid="addresses-free-network" onChange={(e) => { setNetwork(e.target.value); find(e.target.value); }}>
          {networks?.map((n) => <option key={n.network} value={n.network}>{n.network} · {n.hosts.join(", ")}{n.wan ? ` · ${t("addresses.free.wanTag")}` : ""}</option>)}
        </select>
        <Button type="button" disabled={!network || busy} onClick={() => find(network)}><SearchIcon size={16} />{t("addresses.free.find")}</Button>
      </div>
      {networks && networks.length === 0 && !error && <Note testId="addresses-free-nonetworks">{t("addresses.free.noNetworks")}</Note>}
      {networks?.find((n) => n.network === network)?.wan && <Note testId="addresses-free-wan">{t("addresses.free.wanNote")}</Note>}
      {error && <p role="alert" className="px-5 pb-3 text-sm text-slate-700" data-testid="addresses-free-error">{error}</p>}
      {result && (
        <div className="px-5 pb-3" data-testid="addresses-free-result">
          {result.addresses.length === 0 ? <p className="text-sm text-slate-500">{t("addresses.free.none")}</p> : (
            <p className="flex flex-wrap gap-2">{result.addresses.map((a) => <Badge key={a} tone="success"><span className="font-mono">{a}</span></Badge>)}</p>
          )}
          <p className="pt-2 text-xs text-slate-500" data-testid="addresses-free-basis">{t(`addresses.free.basis.${result.basis}`)}</p>
        </div>
      )}
    </Section>
  );
}

function AddressesInner() {
  const { t, errorMessage, locale } = useLanguage();
  const mayLeases = useHolds("hosts.leases");
  const initial = useSearchParams().get("q") ?? "";
  const [q, setQ] = useState(initial);
  const [result, setResult] = useState<AddressSearch | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [lease, setLease] = useState<AddressLeaseSearch | null>(null);
  const [leaseError, setLeaseError] = useState<string | null>(null);

  // the live lease answer does not outlive the page
  useEffect(() => () => setLease(null), []);

  const search = (text: string) => {
    const query = text.trim();
    setLease(null);
    setLeaseError(null);
    if (query.length < 2) { setResult(null); setError(null); return; }
    setBusy(true);
    setError(null);
    api.searchAddresses(query).then(setResult).catch((e) => { setResult(null); setError(errorMessage(e, "addresses.searchFailed")); }).finally(() => setBusy(false));
  };
  useEffect(() => { if (initial) search(initial); /* only the link that opened the page */ // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const leaseSearch = (hit: AddressHit) => {
    setLease(null);
    setLeaseError(null);
    api.searchAddressLeases(leaseQueryFor(hit), hit.host_id ? [hit.host_id] : [])
      .then(setLease)
      .catch((e) => setLeaseError(errorMessage(e, "addresses.leases.failed")));
  };

  const columns: Column<AddressHit>[] = useMemo(() => {
    const cols: Column<AddressHit>[] = [
      { key: "address", header: t("addresses.col.address"), priority: "primary", isTitle: true, mono: true, cell: (r) => r.address, sortable: true, sortValue: (r) => r.address },
      { key: "name", header: t("addresses.col.name"), priority: "primary", cell: (r) => r.name || dash, sortable: true, sortValue: (r) => r.name },
      { key: "host", header: t("addresses.col.firewall"), priority: "high", cell: (r) => r.host_name ?? t("addresses.central"), sortable: true, sortValue: (r) => r.host_name ?? "" },
      { key: "source", header: t("addresses.col.source"), priority: "high", cell: (r) => <Badge tone={SOURCE_TONE[r.source] ?? "neutral"}>{t(`addresses.source.${r.source}`)}</Badge> },
    ];
    if (result?.personal_data_included) cols.push({ key: "mac", header: t("addresses.col.mac"), priority: "medium", mono: true, cell: (r) => r.mac || dash });
    cols.push({ key: "description", header: t("addresses.col.description"), priority: "low", cell: (r) => r.description || dash });
    return cols;
  }, [t, result?.personal_data_included]);

  const actions = (hit: AddressHit): MenuAction[] => {
    const out: MenuAction[] = [{ key: "open", label: t("addresses.open"), icon: ExternalLink, href: hitHref(hit) }];
    if (mayLeases && hit.host_id && hit.source !== "nat_target") out.push({ key: "lease", label: t("addresses.leases.search"), icon: Wifi, onSelect: () => leaseSearch(hit) });
    return out;
  };

  const stale = result?.sources.filter((s) => !s.fetched_at || s.error) ?? [];
  const when = (iso: string) => new Date(iso).toLocaleString(locale);
  return (
    <div>
      <PageHeader title={t("addresses.title")} info={t("addresses.info")} />
      <Section title={t("addresses.search.title")} testId="addresses-search">
        <form onSubmit={(e) => { e.preventDefault(); search(q); }} className="flex flex-wrap items-center gap-3 px-5 py-3">
          <input type="search" aria-label={t("addresses.search.label")} placeholder={t("addresses.search.placeholder")} value={q} onChange={(e) => setQ(e.target.value)} className={`${inputClass} flex-1 basis-60`} />
          <Button type="submit" disabled={busy || q.trim().length < 2}><SearchIcon size={16} />{t("addresses.search.button")}</Button>
        </form>
        {error && <p role="alert" className="px-5 pb-3 text-sm text-slate-700" data-testid="addresses-error">{error}</p>}
        {result && (
          <>
            {!result.personal_data_included && <Note testId="addresses-no-personal">{t("addresses.noPersonal")}</Note>}
            {stale.length > 0 && <Note testId="addresses-stale">{t("addresses.stale", { hosts: stale.map((s) => s.host_name).join(", ") })}</Note>}
            {result.hits.length === 0 ? <Note testId="addresses-empty">{t("addresses.empty")}</Note> : (
              <DataTable bare label={t("addresses.title")} rows={result.hits} rowKey={(r) => `${r.host_id}|${r.source}|${r.object_ref}|${r.address}|${r.name}`} columns={columns} actions={actions} />
            )}
            {result.truncated && <Note testId="addresses-truncated">{t("addresses.truncated", { limit: result.hits.length })}</Note>}
            {result.sources.length > 0 && <p className="px-5 pb-3 text-xs text-slate-400">{t("addresses.sources", { count: result.sources.length })}{result.sources.some((s) => s.isc_backup_at) ? ` · ${t("addresses.iscFromBackup", { when: when(result.sources.filter((s) => s.isc_backup_at).map((s) => s.isc_backup_at as string).sort()[0]) })}` : ""}</p>}
          </>
        )}
      </Section>
      {leaseError && <p role="alert" className="mb-5 text-sm text-slate-700" data-testid="addresses-lease-error">{leaseError}</p>}
      {lease && (
        <Section title={t("addresses.leases.title")} info={t("addresses.leases.privacy")} testId="addresses-leases">
          {lease.hits.length === 0 ? <Note>{t("addresses.leases.none")}</Note> : (
            <DataTable bare label={t("addresses.leases.title")} rows={lease.hits} rowKey={(r) => `${r.host_id}|${r.lease.backend}|${r.lease.address}|${r.lease.mac}`}
              columns={[
                { key: "address", header: t("addresses.col.address"), priority: "primary", isTitle: true, mono: true, cell: (r) => r.lease.address },
                { key: "hostname", header: t("addresses.col.name"), priority: "primary", cell: (r) => r.lease.hostname || dash },
                { key: "host", header: t("addresses.col.firewall"), priority: "high", cell: (r) => r.host_name },
                { key: "mac", header: t("addresses.col.mac"), priority: "high", mono: true, cell: (r) => r.lease.mac || dash },
                { key: "kind", header: t("addresses.col.source"), priority: "medium", cell: (r) => t(`network.dhcp.leases.kind.${r.lease.kind}`) },
              ]} />
          )}
          {lease.unavailable.length > 0 && <Note>{t("addresses.leases.unavailable", { hosts: lease.unavailable.join(", ") })}</Note>}
          {lease.throttled.length > 0 && <Note>{t("addresses.leases.throttled", { hosts: lease.throttled.join(", ") })}</Note>}
        </Section>
      )}
      <Conflicts />
      <FreeAddressesCard />
    </div>
  );
}

export default function AddressesPage() {
  return (
    <Suspense fallback={<Skeleton className="h-64 w-full" />}>
      <AddressesInner />
    </Suspense>
  );
}
