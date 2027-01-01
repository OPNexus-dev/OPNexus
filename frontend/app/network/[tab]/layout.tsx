"use client";

// The frame of every page of Netzwerk (1.47, A-16). It used to be the page itself; it moved here so that a step between the sub-pages of one page (DNS › Entries,
// Forwarding, ...) does not reload anything: this layout stays mounted while the page below it is exchanged. It holds
//   - the firewalls and the chosen one (remembered in sessionStorage, or named by ?host= of a link from the global search),
//   - the inventory of that firewall and the counter that reads it again after a change,
//   - the change dialog (an open dialog survives a step to another sub-page, and a reload after a change does not tear it down),
//   - the title, the firewall picker, the row of sub-pages, the notes, and the loading state,
//   - the redirects of old addresses (lib/networkSubpages.ts, legacyTarget): unknown sub-pages, "?fix=", old #dns-... anchors.
// The pages below render only the content: app/network/[tab]/page.tsx (the default sub-page or the tables) and [sub]/page.tsx (the other sub-pages).
import { AreaNav } from "@/components/AreaNav";
import { useLanguage } from "@/components/LanguageProvider";
import { DhcpFrame } from "@/components/network/DhcpFrame";
import { DnsFrame } from "@/components/network/DnsFrame";
import { NetworkContext, NetworkContextValue } from "@/components/network/NetworkContext";
import { NetworkNotices } from "@/components/network/NetworkNotices";
import type { Change } from "@/components/network/shared";
import { NetworkChangeModal } from "@/components/NetworkChangeModal";
import { EmptyState } from "@/components/ui/EmptyState";
import { PageHeader } from "@/components/ui/PageHeader";
import { Skeleton } from "@/components/ui/Skeleton";
import { SubPageNav } from "@/components/ui/SubPageNav";
import { api, Host, HostNetwork } from "@/lib/api";
import { securityFix } from "@/lib/dnsSecurityFix";
import { NETWORK_CHANGED_EVENT } from "@/lib/events";
import { ANCHOR_SUBPAGE, NAV_LABEL_KEY, hasSubPages, isFleetPage, legacyTarget, subPageHref, subPagesOf } from "@/lib/networkSubpages";
import { AREAS } from "@/lib/subpages";
import { useReadOnlyFor } from "@/lib/useReadOnly";
import { Cable } from "lucide-react";
import { useParams, useRouter, useSearchParams } from "next/navigation";
import { ReactNode, Suspense, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Select } from "@/components/ui/Field";
import { WriteLockNote } from "@/components/ui/WriteLock";

const SECTIONS = ["interfaces", "vlans", "vips", "gateways", "routes", "dns", "dhcp", "devices", "compare"];
/** The sections where a change can touch the way OPNexus reaches the firewall: only there the management note is shown. */
const MANAGEMENT_SECTIONS = ["interfaces", "vlans", "vips", "gateways", "routes", "devices"];
const HOST_KEY = "opnexus-network-host";

// useSearchParams needs a Suspense boundary: the global search opens a page with ?host=<firewall id> (and ?q=, read by the DNS entries).
export default function NetworkLayout({ children }: { children: ReactNode }) {
  return (
    <Suspense fallback={<Skeleton className="h-64 w-full" />}>
      <NetworkShell>{children}</NetworkShell>
    </Suspense>
  );
}

function NetworkShell({ children }: { children: ReactNode }) {
  const { t, errorMessage } = useLanguage();
  const router = useRouter();
  const params = useSearchParams();
  const search = params.toString();
  const urlHost = params.get("host") ?? "";   // a link from the global search names its firewall; it wins over the remembered one
  const fixId = params.get("fix") ?? "";    // "Fix in OPNexus" of the security view: opens the dialog once, with the value that clears the finding
  const urlHostRef = useRef(urlHost);
  urlHostRef.current = urlHost;
  const [hosts, setHosts] = useState<Host[] | null>(null);
  const [hostId, setHostId] = useState<string>("");
  const [network, setNetwork] = useState<HostNetwork | null>(null);
  const [error, setError] = useState<string | null>(null);
  // The path is the single source of truth for the page and the sub-page (the sub-navigation of the menu and the row of sub-pages are links).
  const { tab, sub } = useParams<{ tab: string; sub?: string }>();
  const section = SECTIONS.includes(tab) ? tab : "interfaces";
  const [change, setChange] = useState<Change | null>(null);
  const readOnly = useReadOnlyFor("hosts.prepare", "hosts.operate");
  const [reloadKey, setReloadKey] = useState(0);
  const shownHost = useRef("");
  const fixOpened = useRef("");
  // "All firewalls" (DNS) reads no single firewall: no picker, no inventory.
  const fleet = isFleetPage(section, sub);

  // Old addresses lead to the page that shows their content now (unknown sub-page, ?fix=, #dns-... anchor); query and hash stay.
  useEffect(() => {
    const target = legacyTarget(section, sub, search, window.location.hash);
    if (target) router.replace(target);
  }, [section, sub, search, router]);

  // A change that was applied by a card of its own (the CSV import, P2-19) asks for the inventory to be read again.
  useEffect(() => {
    const again = () => setReloadKey((k) => k + 1);
    window.addEventListener(NETWORK_CHANGED_EVENT, again);
    return () => window.removeEventListener(NETWORK_CHANGED_EVENT, again);
  }, []);

  useEffect(() => {
    if (section === "compare") return;
    api
      .listHosts()
      .then((list) => {
        setHosts(list);
        // The chosen firewall survives switching between the sub-pages.
        let remembered = "";
        try { remembered = sessionStorage.getItem(HOST_KEY) ?? ""; } catch { /* storage may be blocked */ }
        setHostId(list.find((h) => h.id === (urlHostRef.current || remembered))?.id ?? list.find((h) => h.id === remembered)?.id ?? list[0]?.id ?? "");
      })
      .catch((e) => setError(errorMessage(e, "network.loadFailed")));
  }, [errorMessage, section]);

  // The page stays mounted when the global search opens it for another firewall.
  useEffect(() => {
    if (!urlHost || !hosts?.some((h) => h.id === urlHost)) return;
    setHostId(urlHost);
    try { sessionStorage.setItem(HOST_KEY, urlHost); } catch { /* ignore */ }
  }, [urlHost, hosts]);

  useEffect(() => {
    if (!hostId || section === "compare" || fleet) return;
    let cancelled = false;
    setError(null);
    // Switching host clears the view; a reload after a change keeps it so an open dialog is not torn down.
    if (shownHost.current !== hostId) {
      setNetwork(null);
      shownHost.current = hostId;
    }
    api
      .getHostNetwork(hostId)
      .then((data) => !cancelled && setNetwork(data))
      .catch((e) => !cancelled && setError(errorMessage(e, "network.loadFailed")))
    return () => {
      cancelled = true;
    };
  }, [hostId, errorMessage, reloadKey, section, fleet]);

  // The dialog of "Fix in OPNexus" opens on Settings (the address of an old link is replaced by the effect above), once per finding and firewall.
  useEffect(() => {
    const fix = securityFix(fixId);
    if (!fix || readOnly || !network || section !== "dns" || sub !== "settings" || network.host_id !== urlHost || fixOpened.current === fixId + urlHost) return;
    fixOpened.current = fixId + urlHost;
    setChange({ kind: fix.kind, action: "set", preset: fix.preset });
  }, [fixId, urlHost, network, section, sub, readOnly]);

  // An old bookmark with #dns-<card> leads to the sub-page of the card; once the card is on screen it is scrolled to (the cards load one after the other).
  const ready = !!network || fleet;
  useEffect(() => {
    if (!ready) return;
    const id = window.location.hash.replace(/^#/, "");
    if (!id || !Object.prototype.hasOwnProperty.call(ANCHOR_SUBPAGE, id)) return;
    let tries = 0;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const look = () => {
      const el = document.getElementById(id);
      if (el) el.scrollIntoView?.({ block: "start" });
      else if (++tries < 25) timer = setTimeout(look, 200);
    };
    look();
    return () => clearTimeout(timer);
  }, [ready, sub]);

  const setHost = useCallback((id: string) => {
    setHostId(id);
    try { sessionStorage.setItem(HOST_KEY, id); } catch { /* ignore */ }
  }, []);
  const value = useMemo<NetworkContextValue>(
    () => ({ hosts, hostId, network, readOnly, reloadKey, onChange: setChange, setHost }),
    [hosts, hostId, network, readOnly, reloadKey, setHost]
  );

  // The comparison has no firewall and no picker: its page brings its own header.
  if (section === "compare") return <>{children}</>;

  const modalHostId = change?.hostId ?? hostId;
  const modalHost = hosts?.find((h) => h.id === modalHostId);
  const current = hosts?.find((h) => h.id === modalHostId);
  const peers = current?.cluster_name
    ? (hosts ?? []).filter((h) => h.cluster_name === current.cluster_name && h.id !== current.id).map((h) => ({ id: h.id, name: h.name }))
    : [];

  // interfaces, VLANs and devices share one menu entry, gateways and routes another: a row of links between them
  const area = (["interfaces", "routing"] as const).find((key) => AREAS[key].some((p) => p.key === section));

  const strip = area ? <AreaNav area={area} active={section} /> : hasSubPages(section) ? (
    <SubPageNav
      label={t(NAV_LABEL_KEY[section])}
      hint={t("network.subpages.scrollHint")}
      active={sub ?? ""}
      items={subPagesOf(section).map((p) => ({ key: p.slug, href: subPageHref(section, p.slug), label: t(p.labelKey) }))}
    />
  ) : undefined;

  if (hosts && hosts.length === 0) {
    return (
      <div>
        <PageHeader title={t(`nav.items.network-${section}`)} tabs={strip} />
        <EmptyState icon={Cable} title={t("drift.noHosts")} />
      </div>
    );
  }

  return (
    <NetworkContext.Provider value={value}>
      <div>
        <PageHeader
          title={t(`nav.items.network-${section}`)}
          tabs={strip}
          actions={hosts && !fleet ? (
            <label className="flex items-center gap-2 text-sm text-slate-600">
              {t("network.host")}
              <Select
                value={hostId}
                onChange={(e) => setHost(e.target.value)}
                className="!min-h-0 !w-auto !py-1.5"
              >
                {hosts.map((h) => (
                  <option key={h.id} value={h.id}>
                    {h.name}
                  </option>
                ))}
              </Select>
            </label>
          ) : undefined}
        />

        {fleet && children}
        {!fleet && error && <p className="mb-4 text-sm text-red-600">{error}</p>}
        {!fleet && !network && !error && <Skeleton className="h-64 w-full" />}
        {!fleet && network && (
          <>
            <WriteLockNote permission="hosts.operate" what={t("permissionLock.what.network")} />
            <NetworkNotices network={network} showManagement={MANAGEMENT_SECTIONS.includes(section)} showInterfaceNote={section === "interfaces"} />
            {section === "dns" ? (
              <DnsFrame network={network} onChange={setChange} readOnly={readOnly} reloadKey={reloadKey}>{children}</DnsFrame>
            ) : section === "dhcp" ? (
              <DhcpFrame network={network} onChange={setChange} readOnly={readOnly} reloadKey={reloadKey} sub={sub}>{children}</DhcpFrame>
            ) : children}
          </>
        )}
        {change && (
          <NetworkChangeModal
            key={`${modalHostId}:${change.kind}:${change.action}:${change.uuid ?? ""}`}
            hostId={modalHostId}
            hostName={modalHost?.name ?? ""}
            peers={peers}
            cameFrom={change.from}
            onTransfer={(peer, fields) =>
              setChange({ kind: change.kind, action: "add", preset: fields, hostId: peer.id, hostName: peer.name, from: [...(change.from ?? []), { id: modalHostId, name: modalHost?.name ?? "" }] })
            }
            kind={change.kind}
            action={change.action}
            uuid={change.uuid}
            preset={change.preset}
            onClose={() => setChange(null)}
            onDone={() => setReloadKey((k) => k + 1)}
          />
        )}
      </div>
    </NetworkContext.Provider>
  );
}
