"use client";

// The frame of Netzwerk › DNS around every sub-page of ONE firewall (1.47, A-16; the fleet page "All firewalls" has no frame, it reads no single firewall).
// It is mounted by the layout and stays when the sub-page changes, so the inventory (GET /hosts/{id}/dns) is read once per firewall and not once per page:
//   - the "Updated ... ago" line with "Refresh now" (the server answers from its copy when the firewall was read less than a minute ago) and the notice under it,
//   - the banner for rows that wait for an HA sync nobody started,
//   - the cached inventory itself, handed to the sub-pages with useDnsFrame().
// The inventory is read-only and may be older than the live lists; the sub-pages that show it (access, settings) say so when it is missing.
import { useLanguage } from "@/components/LanguageProvider";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { InfoTip } from "@/components/ui/Tooltip";
import { api, ApiError, HostNetwork } from "@/lib/api";
import { AUTO_REFRESH_AFTER_SECONDS, HostDns, ageSeconds, isThrottledAnswer, neverRead, throttleRemaining } from "@/lib/dns";
import { WaitingArea, waitingForSync } from "@/lib/haSync";
import { RefreshCw } from "lucide-react";
import { ReactNode, createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from "react";
import { ReadErrorBadge, ageText, readErrorText, useNow } from "./DnsBits";
import { HaSyncBanner } from "./HaSyncNow";
import type { OpenChange } from "./shared";

export type LoadError = "forbidden" | "failed";
type Notice = { tone: "info" | "warning" | "success"; text: string };

export interface DnsFrameValue {
  network: HostNetwork;
  onChange: OpenChange;
  readOnly: boolean;
  reloadKey: number;
  /** The cached inventory of the firewall; null while it loads or when it could not be read. */
  dns: HostDns | null;
  loadError: LoadError | null;
}

const DnsFrameContext = createContext<DnsFrameValue | null>(null);

export function useDnsFrame(): DnsFrameValue {
  const value = useContext(DnsFrameContext);
  if (!value) throw new Error("useDnsFrame needs DnsFrame around it");
  return value;
}

/** What the cards that show the inventory have to say instead of data. */
export type InventoryState = "loading" | "forbidden" | "failed" | "never" | "ok";

export function inventoryState(dns: HostDns | null, loadError: LoadError | null): InventoryState {
  if (loadError) return loadError;
  if (!dns) return "loading";
  return neverRead(dns) ? "never" : "ok";
}

export function DnsFrame({ network, onChange, readOnly, reloadKey = 0, children }: { network: HostNetwork; onChange: OpenChange; readOnly: boolean; reloadKey?: number; children: ReactNode }) {
  const { t, errorMessage } = useLanguage();
  const hostId = network.host_id;
  const now = useNow();
  const [dns, setDns] = useState<HostDns | null>(null);
  const [loadError, setLoadError] = useState<LoadError | null>(null);
  const [refreshing, setRefreshing] = useState(false);
  const [notice, setNotice] = useState<Notice | null>(null);
  const dnsRef = useRef<HostDns | null>(null);
  dnsRef.current = dns;

  const fail = useCallback((e: unknown): LoadError => (e instanceof ApiError && e.status === 403 ? "forbidden" : "failed"), []);

  useEffect(() => {
    let cancelled = false;
    setDns(null);
    setLoadError(null);
    setNotice(null);
    api
      .getHostDns(hostId)
      .then((d) => {
        if (cancelled) return;
        setDns(d);
        // RV13: the stored copy may be up to 15 minutes old while the entries on this page were read from the firewall a moment ago, so the line "Updated 10 min ago" would
        // contradict the list. Once per firewall and opening, an old (or missing) copy is read again quietly in the background: the old copy stays on screen meanwhile, and stays
        // when the read does not work or the server answers from its copy (throttle); only a newer, error-free reading replaces it.
        const age = ageSeconds(d.fetched_at, Date.now());
        if (age !== null && age <= AUTO_REFRESH_AFTER_SECONDS) return;
        Promise.resolve()
          .then(() => api.refreshHostDns(hostId))
          .then((next) => {
            if (!next) return;
            if (cancelled || next.error || !next.fetched_at) return;
            if (d.fetched_at && Date.parse(next.fetched_at) <= Date.parse(d.fetched_at)) return;
            setDns(next);
          })
          .catch(() => undefined);
      })
      .catch((e) => !cancelled && setLoadError(fail(e)));
    return () => {
      cancelled = true;
    };
  }, [hostId, fail]);

  // 1.46: rows that wait for a sync nobody started (saving on the sync source starts none): a standing line with the button. The comparison reads both nodes of the
  // cluster of this firewall (nothing for a single firewall), so it is asked in the background and never holds the page.
  const [waiting, setWaiting] = useState<WaitingArea[]>([]);
  const [waitingKey, setWaitingKey] = useState(0);
  useEffect(() => {
    let cancelled = false;
    Promise.resolve()
      .then(() => api.getNetworkDrift(hostId))
      .then((d) => !cancelled && setWaiting(d.clusters.flatMap((c) => waitingForSync(c.differences, network.host_name)).filter((a) => a.item === "unbound")))
      .catch(() => !cancelled && setWaiting([]));
    return () => {
      cancelled = true;
    };
  }, [hostId, network.host_name, reloadKey, waitingKey]);

  // After a change on this page the alias lines would be up to 15 minutes old: read again (the server may answer from its copy, that is fine).
  const firstKey = useRef(reloadKey);
  useEffect(() => {
    if (reloadKey === firstKey.current) return;
    firstKey.current = reloadKey;
    api.refreshHostDns(hostId).then((d) => setDns(d)).catch(() => undefined);
  }, [reloadKey, hostId]);

  async function refresh() {
    setRefreshing(true);
    setNotice(null);
    const before = dnsRef.current;
    try {
      const next = await api.refreshHostDns(hostId);
      setDns(next);
      setLoadError(null);
      if (isThrottledAnswer(before, next)) {
        const seconds = throttleRemaining(next.fetched_at, Date.now());
        setNotice({ tone: "info", text: seconds > 0 ? t("network.dns.throttled", { s: seconds }) : t("network.dns.throttledSoon") });
      } else if (next.error) {
        setNotice({ tone: "warning", text: t("network.dns.refreshFailed", { reason: readErrorText(t, next.error) }) });
      } else {
        setNotice({ tone: "success", text: t("network.dns.refreshed") });
      }
    } catch (e) {
      if (e instanceof ApiError && e.status === 429) setNotice({ tone: "info", text: t("network.dns.throttledSoon") });
      else if (e instanceof ApiError && e.status === 403) setLoadError("forbidden");
      else setNotice({ tone: "warning", text: errorMessage(e, "network.dns.loadFailed") });
    } finally {
      setRefreshing(false);
    }
  }

  const value = useMemo<DnsFrameValue>(() => ({ network, onChange, readOnly, reloadKey, dns, loadError }), [network, onChange, readOnly, reloadKey, dns, loadError]);

  return (
    <DnsFrameContext.Provider value={value}>
      {/* Stand and refresh */}
      <div className="mb-4 flex flex-wrap items-center gap-x-4 gap-y-2">
        {loadError !== "forbidden" && (
          <>
            <span className="flex items-center gap-1.5 text-sm text-slate-600" data-testid="dns-age">
              {dns ? t("network.dns.updated", { age: ageText(t, dns.fetched_at, now) }) : loadError ? t("network.dns.neverRead") : t("common.loading")}
              <InfoTip text={t("network.dns.updatedInfo")} label={t("network.dns.updatedInfoLabel")} />
            </span>
            {dns?.source === "search_fallback" && (
              <Badge tone="warning" title={t("network.dns.fallbackInfo")}>{t("network.dns.fallback")}</Badge>
            )}
            {dns && <ReadErrorBadge error={dns.error} />}
            <Button variant="outline" onClick={refresh} loading={refreshing} aria-label={t("network.dns.refresh")}>
              {!refreshing && <RefreshCw size={14} aria-hidden="true" />}
              {t("network.dns.refresh")}
            </Button>
          </>
        )}
      </div>
      {notice && (
        <p role="status" className={`mb-4 text-sm ${notice.tone === "warning" ? "text-[rgb(var(--tone-warning-text))]" : "text-slate-600"}`} data-testid="dns-notice">
          {notice.text}
        </p>
      )}

      <HaSyncBanner hostId={hostId} hostName={network.host_name} areas={waiting} readOnly={readOnly} onDone={() => setWaitingKey((n) => n + 1)} />

      {children}
    </DnsFrameContext.Provider>
  );
}
