"use client";

// The frame of Netzwerk › DHCP around every sub-page (1.47, A-16 part 2). The layout of the page keeps it mounted while the sub-page below it changes, so what all sub-pages
// share is read once per firewall and not once per page:
//   - the overview of the DHCP services (GET /hosts/{id}/dhcp: which service hands out addresses, what is installed, the ISC configuration), and the bar that names them,
//   - the row a check points at: "Show" on Overview jumps to the row on Assignments (or to a Kea option on Service). The jump is only a wish ("pendingJump") until the page
//     below holds the row: it is looked for as the page appears (at most five seconds, then given up without a message), scrolled to, marked for four seconds and focused.
// The card (one frame with the sections inside, separated by lines) is the same as before the split.
import { useLanguage } from "@/components/LanguageProvider";
import { Badge } from "@/components/ui/Badge";
import { Card } from "@/components/ui/Card";
import { api } from "@/lib/api";
import { CheckRef, DHCP_SERVICES, DhcpOverview, DhcpServices, refRowId } from "@/lib/dhcp";
import { checkRefSubpage, subPageHref } from "@/lib/networkSubpages";
import { useRouter } from "next/navigation";
import { ReactNode, createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from "react";
import type { TableProps } from "./shared";

/** How long a jump looks for its row, and how long the row stays marked. */
export const JUMP_SEARCH_MS = 5000;
export const MARK_MS = 4000;

export interface DhcpFrameValue extends TableProps {
  reloadKey: number;
  /** What the overview says about the DHCP services; null while it loads or when it could not be read (`failed`). */
  overview: DhcpOverview | null;
  services: DhcpServices | null;
  failed: boolean;
  /** "Show" of a check: goes to the sub-page of the object, scrolls to its row, marks and focuses it. */
  jump: (ref: CheckRef) => void;
  /** Class of a table row: the marked one (the target of the last jump) is highlighted. */
  markRow: (row: { uuid: string }) => string | undefined;
}

const DhcpFrameContext = createContext<DhcpFrameValue | null>(null);

export function useDhcpFrame(): DhcpFrameValue {
  const value = useContext(DhcpFrameContext);
  if (!value) throw new Error("useDhcpFrame needs DhcpFrame around it");
  return value;
}

/** The bar "Active DHCP service: ..." with one chip per active service (or the reason there is none). */
function ServiceBar({ services, failed }: { services: DhcpServices | null; failed: boolean }) {
  const { t } = useLanguage();
  const active = services ? DHCP_SERVICES.filter((n) => services[n].enabled === true) : [];
  return (
    <div className="flex flex-wrap items-center gap-2 border-b border-slate-200 px-5 py-3 text-sm" data-testid="dhcp-service-bar">
      <span className="font-semibold text-slate-700">{t("network.dhcp.active")}</span>
      {!services ? (
        <span className="text-slate-500">{failed ? t("network.dhcp.detectFailed") : t("common.loading")}</span>
      ) : active.length > 0 ? (
        active.map((n) => (
          <Badge key={n} tone="success">
            {t(`network.dhcp.service.${n}`)}
          </Badge>
        ))
      ) : (
        <span className="text-slate-600">{t(services.backend === "unknown" ? "network.dhcp.backendUnknown" : "network.dhcp.backendNone")}</span>
      )}
      {services && services.unavailable.length > 0 && (
        <Badge tone="warning" title={services.unavailable.join(", ")}>
          {t("network.dhcp.partlyUnreadable")}
        </Badge>
      )}
    </div>
  );
}

export function DhcpFrame({ network, onChange, readOnly, reloadKey = 0, sub, children }: TableProps & { reloadKey?: number; /** The sub-page of the path (undefined = Overview). */ sub?: string; children: ReactNode }) {
  const router = useRouter();
  const hostId = network.host_id;
  const [overview, setOverview] = useState<DhcpOverview | null>(null);
  const [failed, setFailed] = useState(false);
  const [marked, setMarked] = useState<string | null>(null);
  const [pendingJump, setPendingJump] = useState<CheckRef | null>(null);
  const root = useRef<HTMLDivElement>(null);
  const markTimer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);
  const services: DhcpServices | null = overview?.services ?? null;

  const shownHost = useRef<string | null>(null);
  useEffect(() => {
    let cancelled = false;
    // Another firewall clears the view; a re-read after a change (reloadKey) keeps what is shown, so an open assistant is not torn down (F-A) and the bar does not flicker.
    if (shownHost.current !== hostId) {
      shownHost.current = hostId;
      setOverview(null);
      setPendingJump(null);
    }
    setFailed(false);
    api
      .getDhcpOverview(hostId)
      .then((o) => !cancelled && setOverview(o))
      .catch(() => !cancelled && setFailed(true));
    return () => {
      cancelled = true;
    };
  }, [hostId, reloadKey]);

  const here = sub ?? "";
  const jump = useCallback((ref: CheckRef) => {
    setPendingJump(ref);
    const target = checkRefSubpage(ref.kind);
    if (target !== here) router.push(subPageHref("dhcp", target));
  }, [here, router]);

  // The wish expires after five seconds, whatever happens (the page never came, or the row is not there).
  useEffect(() => {
    if (!pendingJump) return;
    const timer = setTimeout(() => setPendingJump(null), JUMP_SEARCH_MS);
    return () => clearTimeout(timer);
  }, [pendingJump]);

  // Once the page of the target is the current one, look for the row; lists that load later appear while we watch.
  useEffect(() => {
    const box = root.current;
    if (!pendingJump || !box || here !== checkRefSubpage(pendingJump.kind)) return;
    const id = refRowId(pendingJump);
    const find = () => (id
      ? Array.from(box.querySelectorAll<HTMLElement>("[data-row-id]")).find((el) => el.dataset.rowId === id)
      : box.querySelector<HTMLElement>('[data-testid="dhcp-isc"]')) ?? null;
    const arrive = (el: HTMLElement) => {
      el.scrollIntoView?.({ block: "center", behavior: "smooth" });
      if (!el.hasAttribute("tabindex")) el.setAttribute("tabindex", "-1");      // focusable by the program only, never in the tab order
      el.focus({ preventScroll: true });
      clearTimeout(markTimer.current);
      setMarked(id);
      if (id) markTimer.current = setTimeout(() => setMarked((m) => (m === id ? null : m)), MARK_MS);
      setPendingJump(null);
    };
    const now = find();
    if (now) { arrive(now); return; }
    const observer = new MutationObserver(() => {
      const el = find();
      if (el) { observer.disconnect(); arrive(el); }
    });
    observer.observe(box, { childList: true, subtree: true });
    return () => observer.disconnect();
  }, [pendingJump, here]);
  useEffect(() => () => clearTimeout(markTimer.current), []);

  const markRow = useCallback((row: { uuid: string }) => (marked === row.uuid ? "bg-[rgb(var(--tone-warning-bg))]" : undefined), [marked]);
  const value = useMemo<DhcpFrameValue>(
    () => ({ network, onChange, readOnly, reloadKey, overview, services, failed, jump, markRow }),
    [network, onChange, readOnly, reloadKey, overview, services, failed, jump, markRow]
  );

  return (
    <DhcpFrameContext.Provider value={value}>
      <Card className="overflow-hidden">
        <ServiceBar services={services} failed={failed} />
        <div ref={root}>{children}</div>
      </Card>
    </DhcpFrameContext.Provider>
  );
}
