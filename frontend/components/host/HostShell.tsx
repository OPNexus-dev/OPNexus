"use client";

import { AdoptAssistantModal } from "@/components/AdoptAssistantModal";
import { useLanguage } from "@/components/LanguageProvider";
import { OpenFirewallUi } from "@/components/OpenFirewallUi";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { PageHeader } from "@/components/ui/PageHeader";
import { Skeleton } from "@/components/ui/Skeleton";
import { StatusDot } from "@/components/ui/StatusDot";
import { SubPageNav } from "@/components/ui/SubPageNav";
import { api, Host } from "@/lib/api";
import { HOST_PAGES, hostPageHref, hostPageLabelKey, hostPageOf } from "@/lib/hostSubpages";
import { useCan } from "@/lib/usePermissions";
import { ExternalLink, Import } from "lucide-react";
import { useParams, usePathname } from "next/navigation";
import { createContext, ReactNode, useContext, useEffect, useState } from "react";

interface HostContextValue {
  host: Host;
  setHost: (host: Host) => void;
  /** Read the firewall again (its role or state changed). */
  reload: () => void;
  /** Counts the changes made from the page head (objects taken over): pages that list them read again. */
  revision: number;
}

const HostContext = createContext<HostContextValue | null>(null);

export function useHost(): HostContextValue {
  const value = useContext(HostContext);
  if (!value) throw new Error("useHost outside of a firewall page");
  return value;
}

/**
 * The frame of one firewall: name, state, the two ways into its own interface and the row of pages. It stays while the person moves between the pages
 * (the firewall is read once); every page reads only its own data.
 */
export function HostShell({ children }: { children: ReactNode }) {
  const { t, errorMessage } = useLanguage();
  const { id } = useParams<{ id: string }>();
  const pathname = usePathname();
  const mayAdopt = useCan("policy.write");
  const [host, setHost] = useState<Host | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [adopting, setAdopting] = useState(false);
  const [revision, setRevision] = useState(0);

  function reload() { api.getHost(id).then(setHost).catch(() => {}); }

  useEffect(() => {
    setHost(null);
    setError(null);
    api.getHost(id).then(setHost).catch((e) => setError(errorMessage(e, "hostDetail.notFound")));
  }, [id]); // eslint-disable-line react-hooks/exhaustive-deps

  const current = hostPageOf(pathname);

  if (error) return <p className="mb-4 text-sm text-red-600">{error}</p>;
  if (!host) {
    return (
      <div className="mb-8">
        <div className="mb-3 flex items-center gap-3">
          <Skeleton className="h-7 w-40" />
          <Skeleton className="h-5 w-16 rounded-full" />
        </div>
        <Skeleton className="mb-6 h-4 w-56" />
        <Skeleton className="h-5 w-56" />
      </div>
    );
  }

  return (
    <HostContext.Provider value={{ host, setHost, reload, revision }}>
      <PageHeader
        back={{ href: "/hosts", label: t("hostDetail.backToHosts") }}
        title={
          <span className="inline-flex flex-wrap items-center gap-2">
            {host.name}
            {host.carp_status && <Badge tone={host.carp_status === "MASTER" ? "success" : "warning"}>{host.carp_status}</Badge>}
            {host.cluster_name && <Badge tone="neutral">{host.cluster_name}</Badge>}
          </span>
        }
        meta={<span className="flex flex-wrap items-center gap-x-3 gap-y-1"><span className="break-all">{host.base_url}</span><StatusDot status={host.status} /></span>}
        actions={<>
          <Button href={host.base_url} target="_blank" rel="noopener noreferrer" variant="ghost">
            <ExternalLink size={14} />
            {t("hosts.openInOpnsense")}
          </Button>
          <OpenFirewallUi host={host} />
          {mayAdopt && host.enabled && (
            <Button variant="ghost" onClick={() => setAdopting(true)}>
              <Import size={14} />
              {t("adopt.assistant.button")}
            </Button>
          )}
        </>}
        tabs={<SubPageNav label={t("hostPages.navLabel")} active={current || "overview"} items={HOST_PAGES.map((p) => ({ key: p || "overview", href: hostPageHref(host.id, p), label: t(hostPageLabelKey(p)) }))} />}
      />
      {adopting && <AdoptAssistantModal host={host} onClose={() => setAdopting(false)} onAdopted={() => setRevision((n) => n + 1)} />}
      {children}
    </HostContext.Provider>
  );
}
