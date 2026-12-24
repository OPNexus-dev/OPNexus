"use client";
import { Suspense, useState } from "react";
import { useSearchParams } from "next/navigation";
import PortForwardPanel from "@/components/PortForwardPanel";
import OneToOnePanel from "@/components/OneToOnePanel";
import NptPanel from "@/components/NptPanel";
import OutboundNatPanel from "@/components/OutboundNatPanel";
import { LiveNatDrift } from "@/components/LiveNatDrift";
import { PageHeader } from "@/components/ui/PageHeader";
import { Tabs } from "@/components/ui/Tabs";
import { useLanguage } from "@/components/LanguageProvider";

import { Loading } from "@/components/ui/Loading";
const TABS = ["Port Forward", "1:1 NAT", "Outbound NAT", "NPTv6", "Live-Drift"] as const;

// the tab keys stay as they are (addresses, tests); what the tab reads comes from the catalog (the German interface says Port-Weiterleitungen, 1:1-NAT, Outbound-NAT)
const TAB_LABEL: Record<string, string> = {
  "Port Forward": "nat.tab.port_forward", "1:1 NAT": "nat.tab.one_to_one", "Outbound NAT": "nat.tab.outbound_nat", NPTv6: "nat.tab.npt", "Live-Drift": "nat.liveDrift",
};

// Lets a search hit for a specific NAT rule (which knows its exact type)
// land directly on the right tab instead of always defaulting to Port
// Forward — each panel already supports its own `?rule=<id>` filter, but
// only once its tab has actually been mounted (see `visited` below).
const TYPE_TO_TAB: Record<string, (typeof TABS)[number]> = {
  "port-forward": "Port Forward",
  "one-to-one": "1:1 NAT",
  "outbound-nat": "Outbound NAT",
  npt: "NPTv6",
  "live-drift": "Live-Drift",
};

export default function NatPage() {
  const { t } = useLanguage();
  return (
    <Suspense fallback={<Loading>{t("nat.loading")}</Loading>}>
      <NatContent />
    </Suspense>
  );
}

function NatContent() {
  const { t } = useLanguage();
  const params = useSearchParams();
  const initialTab = TYPE_TO_TAB[params.get("type") ?? ""] ?? "Port Forward";
  const [tab, setTab] = useState<string>(initialTab);
  const [visited, setVisited] = useState([initialTab]);
  const [driftVisit, setDriftVisit] = useState(0);
  return (
    <div>
      <PageHeader
        title="NAT"
        tabs={
          <Tabs
            items={TABS.map((name) => ({ key: name, label: TAB_LABEL[name] ? t(TAB_LABEL[name]) : name }))}
            active={tab}
            onChange={(key) => {
              const next = key as (typeof TABS)[number];
              setTab(next);
              // the open tab is in the address (a link or a reload lands on the same tab); filters of the other tab do not travel along
              const type = Object.entries(TYPE_TO_TAB).find(([, name]) => name === next)?.[0];
              if (typeof window !== "undefined") window.history.replaceState(window.history.state, "", type ? `/nat?type=${type}` : "/nat");
              setVisited((v) => (v.includes(next) ? v : [...v, next]));
              // The comparison is read when its tab is opened: a roll-out in another tab changes what it shows (the panels stay mounted, only hidden).
              if (next === "Live-Drift") setDriftVisit((n) => n + 1);
            }}
          />
        }
      />
      {visited.includes("Port Forward") && (
        <div role="tabpanel" hidden={tab !== "Port Forward"}>
          <PortForwardPanel />
        </div>
      )}
      {visited.includes("1:1 NAT") && (
        <div role="tabpanel" hidden={tab !== "1:1 NAT"}>
          <OneToOnePanel />
        </div>
      )}
      {visited.includes("Outbound NAT") && (
        <div role="tabpanel" hidden={tab !== "Outbound NAT"}>
          <OutboundNatPanel />
        </div>
      )}
      {visited.includes("NPTv6") && (
        <div role="tabpanel" hidden={tab !== "NPTv6"}>
          <NptPanel />
        </div>
      )}
      {visited.includes("Live-Drift") && (
        <div role="tabpanel" hidden={tab !== "Live-Drift"}>
          <LiveNatDrift key={driftVisit} />
        </div>
      )}
    </div>
  );
}
