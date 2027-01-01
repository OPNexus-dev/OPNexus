"use client";
import { Suspense } from "react";
import { usePathname } from "next/navigation";
import PortForwardPanel from "@/components/PortForwardPanel";
import OneToOnePanel from "@/components/OneToOnePanel";
import NptPanel from "@/components/NptPanel";
import OutboundNatPanel from "@/components/OutboundNatPanel";
import { LiveNatDrift } from "@/components/LiveNatDrift";
import { AreaNav } from "@/components/AreaNav";
import { PageHeader } from "@/components/ui/PageHeader";
import { useLanguage } from "@/components/LanguageProvider";
import { areaViewOf } from "@/lib/subpages";

import { Loading } from "@/components/ui/Loading";

// One address per NAT type and one for the comparison of all of them (/nat, /nat/one-to-one, /nat/outbound, /nat/npt, /nat/live); the other folders
// re-export this page. Each panel keeps its own `?rule=<id>` and `?group=<id>`, which a search hit or a group link uses.
export default function NatPage() {
  const { t } = useLanguage();
  return (
    <Suspense fallback={<Loading>{t("nat.loading")}</Loading>}>
      <NatContent />
    </Suspense>
  );
}

function NatContent() {
  const view = areaViewOf("nat", usePathname());
  return (
    <div>
      <PageHeader title="NAT" tabs={<AreaNav area="nat" active={view} />} />
      {view === "port-forward" && <PortForwardPanel />}
      {view === "one-to-one" && <OneToOnePanel />}
      {view === "outbound" && <OutboundNatPanel />}
      {view === "npt" && <NptPanel />}
      {view === "live" && <LiveNatDrift />}
    </div>
  );
}
