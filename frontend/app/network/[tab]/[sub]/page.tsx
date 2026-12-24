"use client";

// A sub-page of a page of Netzwerk at /network/<tab>/<sub> (1.47, A-16). DNS and DHCP have sub-pages (lib/networkSubpages.ts); the layout next to
// [tab] holds the firewall, the inventory and the dialog and sends an unknown sub-page back to its page (this file then shows nothing for the moment).
// /network/dhcp/migration is a page of its own: a static route wins against [sub].
import { DnsFleet } from "@/components/network/DnsFleet";
import { DhcpPanel } from "@/components/network/DhcpPanel";
import { DnsPanel } from "@/components/network/DnsPanel";
import { useNetworkContext } from "@/components/network/NetworkContext";
import { isSubPage } from "@/lib/networkSubpages";
import { useParams, useRouter } from "next/navigation";

export default function NetworkSubPage() {
  const { tab, sub } = useParams<{ tab: string; sub: string }>();
  if (tab === "dhcp" && isSubPage("dhcp", sub)) return <DhcpPanel sub={sub} />;
  if (tab !== "dns" || !isSubPage("dns", sub)) return null;
  return sub === "fleet" ? <FleetPage /> : <DnsPanel sub={sub} />;
}

// "Open" in a row of the fleet table chooses that firewall and goes to its Entries.
function FleetPage() {
  const router = useRouter();
  const { setHost } = useNetworkContext();
  return (
    <DnsFleet
      onOpenHost={(id) => {
        setHost(id);
        router.push("/network/dns");
      }}
    />
  );
}
