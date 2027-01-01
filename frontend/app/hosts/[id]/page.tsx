"use client";

import { BlueprintRunHint } from "@/components/BlueprintHostBits";
import { HostGateways } from "@/components/GatewayStatus";
import { HostGuardedChange } from "@/components/guarded-change/HostGuardedChange";
import { useHost } from "@/components/host/HostShell";
import { HostResourceUsage } from "@/components/HostResourceUsage";

/** Firewall › Overview: state, load and gateways. Everything else has a page of its own (components/host/HostShell). */
export default function HostOverviewPage() {
  const { host } = useHost();
  return (
    <div>
      <BlueprintRunHint hostId={host.id} />
      <HostResourceUsage host={host} />
      <HostGateways host={host} />
      <HostGuardedChange hostId={host.id} />
    </div>
  );
}
