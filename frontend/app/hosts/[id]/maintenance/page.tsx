"use client";

import { useHost } from "@/components/host/HostShell";
import { HostMaintenance } from "@/components/HostMaintenance";

export default function HostMaintenancePage() {
  const { host, reload } = useHost();
  return <HostMaintenance host={host} onHostChanged={reload} inPage />;
}
