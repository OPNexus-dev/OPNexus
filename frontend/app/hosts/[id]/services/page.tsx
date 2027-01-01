"use client";

import { useHost } from "@/components/host/HostShell";
import { HostServices } from "@/components/HostServices";

export default function HostServicesPage() {
  const { host } = useHost();
  return <HostServices host={host} />;
}
