"use client";

import { useHost } from "@/components/host/HostShell";
import { HostAlarms } from "@/components/HostAlarms";
import { HostCapacity } from "@/components/HostCapacity";

/** Firewall › Alarms & capacity. */
export default function HostAlarmsPage() {
  const { host } = useHost();
  return <>
    <HostAlarms host={host} />
    <HostCapacity host={host} />
  </>;
}
