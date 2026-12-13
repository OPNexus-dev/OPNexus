"use client";

// Mount point of the DNS page, P2-18 (1.44 Phase 2, P2-00): writing blocklist policies (next to the read-only card of the page).
// Empty on purpose: DnsPanel.tsx already renders it with everything the package needs, so the package changes this file and nothing else.
import { HostDns } from "@/lib/dns";
import { TableProps } from "./shared";

export type DnsBlocklistsProps = TableProps & { /** The cached inventory of the firewall (null while it loads or when it could not be read). */ dns: HostDns | null; reloadKey: number };

// eslint-disable-next-line @typescript-eslint/no-unused-vars -- placeholder, the package takes the props over
export function DnsBlocklists(_props: DnsBlocklistsProps) {
  return null;
}
