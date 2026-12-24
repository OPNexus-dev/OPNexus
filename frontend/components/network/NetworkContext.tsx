"use client";

// What the layout of Netzwerk (app/network/[tab]/layout.tsx) keeps for the pages below it (1.47, A-16): the firewall, its inventory, the change dialog and
// the reload counter survive a step between the sub-pages of one page, because the layout stays mounted while the page under it is exchanged.
import { Host, HostNetwork } from "@/lib/api";
import { createContext, useContext } from "react";
import type { OpenChange } from "./shared";

export interface NetworkContextValue {
  hosts: Host[] | null;
  hostId: string;
  /** The inventory of the chosen firewall; null on the pages that need none (All firewalls, the comparison) and while it loads. */
  network: HostNetwork | null;
  readOnly: boolean;
  /** Counts up after a change was applied (or a CSV import): lists read again. */
  reloadKey: number;
  /** Opens the change dialog. */
  onChange: OpenChange;
  /** Chooses a firewall (remembered for the session). */
  setHost: (hostId: string) => void;
}

export const NetworkContext = createContext<NetworkContextValue | null>(null);

export function useNetworkContext(): NetworkContextValue {
  const value = useContext(NetworkContext);
  if (!value) throw new Error("useNetworkContext needs the layout of Netzwerk");
  return value;
}

/** The same, for the pages that are only rendered once the inventory is there (the layout shows the loading state itself). */
export function useReadyNetwork(): NetworkContextValue & { network: HostNetwork } {
  const value = useNetworkContext();
  if (!value.network) throw new Error("the inventory is not loaded yet");
  return value as NetworkContextValue & { network: HostNetwork };
}
