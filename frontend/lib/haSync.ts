// 1.45 K3: "copy the configuration to the partner now" - the trigger of OPNsense's own config sync (backend: ha_sync_restart_service).
import type { NetworkRisk } from "@/lib/api";
import { riskParams } from "@/lib/networkPreview";

/** The sync items OPNexus can trigger (the server accepts exactly these; the service name of the firewall never comes from here). */
export type HaSyncItem = "kea";

export interface HaSyncPreview {
  token: string;
  item: HaSyncItem;
  service: string;
  host_id: string;
  host_name: string;
  receivers: string[];
  /** Every ticked sync item of the source: the trigger copies ALL of them, not only the one asked for. */
  ticked: string[];
  risks: NetworkRisk[];
  warnings: NetworkRisk[];
  blocks: NetworkRisk[];
  requires_acknowledgement: boolean;
  can_execute: boolean;
}

export interface HaSyncResult {
  status: "applied" | "unverified";
  item: HaSyncItem;
  service: string;
  receivers: string[];
  /** receiver name -> state of its Kea service after the trigger (running, stopped, disabled, ...) */
  partner_state: Record<string, string>;
  backup_ids: Record<string, string>;
  verified: boolean;
  mismatches: string[];
}

/**
 * The text of a block of the sync preview. `hasync_not_source` carries the role the server found as a raw word (source, receiver, none, unknown): the text is
 * chosen by it instead of printing the word, so no English raw value shows in German and no bracket stays empty.
 */
export function blockText(t: (key: string, params?: Record<string, string>) => string, block: NetworkRisk): string {
  if (block.code === "hasync_not_source") {
    const role = String(block.params.role ?? "");
    const source = String(block.params.source ?? "");
    if (role === "receiver" && source) return t("network.blocks.hasync_not_source_receiver", { source });
    if (role === "unknown") return t("network.blocks.hasync_not_source_unknown");
    return t("network.blocks.hasync_not_source");
  }
  return t(`network.blocks.${block.code}`, riskParams(t, block));
}
