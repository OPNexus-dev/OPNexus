// The alarm types the dashboard panel "Security and expiry warnings" shows. One list, so that a new alarm type is added in one place and a test can
// pin it (1.45 rc2, F-B: the Kea HA partner alarm was in the problem list and the channels, but missing from the dashboard).
export const HEALTH_PROBLEM_TYPES: readonly string[] = [
  "host_offline", "cert_expiry", "rule_drift", "gateway_down", "resource_threshold", "service_down", "api_rights_missing", "server_disk",
  "ha_standby_down", "ha_replication_lag", "ha_slot_retention", "ha_sync_stale", "ha_split_brain", "ha_agent_down",
  "proxy_change_reverted", "proxy_change_failed",
  "kea_ha_partner", "baseline_drift", "setting_api_damaged",
];

/** The baseline page of the firewall an alarm of the type `baseline_drift` is about. */
export const baselineDriftLink = (hostId: unknown) => `/baselines/${encodeURIComponent(String(hostId ?? ""))}`;

/** Where the row of an alarm leads: Netzwerk › DHCP › High availability of the firewall for the Kea HA partner alarm (the card with the state is there). */
export const keaHaPartnerLink = (hostId: unknown) => `/network/dhcp/ha?host=${encodeURIComponent(String(hostId ?? ""))}`;
