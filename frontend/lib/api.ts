// NEXT_PUBLIC_* vars are baked in at build time, which breaks as soon as
// this is reached via anything other than the exact hostname used during
// `docker compose build` (e.g. a LAN IP instead of localhost). Since this
// runs client-side in the viewer's own browser, deriving the backend URL
// from window.location at runtime instead adapts automatically — the
// backend is reached on this same origin (proxy) or, in direct dev mode, on port 8100.
import { announce, WRITE_EVENT } from "@/lib/pendingConfirmations";
import { ACTIVITY_HEADER, activityAccepted, IDLE_ENDED_KEY, IDLE_HEADER, idledOut, idleTimeoutOn, SECOND_FACTOR_EVENT, SESSION_ENDED_EVENT, setActivityReporter, setIdleTimeout, takeActivity } from "@/lib/activity";
import { serverAnswered, serverSilent } from "@/lib/serverState";
import type { ProxyChange, ProxyJob, ProxyPlan, ProxyState, ProxyView } from "@/lib/proxy";
import type { DhcpChecks, DhcpOverview, KeaHaCluster, KeaHaNode, KeaHaState, LeaseList } from "@/lib/dhcp";
import type { DhcpMore } from "@/lib/dhcpMore";
import type { DhcpUsage, DnsUsage } from "@/lib/naming";
import type { DnsLiveCheck, DnsLocalData, DnsUpstreams } from "@/lib/dnsDiag";
import type { CoreProbe, DnsCoreUsage } from "@/lib/dnsCore";
import type { FirmwareChecklist, FirmwareRunDetail, FirmwareRunSummary } from "@/lib/firmwareAudit";
import type { AddressConflicts, AddressLeaseSearch, AddressSearch, FreeAddresses, KnownNetwork } from "@/lib/addresses";
import type { MigrationAnswer, MigrationBatchAnswer, MigrationIscState, MigrationTargetService } from "@/lib/dhcpMigration";
import type { HaSyncHint, HaSyncItem, HaSyncPreview, HaSyncResult } from "@/lib/haSync";
import type { KeaLeasePreview, KeaLeaseResult } from "@/lib/keaLease";
import type { BatchApplied, BatchPreview, BatchRequest, BatchResult } from "@/lib/networkBatch";
import type { CsvKind, CsvParse } from "@/lib/networkCsv";
import type { NetworkUndoPlan } from "@/lib/networkUndo";
import type { Rollout, RolloutCell, RolloutPreview as SettingRolloutPreview, RolloutSpec, RolloutStartBody } from "@/lib/settingRollout";
import type { IdsDownloadPlan, IdsHostProperties, IdsRolloutPreview, IdsRolloutStartBody, IdsRolloutView, IdsRulesUpdateResult } from "@/lib/idsRollout";
import type { IdsFleet, PluginCatalogue, PluginFleet, PluginJob, PluginJobPreview, PluginJobSpec, PluginJobStartBody } from "@/lib/plugins";
import type { DnsBlocklistCatalogEntry, DnsBlocklistTest, DnsConsistency, DnsFleetRow, DnsRecordRow, DnsResolveResponse, DnsStats, HostDns } from "@/lib/dns";
import { detectLanguage, translate, translateReasonParams, translateServerParams, translateServerText, type Language } from "@/lib/i18n";
import { validationText } from "@/lib/validationText";
export type { Language } from "@/lib/i18n";
import { forgetPresentationMap, isBlockedInPresentation, isPresentationActive, maskDisplayText, maskResponse, primeHostNames } from "@/lib/presentation";
import type { BaselineDetail, BaselineDiff, BaselineHistoryItem, BaselineOverview, BaselineRecord, BaselineState, FixPlan, FixPreview, FixResult } from "@/lib/baselines";
import type { FleetAccounts, FleetMatrix } from "@/lib/fleetSettings";
import type { ReportSchedule, ReportSchedules, ReportScheduleWrite, ReportSummary } from "@/lib/reports";
import type { FwAdoptAllResult, FwAccount, FwAccountInput, FwAccountSnapshot, FwApiKeys, FwDeployBody, FwFleet, FwGroup, FwGroupInput, FwGroupSnapshot, FwPreview, FwPrivilege, FwRemoveBody, FwRevision, FwTargetCheck, LiveFwAccounts, Unmanaged } from "@/lib/fwAccounts";
import type { FwApiKeyResult, FwOtpResult, FwPasswordResult, FwSecretAction, FwSecretTicket } from "@/lib/fwSecrets";
import type { FirewallTwin } from "@/lib/firewallTwins";
import type { Blueprint, BlueprintPreview, BlueprintRun, BlueprintSchema, BlueprintWrite, StartRunBody } from "@/lib/blueprints";

function resolveApiUrl(): string {
  if (process.env.NEXT_PUBLIC_API_URL) return process.env.NEXT_PUBLIC_API_URL;
  if (typeof window !== "undefined") {
    // Behind the TLS proxy the API lives on the same origin (works for the IP and
    // for any name alike). Only the direct dev port 3100 still talks to :8100.
    if (window.location.port === "3100") return `${window.location.protocol}//${window.location.hostname}:8100`;
    return "";
  }
  return "http://localhost:8100";
}

const API_URL = resolveApiUrl();

export class ApiError extends Error {
  status: number;
  code?: string;
  params?: Record<string, string>;
  /** Only on an APPROVAL_REQUIRED refusal (R18): the call that was refused, as POST /api/approvals wants it. */
  call?: ApprovalCall;
  constructor(status: number, message: string, code?: string, params?: Record<string, string>) {
    super(message);
    this.status = status;
    this.code = code;
    this.params = params;
  }
}

function currentLanguage(): Language {
  return detectLanguage();
}

function makeApiError(status: number, detail: string, code?: string, params?: Record<string, string>): ApiError {
  const language = currentLanguage();
  // A standby node of an HA pair answers its whole API with NODE_STANDBY except its own door: send the browser there
  // (the page /standby signs in without writing and offers the takeover).
  if (code === "NODE_STANDBY" && typeof window !== "undefined" && window.location.pathname !== "/standby") window.location.replace("/standby");
  // The proxy (or a restarting backend) answered 502/503/504 without a body of ours: say what that means instead of "Bad Gateway".
  if (!code && (status === 502 || status === 503 || status === 504) && /^(bad gateway|service unavailable|gateway time-?out)?$/i.test(detail)) code = "BACKEND_UNAVAILABLE";
  if (code === "BACKEND_UNAVAILABLE") serverSilent();
  // An unhandled error of the application: it answers in plain text, so all there is to show would be "Internal Server Error".
  if (!code && status === 500 && (!detail || detail === "Internal Server Error")) code = "SERVER_ERROR";
  // Presentation mode (A11): what a refusal names (a firewall, an address) is replaced like everything else on the screen.
  if (isPresentationActive()) {
    params = params ? maskResponse({ params }).params : params;
    detail = maskDisplayText(detail);
  }
  if (code) return new ApiError(status, translate(language, `errors.${code}`, translateReasonParams(language, code, translateServerParams(language, params))), code, params);
  return new ApiError(status, translateServerText(language, detail));
}

/** In presentation mode only reads go out (A11): the forms show stand-ins, and a stand-in must never be saved on a firewall.
 *  Nothing is sent; the page gets the same kind of error a refusal would give, with a text that says why. */
function refuseInPresentation(method: string | undefined, path: string): void {
  if (isPresentationActive() && isBlockedInPresentation(method, path)) throw new ApiError(423, translate(currentLanguage(), "errors.PRESENTATION_MODE"), "PRESENTATION_MODE");
}

/** The call a refused request made, in the form the approval request takes it (path without the query, the query as its own object). */
function approvalCallOf(path: string, options: RequestInit): ApprovalCall {
  const at = path.indexOf("?");
  const query: Record<string, string> = {};
  if (at >= 0) new URLSearchParams(path.slice(at + 1)).forEach((value, key) => { query[key] = value; });
  let body: Record<string, unknown> | null = null;
  if (typeof options.body === "string" && options.body) {
    try {
      const parsed = JSON.parse(options.body);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) body = parsed;
    } catch {
      // not JSON: nothing to keep
    }
  }
  return { method: (options.method ?? "GET").toUpperCase(), path: `/api${at >= 0 ? path.slice(0, at) : path}`, query, body };
}

/** The open page lost its session: the frame goes to the sign-in page, which names inactivity when that was the reason. */
function sessionEnded(idle: boolean): void {
  if (idle) {
    try {
      sessionStorage.setItem(IDLE_ENDED_KEY, "1");
    } catch { /* storage blocked: the sign-in page without the notice */ }
  }
  announce(SESSION_ENDED_EVENT);
}

/** fetch(), but a failed connection (offline, other network, server down, certificate) becomes an ApiError with a message that says so (a bare TypeError says "Failed to fetch"). */
async function doFetch(input: string, init: RequestInit): Promise<Response> {
  // Recent input is told to the server only on requests that look at the session (the health check does not).
  const active = !input.endsWith("/api/health") && takeActivity();
  if (active) init = { ...init, headers: { ...(init.headers as Record<string, string> | undefined), [ACTIVITY_HEADER]: "1" } };
  try {
    const res = await fetch(input, init);
    if (res.ok) serverAnswered();
    if (res.ok && active && !input.endsWith("/api/auth/me")) activityAccepted();      // /auth/me answers 200 without a session too
    const idle = res.headers?.get(IDLE_HEADER);
    if (idle) setIdleTimeout(Number(idle));
    else if (res.ok && input.endsWith("/api/auth/me")) setIdleTimeout(0);      // this answer always says it while the timeout is on
    return res;
  } catch (error) {
    if (error instanceof TypeError) {
      serverSilent();
      throw makeApiError(0, "", "NETWORK_UNREACHABLE");
    }
    throw error;
  }
}

/** The firewall list as the server sent it (not masked): the presentation mode learns the names from it before the first answer is shown. */
async function loadHostsRaw(): Promise<unknown> {
  const res = await doFetch(`${API_URL}/api/hosts`, { cache: "no-store", credentials: "include" });
  if (!res.ok) throw new Error(`hosts ${res.status}`);
  return res.json();
}

async function request<T>(path: string, options: RequestInit = {}): Promise<T> {
  refuseInPresentation(options.method, path);
  if (isPresentationActive() && !path.startsWith("/auth/") && path !== "/hosts") await primeHostNames(loadHostsRaw);
  const res = await doFetch(`${API_URL}/api${path}`, {
    ...options,
    headers: { "Content-Type": "application/json", ...options.headers },
    cache: "no-store",
    // The session cookie lives on the backend's origin (port 8100), a
    // different origin than this frontend (port 3100) — without this,
    // the browser never sends or stores it. Requires the backend's CORS
    // config to reflect a specific origin (not "*"), which it does.
    credentials: "include",
  });
  if ((options.method ?? "GET").toUpperCase() !== "GET" && !path.startsWith("/auth/")) announce(WRITE_EVENT);
  if (!res.ok) {
    let detail = res.statusText;
    let code: string | undefined;
    let params: Record<string, string> | undefined;
    try {
      const body = await res.json();
      if (body?.detail && typeof body.detail === "object" && !Array.isArray(body.detail) && typeof body.detail.code === "string") {
        code = body.detail.code;
        params = body.detail.params && typeof body.detail.params === "object" ? body.detail.params : undefined;
      } else if (typeof body?.detail === "string") detail = body.detail;
      else if (Array.isArray(body?.detail)) detail = validationText(currentLanguage(), body.detail);      // RV7 B1: the field is named, no raw pydantic text
    } catch {
      // response had no JSON body
    }
    const error = makeApiError(res.status, detail, code, params);
    // The session ran out or an admin made the second factor mandatory while this page was open: the frame (AuthGate) moves on.
    if (res.status === 401 && code === "NICHT_AUTHENTIFIZIERT" && idleTimeoutOn()) sessionEnded(idledOut());
    if (code === "SECOND_FACTOR_SETUP_REQUIRED") announce(SECOND_FACTOR_EVENT);
    if (code === "APPROVAL_REQUIRED") error.call = approvalCallOf(path, options);
    throw error;
  }
  if (res.status === 204) return undefined as T;
  return maskResponse((await res.json()) as T);
}

// Separate from request<T>() because a backup download is a raw XML blob,
// not JSON: it must not force Content-Type: application/json on the
// request or call res.json() on the response. The filename comes from
// Content-Disposition, which the backend's CORS config explicitly exposes
// (browsers hide all but a few standard response headers cross-origin by
// default).
async function requestBlob(path: string): Promise<{ blob: Blob; filename: string; truncated: boolean }> {
  // A download carries the real names and addresses (a backup, a CSV): never in presentation mode.
  if (isPresentationActive()) throw new ApiError(423, translate(currentLanguage(), "errors.PRESENTATION_MODE"), "PRESENTATION_MODE");
  const res = await doFetch(`${API_URL}/api${path}`, { cache: "no-store", credentials: "include" });
  if (!res.ok) {
    let detail = res.statusText;
    let code: string | undefined;
    let params: Record<string, string> | undefined;
    try {
      const body = await res.json();
      if (body?.detail && typeof body.detail === "object" && !Array.isArray(body.detail) && typeof body.detail.code === "string") {
        code = body.detail.code;
        params = body.detail.params && typeof body.detail.params === "object" ? body.detail.params : undefined;
      } else if (typeof body?.detail === "string") detail = body.detail;
    } catch {
      // response had no JSON body
    }
    throw makeApiError(res.status, detail, code, params);
  }
  const match = (res.headers.get("Content-Disposition") ?? "").match(/filename="?([^"]+)"?/);
  return { blob: await res.blob(), filename: match?.[1] ?? "backup.xml", truncated: res.headers.get("X-OPNexus-Truncated") === "1" };
}

/** "unknown": only the list of firewalls says it, for one that had not answered after about a second and had no earlier answer (its read goes on in the background). */
export type HostStatus = "online" | "offline" | "disabled" | "unknown";

export interface Host {
  id: string;
  name: string;
  base_url: string;
  verify_tls: boolean;
  tls_pinned: boolean;
  tls_fingerprint: string | null;
  enabled: boolean;
  cluster_name: string | null;
  policy_hierarchy_group_id: string | null;
  created_at: string;
  status: HostStatus;
  carp_status: string | null;
  status_detail: string | null;
  /** The firewall's CARP maintenance mode is on (a planned handover keeps it on). */
  carp_maintenance_mode?: boolean;
  /** Fingerprint of what can be edited (R23): send it back as `expected_version`. */
  version?: string;
}

export interface HostCreate {
  name: string;
  base_url: string;
  api_key: string;
  api_secret: string;
  verify_tls: boolean;
  tls_ca_pem?: string | null;
  enabled: boolean;
  cluster_name?: string | null;
  policy_hierarchy_group_id?: string | null;
  // Ask the firewall once with these credentials before saving (the host page and the setup assistant do).
  verify_connection?: boolean;
}

export interface TlsProbe {
  pem: string;
  sha256: string;
  subject: string;
  issuer: string;
  self_signed: boolean;
  not_before: string;
  not_after: string;
  expired: boolean;
  san: string[];
}

export interface HostConnectionTest {
  reachable: "ok" | "failed";
  certificate: "ok" | "unchecked" | "failed" | "skipped";
  credentials: "ok" | "failed" | "unknown" | "skipped";
  rights: { name: string; state: "ok" | "missing" | "unknown" }[];
  reason: "unreachable" | "tls" | "credentials" | "forbidden" | "other" | null;
  can_connect: boolean;
}

export interface HostUpdate {
  name?: string;
  base_url?: string;
  /** Both together, for a new address (the saved key and secret belong to the old one). */
  api_key?: string;
  api_secret?: string;
  verify_tls?: boolean;
  tls_ca_pem?: string | null;
  clear_tls_pin?: boolean;
  enabled?: boolean;
  cluster_name?: string | null;
  clear_cluster_name?: boolean;
  policy_hierarchy_group_id?: string | null;
  clear_policy_hierarchy_group_id?: boolean;
  expected_version?: string;
}

export interface NetAddress {
  address: string;
  vhid: string | null;
  carp_status: string | null;
}

export interface NetInterface {
  device: string;
  identifier: string | null;
  description: string;
  status: string;
  enabled: boolean;
  is_physical: boolean;
  mtu: string | null;
  mac: string | null;
  media: string | null;
  vlan_tag: string | null;
  vlan_parent: string | null;
  ipv4_type: string | null;
  ipv6_type: string | null;
  addresses: NetAddress[];
  pending_action: string | null;
  assigned: boolean;
  is_management: boolean;
}

export interface NetVlan {
  uuid: string;
  parent: string;
  tag: string;
  pcp: string | null;
  description: string;
  device: string | null;
}

export interface NetVip {
  uuid: string;
  interface: string;
  interface_label: string;
  mode: string;
  address: string;
  vhid: string | null;
  advbase: string | null;
  advskew: string | null;
  description: string;
}

export interface NetGateway {
  uuid: string;
  name: string;
  description: string;
  interface: string;
  interface_label: string;
  ip_protocol: string;
  address: string;
  is_default: boolean;
  disabled: boolean;
  priority: string | null;
  status: string;
}

export interface NetRoute {
  uuid: string;
  network: string;
  gateway: string;
  description: string;
  disabled: boolean;
}

export type NetworkKind =
  | "vlan" | "vip" | "gateway" | "route" | "interface" | "dns_host" | "dhcp_host" | "kea_subnet" | "kea_reservation"
  | "tunable" | "cron_job" | "syslog_destination" | "gateway_group" | "lagg" | "bridge" | "loopback" | "gre" | "gif" | "vxlan"
  | "dns_forward" | "dns_dot" | "dhcp_range"
  | "dns_host_alias" | "dns_acl" | "dnsmasq_domain" | "unbound_settings" | "dnsmasq_settings" | "dns_dnsbl"
  | "kea_option" | "dnsmasq_option" | "dnsmasq_boot" | "dnsmasq_tag"
  | "kea_settings" | "kea_peer"
  | "kea_ctrl_agent"
  | "dhcrelay_relay" | "dhcrelay_dest" | "kea_ddns" | "kea_subnet_ddns";

export interface PingResult {
  target: string;
  sent: number;
  received: number;
  loss: string;
  min: number | null;
  avg: number | null;
  max: number | null;
  stddev: number | null;
  error: string | null;
}

export interface TracerouteResult {
  target: string;
  notice: string;
  hops: { ttl: string; address: string; host: string; as: string; probes: string; silent?: boolean }[];
}

export interface PortprobeResult {
  target: string;
  port: number;
  open: boolean;
  message: string;
}

export interface DnsLookupResult {
  name: string;
  records: Record<string, { answers: string[]; query_time: string; server: string }>;
}

export interface NetworkObjects {
  available: boolean;
  reason?: "forbidden";   // available=false because the API user lacks the OPNsense privilege (no reason: the version has no API)
  columns: string[];
  rows: Record<string, string>[];
}

export interface NetworkDifference {
  category: string;
  key: string;
  // sync_pending: the difference lies only on nodes that receive the section by HA sync (the next sync evens it out; no alarm)
  // sync_overdue: sync_pending for longer than the grace period (setting network_sync_grace_hours): the alarm is raised
  status: "missing" | "different" | "sync_pending" | "sync_overdue";
  /** deleted_on_source: the entry was the same on every node before and now exists only on a receiver (deleted on the sync source) */
  reason?: "deleted_on_source";
  /** since when the row has had this status (only when the periodic check has seen it before) */
  since?: string;
  present_on: string[];
  missing_from: string[];
  signatures: Record<string, string>;
  sync_receivers?: string[];
}

export interface ClusterNetworkDrift {
  name: string;
  hosts: string[];
  compared: string[];
  unreachable: string[];
  differences: NetworkDifference[];
  grace_hours?: number;
  /** host name -> id (1.46: the banner opens the sync of the source firewall) */
  host_ids?: Record<string, string>;
}

export interface HostSnapshot {
  uuid: string;
  name: string;
  active: string;
  size: string;
  created: string;
  mountpoint: string;
}
export type NetworkAction = "add" | "set" | "del";

export interface NetworkChangeRequest {
  kind: NetworkKind;
  action: NetworkAction;
  uuid?: string;
  fields: Record<string, string>;
}

/** RV29: does the object a dialog is about to create exist on a firewall already? same = same key and values; different = same key, `differs` names the fields. */
export interface NetworkExists {
  state: "same" | "different" | "absent" | "unknown";
  uuid?: string | null;
  differs: string[];
}

export interface NetworkRisk {
  code: string;
  params: Record<string, string>;
}

export interface NetworkChangePreview {
  token: string;
  kind: NetworkKind;
  action: NetworkAction;
  uuid: string | null;
  host_id: string;
  host_name: string;
  changes: { field: string; before: string | null; after: string | null }[];
  /** A readable name for a value of `changes` that is an id on the firewall: field -> value -> name (Kea reservation `subnet`: uuid -> network). */
  labels?: Record<string, Record<string, string>>;
  risks: NetworkRisk[];
  warnings: NetworkRisk[];
  blocks: NetworkRisk[];
  requires_acknowledgement: boolean;
  management_device: string | null;
  can_execute: boolean;
  /** DNS kinds only: the firewall's role in the HA config sync of Unbound (null for every other kind). */
  ha_sync?: { role: "source" | "receiver" | "none" | "unknown"; source_host: string | null } | null;
}

export interface NetworkChangeResult {
  status: string;
  uuid: string | null;
  verified: boolean;
  mismatches: string[];
  backup_id: string;
  /** RV30: the history entry of this change; the result dialog passes it as `undo_of` when the person takes the change back, so the history marks it as taken back. */
  event_id?: string | null;
  /** P2-12: only for a host override (A/AAAA); extra information, never part of `verified`. */
  live_check?: DnsLiveCheck | null;
  /** 1.46: the sync items whose partner does not have this change yet (this firewall is their source): the dialog says so and offers the sync. */
  ha_sync?: HaSyncHint[] | null;
  /** 1.47 (B-5): "ok" when the API of the firewall was checked after a runtime tunable and answered normally. */
  health?: string | null;
  /** 1.47 (B-5): a boot tunable: acts after the next reboot, nothing was checked. */
  reboot_needed?: boolean;
}

export type NetworkTemplate = Record<string, { value: string; options: { value: string; label: string; selected: boolean }[] | null }>;

export interface NetDnsHost {
  uuid: string;
  hostname: string;
  domain: string;
  record_type: string;
  server: string;
  enabled: boolean;
  description: string;
}

export interface NetDhcpHost {
  uuid: string;
  host: string;
  domain: string;
  ip: string;
  hwaddr: string;
  lease_time: string;
  description: string;
}

export interface NetKeaSubnet {
  uuid: string;
  subnet: string;
  pools: string;
  routers: string;
  dns_servers: string;
  description: string;
  /** null = the firewall's answer did not say. */
  option_data_autocollect?: boolean | null;
}

export interface NetKeaReservation {
  uuid: string;
  subnet: string;
  ip_address: string;
  hw_address: string;
  hostname: string;
  description: string;
}

export interface NetDhcpRange {
  uuid: string;
  interface: string;
  start_addr: string;
  end_addr: string;
  subnet_mask: string;
  lease_time: string;
  domain: string;
  nosync: boolean;
  description: string;
  ra_mode?: string;   // 1.46 V4: the router advertisement modes of an IPv6 range (comma separated), "" for none
}

export interface NetDnsForward {
  uuid: string;
  kind: "forward" | "dot";
  enabled: boolean;
  domain: string;
  server: string;
  port: string;
  verify: string;
  description: string;
}

export interface HostNetwork {
  host_id: string;
  host_name: string;
  interfaces: NetInterface[];
  vlans: NetVlan[];
  vips: NetVip[];
  gateways: NetGateway[];
  routes: NetRoute[];
  dns_hosts: NetDnsHost[];
  dhcp_hosts: NetDhcpHost[];
  kea_subnets: NetKeaSubnet[];
  kea_reservations: NetKeaReservation[];
  dhcp_ranges: NetDhcpRange[];
  dns_forwards?: NetDnsForward[];   // always sent by the backend since 1.44; optional here so older fixtures stay valid
  management_device: string | null;
  can_configure_interfaces: boolean;
  unavailable: string[];
}

export interface OrderRow {
  uuid: string;
  description: string;
  action: string;
  /** inet, inet6 or inet46 (IPv4+IPv6). */
  ipprotocol?: string | null;
  action_label: string;
  direction: string;
  direction_label: string;
  interface: string | null;
  interface_label: string | null;
  protocol: string | null;
  protocol_label: string | null;
  source_net: string;
  source_port: string | null;
  destination_net: string;
  destination_port: string | null;
  enabled: boolean;
  is_automatic: boolean;
  prio_group: string;
  sort_order: string;
  movable: boolean;
  /** central (an OPNexus rule), hierarchy (policy hierarchy), local (made by hand on this firewall), system (built in). */
  origin: "central" | "hierarchy" | "local" | "system";
  central_rule_id: string | null;
}

export interface OrderChange {
  id: string;
  host_id: string;
  host_name: string | null;
  rule_uuid: string;
  description: string;
  status: "pending" | "revert_failed" | "confirmed" | "reverted" | "failed";
  message: string | null;
  actor: string;
  created_at: string;
  revert_deadline: string | null;
}

export interface HostOrder {
  host_id: string;
  rows: OrderRow[];
  open: OrderChange[];
}

export interface LiveRule {
  uuid: string;
  description: string;
  action: string;
  /** inet, inet6 or inet46 (IPv4+IPv6). */
  ipprotocol?: string | null;
  action_label: string;
  direction: string;
  direction_label: string;
  interface: string | null;
  interface_label: string | null;
  protocol: string | null;
  protocol_label: string | null;
  source_net: string;
  source_port: string | null;
  destination_net: string;
  destination_port: string | null;
  enabled: boolean;
  is_automatic: boolean;
}

// Raw, untyped OPNsense search rows for the three NAT types' live-fetch
// endpoints — deliberately loose (Record, not a strict interface) since the
// three types have different field shapes (see nat_drift_service.py's
// module docstring for the exact, core-source-verified field names per
// type) and this is read-only display data, not a write payload.
export type NatLiveRow = Record<string, unknown>;
export interface NatLiveSplit {
  rules: NatLiveRow[];
  automatic_rules: NatLiveRow[];
}

export interface FirmwareInfo {
  product_id: string;
  product_version: string;
}

export interface InterfaceOption {
  name: string;
  label: string;
}

export interface AliasOption {
  name: string;
  type: string;
  description: string;
  content: string;
  enabled: boolean;
  managed?: boolean;   // OPNexus deploys this alias to the firewall
}

export interface BackupDiff {
  a: string;
  b: string;
  identical: boolean;
  added: number;
  removed: number;
  truncated: boolean;
  lines: string[];
}

export interface BackupSettings {
  scheduled_enabled: boolean;
  interval_hours: number;
  keep_count: number;
  offsite_enabled: boolean;
  last_run_at: string | null;
  last_offsite_ok_at: string | null;
  last_offsite_error: string | null;
  s3_endpoint: string | null;
  s3_region: string;
  s3_bucket: string | null;
  s3_prefix: string;
  s3_access_key: string | null;
  s3_path_style: boolean;
  s3_secret_set: boolean;
  passphrase_set: boolean;
  /** Fingerprint of what can be edited (R23): send it back as `expected_version`. */
  version?: string;
}

export type BackupSettingsUpdate = Partial<Pick<BackupSettings, "scheduled_enabled" | "interval_hours" | "keep_count" | "offsite_enabled" | "s3_endpoint" | "s3_region" | "s3_bucket" | "s3_prefix" | "s3_access_key" | "s3_path_style">> & {
  s3_secret_key?: string;
  clear_s3_secret?: boolean;
  passphrase?: string;
  /** The `version` of the settings this form was filled from (R23). */
  expected_version?: string;
};

/** Git export of the backups (1.47, A-11). The token and the SSH key are write-only: the server only says whether one is set. */
export type GitExportAuth = "none" | "token" | "ssh_key";
export interface GitExportHost {
  host_id: string;
  host_name: string;
  last_commit: string | null;
  last_commit_at: string | null;
  last_run_at: string | null;
  last_error: string | null;
  commits: number;
}
export interface GitExportSettings {
  enabled: boolean;
  remote_url: string | null;
  remote_branch: string;
  auth_kind: GitExportAuth;
  auth_user: string | null;
  token_set: boolean;
  ssh_key_set: boolean;
  last_run_at: string | null;
  last_ok_at: string | null;
  last_commits: number;
  last_error: string | null;
  push_pending: boolean;
  last_push_at: string | null;
  last_push_error: string | null;
  git_available: boolean;
  hosts: GitExportHost[];
  /** Fingerprint of what can be edited (R23): send it back as `expected_version`. */
  version: string;
  /** Only in the answer of a save: it moved the export to another server, so the stored token / SSH key were removed (they belong to the old server). */
  credentials_cleared?: boolean;
}
export type GitExportUpdate = Partial<Pick<GitExportSettings, "enabled" | "remote_branch" | "auth_kind">> & {
  /** Empty = no remote. */
  remote_url?: string;
  auth_user?: string;
  token?: string;
  clear_token?: boolean;
  ssh_key?: string;
  clear_ssh_key?: boolean;
  expected_version?: string;
};
export interface GitExportRun {
  enabled: boolean;
  hosts: number;
  committed: number;
  unchanged: number;
  skipped: number;
  failed: number;
  pushed: boolean | null;
  push_error: string | null;
  error: string | null;
}

export interface HostBackup {
  id: string;
  created_at: string;
  size: number;
}

export interface RestoreManifest {
  /** null for what the file does not hold (older stored previews say "unbekannt"). */
  hostname: string | null;
  domain: string | null;
  webgui_protocol: string | null;
  webgui_port: string | null;
  interfaces: { name: string; if: string | null }[];
  hasync_enabled: boolean;
  synchronize_to_ip: string | null;
  secret_fields_redacted: number;
}

export type RestoreStatus = "preview" | "handed_off" | "verified" | "cancelled";

export interface RestoreOperation {
  id: string;
  host_id: string;
  host_name: string;
  actor: string;
  backup_id: string;
  status: RestoreStatus;
  created_at: string;
  expires_at: string;
  manifest: RestoreManifest;
  warnings: string[];
  handed_off_at: string | null;
  confirmed_at: string | null;
  cancelled_at: string | null;
  message: string | null;
}

export type CertStatus = "valid" | "expiring_soon" | "expired" | "unknown";

export interface HostCertificate {
  uuid: string;
  refid: string;
  descr: string;
  common_name: string | null;
  issuer: string;
  valid_from: string | null;
  valid_to: string | null;
  days_until_expiry: number | null;
  status: CertStatus;
  in_use: boolean;
}

export interface HostCa {
  uuid: string;
  refid: string;
  descr: string;
  common_name: string | null;
  valid_from: string | null;
  valid_to: string | null;
  days_until_expiry: number | null;
  status: CertStatus;
}

export type DeploymentStatus = "success" | "error" | "pending" | "reverted" | "revert_failed";

export interface DeploymentResult {
  host_id: string;
  host_name: string;
  status: DeploymentStatus;
  message: string | null;
  revert_deadline: string | null;
}

export type RuleDirection = "in" | "out";
export type RuleAction = "pass" | "block" | "reject";

export interface Rule {
  id: string;
  description: string;
  interface: string;
  direction: RuleDirection;
  ipprotocol: string;
  protocol: string;
  action: RuleAction;
  source_net: string;
  source_port: string | null;
  destination_net: string;
  destination_port: string | null;
  enabled: boolean;
  log: boolean;
  placement: "end" | "top";
  created_at: string;
  updated_at: string;
  target_host_ids: string[];
  target_group_ids: string[];
  workflow_state: "attention" | "pending" | "cleanup" | "unassigned" | "disabled" | "draft" | "synced";
  workflow_counts: { targets: number; active_targets: number; changes: number; pending: number; errors: number; retained: number };
  effective_host_ids: string[];
  deployments: DeploymentResult[];
  /** R22: owner, ticket, review date and expiry; null while the rule lifecycle is off (and for a rule without any data). */
  lifecycle?: RuleLifecycle | null;
  /** B-1b: true when OPNexus manages the categories of this rule (then `category_ids` is exactly what the firewall gets). */
  categories_managed?: boolean;
  category_ids?: string[];
}

export interface RuleCreate {
  description: string;
  interface: string;
  direction: RuleDirection;
  ipprotocol: string;
  protocol: string;
  action: RuleAction;
  source_net: string;
  source_port: string | null;
  destination_net: string;
  destination_port: string | null;
  enabled: boolean;
  log?: boolean;
  placement?: "end" | "top";
  target_host_ids: string[];
  target_group_ids: string[];
  /** B-1b: null/missing = OPNexus does not manage the categories (nothing is sent); a list, also an empty one, = exactly these. */
  category_ids?: string[] | null;
}

export interface UnmanagedRule {
  uuid: string;
  description: string;
  interface: string;
  interface_label: string;
  /** Interface roles this firewall has assigned to that interface (offered as "adopt as role"). */
  interface_roles: string[];
  direction: string;
  action: string;
  /** inet, inet6 or inet46 (IPv4+IPv6). */
  ipprotocol?: string | null;
  protocol: string;
  source_net: string;
  source_port: string;
  destination_net: string;
  destination_port: string;
  enabled: boolean;
  log: boolean;
  adoptable: boolean;
  reasons: string[];
  /** B-1b: the names of the categories the live rule carries, and ["categories"] when they cannot be matched (they then stay as they are). */
  categories?: string[];
  kept?: string[];
  /** Existing central rules equal to this one (resolved for the host); first = preferred. */
  matches: LinkTarget[];
  /** Same description, different content: shown as a hint with the differing fields, never linked. */
  similar: LinkTarget[];
  linkable: boolean;
}

export interface LinkDiff {
  /** Model field or "variables" (a {{VARIABLE}} of the central object has no value on this host). */
  field: string;
  central: string;
  live: string;
}

/** An existing central object a live object could be linked to (exact match) or resembles (diff). */
export interface LinkTarget {
  id: string;
  name: string;
  targets: string[];
  diff: LinkDiff[];
  /** Alias only: nothing but these differs, linkable once a side is chosen for each. */
  choose?: LinkChoiceField[];
  /** Alias only: the categories differ and the firewall carries these, which OPNexus cannot represent: not linkable. */
  categories_blocked?: string[];
  /** Waits for a confirmation: not linkable right now. */
  busy?: boolean;
}

export type DescriptionSource = "central" | "firewall";
export type CategoriesSource = "central" | "firewall";
export type LinkChoiceField = "description" | "categories";

export type AdoptKind = "aliases" | "port-forward" | "one-to-one" | "outbound-nat" | "npt" | "categories";

/** An alias / NAT rule found live on a host that OPNexus does not manage yet. */
export interface UnmanagedObject {
  /** Interface roles this firewall has assigned to the object's interface (NAT kinds). */
  interface_roles: string[];
  uuid: string;
  title: string;
  enabled: boolean;
  adoptable: boolean;
  /** Not adoptable alone yet, but in the same "adopt all" run (an alias whose referenced aliases come first). */
  bulk_adoptable: boolean;
  reasons: string[];
  reason_details: Record<string, string>;
  /** Settings OPNexus does not manage that stay untouched on the firewall. */
  kept: string[];
  info: Record<string, string>;
  matches: LinkTarget[];
  similar: LinkTarget[];
  linkable: boolean;
  /** What "adopt all with linking" does with it: link to its twin, adopt as new, or leave it. */
  bulk_action: "link" | "new" | "skip" | null;
}

export type AssistantKind = "category" | "alias" | "port_forward" | "one_to_one" | "outbound_nat" | "npt" | "rule";

export interface AssistantItem extends UnmanagedObject {
  choice: "new" | "link" | "skip";
  link_to: string | null;
  why: "several_twins" | "similar" | "description_only" | "categories_only" | "description_categories" | "twin_busy" | "needs_reference" | null;
}

export interface AssistantSection {
  kind: AssistantKind;
  items: AssistantItem[];
  error_code: string | null;
  error_params: Record<string, string>;
}

export interface AssistantOverview {
  host_id: string;
  host_name: string;
  cluster_name: string | null;
  peers: string[];
  sections: AssistantSection[];
}

export interface AssistantChoice {
  kind: AssistantKind;
  uuid: string;
  action: "new" | "link";
  link_to?: string;
  description_from?: DescriptionSource;
  categories_from?: CategoriesSource;
  interface_role?: string;
}

export interface AssistantResult {
  kind: AssistantKind;
  uuid: string;
  title: string;
  outcome: "adopted" | "linked" | "failed";
  reasons: string[];
  reason_details: Record<string, string>;
  error_code: string | null;
  error_params: Record<string, string>;
}

export interface AdoptAllResult {
  adopted: { uuid: string; title: string; id: string; linked: boolean }[];
  skipped: { uuid: string; title: string; reasons: string[]; reason_details: Record<string, string> }[];
}

export type PolicyAliasType = "host" | "network" | "port" | "networkgroup" | "mac" | "asn" | "geoip" | "url" | "urltable";
export type IpVersion = "IPv4" | "IPv6";

export interface AliasUsage {
  total: number; truncated: boolean;
  items: { kind: "rule" | "port_forward" | "one_to_one" | "outbound_nat" | "hierarchy_rule" | "alias"; id: string; name: string; fields: string[] }[];
}
export interface PolicyAlias {
  id: string;
  name: string;
  type: PolicyAliasType;
  content: string;
  description: string;
  enabled: boolean;
  created_at: string;
  updated_at: string;
  target_host_ids: string[];
  target_group_ids: string[];
  policy_hierarchy_group_id: string | null;
  workflow_state: "attention" | "pending" | "cleanup" | "unassigned" | "disabled" | "draft" | "synced";
  workflow_counts: { targets: number; active_targets: number; changes: number; pending: number; errors: number; retained: number };
  effective_host_ids: string[];
  deployments: DeploymentResult[];
  categories_managed?: boolean;
  category_ids?: string[];
  proto?: IpVersion[] | null;
  update_days?: number | null;
}

export interface PolicyAliasCreate {
  name: string;
  type: PolicyAliasType;
  content: string;
  description: string;
  enabled: boolean;
  target_host_ids: string[];
  target_group_ids: string[];
  policy_hierarchy_group_id: string | null;
  category_ids?: string[] | null;
  proto?: IpVersion[] | null;          // geoip and asn
  update_days?: number | null;         // urltable
}

export interface GeoIpStatus { host_id: string; host_name: string; state: "ready" | "missing" | "not_downloaded" | "unknown"; address_count: number | null; timestamp: string | null }
export interface AliasLoadedCheck {
  host_id: string; host_name: string; entries: number | null;
  hits: { who: "opnexus" | "you" | "management"; address: string }[];
  checked: string[]; unchecked: string[];
}
export interface BlocklistEntry { id: string; address: string; reason: string; created_by: string; created_at: string; expires_at: string | null; active_on: number }
export interface BlocklistHost {
  host_id: string; host_name: string; enabled: boolean; status: DeploymentResult["status"] | null;
  revert_deadline: string | null; message: string | null; missing: string[]; extra: string[];
}
export interface BlocklistRule { id: string; ipprotocol: string; interface: string; enabled: boolean; description: string; deployments: DeploymentResult[] }
export interface Blocklist {
  configured: boolean; max_entries: number; alias: { id: string; name: string } | null;
  entries: BlocklistEntry[]; hosts: BlocklistHost[]; rules: BlocklistRule[];
}
export interface BlocklistWarning { code: "private" | "connected" | "unreadable" | "source_unknown"; host?: string }
export interface BlocklistShadow { host_id: string; host_name: string; readable: boolean; rolled_out: boolean; rules: { description: string; section: string; source: string }[] }

export interface PolicyAliasRevision {
  id: string;
  created_at: string;
  note: string;
  snapshot: PolicyAliasCreate;
}

// Zentrale Log-Suche/Dashboards: OPNexus now persists ingested firewall
// log lines itself (see backend/app/services/log_ingest_service.py) and
// searches/aggregates server-side instead of live-fetching+merging in the
// browser — see frontend/app/logs/page.tsx.
export interface LogSearchEntry {
  id: string;
  host_id: string;
  timestamp: string;
  action: string | null;
  interface: string | null;
  direction: string | null;
  protocol: string | null;
  source_net: string | null;
  source_port: string | null;
  destination_net: string | null;
  destination_port: string | null;
  label: string | null;
  /** The OPNexus rule behind this line (R17), when its id matches a rule OPNexus deployed on that firewall. */
  rule?: { kind: "rule" | "hierarchy"; id: string; name: string } | null;
}

export interface LogSearchResult {
  total: number;
  offset: number;
  limit: number;
  items: LogSearchEntry[];
}

export interface LogSearchParams {
  src?: string;
  dst?: string;
  port?: number | "";
  host_id?: string;
  cluster_name?: string;
  q?: string;
  action?: string;
  interface?: string;
  protocol?: string;
  since?: string;
  until?: string;
  offset?: number;
  limit?: number;
}

export interface LogStatCount {
  value: string;
  count: number;
}

export interface LogStats {
  by_action: Record<string, number>;
  by_interface: Record<string, number>;
  top_blocked_sources: LogStatCount[];
  top_destination_ports: LogStatCount[];
}

export interface LogFilterOptions {
  actions: string[];
  interfaces: string[];
  protocols: string[];
}

/** The key of a role: admin, operator, read_only or a custom role's key (R29). */
export type UserRole = string;

export interface NotificationTestDraft {
  webhook_url?: string; webhook_signing_secret?: string;
  smtp_host?: string; smtp_port?: number; smtp_security?: SmtpSecurity; smtp_username?: string; smtp_password?: string;
  smtp_from_address?: string; smtp_to_addresses?: string[];
}

export interface AuthState {
  authenticated: boolean;
  username?: string;
  role?: UserRole;
  /** The name of the role as a person gave it (a custom role), else the key. */
  role_name?: string;
  /** What the account (narrowed by its token) may do; the server decides again on every request. */
  permissions?: string[];
  read_only?: boolean;
  /** A second factor is mandatory and this account has none yet: only the set-up page works. */
  second_factor_setup_required?: boolean;
}

export interface PermissionInfo { name: string; area: string; tier: "read" | "prepare" | "deploy" | "admin"; secret: boolean; admin_only: boolean }

export interface RoleInfo {
  key: string; name: string; description: string; builtin: boolean; permissions: string[];
  accounts: number; sso_groups: number; updated_at: string | null; updated_by: string;
  /** Fingerprint of what can be edited (R23): send it back as `expected_version`. */
  version?: string;
}

export type TokenScope = "read" | "deploy" | "admin";

export interface ApiToken {
  id: string;
  name: string;
  scope: TokenScope;
  prefix: string;
  owner: string;
  created_at: string;
  expires_at: string | null;
  last_used_at: string | null;
  last_used_ip: string | null;
}

export type Severity = "critical" | "high" | "medium" | "low" | "info";

export interface ComplianceFinding {
  id: string;
  severity: Severity;
  passed: boolean | null;
  params: { count?: number; examples?: string[]; reason?: string; protocol?: string; age_days?: number | null };
}

export interface RuleHit {
  rule_uuid: string;
  description: string;
  enabled: boolean;
  state: "used" | "unused" | "collecting" | "disabled";
  packets: number;
  bytes: number;
  last_hit_at: string | null;
  first_seen_at: string;
}

export interface ComplianceHost {
  host_id: string;
  host_name: string;
  cluster_name: string | null;
  enabled: boolean;
  checked_at: string | null;
  score: number | null;
  grade: "good" | "fair" | "poor" | null;
  error: "unreachable" | "invalid_config" | null;
  counts: Record<Severity, number> | null;
  findings?: ComplianceFinding[];
}

export interface WebCertInfo {
  subject: string; issuer: string; not_after: string; days_left: number | null; names: string[]; fingerprint: string; uncovered: string[];
}
export interface WebCertStatus extends WebCertInfo {
  mode: string; source: "custom" | "all" | "per-address"; custom_not_served: boolean;
}
export interface WebCertJob {
  id: string; verb: "install" | "remove"; state: "running" | "succeeded" | "failed"; started_at: string; finished_at: string | null; exit_code: number | null;
}
/** What the updater knows about the proxy's certificate; `available: false` when the updater is not enabled or does not answer. */
export interface WebCertState {
  available: boolean; reason?: string; status?: WebCertStatus | null; error?: string | null; job?: WebCertJob | null; log?: string[]; ha_role?: string | null;
}

export interface GuiAccessSettings {
  enabled: boolean;
  idle_timeout_minutes: number;
  absolute_timeout_minutes: number;
  slot_count: number;
  available: boolean;
  unavailable_reasons: string[];
  slots: number[];
  updated_by: string | null;
  updated_at: string | null;
  /** Fingerprint of what can be edited (R23): send it back as `expected_version`. */
  version?: string;
}

export type GuiAccessUpdate = Pick<GuiAccessSettings, "enabled" | "idle_timeout_minutes" | "absolute_timeout_minutes" | "slot_count"> & { expected_version?: string };

export interface GuiTicket {
  url: string;
  slot: number;
  expires_in: number;
}

export interface AuditExportSettings {
  syslog_enabled: boolean;
  syslog_host: string | null;
  syslog_port: number;
  syslog_protocol: "udp" | "tcp" | "tls";
  webhook_enabled: boolean;
  webhook_url: string | null;
  webhook_signing_secret_set: boolean;
  last_success_at: string | null;
  last_error: string | null;
  last_error_at: string | null;
  /** Fingerprint of what can be edited (R23): send it back as `expected_version`. */
  version?: string;
}

export type AuditExportUpdate = Partial<Omit<AuditExportSettings, "webhook_signing_secret_set" | "last_success_at" | "last_error" | "last_error_at" | "version">> & {
  webhook_signing_secret?: string;
  clear_webhook_signing_secret?: boolean;
  expected_version?: string;
};

export interface OidcSettings {
  enabled: boolean;
  display_name: string;
  issuer: string | null;
  client_id: string | null;
  client_secret_set: boolean;
  scopes: string;
  groups_claim: string;
  admin_group: string | null;
  operator_group: string | null;
  read_only_group: string | null;
  /** Group -> role, first match wins (R29). Replaces the three fields above, which follow it. */
  role_mappings?: OidcRoleMapping[];
  /** Fingerprint of what can be edited (R23): send it back as `expected_version`. */
  version?: string;
}

export interface OidcRoleMapping { group: string; role: string }

export type OidcSettingsUpdate = Partial<Omit<OidcSettings, "client_secret_set" | "version">> & { client_secret?: string; clear_client_secret?: boolean; expected_version?: string };

export interface OverlaySettings {
  enabled: boolean;
  endpoint: string | null;
  subnet: string;
  listen_port: number;
  hub_public_key: string | null;
  hub_address: string;
  hub_state: "running" | "stale" | "absent";
  /** Fingerprint of what can be edited (R23): send it back as `expected_version`. */
  version?: string;
}

export interface OverlayPeer {
  id: string;
  name: string;
  ip: string;
  public_key: string | null;
  host_id: string | null;
  host_name: string | null;
  connected: boolean;
  last_handshake_at: string | null;
  rx_bytes: number;
  tx_bytes: number;
  remote_endpoint: string | null;
  /** Fingerprint of what can be edited (R23): send it back as `expected_version`. */
  version?: string;
}

export interface OverlayInstructions {
  hub_public_key: string;
  endpoint: string | null;
  tunnel_address: string;
  allowed_ips: string;
  psk: string;
  keepalive: number;
  hub_ip: string;
  host_url: string;
}

export interface HostVariable {
  name: string;
  value: string | null;
  used_by: { kind: string; id: string; label: string }[];
  missing: boolean;
  /** An interface role (IF_NAME): its value is this firewall's interface identifier. */
  role: boolean;
}

export interface InterfaceRole {
  name: string;
  hosts: Record<string, string>;
}

export interface User {
  id: string;
  username: string;
  role: UserRole;
  created_at: string;
  last_login_at: string | null;
  totp_enabled?: boolean;
  auth_source?: "local" | "oidc";
  /** Fingerprint of what can be edited (R23): send it back as `expected_version`. */
  version?: string;
}

export interface LoginResult extends AuthState {
  previous_login_at?: string | null;
  previous_login_ip?: string | null;
  failed_attempts_since_last_login?: number;
  session_expires_at?: string;
}

// IPsec-VPN-Management (Site-to-Site, PSK) — see
// backend/app/services/ipsec_deploy_service.py's module docstring for the
// full field/endpoint verification and the deliberately simpler status
// model (only "success"/"error", no pending/confirm/auto-revert window —
// an IPsec reconfigure can sever the very management path OPNexus would
// need to auto-revert it, so this app never pretends to have a safety net
// here). pre_shared_key is write-only: never returned by the API, only
// pre_shared_key_set (whether one has been configured).
export type IkeVersion = "ike" | "ikev1" | "ikev2";

export interface IpsecTunnelBase {
  description: string;
  local_address: string;
  remote_address: string;
  ike_version: IkeVersion;
  proposal: string;
  local_identity: string;
  remote_identity: string;
  local_networks: string;
  remote_networks: string;
  esp_proposal: string;
  enabled: boolean;
  target_host_ids: string[];
  target_group_ids: string[];
}

export interface IpsecTunnelCreate extends IpsecTunnelBase {
  pre_shared_key: string;
}

export type IpsecDeploymentStatus = "success" | "error";

export interface IpsecDeploymentResult {
  host_id: string;
  host_name: string;
  status: IpsecDeploymentStatus;
  message: string | null;
}

export interface IpsecTunnel extends IpsecTunnelBase {
  id: string;
  pre_shared_key_set: boolean;
  created_at: string;
  updated_at: string;
  effective_host_ids: string[];
  workflow_state: "attention" | "cleanup" | "unassigned" | "disabled" | "draft" | "synced";
  workflow_counts: { targets: number; active_targets: number; changes: number; errors: number; retained: number };
  deployments: IpsecDeploymentResult[];
}

export interface IpsecTunnelRevision {
  id: string;
  created_at: string;
  note: string;
  snapshot: IpsecTunnelBase & { pre_shared_key_set: boolean };
}

export interface IpsecPreview {
  token: string;
  can_deploy: boolean;
  basis: string;
  warnings: string[];
  hosts: {
    host_id: string; host_name: string; action: string; status: string | null; message: string | null;
    can_remove: boolean; blocked?: boolean; changes: { field: string; before: unknown; after: unknown }[];
  }[];
}

// OpenVPN instance management — see
// backend/app/services/openvpn_deploy_service.py's module docstring for
// the full field/endpoint verification, why tls_key hardening is optional
// rather than a PSK-equivalent sole auth mechanism, and the deliberately
// simpler status model (only "success"/"error", no pending/confirm/
// auto-revert — same rationale as IPsec: an OpenVPN reconfigure can sever
// the very management path OPNexus would need to auto-revert it).
// cert_refs/ca_refs are per-host maps ({host_id: uuid}) since a
// certificate's UUID is host-local — see the same module docstring.
// tls_key_material is write-only: never returned by the API, only
// tls_key_material_set (whether one has been configured).
export type OpenVpnRole = "server" | "client";
export type OpenVpnProto = "udp" | "tcp";
export type OpenVpnTlsKeyMode = "auth" | "crypt";

export interface OpenVpnInstanceBase {
  description: string;
  role: OpenVpnRole;
  proto: OpenVpnProto;
  port: string;
  local: string;
  remote: string;
  server_network: string;
  cert_refs: Record<string, string>;
  ca_refs: Record<string, string>;
  tls_key_enabled: boolean;
  tls_key_mode: OpenVpnTlsKeyMode;
  enabled: boolean;
  target_host_ids: string[];
  target_group_ids: string[];
}

export interface OpenVpnInstanceCreate extends OpenVpnInstanceBase {
  tls_key_material?: string | null;
}

export type OpenVpnDeploymentStatus = "success" | "error";

export interface OpenVpnDeploymentResult {
  host_id: string;
  host_name: string;
  status: OpenVpnDeploymentStatus;
  message: string | null;
}

export interface OpenVpnInstance extends OpenVpnInstanceBase {
  id: string;
  tls_key_material_set: boolean;
  created_at: string;
  updated_at: string;
  effective_host_ids: string[];
  workflow_state: "attention" | "cleanup" | "unassigned" | "disabled" | "draft" | "synced";
  workflow_counts: { targets: number; active_targets: number; changes: number; errors: number; retained: number };
  deployments: OpenVpnDeploymentResult[];
}

export interface OpenVpnInstanceRevision {
  id: string;
  created_at: string;
  note: string;
  snapshot: OpenVpnInstanceBase & { tls_key_material_set: boolean };
}

export interface OpenVpnPreview {
  token: string;
  can_deploy: boolean;
  basis: string;
  warnings: string[];
  hosts: {
    host_id: string; host_name: string; action: string; status: string | null; message: string | null;
    can_remove: boolean; changes: { field: string; before: unknown; after: unknown }[];
  }[];
}

// WireGuard tunnel management — see
// backend/app/services/wireguard_deploy_service.py's module docstring for
// the full field/endpoint verification, the entity-shape decision (one
// Server + exactly one Peer per tunnel, mirroring how the real object
// model's denormalized peer<->server linkage is handled at deploy time),
// and the deliberately simpler status model (only "success"/"error", no
// pending/confirm/auto-revert — same rationale as IPsec/OpenVPN: a
// WireGuard reconfigure can sever the very management path OPNexus would
// need to auto-revert it).
// server_private_key/peer_psk_material are write-only: never returned by
// the API, only server_private_key_set/peer_psk_set (whether material has
// been configured).
export interface WireguardTunnelBase {
  server_name: string;
  server_public_key: string;
  listen_port: string;
  server_tunnel_address: string;
  dns: string;
  mtu: string;
  peer_name: string;
  peer_public_key: string;
  peer_psk_enabled: boolean;
  peer_allowed_ips: string;
  peer_endpoint_address: string;
  peer_endpoint_port: string;
  peer_keepalive: string;
  enabled: boolean;
  target_host_ids: string[];
  target_group_ids: string[];
}

export interface WireguardTunnelCreate extends WireguardTunnelBase {
  server_private_key: string;
  peer_psk_material?: string | null;
}

export type WireguardDeploymentStatus = "success" | "error";

export interface WireguardDeploymentResult {
  host_id: string;
  host_name: string;
  status: WireguardDeploymentStatus;
  message: string | null;
}

export interface WireguardTunnel extends WireguardTunnelBase {
  id: string;
  server_private_key_set: boolean;
  peer_psk_set: boolean;
  created_at: string;
  updated_at: string;
  effective_host_ids: string[];
  workflow_state: "attention" | "cleanup" | "unassigned" | "disabled" | "draft" | "synced";
  workflow_counts: { targets: number; active_targets: number; changes: number; errors: number; retained: number };
  deployments: WireguardDeploymentResult[];
}

export interface WireguardTunnelRevision {
  id: string;
  created_at: string;
  note: string;
  snapshot: WireguardTunnelBase & { server_private_key_set: boolean; peer_psk_set: boolean };
}

export interface WireguardPreview {
  token: string;
  can_deploy: boolean;
  basis: string;
  warnings: string[];
  hosts: {
    host_id: string; host_name: string; action: string; status: string | null; message: string | null;
    can_remove: boolean; blocked?: boolean; changes: { field: string; before: unknown; after: unknown }[];
  }[];
}

// Trust-Store (ManagedCertificate) + ACME (AcmeAccount,
// AcmeCertificateRequest) certificate management — see
// backend/app/services/managed_certificate_service.py / acme_service.py's
// module docstrings for the full field/endpoint verification. Both are
// deliberately PER-HOST (a plain host_id, no target_host_ids/
// target_group_ids the way IPsec/OpenVPN/WireGuard have) — caref/account/
// validationMethod UUIDs are host-local, not portable across hosts (see
// the plan / README). Trust-Store pushes need NO warning gate in the UI
// (no restart/lockout-shaped risk exists — confirmed against
// opnsense/core#9399). ACME's register/sign DO get a two-step warning
// gate (AcmeActionConfirm.tsx) for a DIFFERENT reason than the VPN
// features' no-rollback warning: they reach a REAL external CA and count
// against its rate limits, not a connectivity-loss risk.
export type DeployStatus = "draft" | "success" | "error";
export type CertAction = "import" | "internal" | "external" | "sign_csr" | "import_csr" | "reissue" | "manual";
// Curated subset of Trust/Cert.xml's key_type OptionValues.
export type CertKeyType = "2048" | "3072" | "4096" | "prime256v1" | "secp384r1" | "secp521r1";
export type CertDigest = "sha1" | "sha224" | "sha256" | "sha384" | "sha512";
export type CertType = "usr_cert" | "server_cert" | "combined_server_client" | "v3_ca";

export interface ManagedCertificateBase {
  host_id: string;
  action: CertAction;
  description: string;
  commonname: string;
  country: string;
  state: string;
  city: string;
  organization: string;
  email: string;
  key_type: CertKeyType;
  digest: CertDigest;
  cert_type: CertType;
  lifetime: number;
  caref: string | null;
  csr_payload: string | null;
  crt_payload: string | null;
}

export interface ManagedCertificateCreate extends ManagedCertificateBase {
  // Only meaningful for action="import" — write-only, never returned by
  // the API (only private_key_set is).
  private_key?: string | null;
}

export interface ManagedCertificate extends ManagedCertificateBase {
  id: string;
  private_key_set: boolean;
  opnsense_uuid: string | null;
  status: DeployStatus;
  message: string | null;
  deployed_at: string | null;
  created_at: string;
  updated_at: string;
  /** The firewall holds exactly this certificate (nothing to roll out); `nothing_to_change`: the roll-out just made found nothing to do. */
  in_sync?: boolean;
  nothing_to_change?: boolean;
}

// ca OptionValues verified against AcmeClient.xml.
export type AcmeCA =
  | "letsencrypt" | "letsencrypt_test" | "zerossl" | "buypass" | "buypass_test" | "google" | "google_test" | "sslcom" | "custom";

export interface AcmeAccountBase {
  host_id: string;
  name: string;
  description: string;
  email: string;
  ca: AcmeCA;
  custom_ca: string;
  eab_kid: string;
  enabled: boolean;
}

export interface AcmeAccountCreate extends AcmeAccountBase {
  // Write-only External-Account-Binding HMAC — never returned, only
  // eab_hmac_set is.
  eab_hmac?: string | null;
}

export interface AcmeAccount extends AcmeAccountBase {
  id: string;
  eab_hmac_set: boolean;
  opnsense_uuid: string | null;
  status: DeployStatus;
  message: string | null;
  deployed_at: string | null;
  // Outcome of the last `register` trigger (a REAL external-CA call) —
  // orthogonal to `status` (the local config-write outcome).
  register_status: string | null;
  register_message: string | null;
  register_at: string | null;
  created_at: string;
  updated_at: string;
}

// keyLength OptionValues are PREFIXED on the wire (key_4096, not 4096) —
// verified against AcmeClient.xml, see AcmeCertificateRequest's backend
// docstring for why this is a real field-shape trap.
export type AcmeKeyLength = "key_2048" | "key_3072" | "key_4096" | "key_ec256" | "key_ec384";

export interface AcmeCertificateRequestBase {
  host_id: string;
  name: string;
  // Comma-separated (OPNsense's own CSVListField convention), not a
  // sub-array.
  alt_names: string;
  account_id: string;
  // Plain, OPNexus-unvalidated UUID the operator types in themselves —
  // DNS-provider validation config is entirely out of v1 scope, see
  // README.
  validation_ref: string;
  key_length: AcmeKeyLength;
  ocsp: boolean;
  auto_renewal: boolean;
  // DAYS SINCE LAST ISSUANCE, NOT days-before-expiry — see the form
  // label in AcmeCertificateForm.tsx and the README.
  renew_interval: number;
  enabled: boolean;
}

export type AcmeCertificateRequestCreate = AcmeCertificateRequestBase;

export interface AcmeCertificateRequest extends AcmeCertificateRequestBase {
  id: string;
  opnsense_uuid: string | null;
  status: DeployStatus;
  message: string | null;
  deployed_at: string | null;
  // Outcome of the last `sign` trigger. "triggered" means the
  // ASYNCHRONOUS issuance was accepted, NOT that it succeeded — the real
  // result only shows up in remote_status_code/remote_status_last_update/
  // remote_last_update after a poll.
  sign_status: string | null;
  sign_message: string | null;
  sign_triggered_at: string | null;
  remote_status_code: number | null;
  remote_status_last_update: string | null;
  remote_last_update: string | null;
  created_at: string;
  updated_at: string;
}

export interface SearchHit {
  category: string;
  id: string;
  title: string;
  subtitle: string | null;
  /** Addresses only: the kind of source as a code; the palette translates it. */
  source?: string | null;
  href: string;
}

export interface VersionCheck {
  enabled: boolean;
  current: string;
  latest: string | null;
  update_available: boolean;
  release_url: string | null;
  checked_at: string | null;
  error: string | null;
}

export interface UpdaterJob {
  id: string;
  action: "update" | "rollback";
  target: string | null;
  state: "running" | "succeeded" | "failed" | "rolled_back";
  started_at: string;
  finished_at: string | null;
  exit_code: number | null;
  from_version: string | null;
}

export type SystemSetting = {
  key: string;
  group: "security" | "operation" | "monitoring" | "notifications" | "integrations";
  kind: "int" | "float" | "bool" | "secret_url" | "pem" | "list";
  unit: string;
  min: number | null;
  max: number | null;
  value: number | string | boolean | string[] | null;
  default: number | boolean | string[] | null;
  /** default: built-in value; ui: changed here; server: set in the server's .env (read-only here) */
  source: "default" | "ui" | "server";
  env: string | null;
  is_set?: boolean;
};
/** What the resource samples take on disk, and about how much at the saved settings (null: nothing to estimate from yet). */
export interface SampleStorage { used_bytes: number; samples: number; oldest_at: string | null; expected_bytes: number | null; disk_free_bytes: number | null; disk_total_bytes: number | null; }
export type UpdateCheckSettings = { enabled: boolean; feed_url: string; managed_by_server: boolean; version?: string };
export interface UpdaterStatus {
  /** false = Updater nicht aktiviert/erreichbar (`reason` sagt warum). */
  available: boolean;
  reason: "not_enabled" | "unreachable" | "unauthorized" | null;
  mode: "release" | "local" | null;
  current: string;
  latest: string | null;
  update_available: boolean;
  release_url: string | null;
  feed_enabled: boolean;
  feed_error: string | null;
  checked_at: string | null;
  can_update: boolean;
  major_change: boolean;
  job: UpdaterJob | null;
  phases: string[];
  log: string[];
  services: Record<string, string>;
  rollback_available: boolean;
  rollback_loses_data: boolean;
  rollback_version: string | null;
  active_rollouts?: number;
  /** One node of an HA pair: updates and rollbacks by click are disabled (use `opnexus ha update` on the server). */
  ha?: boolean;
}

/** Read-only state of the HA pair (GET /system/ha); `configured: false` = this installation is not part of a pair. */
export interface HaAgent {
  available: boolean;
  paired: boolean;
  peer: string | null;
  peer_reachable: boolean | null;
  role: string | null;
  job: StandbyJob | null;
}

export type HaAction = "sync" | "switch" | "rebuild" | "dissolve" | "dissolve_local";

export interface HaInitBody {
  code: string;
  vip: string;
  password?: string;
  node?: string;
  peer_node?: string;
  node_ip?: string;
  vip_dev?: string;
  check?: boolean;
}

export interface HaStatus {
  configured: boolean;
  agent?: HaAgent;
  node?: string;
  peer_ip?: string;
  vip?: string | null;
  db_role?: "primary" | "replica" | null;
  backend_role?: string;
  split_brain?: boolean;
  epoch?: number;
  primary_node?: string | null;
  promoted_at?: string | null;
  last_sync_at?: string | null;
  sync_age_seconds?: number | null;
  replication?: { state: string | null; lag_bytes: number | null; lag_seconds: number | null };
  slot?: { present: boolean; active: boolean | null; wal_status: string | null; retained_bytes: number | null; limit_bytes: number | null };
  peer?: { reachable: boolean; role: string | null; epoch: number | null };
}

export interface StandbyStatus {
  username: string;
  node: string;
  peer_ip: string;
  vip: string | null;
  epoch: number;
  primary_node: string | null;
  replication: { state: string | null; lag_bytes: number | null; lag_seconds: number | null };
  last_replay_age_seconds: number | null;
  sync_age_seconds: number | null;
  secrets: { complete: boolean; hosts: string[]; totp: string[] };
  partner: { agent: boolean | null; health: { role: string; epoch: number } | null };
  promote: { mode: "normal" | "force" | "refused" | "unavailable"; force_sentence: string; force_sentence_en: string };
  job: StandbyJob | null;
}

export interface StandbyJob {
  id?: string;
  verb?: string;
  state: "running" | "succeeded" | "failed";
  exit_code?: number | null;
  started_at?: string;
  finished_at?: string | null;
}

/** Query string of the fleet reads of the plugin and IDS pages: `?cluster=...&fresh=1`, empty when neither is set. */
function fleetQuery(cluster?: string, fresh = false): string {
  const params = new URLSearchParams();
  if (cluster) params.set("cluster", cluster);
  if (fresh) params.set("fresh", "1");
  const text = params.toString();
  return text ? `?${text}` : "";
}

/** `?host_ids=a&host_ids=b` for a wave (a subset of the targets); nothing for all of them. */
function hostQuery(hostIds?: string[]): string {
  if (!hostIds || hostIds.length === 0) return "";
  const q = new URLSearchParams();
  hostIds.forEach((id) => q.append("host_ids", id));
  return `?${q}`;
}

export const api = {
  standbyLogin: (body: { username: string; password: string; totp_code?: string }) =>
    request<{ username: string; expires_in: number }>("/ha/standby/login", { method: "POST", body: JSON.stringify(body) }),
  health: () => request<{ status: string; role: string; epoch: number; node: string | null }>("/health"),
  standbyLogout: () => request<{ ok: boolean }>("/ha/standby/logout", { method: "POST" }),
  standbySession: () => request<{ username: string }>("/ha/standby/session"),
  standbyStatus: () => request<StandbyStatus>("/ha/standby/status"),
  standbyPromote: (body: { force?: boolean; confirm?: string }) => request<{ job: StandbyJob }>("/ha/standby/promote", { method: "POST", body: JSON.stringify(body) }),
  standbyJob: () => request<{ job: StandbyJob | null; log: string[] }>("/ha/standby/promote/job"),
  search: (q: string, options?: RequestInit) => request<SearchHit[]>(`/search?${new URLSearchParams({ q })}`, options),
  settings: () => request<AppSettings>("/settings"),
  saveSettings: (partial:{theme?:Theme;language?:Language;setup_done?:boolean}) => request<AppSettings>("/settings",{method:"PUT",body:JSON.stringify(partial)}),
  /** The dashboard layout of this account (own > role > everyone > factory), A-15. */
  dashboardLayout: () => request<DashboardLayoutState>("/settings/dashboard"),
  /** `null` restores the default (the own layout is removed). */
  saveDashboardLayout: (layout: DashboardLayoutBody | null) => request<DashboardLayoutState>("/settings/dashboard", { method: "PUT", body: JSON.stringify({ layout }) }),
  dashboardDefaults: () => request<DashboardDefaults>("/settings/dashboard-defaults"),
  saveDashboardDefault: (scope: string, layout: DashboardLayoutBody, expectedVersion?: string) =>
    request<DashboardDefaults>(`/settings/dashboard-defaults/${encodeURIComponent(scope)}`, { method: "PUT", body: JSON.stringify({ layout, expected_version: expectedVersion }) }),
  deleteDashboardDefault: (scope: string) => request<DashboardDefaults>(`/settings/dashboard-defaults/${encodeURIComponent(scope)}`, { method: "DELETE" }),
  notificationSettings: () => request<NotificationSettings>("/notifications/settings"),
  saveNotificationSettings: (data: NotificationSettingsUpdate) => request<NotificationSettings>("/notifications/settings", { method: "PUT", body: JSON.stringify(data) }),
  logSettings: () => request<LogSettings>("/logs/settings"),
  saveLogSettings: (data: LogSettingsUpdate) => request<LogSettings>("/logs/settings", { method: "PUT", body: JSON.stringify(data) }),
  getGuiAccess: () => request<GuiAccessSettings>("/settings/gui-access"),
  updateGuiAccess: (data: GuiAccessUpdate) => request<GuiAccessSettings>("/settings/gui-access", { method: "PUT", body: JSON.stringify(data) }),
  createGuiTicket: (hostId: string) => request<GuiTicket>(`/hosts/${hostId}/gui-ticket`, { method: "POST" }),
  getAuditExport: () => request<AuditExportSettings>("/settings/audit-export"),
  updateAuditExport: (data: Partial<AuditExportUpdate>) => request<AuditExportSettings>("/settings/audit-export", { method: "PUT", body: JSON.stringify(data) }),
  testAuditExport: () => request<{ success: boolean }>("/settings/audit-export/test", { method: "POST" }),
  notificationChannels: () => request<NotificationChannel[]>("/notifications/channels"),
  createNotificationChannel: (data: NotificationChannelCreate) => request<NotificationChannel>("/notifications/channels", { method: "POST", body: JSON.stringify(data) }),
  updateNotificationChannel: (id: string, data: NotificationChannelUpdate) => request<NotificationChannel>(`/notifications/channels/${id}`, { method: "PUT", body: JSON.stringify(data) }),
  deleteNotificationChannel: (id: string) => request<void>(`/notifications/channels/${id}`, { method: "DELETE" }),
  testNotificationChannel: (id: string) => request<{ success: boolean }>(`/notifications/channels/${id}/test`, { method: "POST" }),
  hostGateways: (id: string) => request<GatewayHealth[]>(`/hosts/${id}/gateways`),
  hostApiRights: (id: string) => request<ApiRightsState>(`/hosts/${id}/gateways/api-rights`),
  setGatewayAlert: (id: string, name: string, enabled: boolean) =>
    request<{ name: string; alert_enabled: boolean }>(`/hosts/${id}/gateways/${encodeURIComponent(name)}/alert`, { method: "PUT", body: JSON.stringify({ enabled }) }),
  /** Tests what is in the form (`draft`, unsaved) instead of the saved settings; the two secrets are only used for this call. */
  testNotification: (channel: "webhook" | "email", draft: NotificationTestDraft = {}) => request<{ success: boolean }>("/notifications/test", { method: "POST", body: JSON.stringify({ channel, ...draft }) }),
  notificationProblems: (includeResolved = false, options?: RequestInit) => request<NotificationProblem[]>(`/notifications/problems?include_resolved=${includeResolved}`, options),
  acknowledgeNotificationProblem: (id: string, note?: string) => request<NotificationProblem>(`/notifications/problems/${id}/ack`, { method: "POST", body: JSON.stringify({ note: note || null }) }),
  withdrawNotificationAck: (id: string) => request<NotificationProblem>(`/notifications/problems/${id}/ack`, { method: "DELETE" }),
  notificationMutes: () => request<NotificationMute[]>("/notifications/mutes"),
  createNotificationMute: (data: NotificationMuteCreate) => request<NotificationMute>("/notifications/mutes", { method: "POST", body: JSON.stringify(data) }),
  deleteNotificationMute: (id: string) => request<void>(`/notifications/mutes/${id}`, { method: "DELETE" }),
  carpEvents: (clusterName?: string) => request<CarpEvent[]>(`/cluster/carp-events${clusterName ? `?cluster_name=${encodeURIComponent(clusterName)}` : ""}`),
  clusterHa: (clusterName: string) => request<ClusterHa>(`/cluster/ha?cluster_name=${encodeURIComponent(clusterName)}`),
  changePassword: (current_password:string,new_password:string) => request<{ok:boolean}>("/auth/change-password",{method:"POST",body:JSON.stringify({current_password,new_password})}),
  hostMaintenance: (id:string, options?: RequestInit) => request<MaintenanceRead>(`/hosts/${id}/maintenance`, options),
  previewMaintenance: (id:string, action:"reboot"|"update"|"major_update"|"firmware_rollback") => request<MaintenancePreview>(`/hosts/${id}/maintenance/preview`,{method:"POST",body:JSON.stringify({action})}),
  executeMaintenance: (id:string, preview_id:string, confirm_name:string, acknowledge_downtime:boolean) => request<HostOperation>(`/hosts/${id}/maintenance/execute`,{method:"POST",body:JSON.stringify({preview_id,confirm_name,acknowledge_downtime})}),
  acknowledgeMaintenance: (id:string, operationId:string, confirm_name:string) => request<HostOperation>(`/hosts/${id}/maintenance/${operationId}/acknowledge`,{method:"POST",body:JSON.stringify({confirm_name})}),
  cancelMaintenance: (id:string, operationId:string, confirm_name:string, reason:string) => request<HostOperation>(`/hosts/${id}/maintenance/${operationId}/cancel`,{method:"POST",body:JSON.stringify({confirm_name,reason})}),
  /** automatic: the check the Update Center starts by itself on page load; the server does not repeat a check it started within the last 30 minutes (answer status "recent"). */
  checkHostUpdates: (id:string, automatic = false) => request<UpdateCheckAnswer>(`/hosts/${id}/maintenance/check-updates${automatic ? "?automatic=true" : ""}`,{method:"POST"}),
  firmwareChecklist: (id:string) => request<FirmwareChecklist>(`/hosts/${id}/maintenance/checklist`),
  firmwareRuns: (id:string) => request<FirmwareRunSummary[]>(`/hosts/${id}/maintenance/firmware-runs`),
  firmwareRun: (id:string, runId:string) => request<FirmwareRunDetail>(`/hosts/${id}/maintenance/firmware-runs/${runId}`),
  firmwareLatestRuns: () => request<FirmwareRunSummary[]>("/firmware-audit/latest"),
  hostUpdateProgress: (id:string) => request<{status:string;log?:string}>(`/hosts/${id}/maintenance/progress`),
  previewCarpSwitch: (id:string) => request<CarpSwitchPreview>(`/hosts/${id}/maintenance/carp-preview`,{method:"POST"}),
  executeCarpSwitch: (id:string, preview_id:string, confirm_name:string, acknowledge_downtime:boolean, auto_revert_minutes?: number | null) => request<HostOperation>(`/hosts/${id}/maintenance/carp-execute`,{method:"POST",body:JSON.stringify({preview_id,confirm_name,acknowledge_downtime,auto_revert_minutes})}),
  listResourceSamples: (id:string, sinceHours = 24) => request<HostResourceSample[]>(`/hosts/${id}/resource-samples?since_hours=${sinceHours}&raw=false`),
  listServices: (id:string) => request<{rows:OpnsenseService[]}>(`/hosts/${id}/services`),
  startService: (id:string, name:string) => request<{result:string}>(`/hosts/${id}/services/${encodeURIComponent(name)}/start`,{method:"POST"}),
  stopService: (id:string, name:string) => request<{result:string}>(`/hosts/${id}/services/${encodeURIComponent(name)}/stop`,{method:"POST"}),
  restartService: (id:string, name:string) => request<{result:string}>(`/hosts/${id}/services/${encodeURIComponent(name)}/restart`,{method:"POST"}),
  listScheduledMaintenance: (id:string) => request<ScheduledMaintenanceItem[]>(`/hosts/${id}/maintenance/schedule`),
  createScheduledMaintenance: (id:string, action:"reboot"|"update"|"major_update", run_at:string, carp_handover=false, auto_verify=false) => request<ScheduledMaintenanceItem>(`/hosts/${id}/maintenance/schedule`,{method:"POST",body:JSON.stringify({action,run_at,acknowledge_unattended:true,carp_handover,auto_verify})}),
  cancelScheduledMaintenance: (id:string, scheduleId:string) => request<ScheduledMaintenanceItem>(`/hosts/${id}/maintenance/schedule/${scheduleId}`,{method:"DELETE"}),
  // Maintenance windows and firmware rollouts (1.25)
  listMaintenanceWindows: () => request<MaintenanceWindow[]>("/maintenance-windows"),
  createMaintenanceWindow: (data: MaintenanceWindowWrite) => request<MaintenanceWindow>("/maintenance-windows", { method: "POST", body: JSON.stringify(data) }),
  updateMaintenanceWindow: (id: string, data: MaintenanceWindowWrite) => request<MaintenanceWindow>(`/maintenance-windows/${id}`, { method: "PUT", body: JSON.stringify(data) }),
  deleteMaintenanceWindow: (id: string) => request<void>(`/maintenance-windows/${id}`, { method: "DELETE" }),
  addWindowException: (id: string, data: { occurrence_date: string; kind: "skip" | "move"; moved_start?: string; reason?: string }) => request<MaintenanceWindow>(`/maintenance-windows/${id}/exceptions`, { method: "POST", body: JSON.stringify(data) }),
  deleteWindowException: (id: string, exceptionId: string) => request<MaintenanceWindow>(`/maintenance-windows/${id}/exceptions/${exceptionId}`, { method: "DELETE" }),
  listRolloutPlans: () => request<RolloutPlan[]>("/rollouts/plans"),
  getRolloutPlan: (id: string) => request<RolloutPlan>(`/rollouts/plans/${id}`),
  createRolloutPlan: (data: RolloutPlanWrite) => request<RolloutPlan>("/rollouts/plans", { method: "POST", body: JSON.stringify(data) }),
  updateRolloutPlan: (id: string, data: RolloutPlanWrite) => request<RolloutPlan>(`/rollouts/plans/${id}`, { method: "PUT", body: JSON.stringify(data) }),
  deleteRolloutPlan: (id: string) => request<void>(`/rollouts/plans/${id}`, { method: "DELETE" }),
  previewRolloutPlan: (id: string) => request<RolloutPreview>(`/rollouts/plans/${id}/preview`, { method: "POST" }),
  activateRolloutPlan: (id: string, preview_token: string) => request<RolloutPlan>(`/rollouts/plans/${id}/activate`, { method: "POST", body: JSON.stringify({ preview_token }) }),
  deactivateRolloutPlan: (id: string) => request<RolloutPlan>(`/rollouts/plans/${id}/deactivate`, { method: "POST" }),
  startRolloutPlan: (id: string, preview_token: string, confirm_name: string) => request<RolloutRunDetail>(`/rollouts/plans/${id}/start`, { method: "POST", body: JSON.stringify({ preview_token, confirm_name, acknowledge_unattended: true }) }),
  listRolloutRuns: () => request<RolloutRunSummary[]>("/rollouts/runs"),
  rolloutStatus: () => request<RolloutStatus>("/rollouts/status"),
  getRolloutRun: (id: string) => request<RolloutRunDetail>(`/rollouts/runs/${id}`),
  pauseRolloutRun: (id: string, reason: string) => request<RolloutRunDetail>(`/rollouts/runs/${id}/pause`, { method: "POST", body: JSON.stringify({ reason }) }),
  resumeRolloutRun: (id: string) => request<RolloutRunDetail>(`/rollouts/runs/${id}/resume`, { method: "POST" }),
  approveRolloutWave: (id: string) => request<RolloutRunDetail>(`/rollouts/runs/${id}/approve`, { method: "POST" }),
  skipRolloutHost: (id: string, host_id: string, reason: string) => request<RolloutRunDetail>(`/rollouts/runs/${id}/skip-host`, { method: "POST", body: JSON.stringify({ host_id, reason }) }),
  abortRolloutRun: (id: string, reason: string, confirm_name: string) => request<RolloutRunDetail>(`/rollouts/runs/${id}/abort`, { method: "POST", body: JSON.stringify({ reason, confirm_name }) }),
  audit: (filters: Record<string,string | number> = {}) => request<AuditPage>(`/audit?${new URLSearchParams(Object.entries(filters).filter(([,v])=>v!=="").map(([k,v])=>[k,String(v)]))}`),
  /** Change report (R13): every change since a date, one row per operation. */
  auditChanges: (filters: Record<string,string | number | boolean> = {}) => request<AuditChangeReport>(`/audit/changes?${changeQuery(filters)}`),
  auditChangesCsv: (filters: Record<string,string | number | boolean> = {}) => requestBlob(`/audit/changes?${changeQuery({ ...filters, format: "csv" })}`),
  auditOperations: (filters: Record<string,string | number> = {}) => request<AuditOperationPage>(`/audit?${new URLSearchParams(Object.entries({ group: "operation", ...filters }).filter(([,v])=>v!=="").map(([k,v])=>[k,String(v)]))}`),
  dashboard: (options?: RequestInit) => request<DashboardSummary>("/dashboard", options),
  versionCheck: () => request<VersionCheck>("/system/version-check"),
  systemSettings: () => request<{ settings: SystemSetting[]; version?: string; proxy_untrusted?: boolean }>("/settings/system"),
  saveSystemSettings: (values: Record<string, number | string | boolean | string[] | null>, expectedVersion?: string) =>
    request<{ settings: SystemSetting[]; version?: string; proxy_untrusted?: boolean }>("/settings/system", { method: "PUT", body: JSON.stringify({ values, ...(expectedVersion ? { expected_version: expectedVersion } : {}) }) }),
  sampleStorage: () => request<SampleStorage>("/settings/system/storage"),
  updateCheck: () => request<UpdateCheckSettings>("/system/update-check"),
  updateUpdateCheck: (body: { enabled?: boolean; feed_url?: string; expected_version?: string }) => request<UpdateCheckSettings>("/system/update-check", { method: "PUT", body: JSON.stringify(body) }),
  updaterStatus: () => request<UpdaterStatus>("/system/updater"),
  haStatus: () => request<HaStatus>("/system/ha"),
  haSuggest: (target?: string) => request<{ node_ip: string; dev: string }>("/system/ha/suggest", { method: "POST", body: JSON.stringify(target ? { target } : {}) }),
  haPrepare: (body: { password: string; ip: string }) => request<{ code: string; expires_in: number; ip: string }>("/system/ha/prepare", { method: "POST", body: JSON.stringify(body) }),
  haInit: (body: HaInitBody) => request<{ job: StandbyJob }>("/system/ha/init", { method: "POST", body: JSON.stringify(body) }),
  haAction: (body: { password: string; action: HaAction }) => request<{ job: StandbyJob }>("/system/ha/action", { method: "POST", body: JSON.stringify(body) }),
  haJob: () => request<{ job: StandbyJob | null; log: string[] }>("/system/ha/job"),
  updaterUpdate: (version: string) => request<{ job: UpdaterJob }>("/system/updater/update", { method: "POST", body: JSON.stringify({ version }) }),
  webCert: () => request<WebCertState>("/system/web-certificate"),
  webCertCheck: (cert: string, key: string) => request<{ certificate: WebCertInfo }>("/system/web-certificate/check", { method: "POST", body: JSON.stringify({ cert, key }) }),
  webCertInstall: (cert: string, key: string) => request<{ job: WebCertJob }>("/system/web-certificate", { method: "POST", body: JSON.stringify({ cert, key }) }),
  webCertRemove: () => request<{ job: WebCertJob }>("/system/web-certificate", { method: "DELETE" }),
  proxyState: () => request<ProxyState>("/system/proxy"),
  proxyPending: () => request<ProxyView>("/system/proxy/pending"),
  proxyPlan: (change: ProxyChange) => request<{ plan: ProxyPlan }>("/system/proxy/plan", { method: "POST", body: JSON.stringify(change) }),
  proxyApply: (change: ProxyChange, planId: string) => request<{ job: ProxyJob }>("/system/proxy/apply", { method: "POST", body: JSON.stringify({ ...change, plan_id: planId }) }),
  proxyConfirm: () => request<{ job: ProxyJob }>("/system/proxy/confirm", { method: "POST", body: "{}" }),
  proxyRevert: () => request<{ job: ProxyJob }>("/system/proxy/revert", { method: "POST", body: "{}" }),
  updaterRollback: () => request<{ job: UpdaterJob }>("/system/updater/rollback", { method: "POST" }),
  getOutboundMode: (id: string) => request<OutboundMode>(`/outbound-nat/hosts/${id}/mode`),
  listPortForwards: () => request<PortForward[]>(`/port-forward`),
  createPortForward: (data: PortForwardCreate) => request<PortForward>(`/port-forward`, { method: "POST", body: JSON.stringify(data) }),
  updatePortForward: (id: string, data: PortForwardCreate, expectedUpdatedAt: string) => request<PortForward>(`/port-forward/${id}`, { method: "PUT", body: JSON.stringify({...data, expected_updated_at: expectedUpdatedAt}) }),
  previewPortForward: (id: string) => request<NatPreview>(`/port-forward/${id}/preview`),
  portForwardTwins: (id: string) => request<FirewallTwin[]>(`/port-forward/${id}/firewall-twins`),
  portForwardRevisions: (id: string) => request<PortForwardRevision[]>(`/port-forward/${id}/revisions`),
  deployPortForward: (id: string, previewToken: string, acknowledgeManagementRisk = false) => request<PortForward>(`/port-forward/${id}/deploy`, { method: "POST", body: JSON.stringify({ preview_token: previewToken, ...(acknowledgeManagementRisk ? { acknowledge_management_risk: true } : {}) }) }),
  confirmPortForward: (id: string) => request<PortForward>(`/port-forward/${id}/confirm`, { method: "POST" }),
  deletePortForward: (id: string) => request<void>(`/port-forward/${id}`, { method: "DELETE" }),
  removePortForwardPreviousTarget: (id: string, hostId: string, token: string) => request<void>(`/port-forward/${id}/deployments/${hostId}/remove`, { method: "POST", body: JSON.stringify({preview_token: token}) }),
  retryPortForwardRollback: (id: string, hostId: string, token: string) => request<void>(`/port-forward/${id}/deployments/${hostId}/retry-rollback`, { method: "POST", body: JSON.stringify({preview_token: token}) }),
  getLivePortForward: (id: string) => request<NatLive>(`/port-forward/hosts/${id}/live`),
  listOutboundNats: () => request<OutboundNat[]>(`/outbound-nat`),
  createOutboundNat: (data: OutboundNatCreate) => request<OutboundNat>(`/outbound-nat`, { method: "POST", body: JSON.stringify(data) }),
  updateOutboundNat: (id: string, data: OutboundNatCreate, expectedUpdatedAt: string) => request<OutboundNat>(`/outbound-nat/${id}`, { method: "PUT", body: JSON.stringify({...data, expected_updated_at: expectedUpdatedAt}) }),
  previewOutboundNat: (id: string) => request<NatPreview>(`/outbound-nat/${id}/preview`),
  outboundNatTwins: (id: string) => request<FirewallTwin[]>(`/outbound-nat/${id}/firewall-twins`),
  outboundNatRevisions: (id: string) => request<OutboundNatRevision[]>(`/outbound-nat/${id}/revisions`),
  deployOutboundNat: (id: string, previewToken: string) => request<OutboundNat>(`/outbound-nat/${id}/deploy`, { method: "POST", body: JSON.stringify({preview_token: previewToken}) }),
  confirmOutboundNat: (id: string) => request<OutboundNat>(`/outbound-nat/${id}/confirm`, { method: "POST" }),
  deleteOutboundNat: (id: string) => request<void>(`/outbound-nat/${id}`, { method: "DELETE" }),
  removeOutboundNatPreviousTarget: (id: string, hostId: string, token: string) => request<void>(`/outbound-nat/${id}/deployments/${hostId}/remove`, { method: "POST", body: JSON.stringify({preview_token: token}) }),
  retryOutboundNatRollback: (id: string, hostId: string, token: string) => request<void>(`/outbound-nat/${id}/deployments/${hostId}/retry-rollback`, { method: "POST", body: JSON.stringify({preview_token: token}) }),
  getLiveOutboundNat: (id: string) => request<NatLive>(`/outbound-nat/hosts/${id}/live`),
  listOneToOnes: () => request<OneToOne[]>(`/one-to-one`),
  createOneToOne: (data: OneToOneCreate) => request<OneToOne>(`/one-to-one`, { method: "POST", body: JSON.stringify(data) }),
  updateOneToOne: (id: string, data: OneToOneCreate, expectedUpdatedAt: string) => request<OneToOne>(`/one-to-one/${id}`, { method: "PUT", body: JSON.stringify({...data, expected_updated_at: expectedUpdatedAt}) }),
  previewOneToOne: (id: string) => request<NatPreview>(`/one-to-one/${id}/preview`),
  oneToOneTwins: (id: string) => request<FirewallTwin[]>(`/one-to-one/${id}/firewall-twins`),
  oneToOneRevisions: (id: string) => request<OneToOneRevision[]>(`/one-to-one/${id}/revisions`),
  deployOneToOne: (id: string, previewToken: string, acknowledgeManagementRisk = false) => request<OneToOne>(`/one-to-one/${id}/deploy`, { method: "POST", body: JSON.stringify({ preview_token: previewToken, ...(acknowledgeManagementRisk ? { acknowledge_management_risk: true } : {}) }) }),
  confirmOneToOne: (id: string) => request<OneToOne>(`/one-to-one/${id}/confirm`, { method: "POST" }),
  deleteOneToOne: (id: string) => request<void>(`/one-to-one/${id}`, { method: "DELETE" }),
  removeOneToOnePreviousTarget: (id: string, hostId: string, token: string) => request<void>(`/one-to-one/${id}/deployments/${hostId}/remove`, { method: "POST", body: JSON.stringify({preview_token: token}) }),
  retryOneToOneRollback: (id: string, hostId: string, token: string) => request<void>(`/one-to-one/${id}/deployments/${hostId}/retry-rollback`, { method: "POST", body: JSON.stringify({preview_token: token}) }),
  getLiveOneToOne: (id: string) => request<NatLive>(`/one-to-one/hosts/${id}/live`),
  // NPTv6 (1.47, B-6)
  listNpts: () => request<Npt[]>(`/npt`),
  createNpt: (data: NptCreate) => request<Npt>(`/npt`, { method: "POST", body: JSON.stringify(data) }),
  updateNpt: (id: string, data: NptCreate, expectedUpdatedAt: string) => request<Npt>(`/npt/${id}`, { method: "PUT", body: JSON.stringify({...data, expected_updated_at: expectedUpdatedAt}) }),
  previewNpt: (id: string) => request<NptPreview>(`/npt/${id}/preview`),
  nptRevisions: (id: string) => request<NptRevision[]>(`/npt/${id}/revisions`),
  nptEvents: (id: string) => request<NptEvent[]>(`/npt/${id}/events`),
  nptTargetCheck: (id: string) => request<NptTargetCheck>(`/npt/${id}/target-check`),
  nptManagementCheck: (id: string) => request<RuleManagementCheck>(`/npt/${id}/management-check`),
  deployNpt: (id: string, previewToken: string, acknowledgeManagementRisk = false) => request<Npt>(`/npt/${id}/deploy`, { method: "POST", body: JSON.stringify({ preview_token: previewToken, ...(acknowledgeManagementRisk ? { acknowledge_management_risk: true } : {}) }) }),
  confirmNpt: (id: string) => request<Npt>(`/npt/${id}/confirm`, { method: "POST" }),
  deleteNpt: (id: string) => request<void>(`/npt/${id}`, { method: "DELETE" }),
  // IDS/IPS profiles (1.47, B-3)
  listIdsProfiles: () => request<IdsProfile[]>(`/ids/profiles`),
  createIdsProfile: (data: IdsProfileCreate) => request<IdsProfile>(`/ids/profiles`, { method: "POST", body: JSON.stringify(data) }),
  updateIdsProfile: (id: string, data: IdsProfileCreate, expectedUpdatedAt: string) => request<IdsProfile>(`/ids/profiles/${id}`, { method: "PUT", body: JSON.stringify({ ...data, expected_updated_at: expectedUpdatedAt }) }),
  deleteIdsProfile: (id: string) => request<void>(`/ids/profiles/${id}`, { method: "DELETE" }),
  previewIdsProfile: (id: string) => request<IdsPreview>(`/ids/profiles/${id}/preview`),
  idsProfileRevisions: (id: string) => request<IdsRevision[]>(`/ids/profiles/${id}/revisions`),
  idsTargetCheck: (id: string) => request<IdsTargetCheck>(`/ids/profiles/${id}/target-check`),
  deployIdsProfile: (id: string, body: IdsDeployBody) => request<IdsProfile>(`/ids/profiles/${id}/deploy`, { method: "POST", body: JSON.stringify(body) }),
  confirmIdsProfile: (id: string, hostId?: string) => request<IdsProfile>(`/ids/profiles/${id}/confirm`, { method: "POST", body: JSON.stringify(hostId ? { host_id: hostId } : {}) }),
  revertIdsNow: (id: string, hostId: string) => request<IdsProfile>(`/ids/profiles/${id}/deployments/${hostId}/revert-now`, { method: "POST" }),
  undoIdsDeployment: (id: string, hostId: string, token: string) => request<IdsProfile>(`/ids/profiles/${id}/deployments/${hostId}/undo`, { method: "POST", body: JSON.stringify({ preview_token: token }) }),
  retryIdsRollback: (id: string, hostId: string, token: string) => request<IdsProfile>(`/ids/profiles/${id}/deployments/${hostId}/retry-rollback`, { method: "POST", body: JSON.stringify({ preview_token: token }) }),
  removeIdsDeployment: (id: string, hostId: string, token: string, restore: "keep" | "original") => request<IdsProfile>(`/ids/profiles/${id}/deployments/${hostId}/remove`, { method: "POST", body: JSON.stringify({ preview_token: token, restore }) }),
  adoptIdsProfile: (hostId: string, name: string) => request<IdsProfile>(`/ids/profiles/adopt`, { method: "POST", body: JSON.stringify({ host_id: hostId, name }) }),
  linkIdsProfile: (id: string, hostId: string) => request<IdsProfile>(`/ids/profiles/${id}/link`, { method: "POST", body: JSON.stringify({ host_id: hostId }) }),
  getIdsLive: (hostId: string) => request<IdsLive>(`/ids/hosts/${hostId}/live`),
  // B-3b: download plan, the write-only download token, the names of the rule set properties, "load the rules now"
  idsDownloadPlan: (id: string) => request<IdsDownloadPlan>(`/ids/profiles/${id}/download-plan`),
  setIdsToken: (id: string, token: string) => request<IdsProfile>(`/ids/profiles/${id}/token`, { method: "PUT", body: JSON.stringify({ token }) }),
  forgetIdsToken: (id: string) => request<IdsProfile>(`/ids/profiles/${id}/token`, { method: "DELETE" }),
  idsHostProperties: (hostId: string) => request<IdsHostProperties>(`/ids/hosts/${hostId}/properties`),
  idsRulesUpdate: (hostId: string) => request<IdsRulesUpdateResult>(`/hosts/${hostId}/ids/rules-update`, { method: "POST" }),
  // B-3b: roll a profile out over several firewalls in waves (canary first); the draft freezes the waves, nothing is written before `start`
  listIdsRollouts: () => request<{ jobs: IdsRolloutView[] }>(`/ids/rollouts`),
  getIdsRollout: (id: string) => request<IdsRolloutView>(`/ids/rollouts/${id}`),
  idsRolloutPreview: (id: string) => request<IdsRolloutPreview>(`/ids/rollouts/${id}/preview`),
  createIdsRollout: (profileId: string) => request<IdsRolloutView>(`/ids/rollouts`, { method: "POST", body: JSON.stringify({ profile_id: profileId }) }),
  deleteIdsRollout: (id: string) => request<void>(`/ids/rollouts/${id}`, { method: "DELETE" }),
  startIdsRollout: (id: string, body: IdsRolloutStartBody) => request<IdsRolloutView>(`/ids/rollouts/${id}/start`, { method: "POST", body: JSON.stringify(body) }),
  confirmIdsRollout: (id: string) => request<IdsRolloutView>(`/ids/rollouts/${id}/confirm`, { method: "POST" }),
  advanceIdsRollout: (id: string) => request<IdsRolloutView>(`/ids/rollouts/${id}/advance`, { method: "POST" }),
  resumeIdsRollout: (id: string) => request<IdsRolloutView>(`/ids/rollouts/${id}/resume`, { method: "POST" }),
  abortIdsRollout: (id: string) => request<IdsRolloutView>(`/ids/rollouts/${id}/abort`, { method: "POST" }),
  removeNptPreviousTarget: (id: string, hostId: string, token: string) => request<void>(`/npt/${id}/deployments/${hostId}/remove`, { method: "POST", body: JSON.stringify({preview_token: token}) }),
  retryNptRollback: (id: string, hostId: string, token: string) => request<void>(`/npt/${id}/deployments/${hostId}/retry-rollback`, { method: "POST", body: JSON.stringify({preview_token: token}) }),
  getLiveNpt: (id: string) => request<NatLive>(`/npt/hosts/${id}/live`),
  listCategories: () => request<FirewallCategory[]>(`/categories`),
  createCategory: (data: CategoryCreate) => request<FirewallCategory>(`/categories`, { method: "POST", body: JSON.stringify(data) }),
  updateCategory: (id: string, data: CategoryCreate, expectedUpdatedAt: string) => request<FirewallCategory>(`/categories/${id}`, { method: "PUT", body: JSON.stringify({ ...data, expected_updated_at: expectedUpdatedAt }) }),
  previewCategory: (id: string) => request<CategoryPreview>(`/categories/${id}/preview`),
  categoryRevisions: (id: string) => request<CategoryRevision[]>(`/categories/${id}/revisions`),
  categoryTargetCheck: (id: string) => request<CategoryTargetCheck>(`/categories/${id}/target-check`),
  deployCategory: (id: string, previewToken: string) => request<FirewallCategory>(`/categories/${id}/deploy`, { method: "POST", body: JSON.stringify({ preview_token: previewToken }) }),
  confirmCategory: (id: string) => request<FirewallCategory>(`/categories/${id}/confirm`, { method: "POST" }),
  deleteCategory: (id: string) => request<void>(`/categories/${id}`, { method: "DELETE" }),
  removeCategoryPreviousTarget: (id: string, hostId: string, token: string) => request<void>(`/categories/${id}/deployments/${hostId}/remove`, { method: "POST", body: JSON.stringify({ preview_token: token }) }),
  retryCategoryRollback: (id: string, hostId: string, token: string) => request<void>(`/categories/${id}/deployments/${hostId}/retry-rollback`, { method: "POST", body: JSON.stringify({ preview_token: token }) }),
  getLiveCategories: (hostId: string) => request<{ categories: LiveCategory[] }>(`/categories/hosts/${hostId}/live`),
  // ── Firewall accounts and groups (1.47, B-2a): the users and groups ON the firewalls. No call carries or returns a secret. ──
  listFwAccounts: () => request<FwAccount[]>(`/fw-accounts`),
  getFwAccount: (id: string) => request<FwAccount>(`/fw-accounts/${id}`),
  createFwAccount: (data: FwAccountInput) => request<FwAccount>(`/fw-accounts`, { method: "POST", body: JSON.stringify(data) }),
  updateFwAccount: (id: string, data: FwAccountInput, expectedUpdatedAt: string) => request<FwAccount>(`/fw-accounts/${id}`, { method: "PUT", body: JSON.stringify({ ...data, expected_updated_at: expectedUpdatedAt }) }),
  deleteFwAccount: (id: string) => request<void>(`/fw-accounts/${id}`, { method: "DELETE" }),
  previewFwAccount: (id: string, hostIds?: string[]) => request<FwPreview>(`/fw-accounts/${id}/preview${hostQuery(hostIds)}`),
  fwAccountRevisions: (id: string) => request<FwRevision<FwAccountSnapshot>[]>(`/fw-accounts/${id}/revisions`),
  fwAccountTargetCheck: (id: string, hostIds?: string[]) => request<FwTargetCheck>(`/fw-accounts/${id}/target-check${hostQuery(hostIds)}`),
  deployFwAccount: (id: string, body: FwDeployBody) => request<FwAccount>(`/fw-accounts/${id}/deploy`, { method: "POST", body: JSON.stringify(body) }),
  confirmFwAccount: (id: string) => request<FwAccount>(`/fw-accounts/${id}/confirm`, { method: "POST" }),
  removeFwAccountFromHost: (id: string, hostId: string, body: FwRemoveBody) => request<void>(`/fw-accounts/${id}/deployments/${hostId}/remove`, { method: "POST", body: JSON.stringify(body) }),
  retryFwAccountRollback: (id: string, hostId: string) => request<void>(`/fw-accounts/${id}/deployments/${hostId}/retry-rollback`, { method: "POST" }),
  releaseFwAccountHost: (id: string, hostId: string) => request<void>(`/fw-accounts/${id}/deployments/${hostId}/release`, { method: "POST" }),
  scrambleFwAccountPassword: (id: string, hostIds: string[], acknowledgedRisks?: string[]) => request<{ hosts: string[] }>(`/fw-accounts/${id}/scramble-password`, { method: "POST", body: JSON.stringify({ host_ids: hostIds, acknowledged_risks: acknowledgedRisks }) }),
  removeFwAccountOtp: (id: string, hostIds: string[]) => request<{ hosts: string[] }>(`/fw-accounts/${id}/otp/remove`, { method: "POST", body: JSON.stringify({ host_ids: hostIds }) }),
  fwAccountApiKeys: (id: string, hostId: string) => request<FwApiKeys>(`/fw-accounts/${id}/hosts/${hostId}/api-keys`),
  revokeFwAccountApiKey: (id: string, hostId: string, keyRef: string) => request<{ key_hint: string }>(`/fw-accounts/${id}/hosts/${hostId}/api-keys/revoke`, { method: "POST", body: JSON.stringify({ key_ref: keyRef }) }),
  // B-2b: the secret actions. A person at a browser only (never an API token); each asks for the person's own OPNexus password again. The answers are never cached.
  setFwAccountPassword: (id: string, body: { password: string; hostIds: string[]; currentPassword: string; acknowledgedRisks?: string[] }) =>
    request<FwPasswordResult>(`/fw-accounts/${id}/password`, { method: "POST", body: JSON.stringify({ password: body.password, host_ids: body.hostIds, current_password: body.currentPassword, acknowledged_risks: body.acknowledgedRisks ?? [] }) }),
  newFwAccountOtp: (id: string, body: { hostIds: string[]; currentPassword: string; issuer?: string; acknowledgedRisks?: string[] }) =>
    request<FwOtpResult>(`/fw-accounts/${id}/otp/new`, { method: "POST", body: JSON.stringify({ host_ids: body.hostIds, current_password: body.currentPassword, acknowledged_risks: body.acknowledgedRisks ?? [], ...(body.issuer ? { issuer: body.issuer } : {}) }) }),
  createFwAccountApiKey: (id: string, hostId: string, currentPassword: string) =>
    request<FwApiKeyResult>(`/fw-accounts/${id}/hosts/${hostId}/api-keys`, { method: "POST", body: JSON.stringify({ current_password: currentPassword }) }),
  // B-2c: the permission of one person for one secret action (what an approver approves under the four-eyes duty); it holds no secret.
  requestFwSecretTicket: (id: string, action: FwSecretAction, hostIds: string[]) =>
    request<FwSecretTicket>(`/fw-accounts/${id}/secret-tickets`, { method: "POST", body: JSON.stringify({ action, host_ids: hostIds }) }),
  fwSecretTickets: (id: string) => request<FwSecretTicket[]>(`/fw-accounts/${id}/secret-tickets`),
  fwAccountsFleet: () => request<FwFleet>(`/fw-accounts/fleet`),
  fwAccountsUnmanaged: (hostId: string) => request<Unmanaged>(`/fw-accounts/unmanaged?${new URLSearchParams({ host_id: hostId })}`),
  adoptFwObject: (hostId: string, kind: "user" | "group", name: string) => request<{ id: string; kind: string; linked: boolean }>(`/fw-accounts/adopt`, { method: "POST", body: JSON.stringify({ host_id: hostId, kind, name }) }),
  adoptAllFwObjects: (hostId: string) => request<FwAdoptAllResult>(`/fw-accounts/adopt-all`, { method: "POST", body: JSON.stringify({ host_id: hostId }) }),
  listFwGroups: () => request<FwGroup[]>(`/fw-groups`),
  createFwGroup: (data: FwGroupInput) => request<FwGroup>(`/fw-groups`, { method: "POST", body: JSON.stringify(data) }),
  updateFwGroup: (id: string, data: FwGroupInput, expectedUpdatedAt: string) => request<FwGroup>(`/fw-groups/${id}`, { method: "PUT", body: JSON.stringify({ ...data, expected_updated_at: expectedUpdatedAt }) }),
  deleteFwGroup: (id: string) => request<void>(`/fw-groups/${id}`, { method: "DELETE" }),
  ensureFwGroup: (id: string, wanted: "present" | "absent") => request<FwGroup>(`/fw-groups/${id}/ensure`, { method: "POST", body: JSON.stringify({ wanted }) }),
  previewFwGroup: (id: string, hostIds?: string[]) => request<FwPreview>(`/fw-groups/${id}/preview${hostQuery(hostIds)}`),
  fwGroupRevisions: (id: string) => request<FwRevision<FwGroupSnapshot>[]>(`/fw-groups/${id}/revisions`),
  fwGroupTargetCheck: (id: string, hostIds?: string[]) => request<FwTargetCheck>(`/fw-groups/${id}/target-check${hostQuery(hostIds)}`),
  deployFwGroup: (id: string, body: FwDeployBody) => request<FwGroup>(`/fw-groups/${id}/deploy`, { method: "POST", body: JSON.stringify(body) }),
  confirmFwGroup: (id: string) => request<FwGroup>(`/fw-groups/${id}/confirm`, { method: "POST" }),
  removeFwGroupFromHost: (id: string, hostId: string, body: FwRemoveBody) => request<void>(`/fw-groups/${id}/deployments/${hostId}/remove`, { method: "POST", body: JSON.stringify(body) }),
  retryFwGroupRollback: (id: string, hostId: string) => request<void>(`/fw-groups/${id}/deployments/${hostId}/retry-rollback`, { method: "POST" }),
  releaseFwGroupHost: (id: string, hostId: string) => request<void>(`/fw-groups/${id}/deployments/${hostId}/release`, { method: "POST" }),
  liveFwAccounts: (hostId: string) => request<LiveFwAccounts>(`/hosts/${hostId}/accounts/live`),
  fwPrivileges: (hostId: string) => request<{ privileges: FwPrivilege[] }>(`/hosts/${hostId}/accounts/privileges`),

  listHosts: () => request<Host[]>("/hosts"),
  guardedChangeCapability: (hostId: string) => request<GuardedChangeCapability>(`/guarded-change/hosts/${hostId}/capability`),
  guardedChangePreflight: (hostId: string, body: { source_iface: string; test_ip: string }) =>
    request<GuardedChangePreflight>(`/guarded-change/hosts/${hostId}/preflight`, { method: "POST", body: JSON.stringify(body) }),
  guardedChangeRules: (hostId: string) => request<{ rows: GuardedChangeLiveRule[] }>(`/guarded-change/hosts/${hostId}/rules`),
  guardedChangeSelftest: (hostId: string, sourceIface: string) =>
    request<{ status: string; code?: string; detail?: string; selftest?: { passed: boolean; forms: number; forms_ok: number; opnsense_version: string } }>(
      `/guarded-change/hosts/${hostId}/selftest`, { method: "POST", body: JSON.stringify({ source_iface: sourceIface }) }),
  guardedChangeTestipSuggest: (hostId: string, sourceIface: string, family: "inet" | "inet6" = "inet") =>
    request<{ ok: boolean; network?: string; why?: string | null; candidates: { ip: string; checks: string[] }[] }>(
      `/guarded-change/hosts/${hostId}/testip-suggest`, { method: "POST", body: JSON.stringify({ source_iface: sourceIface, family }) }),
  guardedChangeWireguard: (hostId: string) => request<GuardedChangeWireguard>(`/guarded-change/hosts/${hostId}/wireguard`),
  guardedChangeLocks: () => request<GuardedChangeLock[]>("/guarded-change/locks"),
  guardedChangeInterfaces: (hostId: string) => request<{ interfaces: GuardedChangeIface[] | null; supported: boolean }>(`/guarded-change/hosts/${hostId}/interfaces`),
  guardedChangeProfiles: () => request<GuardedChangeProfile[]>("/guarded-change/profiles"),
  guardedChangeCreateProfile: (body: GuardedChangeProfileWrite) => request<GuardedChangeProfile>("/guarded-change/profiles", { method: "POST", body: JSON.stringify(body) }),
  guardedChangeUpdateProfile: (id: string, body: GuardedChangeProfileWrite) => request<GuardedChangeProfile>(`/guarded-change/profiles/${id}`, { method: "PUT", body: JSON.stringify(body) }),
  guardedChangeDeleteProfile: (id: string) => request<{ deleted: boolean }>(`/guarded-change/profiles/${id}`, { method: "DELETE" }),
  guardedChangeOperations: () => request<GuardedChangeOperation[]>("/guarded-change/operations"),
  // B5.5: a linked rollout = one window on several firewalls, confirmed or rolled back together (e.g. both CARP nodes)
  guardedChangeRolloutStart: (body: { name: string; mode: "linked" | "sequential"; steps: GuardedChangeStepWrite[]; request_key: string; delete_rule_after?: string; auto_keep?: boolean; comment?: string }) =>
    request<GuardedChangeRollout>("/guarded-change/rollouts", { method: "POST", body: JSON.stringify(body) }),
  guardedChangeRollouts: () => request<GuardedChangeRollout[]>("/guarded-change/rollouts"),
  // B5.6: what a change would do before it is started (read-only on the firewall)
  guardedChangeStartNotes: (hostId: string, body: { profile_id?: string; change: GuardedChangeChange }) =>
    request<{ notes: GuardedChangeStartNote[] }>(`/guarded-change/hosts/${hostId}/start-notes`, { method: "POST", body: JSON.stringify(body) }),
  guardedChangePreview: (hostId: string, body: { profile_id: string; change: GuardedChangeChange }) =>
    request<GuardedChangePreview>(`/guarded-change/hosts/${hostId}/preview`, { method: "POST", body: JSON.stringify(body) }),
  guardedChangeOperation: (id: string) => request<GuardedChangeOperation>(`/guarded-change/operations/${id}`),
  guardedChangeRuleChange: (hostId: string, ruleId: string, sequence?: string) =>
    request<{ change: GuardedChangeSingle; deployment: { status: string; uuid: string | null } | null; normal_deploy_open: boolean; suggested_sequence: string | null; unsupported?: string | null }>(
      `/guarded-change/hosts/${hostId}/rules/${ruleId}/change${sequence ? `?sequence=${encodeURIComponent(sequence)}` : ""}`),
  guardedChangeRuleRemovalChange: (hostId: string, ruleId: string) =>
    request<{ change: GuardedChangeChange | null; deployment: { status: string; uuid: string | null } | null; normal_deploy_open: boolean; unsupported?: string | null }>(
      `/guarded-change/hosts/${hostId}/rules/${ruleId}/removal-change`),
  guardedChangeStart: (hostId: string, body: GuardedChangeProtectionChoice & { change: GuardedChangeChange; request_key: string; source_rule_id?: string; source_rule_action?: "deploy" | "remove"; comment?: string }) =>
    request<GuardedChangeOperation>(`/guarded-change/hosts/${hostId}/operations`, { method: "POST", body: JSON.stringify(body) }),
  /** Basic protection: a person keeps the change (the server proves the access before it confirms). */
  guardedChangeKeep: (id: string) => request<GuardedChangeOperation>(`/guarded-change/operations/${id}/keep`, { method: "POST" }),
  /** What protection this firewall can give right now (read-only on the firewall). */
  guardedChangeProtection: (hostId: string) => request<GuardedChangeProtection>(`/guarded-change/hosts/${hostId}/protection`),
  guardedChangeAbort: (id: string) => request<GuardedChangeOperation>(`/guarded-change/operations/${id}/abort`, { method: "POST" }),
  guardedChangeAcknowledge: (id: string, note: string) =>
    request<GuardedChangeOperation>(`/guarded-change/operations/${id}/acknowledge`, { method: "POST", body: JSON.stringify({ note }) }),
  guardedChangeResolve: (id: string, note: string) =>
    request<{ verified: boolean; reason: string | null; operation: GuardedChangeOperation }>(`/guarded-change/operations/${id}/resolve`, { method: "POST", body: JSON.stringify({ note }) }),
  guardedChangeAlerts: (params: { host_id?: string; op_id?: string; open_only?: boolean } = {}) =>
    request<GuardedChangeAlert[]>(`/guarded-change/alerts?${new URLSearchParams(Object.entries(params).filter(([, v]) => v !== undefined).map(([k, v]) => [k, String(v)])).toString()}`),
  guardedChangeAlertVerify: (id: string, note: string) =>
    request<{ verified: boolean; reason?: string; cleared?: string[]; alert: GuardedChangeAlert }>(`/guarded-change/alerts/${id}/verify`, { method: "POST", body: JSON.stringify({ note }) }),
  guardedChangeAlertAcknowledge: (id: string, note: string) =>
    request<GuardedChangeAlert>(`/guarded-change/alerts/${id}/acknowledge`, { method: "POST", body: JSON.stringify({ note }) }),
  guardedChangeReleaseUnverified: (id: string, note: string) =>
    request<GuardedChangeOperation>(`/guarded-change/operations/${id}/release-unverified`, { method: "POST", body: JSON.stringify({ note }) }),
  getHost: (id: string) => request<Host>(`/hosts/${id}`),
  createHost: (data: HostCreate) => request<Host>("/hosts", { method: "POST", body: JSON.stringify(data) }),
  testHostConnection: (data: Pick<HostCreate, "base_url" | "api_key" | "api_secret" | "verify_tls" | "tls_ca_pem">) =>
    request<HostConnectionTest>("/hosts/connection-test", { method: "POST", body: JSON.stringify(data) }),
  updateHost: (id: string, data: HostUpdate) =>
    request<Host>(`/hosts/${id}`, { method: "PATCH", body: JSON.stringify(data) }),
  replaceHostCredentials: (id: string, data: { api_key: string; api_secret: string }) =>
    request<Host>(`/hosts/${id}/api-credentials`, { method: "PUT", body: JSON.stringify(data) }),
  // The server wants the host's own name too (T4): deleting drops its stored credentials at once.
  deleteHost: (id: string, confirmName: string) => request<void>(`/hosts/${id}?confirm_name=${encodeURIComponent(confirmName)}`, { method: "DELETE" }),
  getLiveRules: (id: string) => request<LiveRule[]>(`/hosts/${id}/live-rules`),
  getRuleOrder: (id: string) => request<HostOrder>(`/rule-order/hosts/${id}`),
  moveRule: (hostId: string, ruleUuid: string, beforeUuid: string | null, acknowledgeManagementRisk = false) =>
    request<OrderChange | null>(`/rule-order/hosts/${hostId}/move`, { method: "POST", body: JSON.stringify({ rule_uuid: ruleUuid, before_uuid: beforeUuid, ...(acknowledgeManagementRisk ? { acknowledge_management_risk: true } : {}) }) }),
  confirmOrder: (hostId: string) => request<OrderChange[]>(`/rule-order/hosts/${hostId}/confirm`, { method: "POST" }),
  revertOrder: (hostId: string) => request<OrderChange[]>(`/rule-order/hosts/${hostId}/revert`, { method: "POST" }),
  getHostNetwork: (id: string) => request<HostNetwork>(`/hosts/${id}/network`),
  runPing: (id: string, data: { target: string; ipproto: string; count: number; packetsize?: number | null; source?: string }) =>
    request<PingResult>(`/hosts/${id}/diagnostics/ping`, { method: "POST", body: JSON.stringify(data) }),
  runTraceroute: (id: string, data: { target: string; ipproto: string; protocol: string; source?: string }) =>
    request<TracerouteResult>(`/hosts/${id}/diagnostics/traceroute`, { method: "POST", body: JSON.stringify(data) }),
  runPortprobe: (id: string, data: { target: string; port: number; ipproto: string; source?: string }) =>
    request<PortprobeResult>(`/hosts/${id}/diagnostics/portprobe`, { method: "POST", body: JSON.stringify(data) }),
  runDnsLookup: (id: string, data: { name: string; server?: string }) =>
    request<DnsLookupResult>(`/hosts/${id}/diagnostics/dns`, { method: "POST", body: JSON.stringify(data) }),
  listNetworkObjects: (id: string, kind: NetworkKind) => request<NetworkObjects>(`/hosts/${id}/network/objects/${kind}`),
  // hostId: only the cluster of this firewall (the DNS page asks for its own banner; without it every cluster is read, as the comparison does)
  getNetworkDrift: (hostId?: string) => request<{ clusters: ClusterNetworkDrift[] }>(`/network/drift${hostId ? `?host_id=${encodeURIComponent(hostId)}` : ""}`),
  // ── DNS (1.44) ── calls of the DNS strand (WP-01, 12b, 17, 19): append at the end of this block; types go to lib/dns.ts
  // WP-12b: the DNS view. Reads only: the inventory of one firewall from the cache, "read again" (a POST that only reads, at most once a minute
  // per firewall: within it the stored copy comes back), the fleet table and the host overrides of all firewalls (from the cache, at most 500).
  getHostDns: (id: string) => request<HostDns>(`/hosts/${id}/dns`),
  refreshHostDns: (id: string) => request<HostDns>(`/hosts/${id}/dns/refresh`, { method: "POST" }),
  getDnsFleet: () => request<DnsFleetRow[]>("/dns/fleet"),
  // 1.46 P2: plugin inventory and IDS status of all firewalls (or one cluster), read only; `fresh` reads the firewalls again (at most every 30 s, else the cache answers)
  getPluginFleet: (cluster?: string, fresh = false) => request<PluginFleet>(`/plugins/fleet${fleetQuery(cluster, fresh)}`),
  getIdsFleet: (cluster?: string, fresh = false) => request<IdsFleet>(`/ids/fleet${fleetQuery(cluster, fresh)}`),
  // 1.47 B-4 / A-14: plugin jobs. A draft writes nothing to a firewall; `startPluginJob` is the one call that does (approval duty by area "plugins").
  previewPluginJob: (spec: PluginJobSpec) => request<PluginJobPreview>("/plugin-jobs/preview", { method: "POST", body: JSON.stringify(spec) }),
  createPluginJob: (spec: PluginJobSpec) => request<PluginJob>("/plugin-jobs", { method: "POST", body: JSON.stringify(spec) }),
  listPluginJobs: () => request<{ jobs: PluginJob[] }>("/plugin-jobs"),
  getPluginJob: (id: string) => request<PluginJob>(`/plugin-jobs/${id}`),
  getPluginJobPreview: (id: string) => request<PluginJobPreview>(`/plugin-jobs/${id}/preview`),
  deletePluginJob: (id: string) => request<void>(`/plugin-jobs/${id}`, { method: "DELETE" }),
  startPluginJob: (id: string, body: PluginJobStartBody) => request<PluginJob>(`/plugin-jobs/${id}/start`, { method: "POST", body: JSON.stringify(body) }),
  resumePluginJob: (id: string) => request<PluginJob>(`/plugin-jobs/${id}/resume`, { method: "POST" }),
  cancelPluginJob: (id: string) => request<PluginJob>(`/plugin-jobs/${id}/cancel`, { method: "POST" }),
  undoPluginJob: (id: string) => request<PluginJob>(`/plugin-jobs/${id}/undo`, { method: "POST" }),
  // 1.47 A-13: settings roll-out from the fleet matrix (a tunable or a log target on many firewalls, in waves)
  rolloutRows: (kind: string, key: string, hostIds: string[]) => request<{ kind: string; key: string; rows: RolloutCell[] }>(`/setting-rollouts/rows?kind=${encodeURIComponent(kind)}&key=${encodeURIComponent(key)}&host_ids=${hostIds.join(",")}`),
  previewRollout: (spec: RolloutSpec) => request<SettingRolloutPreview>("/setting-rollouts/preview", { method: "POST", body: JSON.stringify(spec) }),
  createRollout: (spec: RolloutSpec) => request<Rollout>("/setting-rollouts", { method: "POST", body: JSON.stringify(spec) }),
  listRollouts: () => request<{ jobs: Rollout[] }>("/setting-rollouts"),
  getRollout: (id: string) => request<Rollout>(`/setting-rollouts/${id}`),
  getRolloutPreview: (id: string) => request<SettingRolloutPreview>(`/setting-rollouts/${id}/preview`),
  deleteRollout: (id: string) => request<void>(`/setting-rollouts/${id}`, { method: "DELETE" }),
  startRollout: (id: string, body: RolloutStartBody) => request<Rollout>(`/setting-rollouts/${id}/start`, { method: "POST", body: JSON.stringify(body) }),
  resumeRollout: (id: string) => request<Rollout>(`/setting-rollouts/${id}/resume`, { method: "POST" }),
  confirmRollout: (id: string) => request<Rollout>(`/setting-rollouts/${id}/confirm`, { method: "POST" }),
  revertRollout: (id: string) => request<Rollout>(`/setting-rollouts/${id}/revert`, { method: "POST" }),
  cancelRollout: (id: string) => request<Rollout>(`/setting-rollouts/${id}/cancel`, { method: "POST" }),
  undoRollout: (id: string) => request<Rollout>(`/setting-rollouts/${id}/undo`, { method: "POST" }),
  getPluginCatalogue: (hostIds: string[]) => request<PluginCatalogue>(`/plugins/catalogue?host_ids=${hostIds.join(",")}`),
  getDnsRecords: (q = "") => request<DnsRecordRow[]>(`/dns/records${q ? `?q=${encodeURIComponent(q)}` : ""}`),
  // WP-17: diagnostics. Nothing is stored or changed on a firewall: a name test (the firewalls look it up themselves, at most 20 per call, `server` only
  // an upstream of their forwards), the Unbound sums, and "would the blocklist block this name".
  resolveDns: (data: { name: string; host_ids: string[]; server?: string }) =>
    request<DnsResolveResponse>("/dns/resolve", { method: "POST", body: JSON.stringify(data) }),
  getDnsStats: (id: string) => request<DnsStats>(`/hosts/${id}/dns/stats`),
  // P2-12: the upstreams (infra cache of Unbound) and the effective local data (needs hosts.leases)
  getDnsUpstreams: (id: string) => request<DnsUpstreams>(`/hosts/${id}/dns/upstreams`),
  getDnsLocalData: (id: string, q: string) => request<DnsLocalData>(`/hosts/${id}/dns/localdata?q=${encodeURIComponent(q)}`),
  testDnsBlocklist: (id: string, domain: string) =>
    request<DnsBlocklistTest>(`/hosts/${id}/dns/blocklist-test`, { method: "POST", body: JSON.stringify({ domain }) }),
  // WP-19: hints over the cached inventories of all firewalls (reads the database, asks no firewall, changes nothing).
  // 1.47 B-7: the fixed catalog of well-known blocklist addresses (from the code; no firewall is asked, no list content)
  getDnsBlocklistCatalog: () => request<DnsBlocklistCatalogEntry[]>("/dns/blocklist-catalog"),
  getDnsConsistency: () => request<DnsConsistency>("/dns/consistency"),
  // 1.46 S3-1 / S3-2: who uses this firewall as DNS (by its configuration) and the test that it answers; both read only (the test makes the firewall look up one of its own names).
  getDnsCoreUsage: (id: string, fresh = false) => request<DnsCoreUsage>(`/hosts/${id}/dns/core-usage${fresh ? "?fresh=true" : ""}`),
  probeDnsCore: (id: string) => request<CoreProbe>(`/hosts/${id}/dns/core-probe`, { method: "POST" }),
  // ── end DNS (1.44)
  // ── DNS (1.44 P2) ── calls of the DNS packages of phase 2 (P2-12, 16, 17, 18, 21): append at the end of this block; types go to lib/dns.ts
  listSnapshots: (id: string) => request<{ supported: boolean; rows: HostSnapshot[] }>(`/hosts/${id}/snapshots`),
  createSnapshot: (id: string, name: string, note: string) =>
    request<HostSnapshot>(`/hosts/${id}/snapshots`, { method: "POST", body: JSON.stringify({ name, note }) }),
  deleteSnapshot: (id: string, uuid: string) => request<void>(`/hosts/${id}/snapshots/${uuid}`, { method: "DELETE" }),
  getNetworkItem: (id: string, kind: NetworkKind, uuid: string) => request<Record<string, string>>(`/hosts/${id}/network/item/${kind}/${uuid}`),
  getNetworkTemplate: (id: string, kind: NetworkKind) => request<NetworkTemplate>(`/hosts/${id}/network/template/${kind}`),
  checkNetworkExists: (id: string, data: { kind: NetworkKind; fields: Record<string, string> }) =>
    request<NetworkExists>(`/hosts/${id}/network/exists`, { method: "POST", body: JSON.stringify(data) }),
  previewNetworkChange: (id: string, data: NetworkChangeRequest) =>
    request<NetworkChangePreview>(`/hosts/${id}/network/changes/preview`, { method: "POST", body: JSON.stringify(data) }),
  // `acknowledgedRisks`: the codes of the risks the person was shown (Q7-03); the server refuses (409 NETWORK_ACK_STALE) when the change shows others now.
  // `undoOf`: the history entry this change takes back (P2-21); the server checks it and writes it to the audit row.
  executeNetworkChange: (id: string, data: NetworkChangeRequest, previewToken: string, acknowledge: boolean, acknowledgedRisks?: string[], undoOf?: string) =>
    request<NetworkChangeResult>(`/hosts/${id}/network/changes`, {
      method: "POST",
      body: JSON.stringify({ ...data, preview_token: previewToken, acknowledge, ...(acknowledgedRisks ? { acknowledged_risks: acknowledgedRisks } : {}), ...(undoOf ? { undo_of: undoOf } : {}) }),
    }),
  // 1.45 K3: trigger OPNsense's own config sync now (copies every ticked sync item to the partner and restarts its Kea). Preview first; the execute needs the token
  // and the codes of the risks that were shown (the server refuses it when the pair changed or other risks are found).
  /** RV30: is this firewall the sync source of the item? The "copy now" button is offered there only. */
  haSyncRole: (id: string, item: HaSyncItem) => request<{ role: "source" | "receiver" | "none" | "unknown"; source_host: string | null }>(`/hosts/${id}/ha-sync/role?item=${item}`),
  previewHaSync: (id: string, item: HaSyncItem) =>
    request<HaSyncPreview>(`/hosts/${id}/ha-sync/restart/preview`, { method: "POST", body: JSON.stringify({ item }) }),
  executeHaSync: (id: string, item: HaSyncItem, previewToken: string, acknowledge: boolean, acknowledgedRisks?: string[]) =>
    request<HaSyncResult>(`/hosts/${id}/ha-sync/restart`, {
      method: "POST",
      body: JSON.stringify({ item, preview_token: previewToken, acknowledge, ...(acknowledgedRisks ? { acknowledged_risks: acknowledgedRisks } : {}) }),
    }),
  // 1.46 K6: forget ONE Kea lease. Preview first (it reads the lease table, so it needs hosts.leases); the execute needs the token and the codes of the risks that
  // were shown. Not undoable: the answer says so, the dialog asks for the confirmation every time.
  previewKeaLeaseDelete: (id: string, address: string) =>
    request<KeaLeasePreview>(`/hosts/${id}/dhcp/leases/delete/preview`, { method: "POST", body: JSON.stringify({ address }) }),
  executeKeaLeaseDelete: (id: string, address: string, previewToken: string, acknowledge: boolean, acknowledgedRisks?: string[]) =>
    request<KeaLeaseResult>(`/hosts/${id}/dhcp/leases/delete`, {
      method: "POST",
      body: JSON.stringify({ address, preview_token: previewToken, acknowledge, ...(acknowledgedRisks ? { acknowledged_risks: acknowledgedRisks } : {}) }),
    }),
  getHostPortForwards: (id: string) => request<NatLiveSplit>(`/port-forward/hosts/${id}/live`),
  getHostOneToOne: (id: string) => request<NatLiveSplit>(`/one-to-one/hosts/${id}/live`),
  getHostNpt: (id: string) => request<NatLiveSplit>(`/npt/hosts/${id}/live`),
  getHostOutboundNat: (id: string) => request<NatLiveSplit>(`/outbound-nat/hosts/${id}/live`),
  getHostCertificates: (id: string) => request<HostCertificate[]>(`/hosts/${id}/certificates`),
  getHostCas: (id: string) => request<HostCa[]>(`/hosts/${id}/cas`),
  listHostBackups: (id: string) => request<HostBackup[]>(`/hosts/${id}/backups`),
  triggerHostBackup: (id: string) => request<HostBackup>(`/hosts/${id}/backups`, { method: "POST" }),
  getBackupDiff: (id: string, a?: string, b?: string) => {
    const query = new URLSearchParams();
    if (a) query.set("a", a);
    if (b) query.set("b", b);
    return request<BackupDiff>(`/hosts/${id}/backup-diff${query.size ? `?${query}` : ""}`);
  },
  getBackupSettings: () => request<BackupSettings>("/settings/backups"),
  updateBackupSettings: (data: BackupSettingsUpdate) => request<BackupSettings>("/settings/backups", { method: "PUT", body: JSON.stringify(data) }),
  testBackupOffsite: () => request<{ success: boolean }>("/settings/backups/test-offsite", { method: "POST" }),
  getGitExport: () => request<GitExportSettings>("/settings/git-export"),
  updateGitExport: (data: GitExportUpdate) => request<GitExportSettings>("/settings/git-export", { method: "PUT", body: JSON.stringify(data) }),
  runGitExport: () => request<GitExportRun>("/settings/git-export/run", { method: "POST" }),
  runBackupsNow: () => request<{ hosts: number; taken: number; failed: number; pruned: number; uploaded: number }>("/backups/run", { method: "POST" }),
  downloadHostBackup: (id: string, backupId: string) => requestBlob(`/hosts/${id}/backups/${backupId}`),
  // Configuration as code (1.32)
  exportConfig: () => requestBlob("/config/export"),
  planConfig: (yaml: string, prune: boolean) => request<ConfigPlan>("/config/import/plan", { method: "POST", body: JSON.stringify({ yaml, prune }) }),
  applyConfig: (yaml: string, prune: boolean, plan_token: string) =>
    request<{ summary: ConfigPlan["summary"]; sha256: string; kinds: string[] }>("/config/import/apply", { method: "POST", body: JSON.stringify({ yaml, prune, plan_token }) }),

  previewRestore: (id: string, backupId: string) =>
    request<RestoreOperation>(`/hosts/${id}/restore/preview`, { method: "POST", body: JSON.stringify({ backup_id: backupId }) }),
  getRestoreOperation: (id: string, operationId: string) => request<RestoreOperation>(`/hosts/${id}/restore/${operationId}`),
  listRestoreOperations: (id: string) => request<RestoreOperation[]>(`/hosts/${id}/restore`),
  handoffRestore: (id: string, operationId: string, confirmName: string) =>
    request<RestoreOperation>(`/hosts/${id}/restore/${operationId}/handoff`, { method: "POST", body: JSON.stringify({ confirm_name: confirmName }) }),
  confirmRestore: (id: string, operationId: string, confirmName: string, message?: string) =>
    request<RestoreOperation>(`/hosts/${id}/restore/${operationId}/confirm`, { method: "POST", body: JSON.stringify({ confirm_name: confirmName, message }) }),
  cancelRestore: (id: string, operationId: string) =>
    request<RestoreOperation>(`/hosts/${id}/restore/${operationId}/cancel`, { method: "POST" }),
  getFirmwareInfo: (id: string) => request<FirmwareInfo>(`/hosts/${id}/firmware-info`),
  getHostInterfaces: (id: string) => request<InterfaceOption[]>(`/hosts/${id}/interfaces`),
  getHostProtocols: (id: string) => request<InterfaceOption[]>(`/hosts/${id}/protocols`),
  getHostAliases: (id: string) => request<AliasOption[]>(`/hosts/${id}/aliases`),

  listRules: () => request<Rule[]>("/rules"),
  createRule: (data: RuleCreate) => request<Rule>("/rules", { method: "POST", body: JSON.stringify(data) }),
  adoptOverview: (hostId: string) => request<AssistantOverview>(`/adopt/overview?host_id=${hostId}`),
  adoptApply: (hostId: string, choices: AssistantChoice[]) => request<{ results: AssistantResult[] }>("/adopt/apply", { method: "POST", body: JSON.stringify({ host_id: hostId, choices }) }),
  listUnmanagedRules: (hostId: string) => request<UnmanagedRule[]>(`/rules/unmanaged?host_id=${hostId}`),
  listUnmanagedObjects: (kind: AdoptKind, hostId: string) => request<UnmanagedObject[]>(`/${kind}/unmanaged?host_id=${hostId}`),
  adoptObject: (kind: AdoptKind, hostId: string, uuid: string, linkTo?: string, interfaceRole?: string, descriptionFrom?: DescriptionSource, categoriesFrom?: CategoriesSource) => request<{ id: string; kept?: string[] }>(`/${kind}/adopt`, { method: "POST", body: JSON.stringify({ host_id: hostId, uuid, link_to: linkTo ?? null, interface_role: interfaceRole ?? null, description_from: descriptionFrom, categories_from: categoriesFrom }) }),
  aliasOnFirewalls: (name: string) => request<{ host_id: string; host_name: string }[]>(`/aliases/on-firewalls?name=${encodeURIComponent(name)}`),
  adoptAllObjects: (kind: AdoptKind, hostId: string, linkExisting = true) => request<AdoptAllResult>(`/${kind}/adopt-all`, { method: "POST", body: JSON.stringify({ host_id: hostId, link_existing: linkExisting }) }),
  adoptRule: (hostId: string, ruleUuid: string, linkTo?: string, interfaceRole?: string, categoriesFrom?: CategoriesSource) => request<Rule & { kept?: string[] }>("/rules/adopt", { method: "POST", body: JSON.stringify({ host_id: hostId, rule_uuid: ruleUuid, link_to: linkTo ?? null, interface_role: interfaceRole ?? null, categories_from: categoriesFrom }) }),
  updateRule: (id: string, data: RuleCreate, expectedUpdatedAt: string) => request<Rule>(`/rules/${id}`, { method: "PUT", body: JSON.stringify({ ...data, expected_updated_at: expectedUpdatedAt }) }),
  previewRule: (id: string) => request<RulePreview>(`/rules/${id}/preview`),
  ruleLiveState: (id: string) => request<LiveStateHost[]>(`/rules/${id}/live-state`),
  ruleRevisions: (id: string) => request<RuleRevision[]>(`/rules/${id}/revisions`),
  ruleUsage: () => request<RuleUsage[]>("/rules/usage"),
  // Rule lifecycle (R22). Every one of these is a 409 RULE_LIFECYCLE_DISABLED while the feature is off.
  ruleLifecycleReport: (filter: LifecycleFilter = "all") => request<LifecycleReport>(`/rules/lifecycle?filter=${filter}`),
  ruleLifecycleCsv: (filter: LifecycleFilter = "all") => requestBlob(`/rules/lifecycle?filter=${filter}&format=csv`),
  getRuleLifecycle: (id: string) => request<RuleLifecycle>(`/rules/${id}/lifecycle`),
  saveRuleLifecycle: (id: string, data: RuleLifecycleUpdate) => request<RuleLifecycle>(`/rules/${id}/lifecycle`, { method: "PUT", body: JSON.stringify(data) }),
  clearRuleLifecycle: (id: string, expectedUpdatedAt: string | null) => request<RuleLifecycle>(`/rules/${id}/lifecycle/clear`, { method: "POST", body: JSON.stringify({ expected_updated_at: expectedUpdatedAt }) }),
  setRuleExpiry: (id: string, data: RuleExpiryUpdate) => request<RuleLifecycle>(`/rules/${id}/lifecycle/expiry`, { method: "PUT", body: JSON.stringify(data) }),
  recertifyRule: (id: string, body: { review_on?: string; comment?: string; expected_updated_at?: string | null } = {}) => request<RuleLifecycle>(`/rules/${id}/lifecycle/recertify`, { method: "POST", body: JSON.stringify(body) }),
  retryRuleExpiry: (id: string) => request<RuleLifecycle>(`/rules/${id}/lifecycle/retry-expiry`, { method: "POST" }),
  saveRuleLifecycleSettings: (data: RuleLifecycleSettingsUpdate) => request<GovernanceSettings>("/settings/governance", { method: "PUT", body: JSON.stringify(data) }),
  ruleLinks: (hostId: string) => request<RuleLinkProposals>(`/rule-order/hosts/${hostId}/links`),
  repairRuleLinks: (hostId: string, token: string) =>
    request<{ repaired: number }>(`/rule-order/hosts/${hostId}/links/repair`, { method: "POST", body: JSON.stringify({ token }) }),
  ruleOverlap: (id: string) => request<RuleOverlap>(`/rules/${id}/overlap`),
  /** Read-only hint for a deploy; with ``action`` for taking the rule off one firewall ("remove", with ``hostId``) or deleting it everywhere ("delete"). */
  ruleManagementCheck: (id: string, action: ManagementAction = "deploy", hostId?: string) => request<RuleManagementCheck>(`/rules/${id}/management-check${managementQuery(action, hostId)}`),
  aliasManagementCheck: (id: string) => request<RuleManagementCheck>(`/aliases/${id}/management-check`),
  aliasCapacityCheck: (id: string) => request<CapacityCheck>(`/aliases/${id}/capacity-check`),
  hostCapacity: (id: string) => request<HostCapacity>(`/hosts/${id}/capacity`),
  portForwardManagementCheck: (id: string) => request<RuleManagementCheck>(`/port-forward/${id}/management-check`),
  oneToOneManagementCheck: (id: string) => request<RuleManagementCheck>(`/one-to-one/${id}/management-check`),
  hierarchyRuleManagementCheck: (id: string, action: ManagementAction = "deploy", hostId?: string) => request<RuleManagementCheck>(`/policy-hierarchy/rules/${id}/management-check${managementQuery(action, hostId)}`),
  hierarchyReassertCheck: (groupId: string) => request<RuleManagementCheck>(`/policy-hierarchy/groups/${groupId}/reassert-check`),
  ipsecManagementCheck: (id: string, action: ManagementAction = "deploy", hostId?: string) => request<RuleManagementCheck>(`/ipsec/tunnels/${id}/management-check${managementQuery(action, hostId)}`),
  openVpnManagementCheck: (id: string, action: ManagementAction = "deploy", hostId?: string) => request<RuleManagementCheck>(`/openvpn/instances/${id}/management-check${managementQuery(action, hostId)}`),
  wireguardManagementCheck: (id: string, action: ManagementAction = "deploy", hostId?: string) => request<RuleManagementCheck>(`/wireguard/tunnels/${id}/management-check${managementQuery(action, hostId)}`),
  moveManagementCheck: (hostId: string, ruleUuid: string, beforeUuid: string | null) =>
    request<RuleManagementCheck>(`/rule-order/hosts/${hostId}/management-check?rule_uuid=${encodeURIComponent(ruleUuid)}${beforeUuid ? `&before_uuid=${encodeURIComponent(beforeUuid)}` : ""}`),
  /** All selected rules together, deployed one after the other (R12): the bulk dialog asks this on top of the single checks. */
  bulkManagementCheck: (ids: string[]) => request<RuleManagementCheck>(`/rules/bulk/management-check?${ids.map((id) => `rule_id=${encodeURIComponent(id)}`).join("&")}`),
  deployRule: (id: string, previewToken: string, acknowledgeManagementRisk = false, comment = "") => request<Rule>(`/rules/${id}/deploy`, { method: "POST", body: JSON.stringify({ preview_token: previewToken, ...(acknowledgeManagementRisk ? { acknowledge_management_risk: true } : {}), ...(comment.trim() ? { comment: comment.trim() } : {}) }) }),
  listAliases: () => request<PolicyAlias[]>("/aliases"),
  createAlias: (data: PolicyAliasCreate) => request<PolicyAlias>("/aliases", { method: "POST", body: JSON.stringify(data) }),
  updateAlias: (id: string, data: PolicyAliasCreate, expectedUpdatedAt: string) => request<PolicyAlias>(`/aliases/${id}`, { method: "PUT", body: JSON.stringify({ ...data, expected_updated_at: expectedUpdatedAt }) }),
  previewAlias: (id: string) => request<RulePreview>(`/aliases/${id}/preview`),
  aliasLiveState: (id: string) => request<LiveStateHost[]>(`/aliases/${id}/live-state`),
  aliasGeoipStatus: (hostIds: string[]) => request<{ hosts: GeoIpStatus[] }>(`/aliases/geoip-status?${hostIds.map((id) => `host_id=${id}`).join("&")}`),
  aliasLoadedCheck: (id: string) => request<{ hosts: AliasLoadedCheck[] }>(`/aliases/${id}/loaded-check`),
  getBlocklist: () => request<Blocklist>("/blocklist"),
  setupBlocklist: (data: { interface: string; target_host_ids: string[]; target_group_ids: string[] }) => request<{ alias_id: string; rule_ids: string[] }>("/blocklist/setup", { method: "POST", body: JSON.stringify(data) }),
  releaseBlocklist: () => request<void>("/blocklist/release", { method: "POST" }),
  checkBlockAddress: (address: string) => request<{ address: string; warnings: BlocklistWarning[] }>("/blocklist/check", { method: "POST", body: JSON.stringify({ address }) }),
  addBlock: (data: { address: string; reason: string; hours: number | null; acknowledge: boolean }) => request<{ id: string; address: string }>("/blocklist/entries", { method: "POST", body: JSON.stringify(data) }),
  removeBlock: (id: string) => request<void>(`/blocklist/entries/${id}`, { method: "DELETE" }),
  blocklistShadowing: () => request<{ hosts: BlocklistShadow[] }>("/blocklist/shadowing"),
  endBlockedConnections: (address: string) => request<{ hosts: { host_id: string; host_name: string; dropped: number | null; error: string | null }[] }>("/blocklist/end-connections", { method: "POST", body: JSON.stringify({ address }) }),
  aliasTwins: (id: string) => request<FirewallTwin[]>(`/aliases/${id}/firewall-twins`),
  aliasRevisions: (id: string) => request<PolicyAliasRevision[]>(`/aliases/${id}/revisions`),
  deployAlias: (id: string, previewToken?: string, acknowledgeManagementRisk = false) => request<PolicyAlias>(`/aliases/${id}/deploy`, { method: "POST", body: previewToken || acknowledgeManagementRisk ? JSON.stringify({ ...(previewToken ? { preview_token: previewToken } : {}), ...(acknowledgeManagementRisk ? { acknowledge_management_risk: true } : {}) }) : undefined }),
  confirmAlias: (id: string) => request<PolicyAlias>(`/aliases/${id}/confirm`, { method: "POST" }),
  deleteAlias: (id: string, keepOnFirewall = false) => request<void>(`/aliases/${id}${keepOnFirewall ? "?keep_on_firewall=true" : ""}`, { method: "DELETE" }),
  aliasUsage: (id: string) => request<AliasUsage>(`/aliases/${id}/usage`),
  removeAliasPreviousTarget: (id: string, hostId: string, token: string) => request<void>(`/aliases/${id}/deployments/${hostId}/remove`, { method: "POST", body: JSON.stringify({ preview_token: token }) }),
  retryAliasRollback: (id: string, hostId: string, token: string) => request<void>(`/aliases/${id}/deployments/${hostId}/retry-rollback`, { method: "POST", body: JSON.stringify({ preview_token: token }) }),

  listGroups: () => request<DeviceGroup[]>("/groups"),
  createGroup: (data: GroupWrite) => request<DeviceGroup>("/groups", { method: "POST", body: JSON.stringify(data) }),
  previewGroup: (id: string, data: GroupWrite) => request<GroupImpact>(`/groups/${id}/preview`, { method: "POST", body: JSON.stringify(data) }),
  updateGroup: (id: string, data: GroupWrite, token: string, expectedVersion?: string) => request<DeviceGroup>(`/groups/${id}`, { method: "PUT", body: JSON.stringify({ ...data, preview_token: token, ...(expectedVersion ? { expected_version: expectedVersion } : {}) }) }),
  removePreviousTarget: (id: string, hostId: string, token: string, acknowledgeManagementRisk = false) => request<void>(`/rules/${id}/deployments/${hostId}/remove`, { method: "POST", body: JSON.stringify({ preview_token: token, ...(acknowledgeManagementRisk ? { acknowledge_management_risk: true } : {}) }) }),
  retryRollback: (id: string, hostId: string, token: string) => request<void>(`/rules/${id}/deployments/${hostId}/retry-rollback`, { method: "POST", body: JSON.stringify({ preview_token: token }) }),
  deleteGroup: (id: string) => request<void>(`/groups/${id}`, { method: "DELETE" }),
  confirmRule: (id: string) => request<Rule>(`/rules/${id}/confirm`, { method: "POST" }),
  pendingConfirmations: () => request<{ now: string; items: PendingConfirmation[] }>("/pending-confirmations"),
  /** `path`: the confirm_path or revert_path the server named in the list above. */
  decidePending: (path: string) => request<unknown>(path, { method: "POST" }),
  bulkDeployRules: (items: { rule_id: string; preview_token: string; acknowledge_management_risk?: boolean }[], comment = "") =>
    request<BulkDeployResult>("/rules/bulk/deploy", { method: "POST", body: JSON.stringify({ items, ...(comment.trim() ? { comment: comment.trim() } : {}) }) }),
  bulkConfirmRules: (ruleIds: string[]) =>
    request<BulkConfirmResult>("/rules/bulk/confirm", { method: "POST", body: JSON.stringify({ rule_ids: ruleIds }) }),
  bulkDeleteRules: (items: { rule_id: string; acknowledge_management_risk?: boolean }[], keepOnFirewalls = false) =>
    request<BulkDeleteResult>("/rules/bulk/delete", { method: "POST", body: JSON.stringify({ items, keep_on_firewalls: keepOnFirewalls }) }),
  /** `keepOnFirewalls`: let go of the rule - the central rule goes, the rule stays on every firewall as it is (nothing is sent to them). */
  deleteRule: (id: string, acknowledgeManagementRisk = false, keepOnFirewalls = false) => {
    const query = [acknowledgeManagementRisk ? "acknowledge_management_risk=true" : "", keepOnFirewalls ? "keep_on_firewalls=true" : ""].filter(Boolean).join("&");
    return request<void>(`/rules/${id}${query ? `?${query}` : ""}`, { method: "DELETE" });
  },

  searchLogs: (params: LogSearchParams = {}) =>
    request<LogSearchResult>(
      `/logs?${new URLSearchParams(
        Object.entries(params).filter(([, v]) => v !== undefined && v !== "").map(([k, v]) => [k, String(v)])
      ).toString()}`
    ),
  getLogStats: (params: Pick<LogSearchParams, "host_id" | "cluster_name" | "since" | "until"> = {}) =>
    request<LogStats>(
      `/logs/stats?${new URLSearchParams(
        Object.entries(params).filter(([, v]) => v !== undefined && v !== "").map(([k, v]) => [k, String(v)])
      ).toString()}`
    ),
  getLogFilterOptions: () => request<LogFilterOptions>("/logs/filter-options"),

  me: async () => {
    const watched = idleTimeoutOn();
    const idle = idledOut();      // before the request: the answer without a session switches the watching off
    const state = await request<AuthState>("/auth/me");
    // A session that ran out is answered here with 200 and no idle header: say it like a refused request would.
    if (watched && state?.authenticated === false) sessionEnded(idle);
    else if (state?.authenticated) activityAccepted();
    return state;
  },
  login: (username: string, password: string, totp_code?: string) =>
    request<LoginResult>("/auth/login", { method: "POST", body: JSON.stringify({ username, password, ...(totp_code ? { totp_code } : {}) }) }),
  twoFactorStatus: () => request<{ enabled: boolean; recovery_codes_left: number; mandatory?: boolean }>("/auth/2fa"),
  twoFactorSetup: (password: string) =>
    request<{ secret: string; otpauth_uri: string }>("/auth/2fa/setup", { method: "POST", body: JSON.stringify({ password }) }),
  twoFactorEnable: (code: string) =>
    request<{ enabled: boolean; recovery_codes: string[] }>("/auth/2fa/enable", { method: "POST", body: JSON.stringify({ code }) }),
  twoFactorDisable: (password: string, code: string) =>
    request<{ enabled: boolean }>("/auth/2fa/disable", { method: "POST", body: JSON.stringify({ password, code }) }),
  resetUserTwoFactor: (id: string) => request<User>(`/users/${id}/reset-2fa`, { method: "POST" }),
  tlsProbe: (base_url: string) => request<TlsProbe>("/hosts/tls-probe", { method: "POST", body: JSON.stringify({ base_url }) }),
  // The table of stand-ins maps every real value to its stand-in: it goes with the session, also when the call fails (P12 N-3).
  logout: () => request<AuthState>("/auth/logout", { method: "POST" }).finally(forgetPresentationMap),

  listPermissions: () => request<PermissionInfo[]>("/permissions"),
  listRoles: () => request<RoleInfo[]>("/roles"),
  createRole: (data: { name: string; description: string; permissions: string[]; key?: string }) =>
    request<RoleInfo>("/roles", { method: "POST", body: JSON.stringify(data) }),
  updateRole: (key: string, data: { name: string; description: string; permissions: string[]; expected_version?: string }) =>
    request<RoleInfo>(`/roles/${encodeURIComponent(key)}`, { method: "PUT", body: JSON.stringify(data) }),
  deleteRole: (key: string) => request<void>(`/roles/${encodeURIComponent(key)}`, { method: "DELETE" }),

  listUsers: () => request<User[]>("/users"),
  createUser: (data: { username: string; password: string; role: UserRole }) =>
    request<User>("/users", { method: "POST", body: JSON.stringify(data) }),
  updateUserRole: (id: string, role: UserRole, expectedVersion?: string) =>
    request<User>(`/users/${id}/role`, { method: "PATCH", body: JSON.stringify({ role, ...(expectedVersion ? { expected_version: expectedVersion } : {}) }) }),
  resetUserPassword: (id: string, new_password: string) =>
    request<User>(`/users/${id}/reset-password`, { method: "POST", body: JSON.stringify({ new_password }) }),
  deleteUser: (id: string) => request<void>(`/users/${id}`, { method: "DELETE" }),

  listCompliance: () => request<ComplianceHost[]>("/compliance"),
  getHostCompliance: (id: string) => request<ComplianceHost>(`/hosts/${id}/compliance`),
  analyzeRule: (query: AnalysisQuery) => {
    const params = new URLSearchParams();
    for (const [key, value] of Object.entries(query)) if (value !== undefined && value !== "" && value !== false) params.set(key, String(value));
    return request<AnalysisResult[]>(`/rule-analysis/match?${params.toString()}`);
  },
  getRuleHits: (id: string) => request<RuleHit[]>(`/hosts/${id}/rule-hits`),
  getRuleCleanup: (id: string, unusedDays: number, refresh = false) =>
    request<RuleCleanupResult>(`/hosts/${id}/rule-analysis/cleanup?unused_days=${unusedDays}${refresh ? "&refresh=true" : ""}`),
  listCleanupOperations: (id: string) => request<CleanupOperation[]>(`/hosts/${id}/rule-cleanup`),
  previewCleanup: (id: string, body: CleanupPreviewRequest) =>
    request<CleanupPreview>(`/hosts/${id}/rule-cleanup/preview`, { method: "POST", body: JSON.stringify(body) }),
  cancelCleanup: (id: string, op: string) => request<CleanupOperation>(`/hosts/${id}/rule-cleanup/${op}/cancel`, { method: "POST" }),
  deployCleanup: (id: string, op: string, confirmName: string) =>
    request<CleanupOperation>(`/hosts/${id}/rule-cleanup/${op}/deploy`, { method: "POST", body: JSON.stringify({ confirm_name: confirmName }) }),
  confirmCleanup: (id: string, op: string) => request<CleanupOperation>(`/hosts/${id}/rule-cleanup/${op}/confirm`, { method: "POST" }),
  revertCleanup: (id: string, op: string) => request<CleanupOperation>(`/hosts/${id}/rule-cleanup/${op}/revert`, { method: "POST" }),
  retryCleanup: (id: string, op: string) => request<CleanupOperation>(`/hosts/${id}/rule-cleanup/${op}/retry`, { method: "POST" }),
  restoreCleanupItem: (id: string, item: string, confirmName: string) =>
    request<CleanupOperation>(`/hosts/${id}/rule-cleanup/items/${item}/restore`, { method: "POST", body: JSON.stringify({ confirm_name: confirmName }) }),
  getRuleHistory: (id: string, ruleUuid: string) =>
    request<RuleHistory>(`/hosts/${id}/live-rules/${encodeURIComponent(ruleUuid)}/history`),
  checkHostCompliance: (id: string) => request<ComplianceHost>(`/hosts/${id}/compliance/check`, { method: "POST" }),
  checkFleetCompliance: () => request<ComplianceHost[]>("/compliance/check", { method: "POST" }),

  oidcConfig: () => request<{ enabled: boolean; name: string | null }>("/auth/oidc/config"),
  getOidcSettings: () => request<OidcSettings>("/settings/oidc"),
  updateOidcSettings: (data: OidcSettingsUpdate) => request<OidcSettings>("/settings/oidc", { method: "PUT", body: JSON.stringify(data) }),
  testOidc: () => request<{ success: boolean; authorization_endpoint: string }>("/settings/oidc/test", { method: "POST" }),
  getGovernance: () => request<GovernanceSettings>("/settings/governance"),
  updateGovernance: (operators_may_deploy: boolean, expectedVersion?: string) => request<GovernanceSettings>("/settings/governance", { method: "PUT", body: JSON.stringify({ operators_may_deploy, ...(expectedVersion ? { expected_version: expectedVersion } : {}) }) }),
  setRequireDeployComment: (require_deploy_comment: boolean, expectedVersion?: string) => request<GovernanceSettings>("/settings/governance", { method: "PUT", body: JSON.stringify({ require_deploy_comment, ...(expectedVersion ? { expected_version: expectedVersion } : {}) }) }),
  setGuardedChangeExperimental: (guarded_change_experimental_enabled: boolean, expectedVersion?: string) => request<GovernanceSettings>("/settings/governance", { method: "PUT", body: JSON.stringify({ guarded_change_experimental_enabled, ...(expectedVersion ? { expected_version: expectedVersion } : {}) }) }),
  setGuardedChangeEnabled: (guarded_change_enabled: boolean, expectedVersion?: string) => request<GovernanceSettings>("/settings/governance", { method: "PUT", body: JSON.stringify({ guarded_change_enabled, ...(expectedVersion ? { expected_version: expectedVersion } : {}) }) }),
  setBlueprintsEnabled: (blueprints_enabled: boolean, expectedVersion?: string) => request<GovernanceSettings>("/settings/governance", { method: "PUT", body: JSON.stringify({ blueprints_enabled, ...(expectedVersion ? { expected_version: expectedVersion } : {}) }) }),
  // Blueprints and set-up runs (R20, lib/blueprints.ts has the shapes)
  listBlueprints: () => request<Blueprint[]>("/blueprints"),
  getBlueprint: (id: string) => request<Blueprint>(`/blueprints/${id}`),
  createBlueprint: (data: BlueprintWrite) => request<Blueprint>("/blueprints", { method: "POST", body: JSON.stringify(data) }),
  updateBlueprint: (id: string, data: BlueprintWrite) => request<Blueprint>(`/blueprints/${id}`, { method: "PUT", body: JSON.stringify(data) }),
  deleteBlueprint: (id: string) => request<void>(`/blueprints/${id}`, { method: "DELETE" }),
  getBlueprintSchema: (id: string) => request<BlueprintSchema>(`/blueprints/${id}/schema`),
  listBlueprintRuns: () => request<BlueprintRun[]>("/blueprint-runs"),
  createBlueprintRun: (hostId: string, blueprintId: string) => request<BlueprintRun>("/blueprint-runs", { method: "POST", body: JSON.stringify({ host_id: hostId, blueprint_id: blueprintId }) }),
  getBlueprintRun: (id: string) => request<BlueprintRun>(`/blueprint-runs/${id}`),
  previewBlueprintRun: (id: string) => request<BlueprintPreview>(`/blueprint-runs/${id}/preview`, { method: "POST" }),
  startBlueprintRun: (id: string, body: StartRunBody) => request<BlueprintRun>(`/blueprint-runs/${id}/start`, { method: "POST", body: JSON.stringify(body) }),
  advanceBlueprintRun: (id: string) => request<BlueprintRun>(`/blueprint-runs/${id}/advance`, { method: "POST" }),
  confirmBlueprintRun: (id: string) => request<BlueprintRun>(`/blueprint-runs/${id}/confirm`, { method: "POST" }),
  verifyBlueprintRun: (id: string) => request<BlueprintRun>(`/blueprint-runs/${id}/verify`, { method: "POST" }),
  abortBlueprintRun: (id: string, mode: "keep" | "remove", acknowledge = false) => request<BlueprintRun>(`/blueprint-runs/${id}/abort`, { method: "POST", body: JSON.stringify({ mode, acknowledge_management_risk: acknowledge }) }),
  updateCleanupSettings: (data: CleanupSettingsUpdate) => request<GovernanceSettings>("/settings/governance", { method: "PUT", body: JSON.stringify(data) }),

  getOverlay: () => request<{ settings: OverlaySettings; peers: OverlayPeer[] }>("/overlay"),
  updateOverlay: (data: Partial<Pick<OverlaySettings, "enabled" | "endpoint" | "subnet" | "listen_port">> & { expected_version?: string }) =>
    request<OverlaySettings>("/overlay/settings", { method: "PUT", body: JSON.stringify(data) }),
  createOverlayPeer: (name: string) =>
    request<{ id: string; name: string; ip: string; instructions: OverlayInstructions }>("/overlay/peers", { method: "POST", body: JSON.stringify({ name }) }),
  overlayInstructions: (id: string) => request<OverlayInstructions>(`/overlay/peers/${id}/instructions`),
  updateOverlayPeer: (id: string, data: { public_key?: string; host_id?: string; clear_host?: boolean; expected_version?: string }) =>
    request<{ ok: boolean }>(`/overlay/peers/${id}`, { method: "PATCH", body: JSON.stringify(data) }),
  deleteOverlayPeer: (id: string) => request<void>(`/overlay/peers/${id}`, { method: "DELETE" }),

  getInterfaceRoles: () => request<{ roles: InterfaceRole[] }>(`/interface-roles`),
  getHostVariables: (id: string) => request<{ variables: HostVariable[]; version?: string }>(`/hosts/${id}/variables`),
  setHostVariables: (id: string, variables: Record<string, string>, expectedVersion?: string) =>
    request<{ variables: HostVariable[]; version?: string }>(`/hosts/${id}/variables`, { method: "PUT", body: JSON.stringify({ variables, ...(expectedVersion ? { expected_version: expectedVersion } : {}) }) }),

  listApiTokens: () => request<ApiToken[]>("/tokens"),
  createApiToken: (data: { name: string; scope: TokenScope; expires_in_days: number | null; current_password: string }) =>
    request<ApiToken & { token: string }>("/tokens", { method: "POST", body: JSON.stringify(data) }),
  revokeApiToken: (id: string) => request<void>(`/tokens/${id}`, { method: "DELETE" }),

  listPolicyHierarchyGroups: () => request<PolicyHierarchyGroup[]>("/policy-hierarchy/groups"),
  createPolicyHierarchyGroup: (data: PolicyHierarchyGroupWrite) => request<PolicyHierarchyGroup>("/policy-hierarchy/groups", { method: "POST", body: JSON.stringify(data) }),
  updatePolicyHierarchyGroup: (id: string, data: PolicyHierarchyGroupWrite) => request<PolicyHierarchyGroup>(`/policy-hierarchy/groups/${id}`, { method: "PUT", body: JSON.stringify(data) }),
  deletePolicyHierarchyGroup: (id: string) => request<void>(`/policy-hierarchy/groups/${id}`, { method: "DELETE" }),
  reassertHierarchyOrdering: (groupId: string, acknowledgeManagementRisk = false) => request<{ status: string }>(`/policy-hierarchy/groups/${groupId}/reassert-ordering${acknowledgeManagementRisk ? "?acknowledge_management_risk=true" : ""}`, { method: "POST" }),

  listPolicyHierarchyRules: () => request<PolicyHierarchyRule[]>("/policy-hierarchy/rules"),
  createPolicyHierarchyRule: (data: PolicyHierarchyRuleCreate) => request<PolicyHierarchyRule>("/policy-hierarchy/rules", { method: "POST", body: JSON.stringify(data) }),
  updatePolicyHierarchyRule: (id: string, data: PolicyHierarchyRuleCreate, expectedUpdatedAt: string) => request<PolicyHierarchyRule>(`/policy-hierarchy/rules/${id}`, { method: "PUT", body: JSON.stringify({ ...data, expected_updated_at: expectedUpdatedAt }) }),
  movePolicyHierarchyRule: (id: string, direction: "up" | "down") => request<PolicyHierarchyRule>(`/policy-hierarchy/rules/${id}/move`, { method: "POST", body: JSON.stringify({ direction }) }),
  reorderPolicyHierarchyRules: (groupId: string, rulebase: PolicyHierarchyRulebase, rules: PolicyHierarchyRule[]) =>
    request<PolicyHierarchyRule[]>(`/policy-hierarchy/groups/${groupId}/rules/${rulebase}/order`, {
      method: "PUT",
      body: JSON.stringify({ items: rules.map((rule) => ({ id: rule.id, expected_updated_at: rule.updated_at })) }),
    }),
  previewPolicyHierarchyRule: (id: string) => request<RulePreview>(`/policy-hierarchy/rules/${id}/preview`),
  policyHierarchyRuleLiveState: (id: string) => request<LiveStateHost[]>(`/policy-hierarchy/rules/${id}/live-state`),
  policyHierarchyRuleTwins: (id: string) => request<FirewallTwin[]>(`/policy-hierarchy/rules/${id}/firewall-twins`),
  policyHierarchyRuleRevisions: (id: string) => request<PolicyHierarchyRuleRevision[]>(`/policy-hierarchy/rules/${id}/revisions`),
  deployPolicyHierarchyRule: (id: string, previewToken: string, acknowledgeManagementRisk = false) => request<PolicyHierarchyRule>(`/policy-hierarchy/rules/${id}/deploy`, { method: "POST", body: JSON.stringify({ preview_token: previewToken, ...(acknowledgeManagementRisk ? { acknowledge_management_risk: true } : {}) }) }),
  confirmPolicyHierarchyRule: (id: string) => request<PolicyHierarchyRule>(`/policy-hierarchy/rules/${id}/confirm`, { method: "POST" }),
  deletePolicyHierarchyRule: (id: string, acknowledgeManagementRisk = false) => request<void>(`/policy-hierarchy/rules/${id}${acknowledgeManagementRisk ? "?acknowledge_management_risk=true" : ""}`, { method: "DELETE" }),
  removePolicyHierarchyPreviousTarget: (id: string, hostId: string, token: string, acknowledgeManagementRisk = false) => request<void>(`/policy-hierarchy/rules/${id}/deployments/${hostId}/remove`, { method: "POST", body: JSON.stringify({ preview_token: token, ...(acknowledgeManagementRisk ? { acknowledge_management_risk: true } : {}) }) }),
  retryPolicyHierarchyRollback: (id: string, hostId: string, token: string) => request<void>(`/policy-hierarchy/rules/${id}/deployments/${hostId}/retry-rollback`, { method: "POST", body: JSON.stringify({ preview_token: token }) }),

  listIpsecTunnels: () => request<IpsecTunnel[]>("/ipsec/tunnels"),
  createIpsecTunnel: (data: IpsecTunnelCreate) => request<IpsecTunnel>("/ipsec/tunnels", { method: "POST", body: JSON.stringify(data) }),
  updateIpsecTunnel: (id: string, data: Omit<IpsecTunnelCreate, "pre_shared_key"> & { pre_shared_key?: string }, expectedUpdatedAt: string) =>
    request<IpsecTunnel>(`/ipsec/tunnels/${id}`, { method: "PUT", body: JSON.stringify({ ...data, expected_updated_at: expectedUpdatedAt }) }),
  previewIpsecTunnel: (id: string) => request<IpsecPreview>(`/ipsec/tunnels/${id}/preview`),
  ipsecTunnelRevisions: (id: string) => request<IpsecTunnelRevision[]>(`/ipsec/tunnels/${id}/revisions`),
  deployIpsecTunnel: (id: string, previewToken: string, acknowledgeManagementRisk = false) => request<IpsecTunnel>(`/ipsec/tunnels/${id}/deploy`, { method: "POST", body: JSON.stringify({ preview_token: previewToken, ...(acknowledgeManagementRisk ? { acknowledge_management_risk: true } : {}) }) }),
  deleteIpsecTunnel: (id: string, acknowledgeManagementRisk = false) => request<void>(`/ipsec/tunnels/${id}${acknowledgeManagementRisk ? "?acknowledge_management_risk=true" : ""}`, { method: "DELETE" }),
  removeIpsecTunnelPreviousTarget: (id: string, hostId: string, token: string, acknowledgeManagementRisk = false) => request<void>(`/ipsec/tunnels/${id}/deployments/${hostId}/remove`, { method: "POST", body: JSON.stringify({ preview_token: token, ...(acknowledgeManagementRisk ? { acknowledge_management_risk: true } : {}) }) }),

  listOpenVpnInstances: () => request<OpenVpnInstance[]>("/openvpn/instances"),
  createOpenVpnInstance: (data: OpenVpnInstanceCreate) => request<OpenVpnInstance>("/openvpn/instances", { method: "POST", body: JSON.stringify(data) }),
  updateOpenVpnInstance: (id: string, data: Omit<OpenVpnInstanceCreate, "tls_key_material"> & { tls_key_material?: string | null }, expectedUpdatedAt: string) =>
    request<OpenVpnInstance>(`/openvpn/instances/${id}`, { method: "PUT", body: JSON.stringify({ ...data, expected_updated_at: expectedUpdatedAt }) }),
  previewOpenVpnInstance: (id: string) => request<OpenVpnPreview>(`/openvpn/instances/${id}/preview`),
  openVpnInstanceRevisions: (id: string) => request<OpenVpnInstanceRevision[]>(`/openvpn/instances/${id}/revisions`),
  deployOpenVpnInstance: (id: string, previewToken: string, acknowledgeManagementRisk = false) => request<OpenVpnInstance>(`/openvpn/instances/${id}/deploy`, { method: "POST", body: JSON.stringify({ preview_token: previewToken, ...(acknowledgeManagementRisk ? { acknowledge_management_risk: true } : {}) }) }),
  deleteOpenVpnInstance: (id: string, acknowledgeManagementRisk = false) => request<void>(`/openvpn/instances/${id}${acknowledgeManagementRisk ? "?acknowledge_management_risk=true" : ""}`, { method: "DELETE" }),
  removeOpenVpnInstancePreviousTarget: (id: string, hostId: string, token: string, acknowledgeManagementRisk = false) => request<void>(`/openvpn/instances/${id}/deployments/${hostId}/remove`, { method: "POST", body: JSON.stringify({ preview_token: token, ...(acknowledgeManagementRisk ? { acknowledge_management_risk: true } : {}) }) }),

  listWireguardTunnels: () => request<WireguardTunnel[]>("/wireguard/tunnels"),
  createWireguardTunnel: (data: WireguardTunnelCreate) => request<WireguardTunnel>("/wireguard/tunnels", { method: "POST", body: JSON.stringify(data) }),
  updateWireguardTunnel: (id: string, data: Omit<WireguardTunnelCreate, "server_private_key"> & { server_private_key?: string | null }, expectedUpdatedAt: string) =>
    request<WireguardTunnel>(`/wireguard/tunnels/${id}`, { method: "PUT", body: JSON.stringify({ ...data, expected_updated_at: expectedUpdatedAt }) }),
  previewWireguardTunnel: (id: string) => request<WireguardPreview>(`/wireguard/tunnels/${id}/preview`),
  wireguardTunnelRevisions: (id: string) => request<WireguardTunnelRevision[]>(`/wireguard/tunnels/${id}/revisions`),
  deployWireguardTunnel: (id: string, previewToken: string, acknowledgeManagementRisk = false) => request<WireguardTunnel>(`/wireguard/tunnels/${id}/deploy`, { method: "POST", body: JSON.stringify({ preview_token: previewToken, ...(acknowledgeManagementRisk ? { acknowledge_management_risk: true } : {}) }) }),
  deleteWireguardTunnel: (id: string, acknowledgeManagementRisk = false) => request<void>(`/wireguard/tunnels/${id}${acknowledgeManagementRisk ? "?acknowledge_management_risk=true" : ""}`, { method: "DELETE" }),
  removeWireguardTunnelPreviousTarget: (id: string, hostId: string, token: string, acknowledgeManagementRisk = false) => request<void>(`/wireguard/tunnels/${id}/deployments/${hostId}/remove`, { method: "POST", body: JSON.stringify({ preview_token: token, ...(acknowledgeManagementRisk ? { acknowledge_management_risk: true } : {}) }) }),

  // Trust-Store certificates — no preview/deploy-warning flow (see the
  // type block above): "push" is the single local add/set call.
  listManagedCertificates: () => request<ManagedCertificate[]>("/certificates/managed"),
  createManagedCertificate: (data: ManagedCertificateCreate) => request<ManagedCertificate>("/certificates/managed", { method: "POST", body: JSON.stringify(data) }),
  editManagedCertificate: (id: string, data: ManagedCertificateCreate, expectedUpdatedAt: string) =>
    request<ManagedCertificate>(`/certificates/managed/${id}`, { method: "PUT", body: JSON.stringify({ ...data, expected_updated_at: expectedUpdatedAt }) }),
  pushManagedCertificate: (id: string) => request<ManagedCertificate>(`/certificates/managed/${id}/push`, { method: "POST" }),
  deleteManagedCertificate: (id: string) => request<void>(`/certificates/managed/${id}`, { method: "DELETE" }),

  // ACME accounts — "push" is a local config write; "register" is the
  // REAL external-CA call, gated by AcmeActionConfirm.tsx in the UI.
  listAcmeAccounts: () => request<AcmeAccount[]>("/acme/accounts"),
  createAcmeAccount: (data: AcmeAccountCreate) => request<AcmeAccount>("/acme/accounts", { method: "POST", body: JSON.stringify(data) }),
  editAcmeAccount: (id: string, data: AcmeAccountCreate, expectedUpdatedAt: string) =>
    request<AcmeAccount>(`/acme/accounts/${id}`, { method: "PUT", body: JSON.stringify({ ...data, expected_updated_at: expectedUpdatedAt }) }),
  pushAcmeAccount: (id: string) => request<AcmeAccount>(`/acme/accounts/${id}/push`, { method: "POST" }),
  registerAcmeAccount: (id: string) => request<AcmeAccount>(`/acme/accounts/${id}/register`, { method: "POST" }),
  deleteAcmeAccount: (id: string) => request<void>(`/acme/accounts/${id}`, { method: "DELETE" }),

  // ACME certificate requests — "push" is a local config write; "sign" is
  // the REAL, asynchronous external-CA call, also gated by
  // AcmeActionConfirm.tsx. "poll" re-reads statusCode/lastUpdate from
  // OPNsense after a sign trigger (or any time) — the only way to learn
  // whether an async sign actually succeeded.
  listAcmeCertificateRequests: () => request<AcmeCertificateRequest[]>("/acme/certificates"),
  createAcmeCertificateRequest: (data: AcmeCertificateRequestCreate) => request<AcmeCertificateRequest>("/acme/certificates", { method: "POST", body: JSON.stringify(data) }),
  editAcmeCertificateRequest: (id: string, data: AcmeCertificateRequestCreate, expectedUpdatedAt: string) =>
    request<AcmeCertificateRequest>(`/acme/certificates/${id}`, { method: "PUT", body: JSON.stringify({ ...data, expected_updated_at: expectedUpdatedAt }) }),
  pushAcmeCertificateRequest: (id: string) => request<AcmeCertificateRequest>(`/acme/certificates/${id}/push`, { method: "POST" }),
  signAcmeCertificateRequest: (id: string) => request<AcmeCertificateRequest>(`/acme/certificates/${id}/sign`, { method: "POST" }),
  pollAcmeCertificateRequest: (id: string) => request<AcmeCertificateRequest>(`/acme/certificates/${id}/poll`, { method: "POST" }),
  deleteAcmeCertificateRequest: (id: string) => request<void>(`/acme/certificates/${id}`, { method: "DELETE" }),

  // Approvals (R18, four eyes). The server decides; these only ask and file requests.
  approvalSummary: () => request<ApprovalSummary>("/approvals/summary"),
  listApprovals: (filter: { status?: string; mine?: boolean; object_kind?: string; object_id?: string; limit?: number } = {}) => {
    const query = new URLSearchParams();
    for (const [key, value] of Object.entries(filter)) if (value !== undefined && value !== "") query.set(key, String(value));
    const text = query.toString();
    return request<ApprovalRequest[]>(`/approvals${text ? `?${text}` : ""}`);
  },
  requestApproval: (call: ApprovalCall, comment: string) => request<ApprovalRequest>("/approvals", { method: "POST", body: JSON.stringify({ call, comment }) }),
  getApproval: (id: string) => request<ApprovalDetail>(`/approvals/${id}`),
  withdrawApproval: (id: string) => request<ApprovalRequest>(`/approvals/${id}/withdraw`, { method: "POST" }),
  rejectApproval: (id: string, comment: string) => request<ApprovalRequest>(`/approvals/${id}/reject`, { method: "POST", body: JSON.stringify({ comment }) }),
  approveApproval: (id: string, body: ApprovalDecide = {}) => request<ApprovalDecision>(`/approvals/${id}/approve`, { method: "POST", body: JSON.stringify(body) }),
  approvalSettings: () => request<ApprovalSettings>("/settings/approvals"),
  saveApprovalSettings: (data: ApprovalSettingsUpdate) => request<ApprovalSettings>("/settings/approvals", { method: "PUT", body: JSON.stringify(data) }),
  // ── Network batch/CSV (1.44 P2) ── calls of the batch change and the CSV export/import (P2-06, P2-19, P2-20): append at the end of this block; types go to lib/networkBatch.ts
  // The batch change of ONE firewall (P2-06): up to 100 DNS/DHCP rows, checked together; the preview needs hosts.read AND hosts.prepare, the execute hosts.operate (approval duty like a single change).
  previewNetworkBatch: (id: string, data: BatchRequest) =>
    request<BatchPreview>(`/hosts/${id}/network/batches/preview`, { method: "POST", body: JSON.stringify(data) }),
  // `acknowledgedRisks`: the codes of the risks the person was shown; the server wants exactly the codes it finds when it runs (409 NETWORK_ACK_STALE).
  executeNetworkBatch: (id: string, data: BatchRequest, previewToken: string, acknowledge: boolean, acknowledgedRisks?: string[]) =>
    request<BatchResult>(`/hosts/${id}/network/batches`, {
      method: "POST",
      body: JSON.stringify({ ...data, preview_token: previewToken, acknowledge, ...(acknowledgedRisks ? { acknowledged_risks: acknowledgedRisks } : {}) }),
    }),
  // 1.45 K2: the apply of a batch that was saved with `defer_apply` (status "saved"): Kea is reconfigured now; needs hosts.operate.
  applyNetworkBatch: (id: string, batchId: string) =>
    request<BatchApplied>(`/hosts/${id}/network/batches/${encodeURIComponent(batchId)}/apply`, { method: "POST" }),
  // P2-20: the rows of the batch change that creates the Kea objects of ONE ISC interface (reads only; the rows go to previewNetworkBatch/executeNetworkBatch with source "migration").
  planMigrationBatch: (id: string, data: { interface: string; selected?: string[]; report_fingerprint?: string; dns_override?: Record<string, string>; gateway_override?: Record<string, string>; enable_kea?: boolean }) =>
    request<MigrationBatchAnswer>(`/hosts/${id}/dhcp/migration/batch?target=kea`, { method: "POST", body: JSON.stringify(data) }),
  // P2-19: CSV export (a file; devices need hosts.leases and are audited) and import (the file is READ and answered as the rows of a batch change; nothing is written).
  exportNetworkCsv: (id: string, kind: CsvKind) => requestBlob(`/hosts/${id}/csv/${kind}`),
  parseNetworkCsv: (id: string, kind: CsvKind, contentBase64: string) =>
    request<CsvParse>(`/hosts/${id}/csv/${kind}/parse`, { method: "POST", body: JSON.stringify({ content_b64: contentBase64 }) }),
  // The counter-change of one history entry (P2-21), read only: the server works it out of the stored before/after values and refuses (409 NETWORK_UNDO_REFUSED) when the object changed since.
  getNetworkUndoPlan: (id: string, eventId: string) => request<NetworkUndoPlan>(`/hosts/${id}/network/undo/${eventId}`),
  // ── DHCP (1.44) ── calls of the DHCP strand (WP-11, 14, 16, 18): append at the end of this block; types go to lib/dhcp.ts
  getDhcpOverview: (id: string, fresh = false) => request<DhcpOverview>(`/hosts/${id}/dhcp${fresh ? "?fresh=1" : ""}`),
  // Personal data (MAC addresses, names): the server needs hosts.leases and reads the firewall at most every 10 s; nothing here keeps the answer.
  getDhcpLeases: (id: string) => request<LeaseList>(`/hosts/${id}/dhcp/leases`),
  // WP-16: the check catalogue (configuration only; the server reads leases for a caller with hosts.leases and names nothing personal in a finding).
  getDhcpChecks: (id: string) => request<DhcpChecks>(`/hosts/${id}/dhcp/checks`),
  // ── DHCP (1.44 P2) ── calls of the DHCP packages of phase 2 (P2-07 to P2-15, P2-20): append at the end of this block; types go to lib/dhcp.ts
  // P2-09: Kea high availability, configuration only (no secret, no running state: OPNsense offers none).
  getKeaHa: (id: string) => request<KeaHaNode>(`/hosts/${id}/dhcp/ha`),
  getKeaHaCluster: (cluster: string) => request<KeaHaCluster>(`/clusters/${encodeURIComponent(cluster)}/dhcp/ha`),
  getKeaHaState: (id: string) => request<KeaHaState>(`/hosts/${id}/dhcp/ha/state`),
  // P2-10: read-only inventory of RA, relay, Kea v6 and Kea DDNS (no key is ever sent)
  getDhcpMore: (id: string) => request<DhcpMore>(`/hosts/${id}/dhcp/more`),
  // 1.45 H5 (e): "ISC is off, go on": reads the services fresh and says what still runs (read only, nothing is stored).
  getMigrationIscState: (id: string) => request<MigrationIscState>(`/hosts/${id}/dhcp/migration/isc-state`),
  // P2-13: the report of the move from ISC (read only); the assignments with MAC addresses are in it only for a caller with hosts.leases
  getDhcpMigration: (id: string, target: MigrationTargetService = "kea") => request<MigrationAnswer>(`/hosts/${id}/dhcp/migration?target=${target}`),
  // P2-08: pool use and Unbound sums from the sampler (numbers only, read from the database; no firewall is asked).
  getDhcpUsage: (id: string) => request<DhcpUsage>(`/hosts/${id}/dhcp/usage`),
  getDnsUsage: (id: string) => request<DnsUsage>(`/hosts/${id}/dns/usage`),
  // ── Addresses (1.44 P2) ── the address overview (P2-11): append at the end of this block; types go to lib/addresses.ts
  // Searches the caches (no firewall is asked). MAC addresses and ISC assignments come only for an account with hosts.leases (the server decides and audits).
  searchAddresses: (q: string) => request<AddressSearch>(`/addresses?q=${encodeURIComponent(q)}`),
  getAddressConflicts: () => request<AddressConflicts>("/addresses/conflicts"),
  // LIVE leases of at most 10 firewalls (hosts.leases, audited, throttled): personal data, the answer is never stored by the server and must not be kept here either.
  searchAddressLeases: (q: string, hostIds: string[] = []) => request<AddressLeaseSearch>(`/addresses/leases?q=${encodeURIComponent(q)}${hostIds.length ? `&host_ids=${hostIds.join(",")}` : ""}`),
  getKnownNetworks: () => request<{ networks: KnownNetwork[] }>("/addresses/networks"),
  // The fleet settings matrix (1.47, A-7): read from the newest stored configuration of every firewall (nothing is asked of a firewall). The user and group rows
  // are personal data and come from their own route (hosts.accounts, audited, the server never puts them in the first answer).
  getFleetSettings: (referenceHostId?: string) => request<FleetMatrix>(`/fleet-settings${referenceHostId ? `?reference_host_id=${referenceHostId}` : ""}`),
  getFleetAccounts: (referenceHostId?: string) => request<FleetAccounts>(`/fleet-settings/accounts${referenceHostId ? `?reference_host_id=${referenceHostId}` : ""}`),
  // Configuration baselines (1.47, A-5). Reading is `backups.read`; setting, ending and comparing now are `backups.baseline`. Nothing here asks or writes a firewall.
  getBaselines: () => request<BaselineOverview>("/baselines"),
  getBaselineHistory: (limit = 100) => request<{ items: BaselineHistoryItem[] }>(`/baselines/history?limit=${limit}`),
  getHostBaseline: (hostId: string) => request<BaselineDetail>(`/hosts/${hostId}/baseline`),
  getHostBaselineDiff: (hostId: string, snapshotId?: string) => request<BaselineDiff>(`/hosts/${hostId}/baseline/diff${snapshotId ? `?snapshot_id=${encodeURIComponent(snapshotId)}` : ""}`),
  setHostBaseline: (hostId: string, data: { snapshot_id?: string; note?: string }) =>
    request<{ baseline: BaselineRecord; state: BaselineState }>(`/hosts/${hostId}/baseline`, { method: "POST", body: JSON.stringify(data) }),
  endHostBaseline: (hostId: string) => request<{ baseline: BaselineRecord; state: BaselineState }>(`/hosts/${hostId}/baseline`, { method: "DELETE" }),
  compareHostBaseline: (hostId: string) => request<{ state: BaselineState }>(`/hosts/${hostId}/baseline/compare`, { method: "POST" }),
  // Scheduled reports by e-mail (1.47, A-8). Reading is `reports.read` (recipient addresses), planning `reports.plan`; the rights of the planning account are checked again at every send.
  listReportSchedules: () => request<ReportSchedules>("/report-schedules"),
  getReportSummary: () => request<ReportSummary>("/report-schedules/summary"),
  createReportSchedule: (data: ReportScheduleWrite) => request<ReportSchedule>("/report-schedules", { method: "POST", body: JSON.stringify(data) }),
  updateReportSchedule: (id: string, data: ReportScheduleWrite) => request<ReportSchedule>(`/report-schedules/${id}`, { method: "PUT", body: JSON.stringify(data) }),
  deleteReportSchedule: (id: string) => request<void>(`/report-schedules/${id}`, { method: "DELETE" }),
  sendReportNow: (id: string) => request<ReportSchedule & { outcome: "sent" | "skipped" | "failed" }>(`/report-schedules/${id}/send`, { method: "POST" }),
  // Fix a deviation (1.47, A-12): the plan reads no firewall; the preview reads it once per object; the fix is the register entry baseline.fix (needs backups.baseline
  // and policy.deploy, approval duty); the DNS rows come back as the body of the batch change (nothing is written by that call).
  getBaselineFixPlan: (hostId: string) => request<FixPlan>(`/hosts/${hostId}/baseline/fix-plan`),
  previewBaselineFix: (hostId: string, actionIds: string[]) =>
    request<FixPreview>(`/hosts/${hostId}/baseline/fix/preview`, { method: "POST", body: JSON.stringify({ action_ids: actionIds }) }),
  runBaselineFix: (hostId: string, actionIds: string[], previewToken: string, acknowledgeManagementRisk: boolean) =>
    request<FixResult>(`/hosts/${hostId}/baseline/fix`, {
      method: "POST",
      body: JSON.stringify({ action_ids: actionIds, preview_token: previewToken, acknowledge_management_risk: acknowledgeManagementRisk }),
    }),
  confirmBaselineFix: (hostId: string, fixId: string) => request<{ fix_id: string; confirmed: number }>(`/hosts/${hostId}/baseline/fix/${fixId}/confirm`, { method: "POST" }),
  baselineFixNetworkBatch: (hostId: string, actionIds: string[]) =>
    request<BatchRequest>(`/hosts/${hostId}/baseline/fix/network-batch`, { method: "POST", body: JSON.stringify({ action_ids: actionIds }) }),
  getFreeAddressesInNetwork: (network: string, count = 10) => request<FreeAddresses>(`/addresses/free?network=${encodeURIComponent(network)}&count=${count}`),
  getFreeAddresses: (hostId: string, subnet: string, count = 5) => request<FreeAddresses>(`/hosts/${hostId}/dhcp/free?subnet=${encodeURIComponent(subnet)}&count=${count}`),
};

// Approvals (R18)
/** A call as an approval request keeps it: method, path with the ids filled in, query and body (the server drops what it does not keep). */
export interface ApprovalCall { method: string; path: string; query?: Record<string, string>; body?: Record<string, unknown> | null }
export type ApprovalMode = "off" | "all" | "selected";
/** What the navigation and the buttons need to know; the server stays the one that decides. */
export interface ApprovalSummary {
  enabled: boolean; mode: ApprovalMode; applies_to: "everyone" | "non_approvers";
  /** This account rolls out directly (applies_to = non_approvers and it holds the approval right). */
  exempt: boolean;
  /** The firewalls the duty applies to with mode "selected" (cluster partners included). */
  host_ids: string[];
  /** Q-1: the kinds of change that are under the duty (the rest is taken out in the settings). Missing on an older server: every kind counts. */
  areas?: string[];
  open: number; waiting_for_me: number; mine_open: number;
}
export type ApprovalStatus = "open" | "approved" | "executed" | "failed" | "rejected" | "withdrawn" | "expired" | "stale";
export interface ApprovalItem { object_kind: string; object_id: string | null; action: string; host_id: string | null }
export interface ApprovalRequest {
  id: string; status: ApprovalStatus; route_key: string;
  summary: { code: string; params?: Record<string, string> } | null;
  comment: string; requested_by_name: string; requested_at: string; expires_at: string;
  host_ids: string[]; items?: ApprovalItem[];
  // Beyond the request dialog (F2: the list, the detail page and the decision), all as the server's ApprovalRead sends them.
  call_method?: string; call_path?: string;
  requested_by_id?: string | null; requested_via_token?: boolean;
  decided_by_name?: string | null; decided_at?: string | null; decision_comment?: string | null;
  self_approved?: boolean;
  /** by_requester, requester_changed, account_reset, token_revoked, approvals_disabled, outcome_unknown */
  close_reason?: string | null;
  result?: ApprovalResult;
}
/** What the roll-out of an approved request answered (kept short by the server): the HTTP status, the error if any, and the deployments. */
export interface ApprovalResult {
  status_code?: number;
  error?: { code?: string; params?: Record<string, string> };
  summary?: {
    status?: string; deployed?: number | string; failed?: number | string; skipped?: number | string; attention?: number | string;
    deployments?: { host_id?: string; host_name?: string; status?: string; revert_deadline?: string | null; message?: string }[];
    results?: { rule_id?: string; status?: string; error?: string }[];
  } & Record<string, unknown>;
}
/** Why the server says the caller cannot decide now (ApprovalDetail.cannot_decide). */
export type ApprovalCannotDecide = "own_request" | "permission" | "not_open" | "expired" | "stale" | "requester_invalid";
export interface ApprovalDetail extends ApprovalRequest {
  call_query?: Record<string, unknown>; call_body?: Record<string, unknown> | null;
  /** The redacted picture taken when the request was filed. */
  preview: Record<string, unknown>;
  /** What a roll-out would be NOW; null when it was not computed (see live_error). */
  live_preview?: Record<string, unknown> | null;
  live_error?: { code?: string; params?: Record<string, string> } | null;
  stale: boolean;
  can_decide: boolean; cannot_decide?: ApprovalCannotDecide | null; missing_permission?: string | null;
  can_withdraw: boolean;
  /** RV27: the object of the request no longer exists (deleted since); the page then offers no link to it. */
  object_gone?: boolean;
  /** Desired order of the hierarchy rules per affected firewall (the server's hint, L2). */
  hierarchy_order?: Record<string, unknown>;
}
export interface ApprovalDecide { comment?: string; acknowledge_management_risk?: boolean; acknowledge_network_risk?: boolean }
export interface ApprovalDecision { request: ApprovalRequest; result: ApprovalResult }
export interface ApprovalSettings {
  mode: ApprovalMode; applies_to: "everyone" | "non_approvers"; allow_self_approval: boolean; expiry_hours: number;
  /** The firewalls that were picked, and those plus their cluster partners (what really applies). */
  host_ids: string[]; effective_host_ids: string[];
  /** Q-1: the kinds of change under the duty (all kinds of the catalogue that are not exempt), and the ones this release has a route for (what the page offers). */
  areas?: string[]; available_areas?: string[];
  /** Accounts that may decide: self-approval only works while this is 1. */
  approver_accounts: number;
  /** Fingerprint of what can be edited (R23): send it back as `expected_version`. */
  version: string;
  updated_at?: string | null; updated_by?: string;
}
export interface ApprovalSettingsUpdate {
  mode?: ApprovalMode; applies_to?: "everyone" | "non_approvers"; allow_self_approval?: boolean; expiry_hours?: number; host_ids?: string[]; areas?: string[]; expected_version?: string;
}


export interface GroupWrite { name: string; description: string; host_ids: string[]; }
export interface DeviceGroup extends GroupWrite { id: string; /** Fingerprint of what can be edited (R23): send it back as `expected_version`. */ version?: string; }
export interface RuleLinkItem {
  deployment_id: string; rule_id: string; rule_description: string; stored_uuid: string; live_uuid: string;
  strength: "partner_uuid" | "content" | "partner_uuid_drift"; live_description: string;
  differences: { field: string; recorded: string; live: string }[];
}
export interface RuleLinkProposals { host_id: string; host_name: string; items: RuleLinkItem[]; ambiguous: number; token: string }
export interface RuleUsage {
  rule_id: string;
  state: "used" | "unused" | "collecting" | "unknown" | "disabled";
  last_hit_at: string | null;
  watching_since: string | null;
  hosts_total: number;
  hosts_tracked: number;
  days: number;
}
// Rule lifecycle (R22): owner, ticket, review date, expiry. The server answers 409 RULE_LIFECYCLE_DISABLED on every route while it is off.
export type ExpiryState = "none" | "scheduled" | "running" | "verifying" | "done" | "skipped" | "failed" | "missed";
export interface RuleLifecycle {
  rule_id: string; owner: string | null; ticket: string | null;
  /** Date only (YYYY-MM-DD). */
  review_on: string | null; reviewed_at: string | null; reviewed_by: string | null;
  expires_at: string | null; auto_disable: boolean; expiry_state: ExpiryState; expiry_next_try: string | null;
  /** Last result of the expiry job: `code` plus parameters, never prose. */
  expiry_detail: { code?: string; [key: string]: unknown } | null;
  /** The version mark: send it back as `expected_updated_at` (null: nothing stored yet). */
  updated_at: string | null; updated_by: string | null;
}
export interface RuleLifecycleUpdate { owner: string | null; ticket: string | null; review_on: string | null; expected_updated_at: string | null }
export interface RuleExpiryUpdate { expires_at: string | null; auto_disable: boolean; expected_updated_at: string | null }
export type LifecycleFilter = "all" | "review_due" | "review_overdue" | "expiring" | "expired" | "problem" | "no_owner";
export interface LifecycleReportItem {
  rule_id: string; description: string; interface: string; action: RuleAction; enabled: boolean; targets: string[];
  owner: string | null; ticket: string | null; review_on: string | null; reviewed_at: string | null; reviewed_by: string | null;
  expires_at: string | null; auto_disable: boolean; expiry_state: ExpiryState; reason: string | null;
  review_state: "none" | "ok" | "due" | "overdue"; expiring: boolean; expired: boolean; updated_at: string | null;
}
export interface LifecycleReport { filter: LifecycleFilter; generated_at: string; total: number; counts: Record<LifecycleFilter, number>; items: LifecycleReportItem[] }
export interface OverlapRef { uuid: string; description: string; managed: { kind: string; id: string; name: string } | null }
export interface RuleOverlapHost {
  host_id: string; host_name: string; status: "ok" | "unavailable" | "skipped";
  overlap: { kind: "shadowed" | "duplicate"; confidence: "sure" | "probable"; by: OverlapRef & { enabled: boolean } } | null;
  makes_pointless: (OverlapRef & { kind: "shadowed" | "duplicate"; confidence: "sure" | "probable" })[];
  makes_pointless_total: number;
}
export interface RuleOverlap { hosts: RuleOverlapHost[]; has_findings: boolean }
export type ManagementRisk = "none" | "unknown" | "blocks";
/** What the management check is asked about: putting a change on the firewalls, taking it off one of them, or deleting it everywhere. */
export type ManagementAction = "deploy" | "remove" | "delete";
export function managementQuery(action: ManagementAction, hostId?: string): string {
  if (action === "deploy") return "";
  return `?action=${action}${hostId ? `&host_id=${encodeURIComponent(hostId)}` : ""}`;
}
export interface RuleManagementCheck {
  risk: ManagementRisk;
  hosts: { host_id: string; host_name: string; status: "ok" | "unavailable" | "skipped"; risk: ManagementRisk; opnexus_address_known: boolean | null;
    findings: { who: "opnexus" | "admin" | "none"; port?: number; interface?: string; verdict?: string; sure?: boolean; reason?: string }[] }[];
}
/** Capacity of the pf tables (R19): would the alias still fit? ``exceeds`` is sure (the firewall would not load the table), ``tight`` is an estimate
 *  from the warning share on, ``unknown`` means parts cannot be counted and even the sure part is high. */
export type CapacityRisk = "none" | "unknown" | "tight" | "exceeds";
export type CapacityUnavailableReason = "forbidden" | "timeout" | "unreadable" | "limit_zero";
export interface CapacityCheck {
  risk: CapacityRisk;
  hosts: { host_id: string; host_name: string; status: "ok" | "unavailable" | "skipped" | "not_applicable"; risk: CapacityRisk;
    limit: number | null; used: number | null; after_min: number | null; after_estimate: number | null;
    states: { current: number; limit: number } | null; warn_percent?: number; reason?: CapacityUnavailableReason | "unchanged";
    findings: { table: string; now: number; after_min: number; after_estimate: number | null; reason: string }[] }[];
}
export interface HostCapacity {
  status: "ok" | "unavailable";
  reason: CapacityUnavailableReason | null;
  tables?: { used: number; limit: number; percent: number };
  states?: { current: number; limit: number } | null;
  largest?: { name: string; count: number }[];
}
/** Most rules one bulk request may carry (the server refuses more). */
export const BULK_RULE_LIMIT = 50;
export interface BulkRuleResult {
  rule_id: string;
  status: "deployed" | "attention" | "failed" | "skipped";
  error: { code: string; params?: Record<string, unknown> } | null;
  rule: Rule | null;
}
export interface BulkDeployResult { results: BulkRuleResult[]; deployed: number; attention: number; failed: number; skipped: number; }
export interface BulkConfirmResult { confirmed: number; results: BulkRuleResult[]; }
export interface BulkDeleteResult { results: { rule_id: string; status: "deleted" | "failed"; error?: { code: string; params?: Record<string, unknown> } | null }[]; deleted: number; failed: number; }
export interface RuleRevision { id: string; created_at: string; note: string; snapshot: RuleCreate; }
export interface RulePreview {
  token: string; can_deploy: boolean; basis: string; warnings: string[];
  /** B-1b: categories that are not on a target firewall yet (only for an object that manages its categories). */
  category_blocks?: { code: string; params?: Record<string, string | number> }[];
  /** 1.48: what the deploy would refuse about the filled-in rule (error code and its parameters), only there when something blocks. */
  deploy_blocks?: { code: string; params?: Record<string, string | number> }[];
  /** 1.48, only for a geoip alias: whether each target has a GeoIP database. */
  geoip?: GeoIpStatus[];
  hosts: { host_id: string; host_name: string; action: string; status: string | null; message: string | null; can_remove: boolean; can_retry_rollback: boolean;
    changes: { field: string; before: string | null; after: string }[] }[];
}

/** 1.48: what one firewall holds NOW for an object that was rolled out there (a separate, read-only call next to the preview). */
export interface LiveStateHost {
  host_id: string; host_name: string;
  /** `replaced` (aliases): another object under this name. `synced` (rules): the HA sync put the partner's copy there. `guarded`: a Guarded Change
   *  is open or left its marker. `not_compared`: nothing to compare there (nothing rolled out, switched off, a roll-out open). */
  state: "same" | "changed" | "missing" | "replaced" | "synced" | "guarded" | "not_compared" | "unreadable";
  /** A Guarded Change holds the firewall: nothing else is written there until it is finished. */
  locked?: boolean;
  /** Would a roll-out write to this firewall? null: not decided (a variable is missing). */
  writes: boolean | null;
  /** What the automatic revert of that write restores: the state rolled out last, the state on the firewall now, or nothing (the object is deleted again). */
  revert: "opnexus" | "firewall" | "delete" | null;
  /** `kept`: a setting OPNexus never sends, so a roll-out leaves it as it is. */
  changes: { field: string; stored: unknown; live: unknown; kept: boolean }[];
}

export interface GroupImpact {
  nat: {id: string; kind: string; description: string; added_host_ids: string[]; removed_host_ids: string[]; retained_host_ids: string[]}[];
  token: string;
  added_members: { id: string; name: string }[];
  removed_members: { id: string; name: string }[];
  rules: { rule_id: string; description: string; added_host_ids: string[]; removed_host_ids: string[]; retained_host_ids: string[] }[];
  aliases: { alias_id: string; description: string; added_host_ids: string[]; removed_host_ids: string[]; retained_host_ids: string[] }[];
  categories?: { category_id: string; description: string; added_host_ids: string[]; removed_host_ids: string[]; retained_host_ids: string[] }[];
}

export interface PortForwardCreate {
  description: string;
  interface: string;
  ipprotocol: string;
  protocol: string;
  source_net: string;
  source_port: string | null;
  destination_net: string;
  destination_port: string | null;
  target: string;
  local_port: string | null;
  natreflection: string;
  enabled: boolean;
  target_host_ids: string[];
  target_group_ids: string[];
  policy_hierarchy_group_id: string | null;
}
export interface PortForward extends PortForwardCreate {
  id: string; created_at: string; updated_at: string;
  workflow_state: Rule["workflow_state"]; workflow_counts: Rule["workflow_counts"];
  effective_host_ids: string[]; deployments: DeploymentResult[];
}
export interface PortForwardRevision { id: string; created_at: string; note: string; snapshot: PortForwardCreate; }
export interface NatPreview extends Omit<RulePreview, "hosts"> {
  hosts: (Omit<RulePreview["hosts"][number], "changes"> & {changes: {field: string; before: unknown; after: unknown}[]})[];
}
export interface NatLive { rules: Record<string, unknown>[]; automatic_rules: Record<string, unknown>[]; }

export interface OneToOneCreate {
  description: string;
  interface: string;
  source_net: string;
  destination_net: string;
  external: string;
  type: "binat" | "nat";
  log: boolean;
  natreflection: string;
  source_not: boolean;
  destination_not: boolean;
  enabled: boolean;
  target_host_ids: string[];
  target_group_ids: string[];
  policy_hierarchy_group_id: string | null;
}
export interface OneToOne extends OneToOneCreate {
  id: string; created_at: string; updated_at: string;
  workflow_state: Rule["workflow_state"]; workflow_counts: Rule["workflow_counts"];
  effective_host_ids: string[]; deployments: DeploymentResult[];
}
export interface OneToOneRevision { id: string; created_at: string; note: string; snapshot: OneToOneCreate; }

// NPTv6 (1.47): internal prefix (source_net) and external prefix (destination_net) of the same length, or a track interface instead of the external prefix.
export interface NptCreate {
  description: string;
  interface: string;
  source_net: string;
  destination_net: string;
  trackif: string;
  enabled: boolean;
  log: boolean;
  target_host_ids: string[];
  target_group_ids: string[];
  policy_hierarchy_group_id: string | null;
}
export interface Npt extends NptCreate {
  id: string; config_key: string; created_at: string; updated_at: string;
  workflow_state: Rule["workflow_state"]; workflow_counts: Rule["workflow_counts"];
  effective_host_ids: string[]; deployments: DeploymentResult[];
  /** The last roll-out was taken back and nothing was rolled out since (the deployment row is gone after a first roll-out, so this is the only trace). */
  rolled_back_at?: string | null;
}
/** One entry of what happened to a rule on its firewalls (GET /api/npt/{id}/events): no details, only what a person reads. */
export interface NptEvent { id: string; created_at: string; actor: string; action: string; status: string; host_name: string | null; message: string | null }
export interface NptRevision { id: string; created_at: string; note: string; snapshot: NptCreate; }
/** A finding as the server sends it: a code with parameters, the text is `nat.npt.preview.<code>` (preview) or `network.blocks|warnings.<code>` (target check). */
export interface NptFinding { code: string; params?: Record<string, string | number> }
export interface NptPreview {
  token: string; can_deploy: boolean; warnings: NptFinding[];
  hosts: { host_id: string; host_name: string; action: string; status: string | null; message: string | null; invalid_field?: string | null; can_remove: boolean; can_retry_rollback: boolean;
    changes: { field: string; before: unknown; after: unknown }[] }[];
}
export interface NptTargetCheck { hosts: { host_id: string; host_name: string; status: "ok" | "unavailable"; blocks: NptFinding[]; warnings: NptFinding[] }[] }

// IDS/IPS profiles (1.47, B-3): a central object like NPTv6, rolled out to ONE firewall at a time. The texts of the findings are network.blocks|risks|warnings.<code>.
export interface IdsPolicyItem { key: string; description: string; enabled: boolean; prio: number; action: string[]; rulesets: string[]; content: string[]; new_action: string }
export interface IdsUserRuleItem { key: string; description: string; enabled: boolean; source: string; destination: string; fingerprint: string; action: string; bypass: boolean }
export interface IdsOverrideItem { sid: number; action: string }
export interface IdsProbe { type: "ping" | "tcp"; target: string; port?: number | null }
export interface IdsLogging { syslog?: boolean; syslog_eve?: boolean; alert_logrotate?: string; alert_save_logs?: number; log_payload?: boolean }
export interface IdsProfileCreate {
  name: string; description: string; enabled: boolean; mode: "ids" | "ips"; ips_engine: "netmap" | "divert"; interfaces: string[]; promisc: boolean; homenet: string[];
  mpm_algo: string; detect_profile: string; logging: IdsLogging; rulesets: string[]; policies: IdsPolicyItem[]; user_rules: IdsUserRuleItem[]; overrides: IdsOverrideItem[];
  probes: IdsProbe[]; observe_seconds: number; target_host_ids: string[]; target_group_ids: string[];
  /** B-3b: the update time of the rule sets; an empty object = the profile does not manage the update job. */
  schedule: IdsSchedule;
  /** B-3b: the waves of a roll-out over several firewalls; an empty list = OPNexus plans them (a canary first, then the rest). */
  waves: IdsWave[];
}
export interface IdsSchedule { enabled?: boolean; hour?: number; minute?: number; stagger_minutes?: number; canary_earlier_hours?: number; token_property?: string }
export interface IdsWave { label: string; host_ids: string[]; group_ids: string[]; soak_minutes: number }
export type IdsRolledBackReason = "expired" | "manual" | "observation_failed" | "write_failed";
export interface IdsDeployment extends DeploymentResult {
  /** The state of this row is the result of a confirmed undo: a second undo is refused (the way back goes one step). */
  undone?: boolean;
  confirmed_at: string | null; observe_state: "writing" | "running" | "passed" | "failed" | null; observe_reason: string | null; observe_elapsed: number | null; observe_seconds: number | null;
  /** B-3b: why and when the change was taken back (the `message` is an English sentence: the page builds its own from these). */
  rolled_back_reason?: IdsRolledBackReason | null; rolled_back_at?: string | null; rolled_back_detail?: string | null;
  /** B-3b: the roll-out in waves this deployment belongs to, and its wave (0 = the first). */
  job_id?: string | null; wave?: number | null;
}
export interface IdsProfile extends IdsProfileCreate {
  id: string; config_key: string; created_at: string; updated_at: string; token_set: boolean;
  workflow_state: Rule["workflow_state"]; workflow_counts: Rule["workflow_counts"]; effective_host_ids: string[]; deployments: IdsDeployment[];
}
export interface IdsRevision { id: string; created_at: string; note: string; snapshot: Partial<IdsProfileCreate> }
export interface IdsFinding2 { code: string; params?: Record<string, string | number> }
export interface IdsPreview {
  token: string; can_deploy: boolean; warnings: IdsFinding2[];
  hosts: { host_id: string; host_name: string; action: string; status: string | null; message: string | null; observe_state: string | null; can_remove: boolean; can_retry_rollback: boolean;
    changes: { field: string; before: unknown; after: unknown }[] }[];
}
export interface IdsTargetCheck { hosts: { host_id: string; host_name: string; status: "ok" | "unavailable"; blocks: IdsFinding2[]; risks: IdsFinding2[]; warnings: IdsFinding2[] }[] }
export interface IdsLive {
  host_id: string; host_name: string; shape: string | null; general: Record<string, unknown> | null; profile: { id: string; name: string } | null; status: string | null;
  rulesets: { file: string; enabled: boolean; downloaded: boolean }[];
  policies: (IdsPolicyItem & { uuid: string; owned: boolean })[]; user_rules: (IdsUserRuleItem & { uuid: string; owned: boolean })[]; overrides: (IdsOverrideItem & { uuid: string; owned: boolean })[];
  drift: { in_sync: boolean; general: string[]; rulesets_on: string[]; rulesets_off: string[]; ops: { group: string; kind: string; key: string }[] } | null;
}
export interface IdsDeployBody { host_id: string; preview_token: string; acknowledged_risks: string[]; confirm_name?: string; comment?: string }

// Categories (1.47): the label of firewall rules, identified by its name. The colour is six hex digits without "#" or empty.
export interface CategoryCreate {
  name: string;
  color: string;
  target_host_ids: string[];
  target_group_ids: string[];
}
export interface FirewallCategory extends CategoryCreate {
  id: string; created_at: string; updated_at: string;
  workflow_state: Rule["workflow_state"]; workflow_counts: Rule["workflow_counts"];
  effective_host_ids: string[]; deployments: DeploymentResult[];
}
export interface CategoryRevision { id: string; created_at: string; note: string; snapshot: CategoryCreate; }
export interface CategoryFinding { code: string; params?: Record<string, string | number> }
export interface CategoryPreview {
  token: string; can_deploy: boolean; warnings: CategoryFinding[];
  hosts: { host_id: string; host_name: string; action: string; status: string | null; message: string | null; can_remove: boolean; can_retry_rollback: boolean;
    changes: { field: string; before: unknown; after: unknown }[] }[];
}
export interface CategoryTargetCheck { hosts: { host_id: string; host_name: string; status: "ok" | "unavailable"; blocks: CategoryFinding[]; warnings: CategoryFinding[] }[] }
export interface LiveCategory { uuid: string; name: string; color: string; auto: boolean }

export interface OutboundNatCreate {
  description: string;
  interface: string;
  ipprotocol: string;
  protocol: string;
  source_net: string;
  source_port: string | null;
  destination_net: string;
  destination_port: string | null;
  target: string;
  target_port: string | null;
  source_not: boolean;
  destination_not: boolean;
  enabled: boolean;
  target_host_ids: string[];
  target_group_ids: string[];
  policy_hierarchy_group_id: string | null;
}
export interface OutboundNat extends OutboundNatCreate {
  id: string; created_at: string; updated_at: string;
  workflow_state: Rule["workflow_state"]; workflow_counts: Rule["workflow_counts"];
  effective_host_ids: string[]; deployments: DeploymentResult[];
}
export interface OutboundNatRevision { id: string; created_at: string; note: string; snapshot: OutboundNatCreate; }

export interface OutboundMode { host_id: string; host_name: string; mode: string; can_deploy: boolean; }

export interface AuditEvent { id: string; created_at: string; correlation_id: string; actor: string; kind: string; action: string; status: string; entity_id: string | null; entity_name: string | null; host_id: string | null; host_name: string | null; message: string | null; details: Record<string,unknown>; /** RV33: when a later entry took this change back (DNS/DHCP changes only; absent = not taken back) */ undone_at?: string; }
export interface AuditPage { total: number; offset: number; limit: number; items: AuditEvent[]; }
/** One operation = all audit steps with the same correlation id (GET /api/audit?group=operation). */
export interface AuditOperation { correlation_id: string; started_at: string; ended_at: string; actor: string; kind: string; action: string; entity_id: string | null; entity_name: string | null; entities: number; batch_rows?: number | null; hosts: { id: string | null; name: string | null }[]; result: string; message: string | null; steps: number; comment: string | null; /** RV35: when a later entry took back a DNS/DHCP change of this operation (absent = not taken back) */ undone_at?: string; }
/** GET /api/audit/changes: operations since a date; `skipped` counts what was left out on purpose, `truncated` says the list was cut. */
export interface AuditChangeReport { since: string; until: string | null; total: number; truncated: boolean; max_operations: number; skipped: { not_a_change: number; refused: number }; items: AuditOperation[]; }
function changeQuery(filters: Record<string, string | number | boolean>): string {
  return new URLSearchParams(Object.entries(filters).filter(([, v]) => v !== "" && v !== false).map(([k, v]) => [k, String(v)])).toString();
}
export interface AuditOperationPage { total: number; offset: number; limit: number; items: AuditOperation[]; }

export type GatewayState = "online" | "degraded" | "offline" | "forced_down" | "unknown";
export interface GatewayHealth { name: string; address: string | null; status: string; state: GatewayState; loss: number | null; delay: number | null; stddev: number | null; monitor: string | null; alert_enabled: boolean; }
/** Side readings the newest fresh sample could not take because the API key lacks the right; null = unknown. */
export interface ApiRightsState { missing: string[] | null; }
export interface DashboardHost { id: string; name: string; status: HostStatus; carp_status: string | null; cluster_name: string | null; gateways: GatewayHealth[] | null; api_rights_missing: string[] | null; }
export interface PendingConfirmation { kind: string; id: string; name: string; hosts: string[]; deadline: string; link: string; confirm_path: string | null; revert_path: string | null; }
export interface PendingAction { kind: string; status: string; entity_name: string; host_name: string; message: string | null; created_at: string; link: string; }
export interface ActivityItem { id: string; created_at: string; actor: string; kind: string; action: string; status: string; entity_name: string | null; host_name: string | null; message: string | null; /** a step OPNexus completed itself (a CARP handover it confirmed by observing the roles) */ automatic?: boolean; }
export interface DashboardLayoutBody { v: 1; tiles: string[]; cards: string[]; }
/** The layout that applies to the account and where it comes from (`user`: set by the account itself). */
export interface DashboardLayoutState { layout: DashboardLayoutBody; source: "user" | "role" | "global" | "factory"; role: string; }
export interface DashboardDefault { scope: string; layout: DashboardLayoutBody; updated_by: string; updated_at: string; }
export interface DashboardDefaults { defaults: DashboardDefault[]; factory: DashboardLayoutBody; version: string; }
export interface DashboardSummary { hosts: DashboardHost[]; pending_actions: PendingAction[]; recent_activity: ActivityItem[]; }

export interface FirmwarePackageChange {
  name: string;
  reason: string;
  old: string;
  new: string;
  repository?: string;
}
/** Advice from the maintenance state (1.45): never blocks, not part of what a preview binds. Text: `maint.notice.<code>`. */
export interface MaintenanceNotice { code: string; params: Record<string, string>; }
export interface MaintenanceState {
  /** Set (time of the read) when the version, the last check and the package list are the last known ones: the firewall answered slowly or not at all (RV21a). */
  firmware_read_at?: string | null;
  host_name: string;
  base_url: string;
  cluster_name?: string | null;
  /** null when the installed version could not be read: the page writes the word in its own language. */
  version: string | null;
  product_latest?: string | null;
  carp_status?: string | null;
  carp_maintenance_mode?: boolean;
  running: string;
  firmware_status: string;
  firmware_message: string;
  last_check: string | null;
  reboot_required: boolean;
  packages?: Record<string, FirmwarePackageChange>;
  upgrade_sets?: Record<string, FirmwarePackageChange>;
  backup: {created_at:string;id:string;size:number} | null;
  backup_fresh?: boolean;
  peers?: {id:string;name:string;enabled:boolean;status:string|null;carp_status:string|null;carp_maintenance_mode:boolean}[];
  actions: {reboot:string[];update:string[];major_update:string[];firmware_rollback?:string[]};
  notices?: MaintenanceNotice[];
  // Only in the preview of the action firmware_rollback (1.32).
  rollback?: {
    supported: boolean;
    target: {uuid:string;name:string;version:string;stamp:string;active:string;created:string} | null;
    current: {uuid:string;name:string} | null;
    changes_since: {kind:string;status:string;deployed_at:string}[];
  };
}
export interface HostOperation { id:string; host_id:string; action:"reboot"|"update"|"major_update"|"firmware_rollback"|"carp_enter"|"carp_leave"; status:string; created_at:string; expires_at:string; actor:string; message:string|null; /** "carp_handover_not_effective": the flag is set but the demotion counter is 0, so the partner does not take over (the message says what to do). */ diagnosis?:"carp_handover_not_effective"|null; }
export interface OpnsenseService { id:string; name:string; description:string; locked:boolean|number; running:boolean|number; }
export interface HostResourceSample { id:string; sampled_at:string; mem_used_pct:number|null; load_avg_1m:number|null; disk_used_pct:number|null; raw:Record<string,unknown>; }
export interface ScheduledMaintenanceItem { id:string; host_id:string; action:"reboot"|"update"|"major_update"; run_at:string; status:"pending"|"running"|"succeeded"|"failed"|"cancelled"; actor:string; created_at:string; result:{error?:string;response?:unknown;handover?:boolean;auto_verified?:boolean;version_before?:string|null;version_after?:string|null;reboot_required?:boolean}; host_operation_id:string|null; carp_handover:boolean; phase:"handover_wait"|"job_wait"|"verify"|"leave"|"leave_wait"|null; auto_verify?:boolean; origin?:"manual"|"rollout"; rollout_run_id?:string|null; }

// ── Maintenance windows and firmware rollouts (1.25) ──
export interface Occurrence { local_date: string; start: string; end: string; cutoff: string; moved: boolean; skipped: boolean; }
export interface MaintenanceWindowWrite {
  name: string; timezone: string; recurrence: "weekly" | "monthly"; weekdays: number[];
  month_mode: "nth_weekday" | "day" | null; month_nth: number | null; month_weekday: number | null; month_day: number | null;
  start_time: string; duration_minutes: number; start_cutoff_minutes: number; enabled: boolean;
  /** Only sent with an update (R23): the `version` of the window this editor was filled from. */
  expected_version?: string;
}
export interface MaintenanceWindow extends MaintenanceWindowWrite {
  version?: string;
  id: string; created_by: string; created_at: string; open_now: boolean; next: Occurrence[];
  exceptions: { id: string; occurrence_date: string; kind: "skip" | "move"; moved_start: string | null; reason: string; actor: string; created_at: string }[];
  used_by: { id: string; name: string; auto_start: boolean; active: boolean }[];
}
export type RolloutCheck = "online" | "version" | "carp" | "gateways" | "services" | "locks" | "compliance" | "probes";
export interface RolloutProbe { type: "ping" | "tcp"; target: string; port: number | null; }
export interface RolloutIssue { code: string; params: Record<string, string | number | boolean | null>; }
export interface RolloutWaveWrite { label: string; group_ids: string[]; soak_minutes: number; carp_handover: boolean; require_approval: boolean; }
export interface RolloutPlanWrite {
  name: string; description: string; action: "update" | "major_update"; window_id: string | null; auto_start: boolean;
  gate_checks: Partial<Record<RolloutCheck, boolean>>; gate_probes?: RolloutProbe[]; compliance_mode: "warn" | "fail"; waves: RolloutWaveWrite[];
  /** Only sent with an update (R23): the `updated_at` of the plan this editor was filled from. */
  expected_updated_at?: string;
}
export interface RolloutPlan extends Omit<RolloutPlanWrite, "waves"> {
  id: string;
  waves: (RolloutWaveWrite & { id: string; position: number; groups: string[]; host_count: number })[];
  active: boolean; activated_by: string | null; activated_at: string | null; fingerprint_ok: boolean;
  auto_start_error: { occurrence: string; at: string; code: string; params?: Record<string, string> } | null;
  window: { id: string; name: string; next: Occurrence[] } | null; errors: RolloutIssue[]; warnings: RolloutIssue[];
  host_count: number; last_run: { id: string; status: RolloutRunStatus; created_at: string } | null;
  created_by: string; created_at: string; updated_at: string;
}
export interface RolloutPreview {
  waves: { index: number; label: string; soak_minutes: number; carp_handover: boolean; require_approval: boolean; groups: string[];
           hosts: { id: string; name: string; cluster_name: string | null; enabled: boolean }[] }[];
  errors: RolloutIssue[]; warnings: RolloutIssue[]; window: RolloutPlan["window"]; preview_token: string; can_start: boolean; plan: RolloutPlan;
}
export type RolloutRunStatus = "waiting_window" | "preflight" | "wave_running" | "soaking" | "gate" | "awaiting_approval" | "resuming" | "paused" | "succeeded" | "cancelled";
export type RolloutHostStatus = "queued" | "running" | "verifying" | "succeeded" | "skipped" | "failed" | "blocked" | "cancelled";
export interface RolloutCheckResult { result: "ok" | "warn" | "fail" | "skip"; code: string; params: Record<string, string | number | null>; }
export interface RolloutGate { hosts: Record<string, Partial<Record<RolloutCheck, RolloutCheckResult>>>; verdict: "ok" | "warn" | "fail"; }
export interface RolloutRunSummary {
  id: string; plan_id: string | null; plan_name: string; action: "update" | "major_update"; status: RolloutRunStatus; paused_from: string | null;
  current_wave: number; wave_count: number; current_wave_label: string | null; target_version: string | null;
  pause_reason: string | null; pause_detail: Record<string, unknown> | null; started_by: string; trigger: "manual" | "window";
  window_occurrence: string | null; created_at: string; finished_at: string | null; step_at: string | null;
  host_counts: Partial<Record<RolloutHostStatus, number>>; active: boolean;
}
export interface RolloutRunDetail extends RolloutRunSummary {
  soak_until: string | null; progress: { gate_recheck_at?: string | null; cluster_recheck_at?: string | null; blocked_since?: string | null; resume_gate?: RolloutGate; cluster_gate?: RolloutGate; resume_recheck_at?: string | null };
  waves: { index: number; label: string; status: string; gate_result: RolloutGate | null; gate_attempts: number; soak_until: string | null;
           approved_by: string | null; started_at: string | null; finished_at: string | null;
           spec: { label: string; soak_minutes: number; carp_handover: boolean; require_approval: boolean; groups: string[] } | null }[];
  hosts: { id: string; host_id: string | null; host_name: string; cluster_name: string | null; wave_index: number; order: number; status: RolloutHostStatus;
           version_before: string | null; version_after: string | null; detail: RolloutIssue | null; started_at: string | null; finished_at: string | null;
           schedule: { id: string; status: string; phase: string | null; carp_handover: boolean; host_operation_id: string | null } | null }[];
}
export interface RolloutStatus { active: RolloutRunSummary | null; host_ids: string[]; current_host_ids: string[]; }
/** The check route: the answer of the firewall, or "running" (a check OPNexus started is under way, nothing new was started) / "recent" (the automatic check was skipped). */
export interface UpdateCheckAnswer { status?: string; already_running?: boolean; started_at?: string | null; }
/** When OPNexus last asked this firewall for an update check, and what the firewall is busy with: check (OPNexus' own check), stale_check (hung for more than 10 minutes), job (anything else). */
export interface MaintenanceCheckInfo { requested_at: string | null; busy: "check" | "stale_check" | "job" | null; }
export interface MaintenanceRead {state:MaintenanceState|null;error:string|null;operations:HostOperation[];check?:MaintenanceCheckInfo;}
export interface MaintenancePreview {preview_id:string;expires_at:string;action:"reboot"|"update"|"major_update"|"firmware_rollback";state:MaintenanceState;}
export interface CarpSwitchState {
  host_id:string;
  host_name:string;
  base_url:string;
  cluster_name:string;
  action:"carp_enter"|"carp_leave";
  carp_status:string|null;
  carp_maintenance_mode:boolean;
  carp_demotion:string|number|null;
  peers:{id:string;name:string;status:string;carp_status:string|null;carp_maintenance_mode:boolean}[];
  blocked:string[];
  actions:{carp:string[]};
  notices?: MaintenanceNotice[];
  auto_revert_window: { auto_revert_at: string } | null;
}
export interface CarpSwitchPreview {preview_id:string;expires_at:string;action:"carp_enter"|"carp_leave";state:CarpSwitchState;}

export type Theme="light"|"dark"|"system";
export interface AppSettings {username:string;theme:Theme;language:Language|null;setup_done:boolean;deploy_confirm_window_seconds:number;session_lifetime_seconds:number;}

export type SmtpSecurity = "none" | "starttls" | "ssl";

export interface NotificationSettings {
  webhook_enabled: boolean;
  webhook_url: string | null;
  webhook_signing_secret_set: boolean;
  email_enabled: boolean;
  smtp_host: string | null;
  smtp_port: number;
  smtp_security: SmtpSecurity;
  smtp_username: string | null;
  smtp_password_set: boolean;
  smtp_from_address: string | null;
  smtp_to_addresses: string[];
  host_offline_enabled: boolean;
  cert_expiring_enabled: boolean;
  rule_drift_enabled: boolean;
  revert_failed_enabled: boolean;
  maintenance_unknown_enabled: boolean;
  carp_health_enabled: boolean;
  nat_drift_enabled: boolean;
  network_drift_enabled: boolean;
  carp_auto_revert_failed_enabled: boolean;
  scheduled_maintenance_failed_enabled: boolean;
  backup_failed_enabled: boolean;
  compliance_alerts_enabled: boolean;
  gateway_down_enabled: boolean;
  resource_threshold_enabled: boolean;
  service_down_enabled: boolean;
  rollout_problems_enabled: boolean;
  api_rights_enabled: boolean;
  ha_alerts_enabled: boolean;
  /** R18: a new approval request (and its outcome) is announced; only a server that knows approvals sends it. */
  approval_requests_enabled?: boolean;
  /** R22: review due / expiry alerts; only acts while the rule lifecycle itself is on. */
  rule_lifecycle_enabled?: boolean;
  server_disk_enabled: boolean;
  baseline_drift_enabled?: boolean;
  /** 1.47 A-8: a scheduled report was not sent. */
  report_problems_enabled?: boolean;
  server_disk_threshold_pct: number;
  gateway_loss_threshold_pct: number;
  gateway_delay_threshold_ms: number;
  disk_threshold_pct: number;
  memory_threshold_pct: number;
  swap_threshold_pct: number;
  load_per_cpu_threshold: number;
  alert_confirm_samples: number;
  resource_confirm_samples: number;
  service_watchlist: string[];
  language: "auto" | "de" | "en";
  poll_interval_seconds: number;
  updated_at: string;
  /** Fingerprint of what can be edited (R23): send it back as `expected_version`. */
  version?: string;
}

export type ChannelType = "ntfy" | "gotify" | "telegram" | "teams" | "matrix" | "slack" | "pushover";
export interface NotificationChannel {
  id: string;
  name: string;
  channel_type: ChannelType;
  enabled: boolean;
  config: Record<string, string | number>;
  secret_set: boolean;
  created_at: string;
  updated_at: string;
  /** The last failed delivery since the server started (admins only), until a later one works. */
  last_error?: string | null;
  last_error_at?: string | null;
}
export interface NotificationChannelCreate { name: string; channel_type: ChannelType; enabled: boolean; config: Record<string, string | number>; secret?: string; }
export interface NotificationChannelUpdate { name?: string; enabled?: boolean; config?: Record<string, string | number>; secret?: string; clear_secret?: boolean; expected_updated_at?: string; }

export interface NotificationSettingsUpdate {
  /** The `version` of the settings this form was filled from (R23). */
  expected_version?: string;
  webhook_enabled?: boolean;
  webhook_url?: string;
  webhook_signing_secret?: string;
  clear_webhook_signing_secret?: boolean;
  email_enabled?: boolean;
  smtp_host?: string;
  smtp_port?: number;
  smtp_security?: SmtpSecurity;
  smtp_username?: string;
  smtp_password?: string;
  clear_smtp_password?: boolean;
  smtp_from_address?: string;
  smtp_to_addresses?: string[];
  host_offline_enabled?: boolean;
  cert_expiring_enabled?: boolean;
  rule_drift_enabled?: boolean;
  revert_failed_enabled?: boolean;
  maintenance_unknown_enabled?: boolean;
  carp_health_enabled?: boolean;
  nat_drift_enabled?: boolean;
  network_drift_enabled?: boolean;
  carp_auto_revert_failed_enabled?: boolean;
  scheduled_maintenance_failed_enabled?: boolean;
  backup_failed_enabled?: boolean;
  compliance_alerts_enabled?: boolean;
  gateway_down_enabled?: boolean;
  resource_threshold_enabled?: boolean;
  service_down_enabled?: boolean;
  rollout_problems_enabled?: boolean;
  api_rights_enabled?: boolean;
  ha_alerts_enabled?: boolean;
  approval_requests_enabled?: boolean;
  rule_lifecycle_enabled?: boolean;
  server_disk_enabled?: boolean;
  baseline_drift_enabled?: boolean;
  /** 1.47 A-8: a scheduled report was not sent. */
  report_problems_enabled?: boolean;
  server_disk_threshold_pct?: number;
  gateway_loss_threshold_pct?: number;
  gateway_delay_threshold_ms?: number;
  disk_threshold_pct?: number;
  memory_threshold_pct?: number;
  swap_threshold_pct?: number;
  load_per_cpu_threshold?: number;
  alert_confirm_samples?: number;
  resource_confirm_samples?: number;
  service_watchlist?: string[];
  language?: "auto" | "de" | "en";
  poll_interval_seconds?: number;
}

export interface LogSettings {
  enabled: boolean;
  poll_interval_seconds: number;
  retention_days: number;
  max_size_gb: number;
  used_bytes: number;
  entries: number;
  oldest_at: string | null;
  newest_at?: string | null;
  /** What one day of log entries needs at the current rate; null while there is less than an hour of them. */
  bytes_per_day?: number | null;
  /** Free space of the disk the database lives on, and whether the log ingest is paused because of it. */
  disk_free_bytes?: number | null;
  disk_total_bytes?: number | null;
  ingest_paused?: boolean;
  /** Fingerprint of what can be edited (R23): send it back as `expected_version`. */
  version?: string;
}

export interface LogSettingsUpdate {
  enabled?: boolean;
  poll_interval_seconds?: number;
  retention_days?: number;
  max_size_gb?: number;
  expected_version?: string;
}

export type ProblemType =
  | "host_offline" | "cert_expiry" | "rule_drift" | "revert_failed" | "blocklist_expiry" | "maintenance_unknown" | "fleet_job_attention"
  | "carp_split_brain" | "nat_drift" | "carp_auto_revert_failed" | "network_drift"
  | "scheduled_maintenance_failed"
  | "backup_stale"
  | "backup_offsite_failed"
  | "git_export_failed"
  | "compliance_finding"
  | "gateway_down" | "resource_threshold" | "service_down" | "api_rights_missing"
  | "rollout_paused" | "rollout_start_failed" | "server_disk"
  | "ha_standby_down" | "ha_replication_lag" | "ha_slot_retention" | "ha_sync_stale" | "ha_split_brain" | "ha_agent_down" | "proxy_change_reverted" | "proxy_change_failed"
  | "approval_pending" | "approvals_disabled" | "alarm_muted"
  | "rule_review_due" | "rule_expiring" | "rule_expiry_problem"
  | "network_batch_partial"
  | "dhcp_pool_exhausted"
  | "kea_ha_partner"
  | "setting_api_damaged"
  | "guarded_change_attention"
  | "baseline_drift"
  | "report_not_sent";

export interface HaNode {
  host_id: string;
  host_name: string;
  reachable: boolean;
  role: string | null;
  firmware: string | null;
  pfsync_interface: string | null;
  pfsync_peer_ip: string | null;
  pfsync_version: string | null;
  config_sync_target: string | null;
  config_sync_user: string | null;
  config_sync_password_set: boolean;
  sync_items: string[];
  interfaces: Record<string, string[]>;
  carp_vips: { interface: string; address: string; vhid: string; advskew: string }[];
  unavailable: string[];
}

export interface HaCheck {
  code: string;
  level: "ok" | "info" | "warn" | "block";
  params: Record<string, string>;
}

export interface ClusterHa {
  cluster_name: string;
  nodes: HaNode[];
  state: "not_configured" | "partial" | "configured" | "unknown";
  ready_for_setup: boolean;
  checks: HaCheck[];
}

export interface CarpEvent {
  id: string;
  host_id: string;
  host_name: string;
  cluster_name: string | null;
  from_status: string | null;
  to_status: string | null;
  detected_at: string;
}

export interface NotificationProblem {
  id: string;
  problem_type: ProblemType;
  status: "open" | "resolved";
  context: Record<string, unknown>;
  first_detected_at: string;
  last_seen_at: string;
  resolved_at: string | null;
  last_notified_at: string | null;
  resolved_notified_at: string | null;
  /** 1.46: who looks after it (acknowledged), and until when the messages about its firewall are muted. */
  acknowledged_by?: string | null;
  acknowledged_at?: string | null;
  ack_note?: string | null;
  muted_until?: string | null;
  /** false: the kind of alarm no mute and no acknowledgement holds back. */
  mutable?: boolean;
  /** The firewall the alarm is about, when it names one. */
  host_id?: string | null;
}

export interface NotificationMute {
  id: string;
  host_id: string;
  host_name: string | null;
  problem_types: string[];
  until: string;
  reason: string | null;
  created_by: string;
  created_at: string;
}
export interface NotificationMuteCreate { host_id: string; hours: number; problem_types?: string[]; reason?: string; }

// Hierarchische Policies (Pre-/Post-Rulebases mit Vererbung) — separate
// tree from DeviceGroup/FirewallRule on purpose (see backend
// models/policy_hierarchy_group.py): a host belongs to at most one
// PolicyHierarchyGroup, and rules are authored on a group, inherited
// downward to every descendant group's hosts, and deployed in a specific
// cross-group order (root-most first for pre-rules, leaf-most first for
// post-rules) since every pushed rule is "quick" (strict first-match).
export interface PolicyHierarchyGroupWrite {
  name: string;
  description: string;
  parent_id: string | null;
  expected_version?: string;
}
export interface PolicyHierarchyGroup extends PolicyHierarchyGroupWrite {
  version?: string;
  id: string;
  created_at: string;
  host_ids: string[];
}

export type PolicyHierarchyRulebase = "pre" | "post";

export interface PolicyHierarchyRuleCreate {
  hierarchy_group_id: string;
  rulebase: PolicyHierarchyRulebase;
  description: string;
  interface: string;
  direction: RuleDirection;
  ipprotocol: string;
  protocol: string;
  action: RuleAction;
  source_net: string;
  source_port: string | null;
  destination_net: string;
  destination_port: string | null;
  enabled: boolean;
}
export interface PolicyHierarchyRule extends PolicyHierarchyRuleCreate {
  id: string;
  sequence: number;
  created_at: string;
  updated_at: string;
  effective_host_ids: string[];
  workflow_state: Rule["workflow_state"];
  workflow_counts: Rule["workflow_counts"];
  deployments: DeploymentResult[];
}
export interface PolicyHierarchyRuleRevision { id: string; created_at: string; note: string; snapshot: PolicyHierarchyRuleCreate; }

export type AnalysisAction = "pass" | "block" | "reject";
export type AnalysisConfidence = "sure" | "probable" | "unknown";
export type AnalysisTri = "true" | "false" | "unknown";
export interface AnalysisRule {
  uuid: string | null; label: string | null; description: string | null; section: string; sort_order: string | null;
  pf_numbers: number[]; action: AnalysisAction | null; quick: boolean | null; interfaces: string[]; interface_not: boolean;
  direction: string; automatic: boolean; legacy: boolean; loaded: boolean | null; editable: boolean;
  source: string; destination: string; source_port: string | null; destination_port: string | null;
  gateway: string | null; schedule: string | null;
}
export interface AnalysisStep {
  rule: AnalysisRule; result: AnalysisTri;
  effect: "decisive" | "overridden" | "possible" | "no_match" | "not_loaded" | "disabled";
  fields: Record<string, AnalysisTri>; reasons: string[];
}
export interface AnalysisLeg {
  direction: string; interface: string; interface_source: string; action: AnalysisAction | null;
  confidence: AnalysisConfidence; rule_confidence: AnalysisConfidence; decisive_rule: AnalysisRule | null;
  notes: string[]; unknowns: string[];
}
export interface AnalysisResult {
  host_id: string; host_name: string; cluster_name: string | null;
  error: { code: string; params?: Record<string, string> } | null;
  query?: { src: string; dst: string; proto: string; sport: number | null; dport: number | null; icmptype: string | null; direction: string; assumptions: string[] };
  action?: AnalysisAction | null; confidence?: AnalysisConfidence; rule_confidence?: AnalysisConfidence;
  decisive_rule?: AnalysisRule | null; notes?: string[]; unknowns?: string[];
  legs?: AnalysisLeg[]; trace?: { leg: number; direction: string; interface: string; steps: AnalysisStep[] }[];
}
export interface AnalysisQuery {
  src: string; dst: string; proto?: string; dport?: string; sport?: string; icmptype?: string;
  iface?: string; egress?: string; host_ids?: string; group_id?: string; refresh?: boolean;
}

export type CleanupKind = "unused" | "shadowed" | "duplicate" | "disabled_long";
export type CleanupBlock = "automatic" | "legacy" | "managed";
export interface CleanupCategory {
  kind: CleanupKind; confidence: AnalysisConfidence; days?: number; since?: string;
  by?: { uuid: string | null; description: string; section: string; automatic: boolean };
}
export interface CleanupCandidate extends AnalysisRule {
  enabled: boolean; categories: CleanupCategory[]; hit_state: "used" | "unused" | "collecting" | "disabled" | null;
  last_hit_at: string | null; watched_since: string | null; removable: boolean; not_removable_reason: CleanupBlock | null;
  managed_by: { kind: "rule" | "policy_hierarchy"; id: string; name: string } | null;
}
export interface RuleCleanupResult {
  host_id: string; host_name: string; cluster_name: string | null; unused_days: number; generated_at: string;
  rules_total: number; candidates: CleanupCandidate[]; counts: Record<CleanupKind, number>; notes: string[];
  usage: { tracked: number; collecting: number; watching_since: string | null };
  history: { watching_since: string | null };
}
export interface GovernanceSettings {
  operators_may_deploy: boolean; require_deploy_comment?: boolean;
  /** R20: the web interface shows blueprints (menu entry, host action). Default off; the API answers either way. */
  blueprints_enabled?: boolean;
  guarded_change_enabled?: boolean;
  guarded_change_experimental_enabled?: boolean;
  cleanup_max_rules: number; cleanup_delete_min_days: number;
  // The list itself only comes for admins; everybody else just learns whether it is set.
  cleanup_management_sources: string[]; cleanup_management_sources_configured: boolean;
  // Extra management ports (besides API port, 443, 80, 22); the list only for admins, too.
  cleanup_management_ports: number[]; cleanup_management_ports_configured: boolean;
  // B12: the address this browser's request came from, as a suggestion (admins only).
  your_address?: string | null;
  /** R22: the rule lifecycle. Off by default; everybody signed in may read the switch (the interface shows or hides the lifecycle by it). */
  rule_lifecycle_enabled?: boolean; rule_review_interval_days?: number; rule_review_warn_days?: number; rule_expiry_warn_days?: number;
  /** Fingerprint of what can be edited (R23): send it back as `expected_version`. */
  version?: string;
}
export interface RuleLifecycleSettingsUpdate {
  rule_lifecycle_enabled?: boolean; rule_review_interval_days?: number; rule_review_warn_days?: number; rule_expiry_warn_days?: number;
  expected_version?: string;
}
export interface CleanupSettingsUpdate {
  cleanup_max_rules?: number; cleanup_delete_min_days?: number; cleanup_management_sources?: string[];
  cleanup_management_ports?: number[];
  expected_version?: string;
}
export type CleanupActionKind = "disable" | "enable" | "delete";
export type CleanupOperationKind = CleanupActionKind | "restore";
export type CleanupOperationStatus =
  | "preview" | "running" | "awaiting_confirm" | "confirmed" | "partial" | "apply_failed" | "reverting" | "reverted"
  | "revert_failed" | "done" | "failed" | "cancelled" | "expired";
export type CleanupItemState =
  | "queued" | "disabling" | "disabled" | "confirmed" | "reverting" | "reverted" | "deleting" | "deleted" | "restoring"
  | "restored" | "failed" | "unknown" | "revert_failed" | "skipped";
export interface CleanupItem {
  id: string; host_id: string; host_name: string | null; rule_uuid: string; seq: number; carp_role: string | null;
  state: CleanupItemState; description: string | null; categories: CleanupCategory[] | null; confidence: AnalysisConfidence | null;
  cover_uuid: string | null; restored_uuid: string | null; changed_at: string | null; message: string | null;
  has_snapshot: boolean; restorable: boolean;
}
export interface CleanupPlanItem {
  uuid: string; given: string; seq: number; description: string; action: string | null;
  categories: { kind: CleanupKind; confidence: AnalysisConfidence; notes?: string[]; days?: number }[];
  level: AnalysisConfidence | null; needs_ack: boolean; notes: string[]; cover_uuid: string | null;
  protection: { result: "false" | "true" | "unknown"; queries: number; reasons: string[] } | null;
  external: string | null;
  basis?: { type: "confirmed" | "disabled_long"; confirmed_at?: string; since?: string };
}
// opnexus_source (B10): the address this firewall sees OPNexus come from; protected as well. The address only for admins.
export interface CleanupPlanNode { host_id: string; host_name: string; role: string | null; items: CleanupPlanItem[];
  opnexus_source?: { address?: string | null; status: "added" | "configured" | "unknown" | null }; }
// sources/ports only for admins (the backend leaves them out for everybody else, sources_configured instead).
export interface CleanupPlan { kind: CleanupActionKind; uuids: string[]; unused_days: number; sources?: string[]; ports?: number[]; sources_configured?: boolean; acknowledged: string[]; nodes: CleanupPlanNode[]; }
export interface CleanupOperation {
  id: string; host_id: string; host_name: string | null; cluster_name: string | null; kind: CleanupOperationKind;
  status: CleanupOperationStatus; actor: string; created_at: string | null; expires_at: string | null;
  revert_deadline: string | null; confirmed_at: string | null; finished_at: string | null; message: string | null;
  plan: CleanupPlan | null; items: CleanupItem[]; can_confirm: boolean; can_revert: boolean; can_retry: boolean; warnings: string[];
}
export interface CleanupPreview {
  preview_id: string; expires_at: string | null; kind: CleanupActionKind; plan: CleanupPlan; max_rules: number;
  window_seconds: number; operation: CleanupOperation;
}
export interface CleanupPreviewRequest {
  items: { uuid: string; kind: CleanupActionKind; ack: boolean }[]; unused_days: number; ack_text_version: string;
}
export interface RuleHistoryChange { field: string; before: unknown; after: unknown; }
export interface RuleHistoryEvent {
  source: "observed" | "audit" | "revision"; at: string; kind: string; origin: "opnexus" | "external";
  actor: string | null; changes: RuleHistoryChange[]; status?: string; message?: string | null; note?: string;
  audit_id: string | null; managed_rule_id?: string;
}
export interface RuleHistory { host_id: string; rule_uuid: string; watching_since: string | null; events: RuleHistoryEvent[]; }

// Configuration as code (1.32)
export interface ConfigFileError { code: string; path: string; line: number | null; params: Record<string, string | number | null>; }
export interface ConfigChange { field: string; before: unknown; after: unknown; }
export type ConfigAction = "create" | "update" | "delete" | "unchanged" | "blocked";
export interface ConfigPlanItem {
  kind: string;
  key: string;
  action: ConfigAction;
  planned_action: Exclude<ConfigAction, "blocked">;
  changes: ConfigChange[];
  deployed_hosts: number;
  reasons: string[];
  implicit: boolean;
}
export interface ConfigWarning { code: string; path: string; params: Record<string, string | number | null>; }
export interface ConfigPlan {
  token: string;
  sha256: string;
  prune: boolean;
  kinds: string[];
  summary: { create: number; update: number; delete: number; unchanged: number; blocked: number };
  items: ConfigPlanItem[];
  warnings: ConfigWarning[];
  applicable: boolean;
}

// ── Guarded Change (alpha, lab) ────────────────────────────────────────────────
export type GuardedChangeProbe = {
  id: string; kind: "tcp" | "dns" | "icmp" | "udp"; dst: string; port?: number; mode?: "connect" | "http" | "gc_echo" | "any"; name?: string;
  dns_tcp?: boolean; expect: "answered" | "drop" | "reject" | "blocked"; expect_before?: string | null;
  expect_rule?: string | null; timeout?: number;
};
/** What holds a firewall's Guarded Change write lock: an operation or a blocking alarm. */
export type GuardedChangeLock = { kind: "operation" | "alarm"; host_id: string; host_name: string; op_id: string | null; state: string; alert?: string };
/** Plugin 0.1.39: an assigned interface as a test source (live addresses; `usable` false with the reason). */
export type GuardedChangeIface = { name: string; device: string; descr: string; inet: string | null; inet6: string | null; usable: boolean; why: string | null };
export type GuardedChangeProfile = {
  id: string; name: string; host_id: string; source_iface: string; test_ip: string; probes: GuardedChangeProbe[];
  window_seconds: number; is_default: boolean; created_by: string; created_at: string; updated_at: string;
};
export type GuardedChangeProfileWrite = Omit<GuardedChangeProfile, "id" | "created_by" | "created_at" | "updated_at" | "is_default"> & { is_default?: boolean };
export type GuardedChangeSingle =
  | { type?: "rule"; op: "add" | "set" | "delete"; uuid?: string; rule: Record<string, string> }
  | { type: "alias"; op: "set"; name: string; content: string[] }
  | { type: "route"; op: "add" | "set" | "delete"; uuid?: string; route: Record<string, string> }
  | { type: "wireguard_peer"; op: "add" | "set" | "delete"; uuid?: string; peer: Record<string, string> }
  | { type: "interface_ip"; op: "set"; interface: string; ipaddr: string; subnet: string }
  | { type: "interface_ip"; op: "remove"; interface: string }                                                            // plugin 0.1.43
  | { type: "gateway"; op: "add" | "set" | "delete"; uuid?: string; gateway: Record<string, string> }   // B5.4
  | { type: "vip"; op: "add" | "set" | "delete"; uuid?: string; vip: Record<string, string>; carp_partner?: string }   // B5.5
  | { type: "vlan_interface"; op: "add"; parent: string; tag: string; ipaddr: string; subnet: string; descr?: string }    // new VLAN network
  | { type: "vlan_interface"; op: "delete"; interface: string };                                                          // plugin 0.1.43
// B5.3: a change set - several changes in one operation (one window, one test run, one confirmation)
export interface GuardedChangeStartNote { code: "no_probe_for_change" | "management_port"; port?: number }

export type GuardedChangeChange = (GuardedChangeSingle | { type: "changeset"; op: "apply"; parts: GuardedChangeSingle[] })
  & { management_path?: "ack" };   // Beta 2.4: the operator acknowledges a change of the management path
export type GuardedChangeWgInstance = { name: string; enabled: string; device: string; port: string; tunneladdress: string; disableroutes: string; carp_depend_on: string; pubkey: string; peers: string[]; device_up: boolean };
export type GuardedChangeWgPeer = { name: string; enabled: string; pubkey: string; tunneladdress: string; serveraddress: string; serverport: string; keepalive: string; instance: string; psk_set: string; handshake: number };
export type GuardedChangeWireguard = { general: string | null; instances: Record<string, GuardedChangeWgInstance>; peers: Record<string, GuardedChangeWgPeer> };
export type GuardedChangeEvidence = { pflog?: string[]; egress?: string[]; states?: Record<string, unknown>[]; runtime_state?: string; injected_packets?: number };
export type GuardedChangeProbeResult = {
  id: string; kind: string; dst: string; port: number; expect: string; result: string; observed?: string | null;
  verdict: "PASS" | "FAIL" | "INCONCLUSIVE"; reasons: string[]; evidence: GuardedChangeEvidence;
};
export type GuardedChangeTestRun = {
  overall: "passed" | "failed" | "inconclusive"; reason?: string; probes?: GuardedChangeProbeResult[];
  preflight?: GuardedChangePreflight; test_perspective?: Record<string, string>; lan_frames_with_test_ip?: number;
  cleanup?: { ok: boolean; left: string[] }; ruleset_fingerprint_end?: string;
};
export type GuardedChangeFinding = { code: string; why?: string; label?: string | null; text?: string; check?: string };
export type GuardedChangePreflight = {
  status?: string; supported: boolean; blockers: GuardedChangeFinding[]; warnings: GuardedChangeFinding[]; iface_cidr?: string | null;
  coverage_fingerprint?: string;
};
export type GuardedChangeComparisonField = { field: string; pre: string | null; guarded_change: string | null; current: string | null; class: string; ours: boolean };
export type GuardedChangePreview = {
  supported: boolean; type?: string; op?: string; notes?: string[];
  shadow?: { name: string; decision: string; position: string; line: string } | null;
  takes_over?: { name: string; decision: string; becomes: string; extent: "full" | "partial" | "maybe"; line: string }[];
  falls_back?: { name: string; decision: string; extent: string; line?: string } | null;
  live?: { connections: number; hosts: number; maybe: number; sample: string[]; interface_note: string | null } | null;
  probes?: GuardedChangeProbe[];
  // 0.1.33: other change types
  added?: string[]; removed?: string[]; used_by?: { name: string; decision: string }[]; used_elsewhere?: string[];
  routes?: { when?: string; network: string; via?: string | null; now?: string | null; before?: string | null; after?: string | null }[];
  default?: { before: string | null; after: string | null }; management_peers?: string[];
  address?: string; mode?: string; vhid?: string | null; parts?: GuardedChangePreview[];
  old?: string | null; new?: string | null; device?: string; interface?: string; instance?: string;
  endpoint?: { before: string | null; after: string | null };
};
/** "full": with tests, by a test profile. "basic": no test profile; the firewall rolls back unless a person keeps the change. */
export type GuardedChangeLevel = "full" | "basic";
export type GuardedChangeProtectionChoice = { level?: "full"; profile_id: string } | { level: "basic"; window_seconds?: number; profile_id?: undefined };
export type GuardedChangeStepWrite = { change: GuardedChangeChange; source_rule_id?: string; source_rule_action?: "deploy" | "remove" }
  & ({ level?: "full"; profile_id: string } | { level: "basic"; host_id: string; window_seconds?: number });
export type GuardedChangeProtection = {
  /** the OPNsense version is admitted by the self-test only: the firewall takes single rules, nothing else */
  rules_only?: boolean;
  plugin: "ready" | "not_installed" | "no_right" | "unreachable" | "too_old" | "unsupported"; detail: string | null;
  plugin_version: string | null; opnsense_version: string | null; locked: boolean; default_profile_id: string | null;
  basic: { possible: boolean; blockers: string[] }; full: { possible: boolean; blockers: string[] };
};
export type GuardedChangeRollout = {
  id: string; name: string; mode: "linked" | "sequential"; steps: { profile_id?: string; level?: GuardedChangeLevel; host_id: string; change: GuardedChangeChange }[];
  current: number; status: "running" | "completed" | "stopped" | "split"; stop_reason: string | null; created_by: string;
  created_at: string; finished_at: string | null;
};
export type GuardedChangeOperation = {
  id: string; host_id: string; host_name: string; profile_id: string | null; profile: GuardedChangeProfileWrite;
  level?: GuardedChangeLevel; auto_keep?: boolean; keep_requested_by?: string | null;
  change: GuardedChangeChange; state: string; outcome: string | null; outcome_label: string | null; change_state: string;
  holds_lock: boolean; fw_state: string | null; deadline_at: string | null; window_seconds: number; message: string | null;
  created_by: string; created_at: string; finished_at: string | null; rollout_id: string | null; rollout_step: number | null;
  acknowledged_by: string | null; acknowledged_at: string | null; ack_note: string | null; rule_uuid: string | null;
  overdue_since: string | null; resolution: "verified" | "released_unverified" | null; resolved_by: string | null;
  resolved_at: string | null; resolution_note: string | null;
  needs_manual_action: boolean; test_verdicts: { pre: string | null; post: string | null };
  capability?: Record<string, unknown> | null; preflight?: GuardedChangePreflight | null; pretest?: GuardedChangeTestRun | null;
  posttest?: GuardedChangeTestRun | null; events?: { t: string; event: string; [k: string]: unknown }[];
  comparison?: { fields?: GuardedChangeComparisonField[]; change_active_in_config?: string; rule_label_in_loaded_ruleset?: boolean } | null;
  manual_action?: string | null; readiness?: { ready?: boolean; problems?: string[] } | null;
  fw_status?: { effect_proof?: GuardedChangeEffectProof } & Record<string, unknown>; alerts?: GuardedChangeAlert[];
};
export type GuardedChangeEffectProof = {
  ok: boolean; reason?: string | null; saved: { ok: boolean; differences?: Record<string, unknown> };
  active: { ok?: boolean; reason?: string; fields_ok?: boolean; order_ok?: boolean; checked?: string; active_lines?: string[];
            field_differences?: Record<string, unknown>[]; order?: Record<string, unknown> };
  parts?: { part: number; type: string; ok: boolean; reason?: string | null }[];   // B5.3: one proof per part of a change set
};
export type GuardedChangeAlert = {
  id: string; host_id: string | null; host_name: string; fw_alert_id: string; stream: string | null; seq: number | null;
  op_id: string | null; alert: string; detail: Record<string, unknown>; fw_time: number | null; received_at: string;
  phase: "during_operation" | "late" | "unknown_operation" | "no_operation"; op_state_at_receipt: string | null;
  op_outcome_at_receipt: string | null; blocks: boolean; reason: string; cleared_at: string | null; cleared_by: string | null;
  clear_note: string | null; acknowledged_at: string | null; acknowledged_by: string | null; ack_note: string | null;
};
export type GuardedChangeCapability = { reachable: boolean; supported: boolean; problems: string[]; info?: Record<string, unknown> & { plugin_version?: string; opnsense_version?: string; tested_versions?: string[]; lab_mode?: boolean; guard?: Record<string, unknown>; open_operations?: unknown[]; support?: "tested" | "selftest" | null; reasons?: string[]; live_alarms?: { alert: string; op_id?: string }[] } };
export type GuardedChangeLiveRule = { uuid: string; sequence: string; enabled: string; action: string; interface: string; direction: string; protocol: string; source_net: string; destination_net: string; destination_port: string; description: string; log: string; managed_rule_id?: string | null };

// Input on a page that asks for nothing by itself is reported with this small request (lib/activity.ts).
setActivityReporter(() => { void api.me().catch(() => {}); });
