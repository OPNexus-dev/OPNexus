// Addresses, ports and certificate mode of the proxy (Settings › Login & access, 1.48): the types of /api/system/proxy and the small rules the
// page shares with the server. The server is authoritative; the checks here only spare a round trip.

export type ProxyCertMode = "auto" | "internal" | "custom";

export type ProxyValues = {
  sites: string[];
  default_sni: string;
  cert_mode: ProxyCertMode;
  https_port: number | null;
  http_port: number | null;
  bind: string;
  http_redirect: boolean;
  fixed_by_server: string[];
  host_addresses: string[];
  ha_role: string | null;
  rootless: boolean;
};

export type ProxyChangeLine = { key: string; old: string; new: string };

export type ProxyPending = {
  id: string;
  phase: "applying" | "probing" | "pending_confirm" | "finalizing" | "reverting";
  class: "A" | "B";
  source: "web" | "cli";
  deadline: number | null;
  window: number | null;
  hosts: string[];
  final_sites: string | null;
  changes: ProxyChangeLine[];
};

export type ProxyLast = { id: string; outcome: "done" | "confirmed" | "reverted" | "revert_failed"; reason: string; at: number | null; class: string; source: string; changes: ProxyChangeLine[] };

export type ProxyJob = { id: string; verb: "apply" | "confirm" | "revert"; state: "running" | "succeeded" | "failed" | "rolled_back"; error: string | null };

export type ProxyView = { available: boolean; pending: ProxyPending | null; last: ProxyLast | null; job: ProxyJob | null; now: number | null };

export type ProxyState = ProxyView & {
  reason?: string;
  status: ProxyValues | null;
  error?: string | null;
  log?: string[];
  ha_role?: string | null;
  cookie_secure: boolean;
  trust_proxy_headers: boolean;
};

export type ProxyChange = {
  sites?: string[];
  default_sni?: string;
  cert_mode?: "auto" | "internal";
  https_port?: number;
  http_port?: number;
  bind?: string;
  http_redirect?: boolean;
};

export type ProxyPlan = {
  ok: boolean;
  class: "A" | "B";
  changed: string[];
  diff: ProxyChangeLine[];
  errors: { code: string; value: string; message?: string }[];
  warnings: { code: string; value: string; message?: string }[];
  urls: string[];
  plan_id: string;
};

export const bare = (address: string) => (address.startsWith("[") && address.endsWith("]") ? address.slice(1, -1) : address);

/** An address as the server accepts it: IPv4, [IPv6] or a host name; no scheme, port or path. */
export function validAddress(value: string): boolean {
  if (value.startsWith("[") && value.endsWith("]")) return /^\[[0-9a-fA-F:.]{2,45}\]$/.test(value) && value.includes(":");
  if (/^[0-9.]+$/.test(value)) return /^((25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/.test(value);
  const label = "[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?";
  const name = value.toLowerCase();
  return name.length <= 253 && new RegExp(`^${label}(\\.${label})*$`).test(name) && !/(^|\.)\d+$/.test(name);
}

export const validPort = (value: string) => /^[1-9]\d{0,4}$/.test(value) && Number(value) <= 65535;

/** "host:port" of the page as the server lists the confirmable addresses. */
export function pageHost(location: { hostname: string; port: string }): string {
  return `${location.hostname.toLowerCase()}:${location.port || "443"}`;
}

export function onTargetAddress(pending: ProxyPending, location: { hostname: string; port: string }): boolean {
  // location.hostname keeps the brackets of an IPv6 address, as the list does.
  return pending.hosts.includes(pageHost(location));
}

export function clock(seconds: number): string {
  const left = Math.max(0, Math.floor(seconds));
  return `${Math.floor(left / 60)}:${String(left % 60).padStart(2, "0")}`;
}

const quote = (value: string) => `'${value.replace(/'/g, "'\\''")}'`;

/** The command for a server without the updater (or for an operator who prefers the console). Every value is quoted for the shell. */
export function commandLine(change: ProxyChange): string {
  const parts = ["./opnexus proxy set"];
  if (change.sites) parts.push("--sites", quote(change.sites.join(", ")));
  if (change.default_sni) parts.push("--default-sni", quote(change.default_sni));
  if (change.cert_mode) parts.push("--cert-mode", quote(change.cert_mode));
  if (change.https_port !== undefined) parts.push("--https-port", String(change.https_port));
  if (change.http_port !== undefined) parts.push("--http-port", String(change.http_port));
  if (change.bind) parts.push("--bind", quote(change.bind));
  if (change.http_redirect !== undefined) parts.push("--http-redirect", change.http_redirect ? "on" : "off");
  return parts.join(" ");
}
