import type { MaintenanceRead } from "@/lib/api";

const ACTIVE_OPERATION = new Set(["starting", "submitted", "unknown"]);

/** The page asks a firewall for an update check by itself only when the last one is older than this (RV19 F-U1: a firewall without internet hangs on every check). */
export const AUTO_CHECK_MIN_AGE_MS = 30 * 60 * 1000;

/** Does the automatic check of the page load ask this firewall? Not while it is busy or has an open operation, and not when OPNexus asked it (or the firewall itself
 *  checked) within the last 30 minutes. A time that cannot be read counts as "long ago" for the firewall's own value, never for the one OPNexus keeps. */
export function automaticCheckDue(read: MaintenanceRead | null | undefined, now: number = Date.now()): boolean {
  if (!read?.state || read.state.running !== "ready" || read.check?.busy) return false;
  if (read.operations.some((op) => ACTIVE_OPERATION.has(op.status))) return false;
  for (const value of [read.check?.requested_at, read.state.last_check]) {
    const at = value ? new Date(value).getTime() : NaN;
    if (!Number.isNaN(at) && now - at < AUTO_CHECK_MIN_AGE_MS) return false;
  }
  return true;
}
