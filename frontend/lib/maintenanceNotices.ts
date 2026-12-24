// Maintenance: what the backend says about an open earlier action, advice that never blocks, and which errors may be retried (1.45, H4).
import { ApiError, type MaintenanceNotice } from "@/lib/api";

type Translate = (key: string, params?: Record<string, string | number>) => string;

// The names the backend gives to an operation in `_shared_change_blockers` (host_maintenance_service.OPERATION_LABELS) and the
// operation they stand for. Change both sides together: the backend text is read apart here.
const OPERATION_BY_LABEL: Record<string, string> = {
  "Neustart": "reboot",
  "Firmware-Update": "update",
  "Major-Upgrade": "major_update",
  "Firmware-Rückweg": "firmware_rollback",
  "CARP-Übergabe": "carp_enter",
  "CARP-Normalbetrieb": "carp_leave",
  "Plugin-Installation": "plugin_install",
  "Plugin-Entfernung": "plugin_remove",
  "Plugin-Sperre": "plugin_lock",
  "Plugin-Freigabe": "plugin_unlock",
};
const PENDING = /^Eine frühere Wartungsaktion \((?<operations>.+)\) im Host\/Cluster muss zuerst geprüft und abgeschlossen werden\.$/;

export interface PendingOperation {
  action: string | null;
  label: string;
  host: string;
}

/** The open operations named in the blocker "Eine frühere Wartungsaktion (CARP-Übergabe auf fw-1; …) …", or null for any other text. */
export function pendingOperations(blocker: string): PendingOperation[] | null {
  const match = PENDING.exec(blocker);
  if (!match?.groups) return null;
  return match.groups.operations.split("; ").map((entry) => {
    const at = entry.indexOf(" auf ");
    const label = at < 0 ? entry : entry.slice(0, at);
    return { action: OPERATION_BY_LABEL[label] ?? null, label, host: at < 0 ? "" : entry.slice(at + 5) };
  });
}

/** The blocker as a sentence in the user's language, naming what is still open; null when the text is not that blocker. */
export function pendingBlockerText(blocker: string, t: Translate): string | null {
  const operations = pendingOperations(blocker);
  if (!operations) return null;
  const named = operations
    .map((op) => {
      const label = op.action ? t(`maint.action.${op.action}`) : op.label;
      return op.host ? `${label} (${op.host})` : label;
    })
    .join(", ");
  return t("updates.blocker.pending.named", { operations: named });
}

export function noticeText(notice: MaintenanceNotice, t: Translate): string {
  return t(`maint.notice.${notice.code}`, notice.params);
}

/** A single failed read of the firewall (502): worth one more click for the read-only steps (preview, confirmation), never for the run itself. */
export function isUpstreamFailure(error: unknown): boolean {
  return error instanceof ApiError && error.status === 502;
}

/** A read of one firewall's firmware status that has not answered after this long ends with "did not answer in time" and a retry, instead of "Reading status…" for ever. */
export const STATUS_READ_TIMEOUT_MS = 45_000;
