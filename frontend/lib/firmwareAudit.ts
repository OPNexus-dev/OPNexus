// Types and pure helpers of the firmware audit (1.47, B-8): the check before an update and the log of the updates OPNexus started.
// The types mirror backend/app/services/firmware_checklist_service.py and firmware_log_service.py.

export type CheckStatus = "ok" | "warn" | "fail" | "unknown" | "info";
export interface ChecklistItem { key: string; status: CheckStatus; params: Record<string, string | number | boolean | null | undefined> }
export interface FirmwareChecklist { host_id: string; host_name: string; checked_at: string; overall: "ok" | "warn" | "fail"; items: ChecklistItem[] }

export type RunOutcome = "running" | "done" | "reboot" | "error" | "no_log" | "lost" | "timeout";
export interface FirmwareRunSummary {
  id: string; host_id: string; host_name: string; action: "update" | "major_update"; actor: string; started_at: string; finished_at: string | null;
  outcome: RunOutcome; version_before: string | null; log_chars: number; truncated: boolean; redactions: number; has_log: boolean;
}
export interface FirmwareRunDetail extends FirmwareRunSummary { log: string }

type Translate = (key: string, params?: Record<string, string | number>) => string;

/** The key and parameters of the text of one check item (`updates.audit.item.<key>.<status>`; an unreadable one adds the reason). */
export function itemText(item: ChecklistItem, t: Translate): string {
  const p: Record<string, string | number> = {};
  for (const [k, v] of Object.entries(item.params)) if (v !== null && v !== undefined) p[k] = typeof v === "boolean" ? (v ? 1 : 0) : v;
  if (item.key === "partner" && item.status === "fail") return t(`updates.audit.item.partner.fail.${String(p.problem)}`, p);
  if (item.key === "partner" && item.status === "info") return t("updates.audit.item.partner.standalone", p);
  if (item.key === "management_path") return t(p.cluster ? "updates.audit.item.management_path.cluster" : "updates.audit.item.management_path.single", p);
  if (item.status === "unknown" && typeof p.reason === "string") p.reason = t(`updates.audit.reason.${p.reason}`);
  return t(`updates.audit.item.${item.key}.${item.status}`, p);
}

/** The last lines of a log (what is shown before the whole log is opened). */
export function tailLines(log: string, count: number): { text: string; hidden: number } {
  const lines = log.split("\n");
  if (lines.length <= count) return { text: log, hidden: 0 };
  return { text: lines.slice(-count).join("\n"), hidden: lines.length - count };
}

export const OUTCOME_TONE: Record<RunOutcome, "info" | "success" | "danger" | "warning" | "neutral"> = {
  running: "info", done: "success", reboot: "success", error: "danger", no_log: "neutral", lost: "warning", timeout: "warning",
};
