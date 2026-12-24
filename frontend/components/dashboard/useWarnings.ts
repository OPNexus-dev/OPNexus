"use client";

import { useEffect, useState } from "react";
import { api, DashboardSummary, NotificationProblem } from "@/lib/api";
import { usePermitted } from "@/lib/usePermissions";

export interface FirmwareWarning {
  hostId: string;
  hostName: string;
  kind: "update" | "major_update";
}

export interface WarningsData {
  problems: NotificationProblem[] | null;
  firmware: FirmwareWarning[] | null;
  /** The alarms could not be read and nothing older is known: the tile and the card say "unknown", never "0". */
  problemsFailed: boolean;
  /** Ask the list of alarms again (after one was acknowledged or a firewall muted). */
  refresh: () => void;
}

/**
 * The data of the tile and the card "warnings", which share it: the open alarms (right notifications.read) and the firmware hints per
 * firewall (maintenance.read). `enabled` is false when neither the tile nor the card is shown: then nothing is asked at all.
 * What the role may not read is not asked for either (it would only come back as a 403 in the console); `null` rights = not known yet, nothing is asked.
 */
const PROBLEMS_POLL_MS = 15_000;
const FIRMWARE_POLL_MS = 10 * 60_000;

export function useWarnings(enabled: boolean, reachable: DashboardSummary["hosts"] | null): WarningsData {
  const mayProblems = usePermitted("notifications.read");
  const mayMaintenance = usePermitted("maintenance.read");
  const [problems, setProblems] = useState<NotificationProblem[] | null>(null);
  const [firmware, setFirmware] = useState<FirmwareWarning[] | null>(null);
  const [problemsFailed, setProblemsFailed] = useState(false);
  const [tick, setTick] = useState(0);
  const [firmwareTick, setFirmwareTick] = useState(0);

  // The alarms are read again every 15 s (like the summary above them) and the firmware hints every 10 min (one call per firewall, like the wallboard):
  // a firewall that came back, a new outage or a finished update must not stay on the page as it was at the first read.
  useEffect(() => {
    if (!enabled) return;
    const alarms = setInterval(() => setTick((n) => n + 1), PROBLEMS_POLL_MS);
    const firmwareTimer = setInterval(() => setFirmwareTick((n) => n + 1), FIRMWARE_POLL_MS);
    return () => { clearInterval(alarms); clearInterval(firmwareTimer); };
  }, [enabled]);

  useEffect(() => {
    if (!enabled || mayMaintenance === null || reachable === null) return;
    if (!mayMaintenance) { setFirmware([]); return; }
    let active = true;
    Promise.all(
      reachable.map(async (host) => {
        try {
          const maintenance = await api.hostMaintenance(host.id);
          const status = maintenance.state?.firmware_status;
          if (status === "update" || status === "upgrade") {
            return { hostId: host.id, hostName: host.name, kind: status === "upgrade" ? "major_update" : "update" } as FirmwareWarning;
          }
        } catch {
          // Unreachable right now — already surfaced as a host_offline problem, no need to double-report.
        }
        return null;
      })
    ).then((results) => {
      if (active) setFirmware(results.filter((r): r is FirmwareWarning => r !== null));
    });
    return () => { active = false; };
  }, [enabled, mayMaintenance, reachable, firmwareTick]);

  useEffect(() => {
    if (!enabled || mayProblems === null) return;
    if (!mayProblems) { setProblems([]); return; }
    let active = true;
    api
      .notificationProblems(false)
      .then((data) => { if (active) { setProblems(data); setProblemsFailed(false); } })
      // a failed read keeps the list that is shown; without one the alarms are "unknown" (an empty list would read as "all quiet")
      .catch(() => { if (active) setProblemsFailed(true); });
    return () => { active = false; };
  }, [enabled, mayProblems, tick]);

  return { problems, firmware, problemsFailed: problemsFailed && problems === null, refresh: () => setTick((n) => n + 1) };
}
