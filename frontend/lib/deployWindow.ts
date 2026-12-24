// The window of the automatic revert, seen from the confirm buttons (RV15a H1). The browser's clock decides whether the countdown is at 0:00; the
// server answers 200 to "Confirm" for a window that has run out and takes the change back within seconds, so a button and a green toast would lie.

export interface WindowDeployment { status: string; revert_deadline?: string | null; host_name?: string }

const ranOut = (d: WindowDeployment, now: number) => !!d.revert_deadline && new Date(d.revert_deadline).getTime() <= now;

/** Is there a firewall that still waits for a confirmation whose window is still running? Only then is "Confirm" offered. */
export const canConfirm = (deployments: WindowDeployment[], now: number) => deployments.some((d) => d.status === "pending" && !ranOut(d, now));

/** Waiting for a confirmation, but every window has run out: the change is taken back within seconds. */
export const windowHasRunOut = (deployments: WindowDeployment[], now: number) =>
  deployments.some((d) => d.status === "pending") && !canConfirm(deployments, now);

/**
 * After a confirm call: the firewalls that were NOT confirmed (still pending, or already taken back). The server answers 200 even then, so the page
 * must not say "confirmed" because the call did not fail.
 */
export function unconfirmedHosts(out: { deployments?: WindowDeployment[] } | null | undefined): string[] {
  return (out?.deployments ?? []).filter((d) => ["pending", "reverted", "revert_failed"].includes(d.status)).map((d) => d.host_name ?? "?");
}

/** The arguments of `toast.show` for the answer of a confirm call: success only when no firewall is left unconfirmed, otherwise a red toast naming them. */
export function confirmToast(out: { deployments?: WindowDeployment[] } | null | undefined, t: (key: string, params?: Record<string, string | number>) => string): [string, "success" | "danger", number?] {
  const missing = unconfirmedHosts(out);
  return missing.length ? [t("rules.confirmNotAll", { hosts: missing.join(", ") }), "danger", 10000] : [t("rules.confirmed"), "success"];
}
