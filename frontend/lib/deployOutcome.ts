/** What the outcome helpers need of one deployment row (rules/NAT rows and the VPN rows have different shapes; only these two fields count). */
type DeploymentRow = { host_name: string; status: string };

/** The server answers a roll-out with 200 even when single firewalls refused it (their row says `error`, or `revert_failed` when taking back failed). */
export const FAILED_DEPLOYMENT = ["error", "revert_failed"];

/** The names of the firewalls on which this roll-out did not work (empty: it went through everywhere, or the answer carries no list). */
export function failedHosts(done: { deployments?: DeploymentRow[] | null } | null | undefined): string[] {
  return (done?.deployments ?? []).filter((d) => FAILED_DEPLOYMENT.includes(d.status)).map((d) => d.host_name);
}

type Say = (message: string, tone?: "success" | "danger" | "info") => void;

/**
 * The toast after a roll-out. Green only when nothing failed: "rolled out" next to a list with red rows reads like a contradiction.
 * `t` is the page's translator (the failed text is `review.deployedPartial`).
 */
export function deployToast(toast: { show: Say }, t: (key: string, params?: Record<string, string | number>) => string, okText: string, done: { deployments?: DeploymentRow[] | null } | null | undefined): void {
  const failed = failedHosts(done);
  if (failed.length === 0) toast.show(okText, "success");
  else toast.show(t("review.deployedPartial", { hosts: failed.join(", ") }), "danger");
}

/** A roll-out that is still moving: waiting for the confirmation, or failed with the take-back deadline still armed (the server brings the firewall back later). */
export function deploymentStillOpen(d: { status: string; revert_deadline?: string | null }): boolean {
  return d.status === "pending" || (d.status === "error" && !!d.revert_deadline);
}
