import { ApiError, RuleManagementCheck } from "@/lib/api";

export const MANAGEMENT_PATH_AT_RISK = "MANAGEMENT_PATH_AT_RISK";

/**
 * Runs a write that the server may refuse with MANAGEMENT_PATH_AT_RISK (the change would cut the way OPNexus or a management source
 * reaches the firewall, R12). Without acknowledgement first; when the server says no for that reason, ``ask`` shows the firewalls and
 * the person decides: yes repeats the call with the acknowledgement, no ends it (``declined``). Any other error goes on as it is.
 * The server stays the one that decides: nothing here skips its check.
 */
export type AckOutcome<T> = { declined: false; value: T } | { declined: true };

export async function withManagementAck<T>(run: (acknowledge: boolean) => Promise<T>, ask: (hosts: string) => Promise<boolean>): Promise<AckOutcome<T>> {
  try {
    return { declined: false, value: await run(false) };
  } catch (e) {
    if (!(e instanceof ApiError) || e.code !== MANAGEMENT_PATH_AT_RISK) throw e;
    if (!(await ask(e.params?.hosts ?? ""))) return { declined: true };
    return { declined: false, value: await run(true) };
  }
}

/**
 * Asks the read-only check (the same one the preview dialogs show) which firewalls the change would cut off. ``strict``: a change
 * without a way back (deleting, a VPN) also counts when the answer is only "unknown". A check that fails or cannot read a firewall
 * says nothing (the server still decides when the write comes).
 */
export async function riskyHosts(check: () => Promise<RuleManagementCheck>, strict = false): Promise<string> {
  try {
    const answer = await check();
    return answer.hosts.filter((h) => (strict ? h.risk !== "none" : h.risk === "blocks")).map((h) => h.host_name).join(", ");
  } catch {
    return "";
  }
}

/**
 * The confirmation before something that cannot be taken back (deleting, taking a firewall off a rule or VPN): one dialog. With a
 * finding the question names it ("...would cut OPNexus off fw-a"), so there is no second question after the server's 409; the
 * acknowledgement then goes with the request. The 409 fallback (``withManagementAck``) stays as the safety net.
 */
export async function confirmWithFinding(options: {
  check: () => Promise<RuleManagementCheck>; plain: string; risky: (hosts: string) => string;
  confirm: (text: string, options?: { danger?: boolean }) => Promise<boolean>; strict?: boolean; danger?: boolean;
}): Promise<{ proceed: boolean; acknowledged: boolean }> {
  const hosts = await riskyHosts(options.check, options.strict);
  if (!hosts) return { proceed: await options.confirm(options.plain, options.danger ? { danger: true } : undefined), acknowledged: false };
  const proceed = await options.confirm(`${options.plain}\n\n${options.risky(hosts)}`, { danger: true });
  return { proceed, acknowledged: proceed };
}
