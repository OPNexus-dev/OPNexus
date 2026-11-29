import { ApiError } from "@/lib/api";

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
