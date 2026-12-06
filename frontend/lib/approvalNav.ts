"use client";

import { useApprovalRaw } from "@/lib/approval";
import { usePermissions } from "@/lib/usePermissions";

export interface ApprovalNav {
  /** The entry "Approvals" is shown: the duty is on, or requests are still open, and the account may read them. */
  visible: boolean;
  /** The number on it: what waits for this account to decide, or for an account that cannot decide, its own open requests. */
  count: number;
}

/** What the navigation shows for approvals. With the duty off (and nothing open) the answer is "not visible": the menus stay as they were before R18. */
export function useApprovalNav(): ApprovalNav {
  const { raw } = useApprovalRaw();
  const held = usePermissions();
  if (!raw) return { visible: false, count: 0 };
  const known = held.loaded && held.known;
  // Before the permissions are known nothing is hidden by them (the server refused the summary already when the account may not read it).
  if (known && !held.permissions.has("approvals.read")) return { visible: false, count: 0 };
  if (!raw.enabled && raw.open <= 0) return { visible: false, count: 0 };
  const decides = known && held.permissions.has("approvals.decide");
  return { visible: true, count: Math.max(0, decides ? raw.waiting_for_me : raw.mine_open) };
}
