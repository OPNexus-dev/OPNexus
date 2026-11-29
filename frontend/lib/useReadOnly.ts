"use client";

import { usePermissions } from "@/lib/usePermissions";

// True once we know the account holds nothing that changes anything (no prepare, deploy or admin permission). Starts false (not
// "loading") deliberately: pages wrap their write controls in <fieldset disabled={readOnly}>, and briefly enabling controls
// that get disabled a moment later is far less confusing than a page that flashes everything disabled-then-enabled for an
// administrator on every load. For a single action use useCan("<permission>") from lib/usePermissions.
export function useReadOnly(): boolean {
  return usePermissions().readOnly;
}
