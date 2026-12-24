import { describe, expect, it } from "vitest";
import de from "@/lib/i18n/de.json";
import en from "@/lib/i18n/en.json";

// RV39: one word for one state. "Waiting for approval" is a request that waits for a second person; "Waiting for confirmation" is a change that is rolled out
// and whose confirmation window on the firewall is running. The two are never swapped.
type Catalog = { approvals: { status: { open: string }; badge: { open: string }; list: { chip: { open: string } } }; audit: { status: { awaiting_approval: string; awaiting_confirm: string } };
  plugins: { jobs: { status: { awaiting_confirm: string }; itemStatus: { pending_confirm: string } } }; rollouts: { run: { status: { awaiting_approval: string } }; wave: { status: { awaiting_approval: string } } } };

describe.each([["en", en as unknown as Catalog, /waiting for approval/i, /waiting for confirmation/i], ["de", de as unknown as Catalog, /wartet auf freigabe/i, /wartet auf best/i]])("%s", (_name, c, approval, confirmation) => {
  it("the request badge, the list chip and the audit entry say that the request waits for approval", () => {
    for (const text of [c.approvals.status.open, c.approvals.badge.open, c.approvals.list.chip.open, c.audit.status.awaiting_approval, c.rollouts.run.status.awaiting_approval, c.rollouts.wave.status.awaiting_approval]) {
      expect(text).toMatch(approval);
    }
  });
  it("a change in its confirmation window says confirmation, everywhere", () => {
    for (const text of [c.audit.status.awaiting_confirm, c.plugins.jobs.status.awaiting_confirm, c.plugins.jobs.itemStatus.pending_confirm]) {
      expect(text).toMatch(confirmation);
      expect(text).not.toMatch(approval);
    }
  });
});
