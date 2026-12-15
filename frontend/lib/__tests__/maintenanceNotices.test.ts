import { describe, expect, it } from "vitest";
import { ApiError } from "@/lib/api";
import { isUpstreamFailure, noticeText, pendingBlockerText, pendingOperations } from "@/lib/maintenanceNotices";

// The exact sentence host_maintenance_service._shared_change_blockers writes (backend/tests/test_maintenance_h4.py checks the same text).
const BLOCKER = "Eine frühere Wartungsaktion (CARP-Übergabe auf fw-a; Neustart auf fw-b) im Host/Cluster muss zuerst geprüft und abgeschlossen werden.";
const t = (key: string, params?: Record<string, string | number>) => (params ? `${key} ${JSON.stringify(params)}` : key);

describe("open earlier maintenance action", () => {
  it("is read apart into action and host, one entry per open operation", () => {
    expect(pendingOperations(BLOCKER)).toEqual([
      { action: "carp_enter", label: "CARP-Übergabe", host: "fw-a" },
      { action: "reboot", label: "Neustart", host: "fw-b" },
    ]);
  });

  it("an operation this front end does not know keeps its backend label", () => {
    const ops = pendingOperations("Eine frühere Wartungsaktion (Zukunft auf fw-x) im Host/Cluster muss zuerst geprüft und abgeschlossen werden.");
    expect(ops).toEqual([{ action: null, label: "Zukunft", host: "fw-x" }]);
  });

  it("any other text is not this blocker, also the old unnamed sentence", () => {
    expect(pendingOperations("Host ist deaktiviert.")).toBeNull();
    expect(pendingOperations("Eine frühere Wartungsaktion im Host/Cluster muss zuerst geprüft und abgeschlossen werden.")).toBeNull();
    expect(pendingBlockerText("Host ist deaktiviert.", t)).toBeNull();
  });

  it("is told in the user's language with the action names of the catalog", () => {
    const text = pendingBlockerText(BLOCKER, t) as string;
    expect(text).toContain("updates.blocker.pending.named");
    expect(text).toContain("maint.action.carp_enter");
    expect(text).toContain("fw-a");
    expect(text).toContain("maint.action.reboot");
  });
});

describe("advice and retry", () => {
  it("a notice is written from its code and parameters", () => {
    expect(noticeText({ code: "partner_without_dhcp", params: { service: "kea", partners: "fw-b" } }, t)).toBe('maint.notice.partner_without_dhcp {"service":"kea","partners":"fw-b"}');
  });

  it("only a 502 from the backend counts as a failed read worth another click", () => {
    expect(isUpstreamFailure(new ApiError(502, "x", "UPSTREAM_REQUEST_FAILED"))).toBe(true);
    expect(isUpstreamFailure(new ApiError(409, "x", "ACTION_NOT_ALLOWED"))).toBe(false);
    expect(isUpstreamFailure(new Error("network"))).toBe(false);
  });
});
