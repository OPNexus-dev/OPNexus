import { render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

vi.mock("@/components/LanguageProvider", () => ({
  useLanguage: () => ({ t: (key: string, params?: Record<string, string>) => (params ? `${key} ${Object.values(params).join("|")}` : key), locale: "en-GB" }),
}));

import { AuditResultCell } from "@/components/AuditResultCell";
import type { AuditOperation } from "@/lib/api";
import en from "@/lib/i18n/en.json";
import de from "@/lib/i18n/de.json";

const op = (over: Partial<AuditOperation> = {}) => ({ correlation_id: "c1", result: "applied", kind: "network", action: "dns_host.set", ...over }) as AuditOperation;

describe("the result of an operation in the audit list (RV35)", () => {
  it("shows a Taken back badge next to the result when a later entry took the change back", () => {
    render(<AuditResultCell op={op({ undone_at: "2026-12-01T11:00:00Z" })} />);
    const badge = screen.getByTestId("audit-row-undone-c1");
    expect(badge).toHaveTextContent("audit.takenBackBadge");
    expect(badge.getAttribute("title")).toContain("network.undo.undoneOn");
  });

  it("shows no badge for an operation that was not taken back", () => {
    render(<AuditResultCell op={op()} />);
    expect(screen.queryByTestId("audit-row-undone-c1")).toBeNull();
  });

  it("has the texts in both languages", () => {
    expect(en.audit.takenBackBadge).toBe("Taken back");
    expect(de.audit.takenBackBadge).toBe("Zurückgenommen");
  });
});
