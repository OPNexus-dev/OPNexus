import { render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

// RV18b O1: the entry of a deploy that CREATED an object lists what was created (it used to say "No field change in this entry": before and after were the same).
const lang = vi.hoisted(() => ({
  t: (key: string, params?: Record<string, unknown>) => (params ? `${key} ${JSON.stringify(params)}` : key),
  ts: (text: string) => text, locale: "en-GB", language: "en", setLanguage: () => {}, errorMessage: (_e: unknown, key?: string) => key ?? "err",
}));
vi.mock("@/components/LanguageProvider", () => ({ useLanguage: () => lang }));

import { AuditDetail } from "@/components/AuditDetail";
import type { AuditEvent } from "@/lib/api";

const payload = { description: "web in", interface: "lan", action: "pass", protocol: "TCP", destination_port: "443", enabled: "1", sequence: "10", password: "hunter2" };
const event = (details: Record<string, unknown>) => ({ id: "e1", correlation_id: "c", entity_id: "x", host_id: "h", details } as unknown as AuditEvent);

describe("audit entry of a deploy", () => {
  it("lists the main fields of an object that was created, never a secret, and not 'no field change'", () => {
    render(<AuditDetail event={event({ created: true, before_payload: payload, after_payload: payload })} />);
    const box = screen.getByTestId("audit-created");
    expect(box).toHaveTextContent("audit.detail.created");
    expect(box).toHaveTextContent("web in");
    expect(box).toHaveTextContent("lan");
    expect(box).toHaveTextContent("pass");
    expect(box).not.toHaveTextContent("hunter2");
    expect(box).not.toHaveTextContent("password");
    expect(screen.queryByText("audit.detail.noChange")).toBeNull();
    const rows = Array.from(box.querySelectorAll("tbody tr")).map((r) => r.textContent ?? "");
    expect(rows[0]).toContain("web in");      // a main field (description) comes first
  });

  it("a change of an existing object still shows the fields that changed, and an unchanged one still says so", () => {
    const view = render(<AuditDetail event={event({ before_payload: { action: "pass" }, after_payload: { action: "block" } })} />);
    expect(screen.queryByTestId("audit-created")).toBeNull();
    expect(screen.getByText("block")).toBeInTheDocument();
    view.unmount();
    render(<AuditDetail event={event({ before_payload: payload, after_payload: payload })} />);
    expect(screen.getByText("audit.detail.noChange")).toBeInTheDocument();
  });

  it("cuts a long list and says how many fields are not shown", () => {
    const many = Object.fromEntries(Array.from({ length: 20 }, (_, i) => [`f${i}`, `v${i}`]));
    render(<AuditDetail event={event({ created: true, after_payload: many })} />);
    expect(screen.getByTestId("audit-created").querySelectorAll("tbody tr")).toHaveLength(12);
    expect(screen.getByTestId("audit-created")).toHaveTextContent("audit.detail.createdMore");
  });
});
