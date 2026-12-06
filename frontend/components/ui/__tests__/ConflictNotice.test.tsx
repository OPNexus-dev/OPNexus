import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

const lang = vi.hoisted(() => ({
  t: (key: string, params?: Record<string, unknown>) => (params ? `${key} ${JSON.stringify(params)}` : key),
  locale: "en-GB",
  errorMessage: (e: unknown) => `err:${(e as Error).message}`,
}));
vi.mock("@/components/LanguageProvider", () => ({ useLanguage: () => lang }));

import { ConflictNotice } from "@/components/ui/ConflictNotice";

describe("ConflictNotice (R23)", () => {
  it("names who saved first and when, and offers to reload", () => {
    render(<ConflictNotice conflict={{ by: "alice", at: "2026-12-04T10:30:00Z" }} onReload={() => {}} />);
    const notice = screen.getByRole("alert");
    expect(notice).toHaveTextContent("editConflict.title");
    expect(notice).toHaveTextContent(/editConflict\.by .*alice/);
    expect(notice).toHaveTextContent("editConflict.keep");
    expect(screen.getByRole("button", { name: "editConflict.reload" })).toBeInTheDocument();
  });

  it("formats the time for the reader, not the raw ISO string", () => {
    render(<ConflictNotice conflict={{ by: "alice", at: "2026-12-04T10:30:00Z" }} onReload={() => {}} />);
    expect(screen.getByRole("alert").textContent).not.toContain("2026-12-04T10:30:00Z");
  });

  it("says only the name when the time is unknown, and says 'someone' when nothing is known", () => {
    const { rerender } = render(<ConflictNotice conflict={{ by: "alice", at: null }} onReload={() => {}} />);
    expect(screen.getByRole("alert")).toHaveTextContent(/editConflict\.byOnly .*alice/);
    rerender(<ConflictNotice conflict={{ by: null, at: null }} onReload={() => {}} />);
    expect(screen.getByRole("alert")).toHaveTextContent("editConflict.unknown");
    expect(screen.getByRole("alert")).not.toHaveTextContent("alice");
  });

  it("calls onReload when the button is pressed (and never submits an enclosing form)", async () => {
    const onReload = vi.fn(() => Promise.resolve());
    const onSubmit = vi.fn((e: React.FormEvent) => e.preventDefault());
    render(<form onSubmit={onSubmit}><ConflictNotice conflict={{ by: null, at: null }} onReload={onReload} /></form>);
    fireEvent.click(screen.getByRole("button", { name: "editConflict.reload" }));
    await waitFor(() => expect(onReload).toHaveBeenCalledTimes(1));
    expect(onSubmit).not.toHaveBeenCalled();
  });

  it("shows why the reload failed instead of failing silently", async () => {
    render(<ConflictNotice conflict={{ by: null, at: null }} onReload={() => Promise.reject(new Error("gone"))} />);
    fireEvent.click(screen.getByRole("button", { name: "editConflict.reload" }));
    expect(await screen.findByText("err:gone")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "editConflict.reload" })).toBeEnabled();
  });
});
