import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { BulkDeleteRulesDialog } from "@/components/BulkDeleteRulesDialog";
import type { Rule } from "@/lib/api";

const rule = (id: string, hosts: string[], armed = false) => ({ id, description: `rule ${id}`, deployments: hosts.map((h) => ({ host_name: h, revert_deadline: armed ? "2030-01-01T00:00:00Z" : null })) }) as unknown as Rule;

describe("BulkDeleteRulesDialog", () => {
  it("asks what happens on the firewalls and pre-selects nothing", () => {
    const choose = vi.fn();
    render(<BulkDeleteRulesDialog rules={[rule("1", ["fw1"]), rule("2", ["fw2"])]} onChoose={choose} onCancel={() => {}} />);
    const radios = screen.getAllByRole("radio") as HTMLInputElement[];
    expect(radios.map((r) => r.checked)).toEqual([false, false]);
    fireEvent.click(radios[1]);
    fireEvent.click(screen.getByRole("button", { name: /rules\.bulkDelete\.go/ }));
    expect(choose).toHaveBeenCalledWith("everywhere");
  });

  it("cannot keep a rule whose change still waits for its automatic undo, and has nothing to ask for drafts", () => {
    const { unmount } = render(<BulkDeleteRulesDialog rules={[rule("1", ["fw1"], true)]} onChoose={() => {}} onCancel={() => {}} />);
    expect((screen.getAllByRole("radio")[0] as HTMLInputElement).disabled).toBe(true);
    unmount();
    render(<BulkDeleteRulesDialog rules={[rule("1", [])]} onChoose={() => {}} onCancel={() => {}} />);
    expect(screen.queryAllByRole("radio")).toEqual([]);
  });
});
