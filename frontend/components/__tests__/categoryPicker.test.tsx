import { fireEvent, render, screen } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

let held: string[];
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const known: Record<string, unknown> = { me: () => Promise.resolve({ authenticated: true, role: "custom", permissions: held, read_only: false }) };
  return { ...actual, api: new Proxy(known, { get: (t, k: string) => t[k] ?? (() => Promise.reject(new Error("not mocked: " + k))) }) };
});

import { forgetPermissions } from "@/lib/usePermissions";
import { CategoryPicker } from "@/components/CategoryPicker";
import { CategoryTags } from "@/components/CategoryTags";
import type { FirewallCategory } from "@/lib/api";

const cats = [{ id: "c1", name: "Web", color: "3366ff" }, { id: "c2", name: "Admin", color: "" }] as unknown as FirewallCategory[];

beforeEach(() => { forgetPermissions(); held = ["policy.read", "policy.write"]; });

describe("CategoryPicker", () => {
  it("is off by default (null): no list, and switching it on selects nothing", () => {
    const onChange = vi.fn();
    render(<CategoryPicker kind="rule" value={null} onChange={onChange} categories={cats} />);
    expect(screen.queryByLabelText("Web")).toBeNull();
    fireEvent.click(screen.getByRole("checkbox"));
    expect(onChange).toHaveBeenCalledWith([]);
  });
  it("switching it off sends null, not an empty list", () => {
    const onChange = vi.fn();
    render(<CategoryPicker kind="alias" value={["c1"]} onChange={onChange} categories={cats} />);
    fireEvent.click(screen.getAllByRole("checkbox")[0]);
    expect(onChange).toHaveBeenCalledWith(null);
  });
  it("toggles single categories and shows each with its name", () => {
    const onChange = vi.fn();
    render(<CategoryPicker kind="rule" value={["c1"]} onChange={onChange} categories={cats} />);
    fireEvent.click(screen.getByLabelText("Admin"));
    expect(onChange).toHaveBeenCalledWith(["c1", "c2"]);
    fireEvent.click(screen.getByLabelText("Web"));
    expect(onChange).toHaveBeenLastCalledWith([]);
  });
  it("says so when an assigned category no longer exists, and when nothing is selected", () => {
    const { rerender } = render(<CategoryPicker kind="rule" value={["c1", "gone"]} onChange={() => {}} categories={cats} />);
    expect(screen.getByText("categoryAssign.gone")).toBeTruthy();
    rerender(<CategoryPicker kind="rule" value={[]} onChange={() => {}} categories={cats} />);
    expect(screen.getByText("categoryAssign.emptyMeans")).toBeTruthy();
  });
  it("is locked with a reason for an account without policy.write", async () => {
    held = ["policy.read"];
    render(<CategoryPicker kind="rule" value={["c1"]} onChange={() => {}} categories={cats} />);
    expect(await screen.findByRole("group")).toBeTruthy();
    for (const box of screen.getAllByRole("checkbox")) expect((box as HTMLInputElement).disabled).toBe(true);
  });
  it("shows a search field only for a long list", () => {
    const many = Array.from({ length: 13 }, (_, i) => ({ id: `x${i}`, name: `Cat ${i}`, color: "" })) as unknown as FirewallCategory[];
    const { rerender } = render(<CategoryPicker kind="rule" value={[]} onChange={() => {}} categories={cats} />);
    expect(screen.queryByLabelText("categoryAssign.search")).toBeNull();
    rerender(<CategoryPicker kind="rule" value={[]} onChange={() => {}} categories={many} />);
    fireEvent.change(screen.getByLabelText("categoryAssign.search"), { target: { value: "cat 12" } });
    expect(screen.getByLabelText("Cat 12")).toBeTruthy();
    expect(screen.queryByLabelText("Cat 3")).toBeNull();
  });
});

describe("CategoryTags", () => {
  it("renders nothing without categories and tags sorted by name otherwise", () => {
    const { container, rerender } = render(<CategoryTags ids={[]} categories={cats} />);
    expect(container.firstChild).toBeNull();
    rerender(<CategoryTags ids={["c1", "c2", "unknown"]} categories={cats} />);
    expect(screen.getByTestId("category-tags").textContent).toBe("AdminWeb");
  });
});
