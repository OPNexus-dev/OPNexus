import { render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi, type Mock } from "vitest";
import type { CapacityCheck } from "@/lib/api";

// Show the key with its parameters, so the numbers in a sentence can be checked without the catalogs.
vi.mock("@/components/LanguageProvider", () => ({
  useLanguage: () => ({ locale: "en-US", t: (key: string, params?: Record<string, unknown>) => (params ? `${key} ${JSON.stringify(params)}` : key) }),
}));

import { CapacityHint, capacityBlocks } from "@/components/CapacityHint";

const host = (name: string, over: Partial<CapacityCheck["hosts"][number]> = {}): CapacityCheck["hosts"][number] => ({
  host_id: `id-${name}`, host_name: name, status: "ok", risk: "none", limit: 10_000_000, used: 2998, after_min: 3001, after_estimate: 3001,
  states: null, findings: [], ...over,
});
const answer = (risk: CapacityCheck["risk"], ...hosts: CapacityCheck["hosts"]): CapacityCheck => ({ risk, hosts });

let check: Mock<() => Promise<CapacityCheck>>;
beforeEach(() => { check = vi.fn<() => Promise<CapacityCheck>>(); });

function show(data: CapacityCheck, onChange = vi.fn()) {
  check.mockReturnValue(Promise.resolve(data));
  const view = render(<CapacityHint check={check} checkKey="k1" onChange={onChange} />);
  return { onChange, view };
}

describe("CapacityHint", () => {
  it("shows nothing at all while there is plenty of room", async () => {
    const { onChange, view } = show(answer("none", host("fw-a")));
    await waitFor(() => expect(check).toHaveBeenCalled());
    await waitFor(() => expect(onChange).toHaveBeenCalledWith({ risk: "none" }));
    expect(view.container).toBeEmptyDOMElement();
  });

  it("shows the numbers of a firewall that gets tight, without stopping anything", async () => {
    const { onChange } = show(answer("tight", host("fw-b", { risk: "tight", used: 8_300_000, after_min: 8_400_000, after_estimate: 8_400_000 })));
    expect(await screen.findByText(/aliases\.capacity\.tight/)).toHaveTextContent('"host":"fw-b"');
    const text = screen.getByText(/aliases\.capacity\.tight/).textContent ?? "";
    expect(text).toContain('"after":"8,400,000"');
    expect(text).toContain('"limit":"10,000,000"');
    expect(text).toContain('"percent":"84"');
    expect(text).toContain('"now":"8,300,000"');
    expect(screen.queryByRole("alert")).toBeNull();
    await waitFor(() => expect(onChange).toHaveBeenLastCalledWith({ risk: "tight" }));
    expect(capacityBlocks({ risk: "tight" })).toBe(false);
  });

  it("is red and keeps the rollout off for a sure overflow", async () => {
    const { onChange } = show(answer("exceeds", host("fw-c", { risk: "exceeds", limit: 3000, after_min: 3001, after_estimate: 3001 })));
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("aliases.capacity.exceeds");
    expect(alert.textContent).toContain('"after":"3,001"');
    expect(alert).toHaveTextContent("aliases.capacity.noOverride");
    expect(screen.queryByRole("checkbox")).toBeNull();                          // there is nothing to acknowledge
    await waitFor(() => expect(onChange).toHaveBeenLastCalledWith({ risk: "exceeds" }));
    expect(capacityBlocks({ risk: "exceeds" })).toBe(true);
  });

  it("says in one grey sentence that a firewall could not be checked, and does not block", async () => {
    const { onChange } = show(answer("none", host("fw-d", { status: "unavailable", risk: "none", reason: "forbidden", limit: null, used: null, after_min: null, after_estimate: null })));
    const note = await screen.findByText(/aliases\.capacity\.unavailable/);
    expect(note.textContent).toContain('"host":"fw-d"');
    expect(note.textContent).toContain("aliases.capacity.reason.forbidden");
    expect(screen.queryByRole("alert")).toBeNull();
    await waitFor(() => expect(onChange).toHaveBeenLastCalledWith({ risk: "none" }));
  });

  it("names the sure part when parts cannot be counted", async () => {
    show(answer("unknown", host("fw-e", { risk: "unknown", after_min: 8_200_000, after_estimate: null })));
    const note = await screen.findByText(/aliases\.capacity\.unknown/);
    expect(note.textContent).toContain('"min":"8,200,000"');
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("reports every firewall that has something to say", async () => {
    show(answer("exceeds", host("fw-a"), host("fw-b", { risk: "tight", after_estimate: 9_000_000 }), host("fw-c", { risk: "exceeds", after_min: 10_000_001 })));
    expect(await screen.findByRole("alert")).toHaveTextContent('"host":"fw-c"');
    expect(screen.getByText(/aliases\.capacity\.tight/).textContent).toContain('"host":"fw-b"');
    expect(screen.queryByText(/"host":"fw-a"/)).toBeNull();
  });

  it("stays quiet when the check itself fails", async () => {
    check.mockReturnValue(Promise.reject(new Error("boom")));
    const onChange = vi.fn();
    const { container } = render(<CapacityHint check={check} checkKey="k1" onChange={onChange} />);
    await waitFor(() => expect(check).toHaveBeenCalled());
    expect(container).toBeEmptyDOMElement();
    expect(onChange).toHaveBeenLastCalledWith({ risk: "none" });
  });

  it("stays quiet when the check does not exist or throws at once", async () => {
    const { container } = render(<CapacityHint check={() => { throw new TypeError("not a function"); }} checkKey="k1" />);
    await waitFor(() => expect(container).toBeEmptyDOMElement());
  });

  it("asks again when the key changes", async () => {
    check.mockImplementation(() => Promise.resolve(answer("none", host("fw-a"))));
    const { rerender } = render(<CapacityHint check={check} checkKey="k1" />);
    await waitFor(() => expect(check).toHaveBeenCalledTimes(1));
    rerender(<CapacityHint check={check} checkKey="k2" />);
    await waitFor(() => expect(check).toHaveBeenCalledTimes(2));
  });
});
