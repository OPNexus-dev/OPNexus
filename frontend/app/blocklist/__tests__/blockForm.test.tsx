import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// 1.48 N2: the block form checks first; a note has to be ticked before the second press sends the entry with "acknowledge".
const mocks = vi.hoisted(() => ({ check: vi.fn(), add: vi.fn(), push: vi.fn(), search: "" }));
vi.mock("next/navigation", () => ({ useRouter: () => ({ replace: vi.fn(), push: mocks.push }), useSearchParams: () => new URLSearchParams(mocks.search) }));
vi.mock("next/link", () => ({ default: ({ href, children, ...rest }: { href: string; children: React.ReactNode }) => <a href={href} {...rest}>{children}</a> }));
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const known: Record<string, unknown> = {
    me: () => Promise.resolve({ authenticated: true, role: "admin", permissions: ["policy.read", "policy.write"] }),
    checkBlockAddress: (...a: unknown[]) => mocks.check(...a),
    addBlock: (...a: unknown[]) => mocks.add(...a),
  };
  return { ...actual, api: new Proxy(known, { get: (t, k: string) => t[k] ?? (() => Promise.resolve([])) }) };
});

import { forgetPermissions } from "@/lib/usePermissions";
import BlockAddressPage from "../new/page";

const fill = (address?: string) => {
  const [first, reason] = screen.getAllByRole("textbox");
  if (address !== undefined) fireEvent.change(first, { target: { value: address } });
  fireEvent.change(reason, { target: { value: "scan" } });
};
const submit = () => screen.getByRole("button", { name: "blocklist.addSubmit" });

beforeEach(() => {
  forgetPermissions(); mocks.search = ""; mocks.push.mockReset();
  mocks.check.mockReset().mockResolvedValue({ address: "203.0.113.7", warnings: [] });
  mocks.add.mockReset().mockResolvedValue({ id: "e1" });
});

describe("block an address", () => {
  it("without a note one press checks and adds (24 h by default)", async () => {
    render(<BlockAddressPage />);
    fill(" 203.0.113.7 ");
    fireEvent.click(submit());
    await waitFor(() => expect(mocks.push).toHaveBeenCalledWith("/blocklist"));
    expect(mocks.add).toHaveBeenCalledWith({ address: "203.0.113.7", reason: "scan", hours: 24, acknowledge: false });
  });

  it("a note stops the first press; only the ticked box sends it", async () => {
    mocks.check.mockResolvedValue({ address: "192.168.1.5", warnings: [{ code: "private" }] });
    render(<BlockAddressPage />);
    fill("192.168.1.5");
    fireEvent.click(submit());
    await screen.findByRole("alert");
    expect(mocks.add).not.toHaveBeenCalled();
    expect((submit() as HTMLButtonElement).disabled).toBe(true);
    fireEvent.click(screen.getByRole("checkbox"));
    fireEvent.click(submit());
    await waitFor(() => expect(mocks.add).toHaveBeenCalledWith({ address: "192.168.1.5", reason: "scan", hours: 24, acknowledge: true }));
    expect(mocks.check).toHaveBeenCalledTimes(1);
  });

  it("changing the address after a note checks again and drops the tick", async () => {
    mocks.check.mockResolvedValue({ address: "192.168.1.5", warnings: [{ code: "private" }] });
    render(<BlockAddressPage />);
    fill("192.168.1.5");
    fireEvent.click(submit());
    fireEvent.click(await screen.findByRole("checkbox"));
    fill("10.0.0.9");
    expect(screen.queryByRole("checkbox")).toBeNull();
    fireEvent.click(submit());
    await waitFor(() => expect(mocks.check).toHaveBeenCalledTimes(2));
    expect(mocks.add).not.toHaveBeenCalled();
  });

  it("takes the address from a log link", async () => {
    mocks.search = "address=198.51.100.9";
    render(<BlockAddressPage />);
    await act(async () => { await new Promise((r) => setTimeout(r, 0)); });   // the permission answer arrives
    expect((screen.getAllByRole("textbox")[0] as HTMLInputElement).value).toBe("198.51.100.9");
  });
});
