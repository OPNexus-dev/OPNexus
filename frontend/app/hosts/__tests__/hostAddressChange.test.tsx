import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// The saved API key and secret belong to the saved address: the edit form asks for them again when the address leads somewhere else.
const sent: Record<string, unknown>[] = [];
let pinned = false;
let refuse = false;
let stored = "https://192.0.2.1";
vi.mock("next/navigation", () => ({ useRouter: () => ({ replace: vi.fn(), push: vi.fn() }), useSearchParams: () => new URLSearchParams() }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => () => Promise.resolve(true) }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const known: Record<string, unknown> = {
    me: () => Promise.resolve({ authenticated: true, role: "admin", permissions: ["hosts.read", "hosts.manage"], read_only: false }),
    listHosts: () => Promise.resolve([{ id: "h1", name: "fw-branch-1", base_url: stored, status: "online", enabled: true, verify_tls: true, tls_pinned: pinned, policy_hierarchy_group_id: null }]),
    updateHost: (_id: string, data: Record<string, unknown>) => {
      sent.push(data);
      return refuse ? Promise.reject(new actual.ApiError(422, "refused", "SECRET_NEEDED_FOR_NEW_TARGET", { kind: "host" })) : Promise.resolve({});
    },
  };
  return { ...actual, api: new Proxy(known, { get: (t, k: string) => t[k] ?? (() => Promise.resolve([])) }) };
});

import { forgetPermissions } from "@/lib/usePermissions";
import { forgetMayRead } from "@/lib/mayRead";
import { sameTarget } from "@/lib/hostAddress";
import { setViewport } from "@/test/viewport";
import HostsPage from "../page";

beforeEach(() => { forgetPermissions(); forgetMayRead(); sent.length = 0; pinned = false; refuse = false; stored = "https://192.0.2.1"; setViewport(1440); });

async function openEdit() {
  render(<HostsPage />);
  await screen.findAllByText("fw-branch-1");
  const button = (await screen.findAllByRole("button", { name: "hosts.edit" }))[0];
  await waitFor(() => expect((button as HTMLButtonElement).disabled).toBe(false));
  fireEvent.click(button);
  return screen.findByDisplayValue(stored);
}
const key = () => screen.queryByLabelText(/API-Key/) as HTMLInputElement | null;
const secret = () => screen.queryByLabelText(/API-Secret/) as HTMLInputElement | null;
const save = () => fireEvent.click(screen.getByRole("button", { name: "common.save" }));

describe("editing the address of a firewall", () => {
  it("asks for key and secret for another address and sends them with it", async () => {
    const address = await openEdit();
    expect(key()).toBeNull();
    fireEvent.change(address, { target: { value: "https://192.0.2.2" } });
    expect(key()!.required).toBe(true);
    expect(secret()!.required).toBe(true);
    fireEvent.change(key()!, { target: { value: " k2 " } });
    fireEvent.change(secret()!, { target: { value: "s2" } });
    save();
    await waitFor(() => expect(sent).toHaveLength(1));
    expect(sent[0]).toMatchObject({ base_url: "https://192.0.2.2", api_key: "k2", api_secret: "s2" });
  });

  it("does not ask when only the spelling changes", async () => {
    const address = await openEdit();
    fireEvent.change(address, { target: { value: "https://192.0.2.1:443/" } });
    expect(key()).toBeNull();
    save();
    await waitFor(() => expect(sent).toHaveLength(1));
    expect(sent[0]).not.toHaveProperty("api_key");
  });

  it("asks a pinned firewall for them as well", async () => {
    pinned = true;
    const address = await openEdit();
    fireEvent.change(address, { target: { value: "https://192.0.2.2" } });
    expect(key()!.required).toBe(true);
    expect(secret()!.required).toBe(true);
  });

  it("asks when the server reads the address as another one", async () => {
    refuse = true;
    const address = await openEdit();
    fireEvent.change(address, { target: { value: "https://192.0.2.1/" } });
    expect(key()).toBeNull();
    save();
    await waitFor(() => expect(key()).not.toBeNull());
    expect(key()!.required).toBe(true);
    expect(screen.getByText("hosts.newAddressCredentials")).toBeTruthy();
    expect(sent[0]).not.toHaveProperty("api_key");
  });

  it("compares scheme, host, port and path", () => {
    expect(sameTarget("https://FW.example.test/", "https://fw.example.test:443")).toBe(true);
    for (const other of ["http://fw.example.test", "https://fw.example.test:8443", "https://fw2.example.test", "https://fw.example.test/x"]) {
      expect(sameTarget(other, "https://fw.example.test"), other).toBe(false);
    }
  });
});
