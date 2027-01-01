import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { parseApiKeyFile } from "@/lib/apiKeyFile";

// 1.48 A3: a firewall is tried (reachable, certificate, key, rights) before it is saved.
const pushed: string[] = [];
const created = vi.fn();
let answer: Record<string, unknown>;
vi.mock("next/navigation", () => ({ useRouter: () => ({ push: (to: string) => pushed.push(to), replace: vi.fn() }), useSearchParams: () => new URLSearchParams() }));
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: () => {} }) }));
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const known: Record<string, unknown> = {
    me: () => Promise.resolve({ authenticated: true, role: "admin", permissions: ["hosts.read", "hosts.manage"], read_only: false }),
    testHostConnection: () => Promise.resolve(answer),
    createHost: (data: unknown) => { created(data); return Promise.resolve({ id: "new-1" }); },
  };
  return { ...actual, api: new Proxy(known, { get: (t, k: string) => t[k] ?? (() => Promise.resolve([])) }) };
});

import AddHostPage from "../page";

const working = { reachable: "ok", certificate: "ok", credentials: "ok", rights: [{ name: "Firewall: Aliases", state: "ok" }], reason: null, can_connect: true };

beforeEach(() => { pushed.length = 0; created.mockClear(); });

async function toStepThree() {
  render(<AddHostPage />);
  fireEvent.change(await screen.findByRole("textbox", { name: /^Name/ }), { target: { value: "fw-a" } });
  fireEvent.change(screen.getByRole("textbox", { name: /hosts.baseUrl/ }), { target: { value: "https://192.0.2.1" } });
  fireEvent.click(screen.getByRole("button", { name: "hosts.new.next" }));
  fireEvent.change(screen.getByRole("textbox", { name: /API-Key/ }), { target: { value: " k " } });
  fireEvent.change(screen.getByLabelText(/API-Secret/), { target: { value: "s" } });
  fireEvent.click(screen.getByRole("button", { name: "hosts.new.check" }));
}

describe("adding a firewall", () => {
  it("saves what was tried and hands the new host to the list", async () => {
    answer = working;
    await toStepThree();
    await screen.findByText("hosts.new.reachable");
    fireEvent.click(screen.getByRole("button", { name: "hosts.create" }));
    await waitFor(() => expect(pushed).toEqual(["/hosts?added=new-1"]));
    expect(created).toHaveBeenCalledWith(expect.objectContaining({ name: "fw-a", base_url: "https://192.0.2.1", api_key: "k", verify_connection: true, verify_tls: true }));
  });

  it("does not save a firewall that failed the test unless that is said", async () => {
    answer = { reachable: "failed", certificate: "skipped", credentials: "skipped", rights: [], reason: "unreachable", can_connect: false };
    await toStepThree();
    expect((await screen.findByRole("alert")).textContent).toContain("errors.HOST_CONNECTION_FAILED");
    const create = screen.getByRole("button", { name: "hosts.create" });
    expect(create).toHaveProperty("disabled", true);
    fireEvent.click(screen.getByRole("checkbox"));
    fireEvent.click(create);
    await waitFor(() => expect(pushed).toEqual(["/hosts"]));
    expect(created).toHaveBeenCalledWith(expect.objectContaining({ verify_connection: false }));
  });
});

describe("apikey.txt", () => {
  it("is read, with Windows line ends and '=' inside the values", () => {
    expect(parseApiKeyFile("key=ab+c==\r\nsecret=x/y=\r\n")).toEqual({ key: "ab+c==", secret: "x/y=" });
  });
  it("is refused when a line is missing", () => {
    expect(parseApiKeyFile("key=abc\n")).toBeNull();
    expect(parseApiKeyFile("hello")).toBeNull();
  });
});
