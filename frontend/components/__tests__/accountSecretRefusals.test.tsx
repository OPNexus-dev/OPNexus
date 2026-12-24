import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// 1.47 live re-test S (D3): every secret action of an account that the server refuses on an HA receiver (ACCOUNTS_SECRET_ON_RECEIVER) shows the refusal as visible text.
// The language mock translates error codes with the real English catalog, so the test reads the sentence a person reads.
const mocks = vi.hoisted(() => ({
  keys: vi.fn(), revoke: vi.fn(), scramble: vi.fn(), removeOtp: vi.fn(), setPassword: vi.fn(), newOtp: vi.fn(), newKey: vi.fn(), toast: vi.fn(), confirm: vi.fn(),
}));

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const api = {
    fwAccountApiKeys: (...a: unknown[]) => mocks.keys(...a),
    revokeFwAccountApiKey: (...a: unknown[]) => mocks.revoke(...a),
    scrambleFwAccountPassword: (...a: unknown[]) => mocks.scramble(...a),
    removeFwAccountOtp: (...a: unknown[]) => mocks.removeOtp(...a),
    setFwAccountPassword: (...a: unknown[]) => mocks.setPassword(...a),
    newFwAccountOtp: (...a: unknown[]) => mocks.newOtp(...a),
    createFwAccountApiKey: (...a: unknown[]) => mocks.newKey(...a),
    fwSecretTickets: () => Promise.resolve([]),
    approvalSummary: () => Promise.resolve({ enabled: false, mode: "off", applies_to: "everyone", exempt: false, host_ids: [], open: 0, waiting_for_me: 0, mine_open: 0 }),
    listApprovals: () => Promise.resolve([]),
    me: () => Promise.resolve({ authenticated: true, permissions: [] }),
  };
  return { ...actual, api };
});
vi.mock("@/components/LanguageProvider", async () => {
  const { translate: tr } = await vi.importActual<typeof import("@/lib/i18n")>("@/lib/i18n");
  const english = "en";
  const t = (key: string, params?: Record<string, unknown>) => tr(english, key, params as never);
  const errorMessage = (error: unknown, fallbackKey = "common.requestFailed") => {
    const e = error as { code?: string; params?: Record<string, unknown> };
    return e?.code ? tr(english, `errors.${e.code}`, e.params as never) : tr(english, fallbackKey);
  };
  return { useLanguage: () => ({ language: "en", locale: "en-GB", t, tn: t, ts: (x: string) => x, errorMessage, setLanguage: () => {} }) };
});
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: (...a: unknown[]) => mocks.toast(...a) }) }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => (...a: unknown[]) => mocks.confirm(...a) }));
vi.mock("@/lib/usePresentation", () => ({ usePresentation: () => false }));
vi.mock("@/components/ui/PermissionLock", () => ({ PermissionLock: ({ children }: { children: React.ReactNode }) => <>{children}</>, useMissingPermission: () => null }));
vi.mock("qrcode", () => ({ default: { toDataURL: () => Promise.resolve("data:image/png;base64,AAAA") } }));

import { AccountApiKeysPanel } from "@/components/accounts/AccountApiKeysPanel";
import { AccountLoginPanel } from "@/components/accounts/AccountLoginPanel";
import { SecretActionDialog } from "@/components/accounts/SecretActionDialog";
import type { FwAccount, FwAccountDeployment } from "@/lib/fwAccounts";

const deployment = { host_id: "h2", host_name: "fw-2", status: "success", password_state: "unknown", otp_state: "none", password_set_at: null, password_set_by: null, otp_set_at: null, ensure: "present" } as unknown as FwAccountDeployment;
const account = { id: "a1", username: "jdoe", deployments: [deployment], ssh_keys: [], ssh_keys_managed: false } as unknown as FwAccount;
const refused = (action: string) => Object.assign(new Error("x"), { status: 409, code: "ACCOUNTS_SECRET_ON_RECEIVER", params: { host: "fw-2", source: "fw-1", action } });

beforeEach(() => {
  Object.values(mocks).forEach((m) => m.mockReset());
  mocks.confirm.mockResolvedValue(true);
  mocks.keys.mockResolvedValue({ readable: true, keys: [{ ref: "k1", key_hint: "abc123", created: 1766000000, descr: "ci", is_management: false }] });
});

describe("a secret action refused on an HA receiver says so (D3)", () => {
  it("Revoke API key: the text stays on the page after the key list is read again", async () => {
    mocks.revoke.mockRejectedValue(refused("key_revoke"));
    render(<AccountApiKeysPanel account={account} onChanged={() => {}} />);
    fireEvent.click(await screen.findByRole("button", { name: /Revoke/ }));
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("an API key revoked here would be overwritten by the next sync");
    expect(alert).toHaveTextContent("Do it on fw-1. Nothing was changed.");
    await waitFor(() => expect(mocks.keys).toHaveBeenCalledTimes(2));          // the list was read again after the refusal ...
    expect(screen.getByRole("alert")).toHaveTextContent("revoked here");        // ... and the refusal is still there
  });

  it("Give random password and Remove second factor", async () => {
    mocks.scramble.mockRejectedValue(refused("scramble"));
    mocks.removeOtp.mockRejectedValue(refused("otp_remove"));
    render(<AccountLoginPanel account={account} onChanged={() => {}} />);
    fireEvent.click(screen.getByRole("button", { name: /Give random password/i }));
    expect(await screen.findByRole("alert")).toHaveTextContent("a random password given here would be overwritten");
    fireEvent.click(screen.getByRole("button", { name: /Remove second factor/i }));
    await waitFor(() => expect(screen.getByRole("alert")).toHaveTextContent("a second factor removed here would be overwritten"));
  });

  it.each([
    ["password", "a password or second factor set here"],
    ["otp", "a password or second factor set here"],
    ["api_key", "an API key made here"],
  ] as const)("the %s dialog shows the refusal inside the dialog", async (kind, words) => {
    const mock = kind === "password" ? mocks.setPassword : kind === "otp" ? mocks.newOtp : mocks.newKey;
    mock.mockRejectedValue(refused(kind));
    render(<SecretActionDialog kind={kind} account={account} hosts={[deployment]} hostId="h2" onClose={() => {}} onDone={() => {}} />);
    if (kind === "password") {
      fireEvent.change(screen.getByLabelText("New password"), { target: { value: "Correct-Horse-Battery-Staple-9" } });
      fireEvent.change(screen.getByLabelText("Repeat the password"), { target: { value: "Correct-Horse-Battery-Staple-9" } });
    }
    fireEvent.change(screen.getByLabelText("Your own OPNexus password"), { target: { value: "own-secret" } });
    fireEvent.submit(screen.getByLabelText("Your own OPNexus password").closest("form")!);
    expect(await screen.findByRole("alert")).toHaveTextContent(words);
  });
});
