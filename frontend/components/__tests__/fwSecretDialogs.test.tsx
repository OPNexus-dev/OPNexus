import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

// B-2b: the dialogs of the secret actions. A typed secret lives in the dialog's state only; a new key or seed is shown once and the dialog does not close by accident.
const mocks = vi.hoisted(() => ({
  setPassword: vi.fn(), newOtp: vi.fn(), newKey: vi.fn(), ticket: vi.fn(), toast: vi.fn(), confirm: vi.fn(),
}));

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const api = {
    setFwAccountPassword: (...a: unknown[]) => mocks.setPassword(...a),
    newFwAccountOtp: (...a: unknown[]) => mocks.newOtp(...a),
    createFwAccountApiKey: (...a: unknown[]) => mocks.newKey(...a),
    requestFwSecretTicket: (...a: unknown[]) => mocks.ticket(...a),
    approvalSummary: () => Promise.resolve({ enabled: false, mode: "off", applies_to: "everyone", exempt: false, host_ids: [], open: 0, waiting_for_me: 0, mine_open: 0 }),
    listApprovals: () => Promise.resolve([]),
    me: () => Promise.resolve({ authenticated: true, permissions: [] }),
  };
  return { ...actual, api };
});
vi.mock("@/components/ui/Toast", () => ({ useToast: () => ({ show: (...a: unknown[]) => mocks.toast(...a) }) }));
vi.mock("@/components/ui/Confirm", () => ({ useConfirm: () => (...a: unknown[]) => mocks.confirm(...a) }));
vi.mock("qrcode", () => ({ default: { toDataURL: () => Promise.resolve("data:image/png;base64,AAAA") } }));

import { SecretActionDialog } from "@/components/accounts/SecretActionDialog";
import { ApiKeyReveal, OtpReveal } from "@/components/accounts/SecretResults";
import type { FwAccount, FwAccountDeployment } from "@/lib/fwAccounts";

const account = { id: "a1", username: "jdoe", deployments: [] } as unknown as FwAccount;
const hosts = [
  { host_id: "h1", host_name: "fw-a", status: "success" },
  { host_id: "h2", host_name: "fw-b", status: "success" },
] as unknown as FwAccountDeployment[];

const PASSWORD = "Correct-Horse-Battery-Staple-9";
const OWN = "my-own-opnexus-password";

function typeInto(label: string, value: string) {
  fireEvent.change(screen.getByLabelText(label), { target: { value } });
}

beforeEach(() => {
  Object.values(mocks).forEach((m) => m.mockReset());
  mocks.confirm.mockResolvedValue(false);
  localStorage.clear(); sessionStorage.clear();
});

describe("the password dialog", () => {
  it("does not send until both entries are the same, then sends the password once and hands only the result on", async () => {
    mocks.setPassword.mockResolvedValue({ hosts: [{ host_id: "h1", host_name: "fw-a", status: "ok" }] });
    const onDone = vi.fn();
    render(<SecretActionDialog kind="password" account={account} hosts={hosts} hostId="h1" onClose={() => {}} onDone={onDone} />);
    const go = screen.getByRole("button", { name: "accounts.secrets.password.go" });
    typeInto("accounts.secrets.password.new", PASSWORD);
    typeInto("accounts.secrets.password.repeat", PASSWORD + "x");
    expect(go).toBeDisabled();
    expect(screen.getByText("accounts.secrets.password.mismatch")).toBeInTheDocument();
    typeInto("accounts.secrets.password.repeat", PASSWORD);
    typeInto("accounts.secrets.own", OWN);
    expect(go).toBeEnabled();
    fireEvent.click(go);
    await waitFor(() => expect(onDone).toHaveBeenCalledTimes(1));
    expect(mocks.setPassword).toHaveBeenCalledTimes(1);
    expect(mocks.setPassword).toHaveBeenCalledWith("a1", { password: PASSWORD, hostIds: ["h1"], currentPassword: OWN, acknowledgedRisks: [] });
    expect(JSON.stringify(onDone.mock.calls)).not.toContain(PASSWORD);   // the result carries no secret
    expect(JSON.stringify({ ...localStorage })).not.toContain(PASSWORD);
    expect(JSON.stringify({ ...sessionStorage })).not.toContain(PASSWORD);
  });

  it("fills both fields with a generated password and shows it so it can be copied", () => {
    render(<SecretActionDialog kind="password" account={account} hosts={hosts} hostId="h1" onClose={() => {}} onDone={() => {}} />);
    fireEvent.click(screen.getByRole("button", { name: /accounts\.secrets\.password\.generate/ }));
    const first = screen.getByLabelText("accounts.secrets.password.new") as HTMLInputElement;
    expect(first.value).toHaveLength(24);
    expect(first.type).toBe("text");
    expect((screen.getByLabelText("accounts.secrets.password.repeat") as HTMLInputElement).value).toBe(first.value);
  });

  it("puts the eye, Generate and Copy buttons beside a field that keeps its own width (phone: they wrap below it)", () => {
    render(<SecretActionDialog kind="password" account={account} hosts={hosts} hostId="h1" onClose={() => {}} onDone={() => {}} />);
    const field = screen.getByLabelText("accounts.secrets.password.new");
    const row = field.closest("[data-testid=input-with-actions]") as HTMLElement;
    expect(row).not.toBeNull();
    expect(row.className).toContain("flex-wrap");
    expect(row.querySelectorAll("button")).toHaveLength(3);
    expect(field.parentElement?.className).toContain("basis-[12rem]");
  });

  it("copies the typed or generated password with a button of its own (U1)", async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", { value: { writeText }, configurable: true });
    render(<SecretActionDialog kind="password" account={account} hosts={hosts} hostId="h1" onClose={() => {}} onDone={() => {}} />);
    const copy = screen.getByRole("button", { name: /accounts\.secrets\.copyOne/ });
    expect(copy).toBeDisabled();                                      // nothing to copy yet
    fireEvent.click(screen.getByRole("button", { name: /accounts\.secrets\.password\.generate/ }));
    const generated = (screen.getByLabelText("accounts.secrets.password.new") as HTMLInputElement).value;
    fireEvent.click(copy);
    await waitFor(() => expect(writeText).toHaveBeenCalledWith(generated));
    expect(mocks.toast).toHaveBeenCalledWith(expect.stringContaining("accounts.secrets.copied"), "success", 2000);
  });

  it("keeps the browser from offering to remember the new password", () => {
    render(<SecretActionDialog kind="password" account={account} hosts={hosts} hostId="h1" onClose={() => {}} onDone={() => {}} />);
    expect(screen.getByLabelText("accounts.secrets.password.new")).toHaveAttribute("autocomplete", "new-password");
    expect(screen.getByLabelText("accounts.secrets.password.new")).toHaveAttribute("type", "password");
  });

  it("sends to every ticked firewall", async () => {
    mocks.setPassword.mockResolvedValue({ hosts: [] });
    render(<SecretActionDialog kind="password" account={account} hosts={hosts} hostId="h1" onClose={() => {}} onDone={() => {}} />);
    fireEvent.click(screen.getByRole("checkbox", { name: "fw-b" }));
    typeInto("accounts.secrets.password.new", PASSWORD); typeInto("accounts.secrets.password.repeat", PASSWORD); typeInto("accounts.secrets.own", OWN);
    fireEvent.click(screen.getByRole("button", { name: "accounts.secrets.password.go" }));
    await waitFor(() => expect(mocks.setPassword).toHaveBeenCalled());
    expect(mocks.setPassword.mock.calls[0][1].hostIds).toEqual(["h1", "h2"]);
  });

  it("offers to ask for the permission when the server wants a ticket, and does not repeat the action by itself", async () => {
    const refused = Object.assign(new Error("ticket"), { code: "ACCOUNTS_SECRET_NEEDS_TICKET", params: { action: "password" } });
    mocks.setPassword.mockRejectedValue(refused);
    mocks.ticket.mockResolvedValue({ id: "t1", action: "password", host_ids: ["h1"], created_at: "", expires_at: "" });
    render(<SecretActionDialog kind="password" account={account} hosts={hosts} hostId="h1" onClose={() => {}} onDone={() => {}} />);
    typeInto("accounts.secrets.password.new", PASSWORD); typeInto("accounts.secrets.password.repeat", PASSWORD); typeInto("accounts.secrets.own", OWN);
    fireEvent.click(screen.getByRole("button", { name: "accounts.secrets.password.go" }));
    const ask = await screen.findByRole("button", { name: "accounts.secrets.ticketAsk" });
    fireEvent.click(ask);
    await screen.findByText("accounts.secrets.ticketGranted");
    expect(mocks.ticket).toHaveBeenCalledWith("a1", "password", ["h1"]);
    expect(mocks.setPassword).toHaveBeenCalledTimes(1);
    expect(JSON.stringify(mocks.ticket.mock.calls)).not.toContain(PASSWORD);   // the ticket request carries no secret
    expect((screen.getByLabelText("accounts.secrets.own") as HTMLInputElement).value).toBe("");   // the own password is not kept after the call
  });

  it("names the blocks of a refusal of the check (U1), not only that there are some", async () => {
    const blocked = Object.assign(new Error("blocked"), { status: 409, code: "ACCOUNTS_BLOCKED", params: { host: "fw-a", codes: ["accounts_secret_needs_verified_tls"], findings: [{ code: "accounts_secret_needs_verified_tls", params: { host: "fw-a" } }] } });
    mocks.setPassword.mockRejectedValue(blocked);
    render(<SecretActionDialog kind="password" account={account} hosts={hosts} hostId="h1" onClose={() => {}} onDone={() => {}} />);
    typeInto("accounts.secrets.password.new", PASSWORD); typeInto("accounts.secrets.password.repeat", PASSWORD); typeInto("accounts.secrets.own", OWN);
    fireEvent.click(screen.getByRole("button", { name: "accounts.secrets.password.go" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/accounts_secret_needs_verified_tls/);
  });

  it("shows a risk the server names (a role of the HA sync that could not be read) and sends the ticked codes with the second call", async () => {
    const risky = Object.assign(new Error("risk"), { status: 409, code: "ACCOUNTS_RISKS_NOT_ACKNOWLEDGED", params: { risks: ["accounts_secret_ha_unclear"] } });
    mocks.setPassword.mockRejectedValueOnce(risky).mockResolvedValue({ hosts: [{ host_id: "h1", host_name: "fw-a", status: "ok" }] });
    const onDone = vi.fn();
    render(<SecretActionDialog kind="password" account={account} hosts={hosts} hostId="h1" onClose={() => {}} onDone={onDone} />);
    typeInto("accounts.secrets.password.new", PASSWORD); typeInto("accounts.secrets.password.repeat", PASSWORD); typeInto("accounts.secrets.own", OWN);
    fireEvent.click(screen.getByRole("button", { name: "accounts.secrets.password.go" }));
    fireEvent.click(await screen.findByRole("checkbox", { name: /accounts_secret_ha_unclear/ }));
    fireEvent.click(screen.getByRole("button", { name: "accounts.risks.go" }));
    await waitFor(() => expect(onDone).toHaveBeenCalled());
    expect(mocks.setPassword).toHaveBeenCalledTimes(2);
    expect(mocks.setPassword.mock.calls[0][1].acknowledgedRisks).toEqual([]);
    expect(mocks.setPassword.mock.calls[1][1].acknowledgedRisks).toEqual(["accounts_secret_ha_unclear"]);
  });

  it("lists which firewall took the password when not all did", async () => {
    mocks.setPassword.mockResolvedValue({ hosts: [{ host_id: "h1", host_name: "fw-a", status: "ok" }, { host_id: "h2", host_name: "fw-b", status: "failed", reason: "ambiguous" }] });
    const onDone = vi.fn();
    const onSettled = vi.fn();
    render(<SecretActionDialog kind="password" account={account} hosts={hosts} hostId="h1" onClose={() => {}} onDone={onDone} onSettled={onSettled} />);
    fireEvent.click(screen.getByRole("checkbox", { name: "fw-b" }));
    typeInto("accounts.secrets.password.new", PASSWORD); typeInto("accounts.secrets.password.repeat", PASSWORD); typeInto("accounts.secrets.own", OWN);
    fireEvent.click(screen.getByRole("button", { name: "accounts.secrets.password.go" }));
    await screen.findByText("accounts.secrets.partial");
    expect(screen.getByText(/fw-b: accounts\.secrets\.hostFailed\.ambiguous/)).toBeInTheDocument();
    expect(onDone).not.toHaveBeenCalled();
    expect(onSettled).toHaveBeenCalledTimes(1);      // RV15b M11: fw-a has the new password already, the panel and the tickets read again
  });
});

describe("the other two dialogs", () => {
  it("creates a key on exactly the one firewall and asks for nothing but the own password", async () => {
    mocks.newKey.mockResolvedValue({ host_id: "h1", host_name: "fw-a", key: "K", secret: "S", key_hint: "xxxxxx" });
    const onDone = vi.fn();
    render(<SecretActionDialog kind="api_key" account={account} hosts={[hosts[0]]} hostId="h1" onClose={() => {}} onDone={onDone} />);
    expect(screen.queryByRole("checkbox")).toBeNull();
    typeInto("accounts.secrets.own", OWN);
    fireEvent.click(screen.getByRole("button", { name: "accounts.secrets.api_key.go" }));
    await waitFor(() => expect(onDone).toHaveBeenCalled());
    expect(mocks.newKey).toHaveBeenCalledWith("a1", "h1", OWN);
  });

  it("sets up the second factor with the chosen name for the app", async () => {
    mocks.newOtp.mockResolvedValue({ hosts: [{ host_id: "h1", host_name: "fw-a", status: "ok" }], seed: "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", uri: "otpauth://totp/x" });
    const onDone = vi.fn();
    render(<SecretActionDialog kind="otp" account={account} hosts={hosts} hostId="h1" onClose={() => {}} onDone={onDone} />);
    typeInto("accounts.secrets.otp.issuer", "Example Corp");
    typeInto("accounts.secrets.own", OWN);
    fireEvent.click(screen.getByRole("button", { name: "accounts.secrets.otp.go" }));
    await waitFor(() => expect(onDone).toHaveBeenCalled());
    expect(mocks.newOtp).toHaveBeenCalledWith("a1", { hostIds: ["h1"], currentPassword: OWN, issuer: "Example Corp", acknowledgedRisks: [] });
  });
});

describe("a secret that is shown once", () => {
  const seed = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const otp = { hosts: [{ host_id: "h1", host_name: "fw-a", status: "ok" as const }], seed, uri: `otpauth://totp/jdoe?secret=${seed}` };

  it("shows the seed in groups with a QR code and does not close without the tick", async () => {
    const onClose = vi.fn();
    render(<OtpReveal account="jdoe" result={otp} onClose={onClose} />);
    await screen.findByRole("img");
    expect(screen.getByText("ABCD EFGH IJKL MNOP QRST UVWX YZ23 4567")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "accounts.secrets.done" }));
    await waitFor(() => expect(mocks.confirm).toHaveBeenCalledTimes(1));   // it asks first: "close anyway?"
    expect(onClose).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("checkbox", { name: "accounts.secrets.saved" }));
    fireEvent.click(screen.getByRole("button", { name: "accounts.secrets.done" }));
    await waitFor(() => expect(onClose).toHaveBeenCalledTimes(1));
    expect(mocks.confirm).toHaveBeenCalledTimes(1);
  });

  it("can hide the values on screen and still copies the real one (U1)", async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", { value: { writeText }, configurable: true });
    render(<OtpReveal account="jdoe" result={otp} onClose={() => {}} />);
    await screen.findByRole("img");
    fireEvent.click(screen.getByRole("button", { name: "accounts.secrets.hideValues" }));
    expect(screen.queryByText("ABCD EFGH IJKL MNOP QRST UVWX YZ23 4567")).toBeNull();
    expect(screen.getAllByTestId("secret-value")[0].textContent).toMatch(/^\u2022+$/);
    fireEvent.click(screen.getAllByRole("button", { name: /accounts\.secrets\.copyOne/ })[0]);
    await waitFor(() => expect(writeText).toHaveBeenCalled());
    fireEvent.click(screen.getByRole("button", { name: "accounts.secrets.showValues" }));
    expect(screen.getByText("ABCD EFGH IJKL MNOP QRST UVWX YZ23 4567")).toBeInTheDocument();
  });

  it("hands the seed out even when a firewall gave no answer and says which one", async () => {
    const lost = { ...otp, hosts: [{ host_id: "h1", host_name: "fw-a", status: "ok" as const }, { host_id: "h2", host_name: "fw-b", status: "uncertain" as const, reason: "ambiguous" as const }] };
    render(<OtpReveal account="jdoe" result={lost} onClose={() => {}} />);
    expect(await screen.findByText("ABCD EFGH IJKL MNOP QRST UVWX YZ23 4567")).toBeInTheDocument();
    expect(screen.getByText(/fw-b: accounts\.secrets\.hostUncertain/)).toBeInTheDocument();
    expect(screen.getByText(/accounts\.secrets\.otp\.someUncertain/)).toBeInTheDocument();
  });

  it("closes after the person confirms the question even without the tick", async () => {
    mocks.confirm.mockResolvedValue(true);
    const onClose = vi.fn();
    render(<ApiKeyReveal account="jdoe" result={{ host_id: "h1", host_name: "fw-a", key: "KEYTEXT", secret: "SECRETTEXT", key_hint: "EYTEXT" }} onClose={onClose} />);
    fireEvent.click(screen.getByRole("button", { name: "accounts.secrets.done" }));
    await waitFor(() => expect(onClose).toHaveBeenCalledTimes(1));
  });

  it("offers the key and the secret as a file and keeps the text out of storage and the address", () => {
    const create = vi.fn(() => "blob:x"); const revoke = vi.fn();
    Object.assign(URL, { createObjectURL: create, revokeObjectURL: revoke });
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});   // jsdom cannot navigate to a download
    render(<ApiKeyReveal account="jdoe" result={{ host_id: "h1", host_name: "fw-a", key: "KEYTEXT", secret: "SECRETTEXT", key_hint: "EYTEXT" }} onClose={() => {}} />);
    expect(screen.getByText("KEYTEXT")).toBeInTheDocument();
    expect(screen.getByText("SECRETTEXT")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /accounts\.secrets\.download/ }));
    expect(create).toHaveBeenCalledTimes(1);
    const blob = (create.mock.calls[0] as unknown as [Blob])[0];
    expect(blob.size).toBe("key=KEYTEXT\nsecret=SECRETTEXT\n".length);
    expect(JSON.stringify({ ...localStorage, ...sessionStorage })).not.toContain("SECRETTEXT");
    expect(window.location.href).not.toContain("SECRETTEXT");
  });
});
