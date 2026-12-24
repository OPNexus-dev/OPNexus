import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import de from "@/lib/i18n/de.json";
import en from "@/lib/i18n/en.json";
import { translate } from "@/lib/i18n";
import { api } from "@/lib/api";
import { resetPresentationForTests, setPresentationActive } from "@/lib/presentation";
import {
  deviationRank, findingParams, fwChangeValue, fwFieldLabel, rightsText, isRisksNotAcknowledged, needsAttention, networksText, parseKeyLines, parseNetworks, risksOf, secondsUntil, shortFingerprint, waveBody,
  type FleetAccount, type FleetCell,
} from "@/lib/fwAccounts";

const fetchMock = vi.fn();
const json = (body: unknown) => Promise.resolve(new Response(JSON.stringify(body), { status: 200, headers: { "Content-Type": "application/json" } }));
beforeEach(() => { resetPresentationForTests(); fetchMock.mockReset(); vi.stubGlobal("fetch", fetchMock); });
afterEach(() => { vi.unstubAllGlobals(); resetPresentationForTests(); });

const cell = (over: Partial<FleetCell> = {}): FleetCell => ({ disabled: false, full_access: false, ssh_keys: 0, expired: false, system: false, password_present: true, otp_present: false, api_key_count: 0, deviates: false, via_ha_sync: false, ...over });
const fleetAccount = (over: Partial<FleetAccount> = {}): FleetAccount => ({ name: "jsmith", central_id: "c1", hosts: { h1: cell() }, ...over });

// Deliberately not named t or translate: scripts/check_i18n.py reads such calls as key references.
const tr = (language: "en" | "de", key: string, params?: Record<string, string | number>) => translate(language, key, params);

describe("presentation mode masks names, full names, e-mail addresses and group names of firewall accounts", () => {
  it("the list of accounts: username, full name and e-mail, the same stand-in every time", async () => {
    setPresentationActive(true);
    const account = { id: "a1", username: "jsmith", full_name: "Jane Smith", email: "jane.smith@customer.example", comment: "", deployments: [{ host_id: "h1", host_name: "kunde-fw", status: "success", password_set_by: "mhuber" }], group_ids: [] };
    fetchMock.mockImplementation(() => json([account]));
    const first = await api.listFwAccounts();
    const second = await api.listFwAccounts();
    expect(first[0].username).toBe("user-01");
    expect(first[0].full_name).toBe("user-02");
    expect(first[0].email).toBe("user-03@example.net");
    expect(first[0].deployments[0].host_name).toBe("fw-01");
    expect(first[0].deployments[0].password_set_by).toBe("user-04");
    expect(JSON.stringify(first)).not.toMatch(/jsmith|Jane|customer|kunde|mhuber/);
    expect(second).toEqual(first);
  });

  it("the name of a central group (and the group name inside a sentence of a change)", async () => {
    setPresentationActive(true);
    fetchMock.mockImplementation(() => json([{ id: "g1", name: "Helpdesk-Nord", description: "", privileges: [], source_networks: ["10.1.2.0/24"], member_count: 2, deployments: [] }]));
    const groups = await api.listFwGroups();
    expect(groups[0].name).toBe("group-01");
    expect(groups[0].source_networks[0]).toBe("192.0.2.0/24");
    expect(JSON.stringify(groups)).not.toContain("Helpdesk");
    fetchMock.mockImplementation(() => json({ hosts: [{ host_id: "h1", host_name: "kunde-fw", changes: [{ field: "group_memberships", before: "", after: "Helpdesk-Nord" }], access_after: { management_account: "opnexus", administrators: ["alice"], administrators_before: ["alice", "bob"], lost: [] } }] }));
    const check = await api.fwAccountTargetCheck("a1");
    expect(check.hosts[0].changes[0].after).toBe("group-01");
    expect(check.hosts[0].access_after?.administrators).toEqual(["user-01"]);
    expect(check.hosts[0].access_after?.administrators_before).toEqual(["user-01", "user-02"]);
  });

  it("the fleet matrix: account names and the management account, the adopt view and the live read", async () => {
    setPresentationActive(true);
    fetchMock.mockImplementation(() => json({ hosts: [{ id: "h1", name: "kunde-fw", status: "ok", accounts: 1, management_account: "opnexus-api", ha_sync_role: null }], accounts: [{ name: "jsmith", central_id: null, hosts: { h1: cell() } }], truncated: false }));
    const fleet = await api.fwAccountsFleet();
    expect(fleet.hosts[0].name).toBe("fw-01");
    expect(fleet.hosts[0].management_account).toBe("user-01");
    expect(fleet.accounts[0].name).toBe("user-02");
    fetchMock.mockImplementation(() => json({ users: [{ uuid: "u", name: "mmustermann", disabled: false, reasons: [], adoptable: true, full_access: false, ssh_keys: 0, central_id: null }], groups: [{ uuid: "g", name: "Kunde-Admins", reasons: [], adoptable: true, members: 3, central_id: null }] }));
    const unmanaged = await api.fwAccountsUnmanaged("h1");
    expect(unmanaged.users[0].name).toBe("user-03");
    expect(unmanaged.groups[0].name).toBe("group-01");
    fetchMock.mockImplementation(() => json({ users: [{ uuid: "u", name: "jsmith", scope: "user", priv: "", ssh_keys: 1, full_access: true, management: false }], groups: [{ uuid: "g", name: "Kunde-Admins", scope: "local", priv: "", source_networks: "", members: 1 }], management_account: "opnexus-api", api_keys_readable: true }));
    const live = await api.liveFwAccounts("h1");
    expect(live.users[0].name).toBe("user-02");        // the same login as in the fleet matrix: the same stand-in
    expect(live.groups[0].name).toBe("group-01");
    expect(live.management_account).toBe("user-01");
  });

  it("does not turn the name of an ordinary host into a user (the host name keeps its own stand-in)", async () => {
    setPresentationActive(true);
    fetchMock.mockImplementation(() => json({ hosts: [{ id: "h1", name: "kunde-fw", status: "ok", accounts: 1, management_account: null, ha_sync_role: null }], accounts: [], truncated: false }));
    const fleet = await api.fwAccountsFleet();
    expect(fleet.hosts[0].name).toBe("fw-01");
  });

  it("every write is refused in presentation mode, a read is not", async () => {
    setPresentationActive(true);
    fetchMock.mockImplementation(() => json([]));
    await expect(api.deployFwAccount("a1", { preview_token: "x".repeat(64) })).rejects.toMatchObject({ code: "PRESENTATION_MODE" });
    await expect(api.scrambleFwAccountPassword("a1", ["h1"])).rejects.toMatchObject({ code: "PRESENTATION_MODE" });
    await expect(api.revokeFwAccountApiKey("a1", "h1", "k")).rejects.toMatchObject({ code: "PRESENTATION_MODE" });
    expect(fetchMock).not.toHaveBeenCalled();
    await api.listFwAccounts();
    expect(fetchMock.mock.calls.some((c) => String(c[0]).endsWith("/api/fw-accounts"))).toBe(true);
  });
});

describe("the API calls", () => {
  it("a wave goes as repeated host_ids, all targets as no query at all", async () => {
    fetchMock.mockImplementation(() => json({ token: "t", hosts: [] }));
    await api.previewFwAccount("a1");
    await api.previewFwAccount("a1", ["h1", "h2"]);
    await api.fwGroupTargetCheck("g1", ["h1"]);
    expect(fetchMock.mock.calls.map((c) => String(c[0]).replace(/^.*\/api/, ""))).toEqual([
      "/fw-accounts/a1/preview", "/fw-accounts/a1/preview?host_ids=h1&host_ids=h2", "/fw-groups/g1/target-check?host_ids=h1",
    ]);
  });

  it("an edit carries expected_updated_at, a rollout the token, the wave and the confirmed risks", async () => {
    fetchMock.mockImplementation(() => json({}));
    await api.updateFwGroup("g1", { name: "n", description: "", privileges: [], source_networks: [], target_host_ids: [], target_group_ids: [] }, "2026-01-01T00:00:00Z");
    await api.deployFwAccount("a1", { preview_token: "t".repeat(64), host_ids: ["h1"], acknowledged_risks: ["accounts_disables"], comment: "c" });
    await api.ensureFwGroup("g1", "absent");
    const bodies = fetchMock.mock.calls.map((c) => JSON.parse(String((c[1] as RequestInit).body)));
    expect(bodies[0].expected_updated_at).toBe("2026-01-01T00:00:00Z");
    expect(bodies[1]).toEqual({ preview_token: "t".repeat(64), host_ids: ["h1"], acknowledged_risks: ["accounts_disables"], comment: "c" });
    expect(bodies[2]).toEqual({ wanted: "absent" });
  });

  it("no call has a place for a password, a seed or a key text", () => {
    const source = Object.entries(api).filter(([name]) => /fwaccount|fwgroup|fwprivileges|livefw|adoptfw|adoptallfw/i.test(name)).map(([name, fn]) => `${name} ${fn}`).join("\n");
    expect(source).not.toMatch(/password"|otp_seed|"secret"|api_secret/i);
  });
});

describe("helpers", () => {
  it("finding parameters: lists are joined, numbers stay numbers", () => {
    expect(findingParams({ code: "x", params: { host: "fw", lost: ["a", "b"], count: 2, flag: true, none: null } })).toEqual({ host: "fw", lost: "a, b", count: 2, flag: 1 });
  });
  it("reads the risks of a refusal", () => {
    const e = { code: "ACCOUNTS_RISKS_NOT_ACKNOWLEDGED", params: { risks: ["a", "b"] } };
    expect(isRisksNotAcknowledged(e)).toBe(true);
    expect(risksOf(e)).toEqual(["a", "b"]);
    expect(risksOf({ code: "X", params: { risks: "a" } })).toEqual([]);
    expect(isRisksNotAcknowledged(null)).toBe(false);
  });
  it("a wave that covers every target is no wave", () => {
    expect(waveBody(["a", "b"], ["b", "a"])).toBeUndefined();
    expect(waveBody(["a"], ["a", "b"])).toEqual(["a"]);
  });
  it("the box of networks and of keys", () => {
    expect(parseNetworks("10.0.0.0/8, 192.0.2.0/24\n10.0.0.0/8")).toEqual(["10.0.0.0/8", "192.0.2.0/24"]);
    expect(networksText("10.0.0.0/8,192.0.2.0/24")).toBe("10.0.0.0/8\n192.0.2.0/24");
    expect(parseKeyLines("ssh-ed25519 AAAA a\r\n\n  ssh-rsa BBBB  ")).toEqual(["ssh-ed25519 AAAA a", "ssh-rsa BBBB"]);
  });
  it("seconds until a deadline never go below zero; fingerprints are shortened in the middle", () => {
    const now = Date.parse("2026-01-01T00:00:00Z");
    expect(secondsUntil("2026-01-01T00:01:00Z", now)).toBe(60);
    expect(secondsUntil("2025-12-31T00:00:00Z", now)).toBe(0);
    expect(secondsUntil(null, now)).toBe(0);
    expect(shortFingerprint("SHA256:abc")).toBe("SHA256:abc");
    expect(shortFingerprint("SHA256:" + "x".repeat(60))).toMatch(/…/);
  });
  it("the fleet puts deviating accounts first, then unmanaged ones, then full access", () => {
    const rows = [fleetAccount({ name: "ok" }), fleetAccount({ name: "root-like", hosts: { h1: cell({ full_access: true }) } }), fleetAccount({ name: "loose", central_id: null }), fleetAccount({ name: "drift", hosts: { h1: cell({ deviates: true }) } })];
    expect([...rows].sort((a, b) => deviationRank(a) - deviationRank(b)).map((r) => r.name)).toEqual(["drift", "loose", "root-like", "ok"]);
    expect(rows.map(needsAttention)).toEqual([false, true, true, true]);
  });
});

describe("texts", () => {
  it("a sentence that says nothing about none (the =0 form) is empty for 0, singular for 1, plural otherwise", () => {
    const key = "network.risks.accounts_disables";
    expect(tr("en", key, { host: "fw", name: "jsmith", keys: 0 })).toBe("fw: “jsmith” could no longer sign in. ");
    expect(tr("en", key, { host: "fw", name: "jsmith", keys: 1 })).toContain("Its API key stops working as well.");
    expect(tr("en", key, { host: "fw", name: "jsmith", keys: 3 })).toContain("Its 3 API keys stop working as well.");
    expect(tr("de", key, { host: "fw", name: "jsmith", keys: 2 })).toContain("Seine 2 API-Schlüssel");
    expect(tr("en", key, { host: "fw", name: "x", keys: 2 })).not.toMatch(/plural|=0/);
  });

  // The dynamic keys of the pages (a state, a status, a field, a reason ...) are not seen by scripts/check_i18n.py: every one of them must exist, in both languages.
  const dynamic = {
    "accounts.state": ["attention", "pending", "cleanup", "unassigned", "disabled", "draft", "drift", "synced", "removing"],
    "accounts.status": ["success", "pending", "error", "reverted", "revert_failed", "drift"],
    "accounts.rollout.action": ["create", "update", "remove", "unchanged", "later", "disabled", "retained", "none"],
    "accounts.preview": ["blocked_open", "retained", "disabled_hosts", "previous_error", "ensure_absent", "needs_review"],
    "accounts.field": ["absent", "name", "disabled", "expires", "descr", "email", "comment", "shell", "priv", "group_memberships", "authorizedkeys", "description", "source_networks"],
    "accounts.fleet.hostStatus": ["ok", "forbidden", "unsupported", "unreadable", "too_large"],
    "accounts.adopt.reasons": ["system_account", "system_group", "management_account", "name_invalid", "malformed"],
    "accounts.login.passwordState": ["unknown", "scrambled", "set", "reset_required", "none"],
    "accounts.login.otpState": ["unknown", "set", "none"],
    "accounts.detail.sections": ["overview", "rights", "login", "keys", "history", "rollout"],
    "accounts.subpages": ["accounts", "groups", "fleet", "adopt"],
  } as const;
  for (const [prefix, names] of Object.entries(dynamic)) {
    it(`${prefix}.* exists in English and German`, () => {
      for (const name of names) {
        for (const language of ["en", "de"] as const) expect(translate(language, `${prefix}.${name}`), `${language} ${prefix}.${name}`).not.toBe(`${prefix}.${name}`);
      }
    });
  }

  it("the texts of the backend's findings exist for every code the guard can answer with (blocks, risks, warnings)", () => {
    const blocks = ["accounts_mgmt_unidentified", "accounts_mgmt_delete", "accounts_mgmt_disable", "accounts_mgmt_privileges_reduced", "accounts_mgmt_source_network", "accounts_mgmt_key_revoke", "accounts_last_admin", "accounts_admins_group_reduced", "accounts_root_protected", "accounts_system_account", "accounts_group_not_on_host", "accounts_priv_unknown", "accounts_forbidden", "accounts_unsupported", "accounts_host_unreadable", "accounts_list_too_large", "accounts_ha_sync_receiver"];
    for (const code of blocks) expect((en.network.blocks as Record<string, string>)[code], code).toBeTruthy();
    for (const code of ["accounts_will_take_over", "accounts_grants_unrestricted", "accounts_adds_ssh_access", "accounts_disables", "accounts_deletes_lossy", "accounts_source_networks", "accounts_root_change", "accounts_adopted_unreviewed"]) {
      expect((en.network.risks as Record<string, string>)[code], code).toBeTruthy();
      expect((de.network.risks as Record<string, string>)[code], code).toBeTruthy();
    }
  });

  it("no pseudo plural such as (s) or (e) in the new texts", () => {
    const flat = JSON.stringify([en.accounts, de.accounts]);
    expect(flat).not.toMatch(/\(s\)|\(e\)|\(n\)|\(en\)|\(er\)/);
  });
});

describe("the field table of an account change (R1-1, R1-5)", () => {
  const EN = (key: string, params?: Record<string, string | number>) => tr("en", key, params);
  const DE = (key: string, params?: Record<string, string | number>) => tr("de", key, params);
  it("names the rights, an unknown right stays as its id, a list and a comma text both work", () => {
    const names = { "page-diagnostics-ping": "Diagnostics: Ping" };
    expect(rightsText("page-diagnostics-ping, page-x", names)).toBe("Diagnostics: Ping, page-x");
    expect(rightsText(["page-diagnostics-ping"], names)).toBe("Diagnostics: Ping");
    expect(rightsText("page-a")).toBe("page-a");
    expect(rightsText(null)).toBe("");
  });
  it("shows the values the way the roll-out tab does", () => {
    expect(fwChangeValue(EN, { field: "priv", before: "", after: "page-diagnostics-ping", names: { "page-diagnostics-ping": "Diagnostics: Ping" } }, "after")).toBe("Diagnostics: Ping");
    expect(fwChangeValue(EN, { field: "priv", before: "", after: "x" }, "before")).toBe("—");
    expect(fwChangeValue(EN, { field: "disabled", before: "0", after: "1" }, "after")).toBe("Yes");
    expect(fwChangeValue(DE, { field: "authorizedkeys", before: null, after: 2, kind: "count" }, "after")).toContain("2");
    // S-D5: never "NaN keys", whatever arrives in the place of the number
    expect(fwChangeValue(EN, { field: "authorizedkeys", before: 0, after: "[redacted]", kind: "count" }, "after")).toBe("[redacted]");
    expect(fwChangeValue(EN, { field: "authorizedkeys", before: 0, after: 2, kind: "count" }, "after")).toBe("2 keys");
    expect(fwChangeValue(EN, { field: "authorizedkeys", before: 0, after: 0, kind: "count" }, "before")).toBe("0 keys");
  });
  it("labels a field of an account in both languages and leaves a phrase alone", () => {
    expect(fwFieldLabel(EN, "comment")).not.toBe("comment");
    expect(fwFieldLabel(DE, "comment")).not.toBe(fwFieldLabel(EN, "comment"));
    expect(fwFieldLabel(EN, "Some phrase")).toBe("Some phrase");
    expect(fwFieldLabel(EN, "no_such_field")).toBe("no_such_field");
  });
});
