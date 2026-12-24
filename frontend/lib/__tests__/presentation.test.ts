import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  forgetPresentationMap, isBlockedInPresentation, isPresentationActive, isPresentationShortcut, isReadOnlyPost, isWritePermission, Masker, maskDisplayText, maskResponse, parseIPv6, primeHostNames,
  PRESENTATION_MAP_KEY, PRESENTATION_STORAGE_KEY, reloadOnPresentationChange, resetPresentationForTests, setPresentationActive,
} from "@/lib/presentation";

describe("Masker: addresses", () => {
  it("maps IPv4 into the documentation ranges, keeps the last octet and the /24 together", () => {
    const m = new Masker();
    const a = m.maskV4("172.16.40.2");
    const b = m.maskV4("172.16.40.3");
    const c = m.maskV4("192.168.2.1");
    expect(a).toBe("192.0.2.2");
    expect(b).toBe("192.0.2.3");
    expect(c).toBe("198.51.100.1");
    expect(m.maskV4("172.16.40.2")).toBe(a);                       // stable
    expect(m.maskV4("10.10.111.2")).not.toBe(a);                    // same last octet, other /24: no overlap
  });

  it("never gives two different addresses the same stand-in, over more than the three documentation /24s", () => {
    const m = new Masker();
    const seen = new Map<string, string>();
    for (let a = 1; a <= 3; a++) for (let b = 0; b < 40; b++) for (const d of [1, 2, 254]) {
      const real = `10.${a}.${b}.${d}`;
      const fake = m.maskV4(real);
      expect(seen.has(fake) && seen.get(fake) !== real).toBe(false);
      seen.set(fake, real);
    }
    expect(seen.size).toBe(3 * 40 * 3);
  });

  it("leaves what is no address of anybody alone", () => {
    const m = new Masker();
    for (const same of ["0.0.0.0", "127.0.0.1", "255.255.255.0", "224.0.0.18", "999.1.1.1"]) expect(m.maskV4(same)).toBe(same);
  });

  it("maps IPv6 into 2001:db8::/32, one /64 per real /64, and keeps link-local local", () => {
    const m = new Masker();
    const a = m.maskV6("2a02:810d:1:2::10");
    const b = m.maskV6("2a02:810d:1:2::11");
    const other = m.maskV6("2a02:810d:1:3::10");
    expect(a).toBe("2001:db8:1::1");
    expect(b).toBe("2001:db8:1::2");
    expect(other).toBe("2001:db8:2::1");
    expect(m.maskV6("2a02:810d:1:2::")).toBe("2001:db8:1::");
    expect(m.maskV6("2a02:810d:1:2::10")).toBe(a);
    expect(m.maskV6("fe80::1234:5678")).toBe("fe80::1");
    expect(m.maskV6("::1")).toBe("::1");
    expect(m.maskV6("not an address")).toBe("not an address");
  });

  it("parses IPv6 strictly", () => {
    expect(parseIPv6("2001:db8::1")).toEqual([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]);
    expect(parseIPv6("1:2:3:4:5:6:7:8")).toEqual([1, 2, 3, 4, 5, 6, 7, 8]);
    for (const bad of ["12:34:56", "aa:bb:cc:dd:ee:ff", "1::2::3", ":::", "12345::1", "g::1"]) expect(parseIPv6(bad)).toBeNull();
  });

  it("maps MAC addresses to the documentation range", () => {
    const m = new Masker();
    expect(m.maskMac("AA:BB:CC:DD:EE:01")).toBe("00:00:5e:00:53:00");
    expect(m.maskMac("aa-bb-cc-dd-ee-01")).toBe("00:00:5e:00:53:00");   // same device, other spelling
    expect(m.maskMac("aa:bb:cc:dd:ee:02")).toBe("00:00:5e:00:53:01");
  });
});

describe("Masker: text", () => {
  it("replaces every kind inside a sentence and nothing else", () => {
    const m = new Masker();
    const text = "fw lan 172.16.40.2 and 2a02:810d:1:2::10 reach mail.corp-example.de via aa:bb:cc:dd:ee:ff, mail admin@corp-example.de at 12:34:56 on 2026-12-16 (v26.7.10.2.5 config.xml)";
    const out = m.maskText(text);
    expect(out).toContain("192.0.2.2");
    expect(out).toContain("2001:db8:1::1");
    expect(out).toContain("host-01.example.net");
    expect(out).toContain("00:00:5e:00:53:00");
    expect(out).toContain("user-01@example.net");
    expect(out).toContain("12:34:56 on 2026-12-16");                // time and date are not addresses
    expect(out).toContain("config.xml");                           // a file name is not a domain
    expect(out).toContain("26.7.10.2.5");                          // five numbers are a version, not an address
    for (const leak of ["172.16.40.2", "2a02", "corp-example", "aa:bb"]) expect(out).not.toContain(leak);
  });

  it("is deterministic and idempotent on its own output for addresses", () => {
    const a = new Masker();
    const b = new Masker();
    const text = "10.1.1.1, 10.1.1.2/24 and 10.2.2.2 talk to www.kunde.de";
    expect(a.maskText(text)).toBe(b.maskText(text));
    expect(a.maskText(a.maskText(text))).not.toContain("10.1.1");
    expect(a.maskText("example.net opnexus.dev docs.opnexus.dev localhost")).toBe("example.net opnexus.dev docs.opnexus.dev localhost");
  });

  it("keeps a period after an address and an address inside brackets and a port", () => {
    const m = new Masker();
    expect(m.maskText("see 10.0.0.1.")).toBe("see 192.0.2.1.");
    expect(m.maskText("[2001:abcd::5]:443")).toBe("[2001:db8:1::1]:443");
    expect(m.maskText("10.0.0.1:8443,10.0.0.2")).toBe("192.0.2.1:8443,192.0.2.2");
  });

  it("returns short and empty text unchanged", () => {
    const m = new Masker();
    expect(m.maskText("")).toBe("");
    expect(m.maskText("ab")).toBe("ab");
  });
});

describe("Masker: names", () => {
  it("replaces a firewall name wherever it appears once an answer has named it, longest name first, whole words only", () => {
    const m = new Masker();
    const out = m.maskValue({
      note: "fw-berlin-2 lost its partner fw-berlin and fw-berlin-20 is fine; fw-berlin.corp.kunde.de too",
      hosts: [{ id: "1", name: "fw-berlin", base_url: "https://10.0.0.1", status: "online" }, { id: "2", name: "fw-berlin-2", base_url: "https://10.0.0.2", status: "online" }],
    });
    expect(out.hosts[0].name).toBe("fw-01");
    expect(out.hosts[1].name).toBe("fw-02");
    expect(out.hosts[0].base_url).toBe("https://192.0.2.1");
    expect(out.note).toContain("fw-02 lost its partner fw-01");
    expect(out.note).toContain("fw-berlin-20 is fine");              // a longer name is not a use of a shorter one
    expect(out.note).not.toContain("kunde");
  });

  it("recognises the dashboard's host rows (name next to a CARP role) and host_name fields", () => {
    const m = new Masker();
    const out = m.maskValue({ hosts: [{ id: "a", name: "kunde-fw", status: "online", carp_status: "MASTER", cluster_name: null }], recent: [{ host_name: "kunde-fw", message: "kunde-fw restarted" }] });
    expect(out.hosts[0].name).toBe("fw-01");
    expect(out.recent[0].host_name).toBe("fw-01");
    expect(out.recent[0].message).toBe("fw-01 restarted");
    expect(out.hosts[0].carp_status).toBe("MASTER");
  });

  it("replaces accounts and e-mail addresses in account fields, keeps system actors and roles", () => {
    const m = new Masker();
    const out = m.maskValue({ username: "julian", role: "admin", actor: "system", created_by: "maria@corp.example", log: "julian changed it" });
    expect(out.username).toBe("user-01");
    expect(out.role).toBe("admin");
    expect(out.actor).toBe("system");
    expect(out.created_by).toBe("user-02@example.net");
    expect(out.log).toBe("user-01 changed it");
  });

  it("keeps identifiers, versions and enumerations untouched and masks object keys", () => {
    const m = new Masker();
    const out = m.maskValue({ id: "0b0a1c52-7e6c-4a84-9c43-1b6d2f4d1f10", host_id: "x", version: "26.7.10.2", status: "online", "10.0.0.5": "gateway", permissions: ["hosts.read", "notifications.read"] });
    expect(out.id).toBe("0b0a1c52-7e6c-4a84-9c43-1b6d2f4d1f10");
    expect(out.version).toBe("26.7.10.2");
    expect(out.permissions).toEqual(["hosts.read", "notifications.read"]);
    expect(Object.keys(out)).toContain("192.0.2.5");
    expect(Object.keys(out)).not.toContain("10.0.0.5");
  });

  it("does not change its input and passes numbers, booleans and null through", () => {
    const m = new Masker();
    const input = { ip: "10.0.0.1", n: 5, ok: true, nothing: null, list: [1, "10.0.0.1"] };
    const copy = JSON.parse(JSON.stringify(input));
    const out = m.maskValue(input);
    expect(input).toEqual(copy);
    expect(out).toEqual({ ip: "192.0.2.1", n: 5, ok: true, nothing: null, list: [1, "192.0.2.1"] });
  });

  it("two different real names never share one stand-in", () => {
    const m = new Masker();
    const names = Array.from({ length: 120 }, (_, i) => `site-${i}-fw`);
    const fakes = names.map((n) => m.maskHostName(n));
    expect(new Set(fakes).size).toBe(names.length);
    expect(m.maskHostName("SITE-3-FW")).toBe(fakes[3]);               // case does not make a new one
  });

  it("restores its tables from an exported state, so a reload keeps the stand-ins", () => {
    const first = new Masker();
    first.maskValue({ name: "alpha-fw", base_url: "https://10.5.5.5" });
    const second = new Masker(JSON.parse(JSON.stringify(first.exportState())));
    expect(second.maskText("alpha-fw at 10.5.5.5")).toBe("fw-01 at 192.0.2.5");
  });
});

describe("the switch", () => {
  beforeEach(() => resetPresentationForTests());
  afterEach(() => resetPresentationForTests());

  it("returns answers and texts unchanged while the mode is off", () => {
    const data = { ip: "10.0.0.1", name: "x", base_url: "https://10.0.0.1" };
    expect(isPresentationActive()).toBe(false);
    expect(maskResponse(data)).toBe(data);                           // the very same object: nothing was copied or changed
    expect(maskDisplayText("10.0.0.1")).toBe("10.0.0.1");
    expect(sessionStorage.getItem(PRESENTATION_MAP_KEY)).toBeNull();
  });

  it("masks while on, keeps the same stand-ins across calls and across a new page load, and forgets them when turned off", () => {
    setPresentationActive(true);
    expect(maskResponse({ ip: "10.0.0.1" })).toEqual({ ip: "192.0.2.1" });
    expect(maskDisplayText("10.0.0.2 and 10.0.0.1")).toBe("192.0.2.2 and 192.0.2.1");
    expect(sessionStorage.getItem(PRESENTATION_MAP_KEY)).toContain("192.0.2");
    setPresentationActive(false);
    expect(sessionStorage.getItem(PRESENTATION_MAP_KEY)).toBeNull();
    expect(maskResponse({ ip: "10.0.0.1" })).toEqual({ ip: "10.0.0.1" });
  });

  it("masks the server address in the redirect address of the single sign-on (U3b: it is shown on the settings page)", () => {
    const uri = "https://172.16.40.34/api/auth/oidc/callback";
    expect(maskDisplayText(uri)).toBe(uri);                                    // off: as it is
    setPresentationActive(true);
    expect(maskDisplayText(uri)).toBe("https://192.0.2.34/api/auth/oidc/callback");
    setPresentationActive(false);
  });

  it("refuses everything that is not a read, except signing in and out", () => {
    expect(isBlockedInPresentation(undefined, "/hosts")).toBe(false);
    expect(isBlockedInPresentation("GET", "/hosts")).toBe(false);
    for (const method of ["POST", "PUT", "PATCH", "DELETE", "post"]) expect(isBlockedInPresentation(method, "/hosts/1")).toBe(true);
    expect(isBlockedInPresentation("POST", "/auth/logout")).toBe(false);
    expect(isBlockedInPresentation("POST", "/auth/login")).toBe(false);
    expect(isBlockedInPresentation("POST", "/auth/2fa/enable")).toBe(true);
    expect(isBlockedInPresentation("POST", "/auth/loginx")).toBe(true);
  });

  it("the shortcut is Alt+Shift+P and nothing that types a letter", () => {
    const e = { altKey: true, shiftKey: true, ctrlKey: false, metaKey: false, code: "KeyP", repeat: false };
    expect(isPresentationShortcut(e)).toBe(true);
    expect(isPresentationShortcut({ ...e, altKey: false })).toBe(false);
    expect(isPresentationShortcut({ ...e, shiftKey: false })).toBe(false);
    expect(isPresentationShortcut({ ...e, ctrlKey: true })).toBe(false);
    expect(isPresentationShortcut({ ...e, repeat: true })).toBe(false);
    expect(isPresentationShortcut({ ...e, code: "KeyO" })).toBe(false);
  });
});


// ── P12: the review findings of the presentation mode ─────────────────────────────────────────────────────────────────────

describe("M1: names learned from the answers do not spoil enumerations, products and short words", () => {
  it("keeps the scope of a token, the key of a role and the permission names although the account is called admin", () => {
    const m = new Masker();
    const out = m.maskValue({
      me: { username: "admin", role: "admin" },
      tokens: [{ name: "ci", scope: "admin", owner: "admin" }, { name: "ro", scope: "read", owner: "admin" }],
      roles: [{ key: "admin", name: "Administrator", tier: "admin" }, { key: "operator", name: "operator" }],
      denied: { who: "admin", level: "admin", permission: "users.manage" },
    });
    expect(out.tokens.map((t) => t.scope)).toEqual(["admin", "read"]);
    expect(out.roles[0].key).toBe("admin");
    expect(out.roles[0].tier).toBe("admin");
    expect(out.denied).toEqual({ who: "admin", level: "admin", permission: "users.manage" });
    expect(out.tokens[0].owner).toBe("user-01");                    // the field that NAMES the account is still replaced as a whole
    expect(out.me.username).toBe("user-01");
  });

  it("does not turn the product name or default words into a firewall in free text, but still replaces the field that names the firewall", () => {
    const m = new Masker();
    const out = m.maskValue({ hostname: "OPNsense", host_name: "OPNsense", text: "OPNsense 26.7 is available, admin and root and localhost stay words", user: "root" });
    expect(out.text).toBe("OPNsense 26.7 is available, admin and root and localhost stay words");
    expect(out.host_name).toMatch(/^fw-\d\d$/);
    expect(out.user).toBe("user-01");
  });

  it("learns names only from four characters on", () => {
    const m = new Masker();
    m.maskValue({ username: "bob", host_name: "fw1", other: "ann" });
    expect(m.maskText("bob and fw1 and ann")).toBe("bob and fw1 and ann");
    m.maskValue({ username: "bobby", host_name: "fw-kunde" });
    expect(m.maskText("bobby uses fw-kunde")).toBe("user-02 uses fw-02");
  });

  it("a stored table from before the change does not make the old short names searched for again", () => {
    const m = new Masker({ host: { fw1: "fw-01", opnsense: "fw-02" }, user: { admin: "user-01", julian: "user-02" } });
    expect(m.maskText("fw1 OPNsense admin julian")).toBe("fw1 OPNsense admin user-02");
  });

  it("replaces the `hostname` of a device in its own field only and never searches for it in other text", () => {
    const m = new Masker();
    const out = m.maskValue({
      leases: [{ address: "10.0.0.5", hostname: "printer-lobby", note: "printer-lobby asked" }, { address: "10.0.0.6", hostname: "www" }],
      dns: [{ hostname: "mail", description: "mail relay for the www pool" }],
    });
    expect(out.leases[0].hostname).toBe("device-01");
    expect(out.leases[1].hostname).toBe("device-02");
    expect(out.leases[0].note).toBe("printer-lobby asked");          // free text is not searched for it (the review's complaint)
    expect(out.dns[0].description).toBe("mail relay for the www pool");
    expect(out.leases[0].address).toBe("192.0.2.5");
    expect(m.maskDeviceName("PRINTER-LOBBY")).toBe("device-01");     // case does not make a new one
    expect(Object.keys(m.exportState().host)).toEqual([]);          // not in the table of firewalls
  });
});

describe("N-2: identifiers of people and devices, links and cluster names", () => {
  it("masks client ids, chat ids, room ids and duids but keeps the technical keys", () => {
    const m = new Masker();
    const uuid = "0b0a1c52-7e6c-4a84-9c43-1b6d2f4d1f10";
    const out = m.maskValue({
      id: uuid, host_id: uuid, rule_id: "42", cluster_id: "a".repeat(32),
      client_id: "01:aa:bb:cc:dd:ee:ff", duid: "00:01:00:01:2a:b3:c4:d5:aa:bb:cc:dd:ee:ff", chat_id: "-1001234567", room_id: "!abc:homeserver.tld", device_id: "phone-of-maria",
      peer_id: "01:aa:bb:cc:dd:ee:00", user_id: uuid,
    });
    for (const key of ["id", "host_id", "rule_id", "cluster_id", "user_id"] as const) expect(out[key]).toBe({ id: uuid, host_id: uuid, rule_id: "42", cluster_id: "a".repeat(32), user_id: uuid }[key]);
    expect(out.client_id).toMatch(/^id-\d\d$/);
    expect(out.duid).toMatch(/^id-\d\d$/);
    expect(out.chat_id).toMatch(/^id-\d\d$/);
    expect(out.room_id).toMatch(/^id-\d\d$/);
    expect(out.device_id).toMatch(/^id-\d\d$/);
    expect(new Set([out.client_id, out.duid, out.chat_id, out.room_id, out.device_id]).size).toBe(5);
    expect(out.peer_id).toMatch(/^id-\d\d$/);                        // any other `_id` that is not a technical value (UUID, number, digest) gets a stand-in too
    expect(JSON.stringify(out)).not.toMatch(/aa:bb|homeserver|1001234567|maria/);
    expect(m.maskValue({ client_id: "01:AA:BB:CC:DD:EE:FF" }).client_id).toBe(out.client_id);    // the same real value, the same stand-in
    // a chat id of a private chat is a plain positive number: it would look like a technical key, but the field NAMES a person's chat
    const numeric = m.maskValue({ chat_id: "123456789", rule_id: "123456789" });
    expect(numeric.chat_id).toMatch(/^id-\d\d$/);
    expect(numeric.rule_id).toBe("123456789");
  });

  it("masks the query of a link that carries a real address or name and leaves a plain link alone", () => {
    const m = new Masker();
    m.maskValue({ name: "fw-kunde", base_url: "https://10.0.0.1", carp_status: "MASTER" });
    const out = m.maskValue({
      results: [
        { href: "/addresses?q=10.1.2.3", link: "/network/dns?host=0b0a1c52-7e6c-4a84-9c43-1b6d2f4d1f10&q=www.kunde.de" },
        { href: "/hosts/0b0a1c52-7e6c-4a84-9c43-1b6d2f4d1f10", link: "/rules?tab=all&q=fw-kunde#top" },
      ],
    });
    expect(out.results[0].href).toBe("/addresses?q=198.51.100.3");
    expect(out.results[0].link).toBe("/network/dns?host=0b0a1c52-7e6c-4a84-9c43-1b6d2f4d1f10&q=host-01.example.net");
    expect(out.results[1].href).toBe("/hosts/0b0a1c52-7e6c-4a84-9c43-1b6d2f4d1f10");
    expect(out.results[1].link).toBe("/rules?tab=all&q=fw-01#top");
    expect(JSON.stringify(out)).not.toMatch(/10\.1\.2|kunde/);
  });

  it("masks cluster names as their own kind, also inside cluster objects and free text, and keeps one stand-in per name", () => {
    const m = new Masker();
    const out = m.maskValue({
      hosts: [{ id: "a", name: "fw-a", base_url: "https://10.0.0.1", cluster_name: "Kunde-Nord" }, { id: "b", name: "fw-b", base_url: "https://10.0.0.2", cluster_name: "Kunde-Nord" }],
      clusters: [{ name: "Kunde-Nord", hosts: ["fw-a", "fw-b"] }, { name: "Kunde-Sued", members: [] }],
      alarm: { problem_type: "rule_drift", context: { cluster_name: "Kunde-Sued", text: "drift in Kunde-Nord" } },
    });
    expect(out.hosts[0].cluster_name).toBe("cluster-01");
    expect(out.hosts[1].cluster_name).toBe("cluster-01");
    expect(out.clusters.map((c) => c.name)).toEqual(["cluster-01", "cluster-02"]);
    expect(out.alarm.context.cluster_name).toBe("cluster-02");
    expect(out.alarm.context.text).toBe("drift in cluster-01");
    expect(JSON.stringify(out)).not.toContain("Kunde");
    expect(out.hosts[0].name).toBe("fw-01");                       // firewalls keep their own kind
  });
});

describe("N-3: other tabs, the stand-in table and signing out", () => {
  beforeEach(() => resetPresentationForTests());
  afterEach(() => resetPresentationForTests());

  it("another tab that switches the mode makes this tab load again at once", () => {
    const reload = vi.fn();
    const real = window.location;
    Object.defineProperty(window, "location", { configurable: true, value: { ...real, reload } });
    const stop = reloadOnPresentationChange();
    try {
      window.dispatchEvent(new StorageEvent("storage", { key: PRESENTATION_STORAGE_KEY, newValue: "1" }));
      expect(reload).toHaveBeenCalledTimes(1);
      window.dispatchEvent(new StorageEvent("storage", { key: PRESENTATION_STORAGE_KEY, newValue: null }));       // switched off
      expect(reload).toHaveBeenCalledTimes(2);
      window.dispatchEvent(new StorageEvent("storage", { key: "opnexus-theme", newValue: "dark" }));              // another setting: nothing
      expect(reload).toHaveBeenCalledTimes(2);
      stop();
      window.dispatchEvent(new StorageEvent("storage", { key: PRESENTATION_STORAGE_KEY, newValue: "1" }));
      expect(reload).toHaveBeenCalledTimes(2);                                                                    // no longer listening
    } finally {
      stop();
      Object.defineProperty(window, "location", { configurable: true, value: real });
    }
  });

  it("forgets the table of real values and stand-ins when the session ends, and starts a new one afterwards", () => {
    setPresentationActive(true);
    expect(maskResponse({ ip: "10.9.9.9" })).toEqual({ ip: "192.0.2.9" });
    expect(sessionStorage.getItem(PRESENTATION_MAP_KEY)).toContain("10.9.9");           // the table holds the real prefix: that is what must not stay
    forgetPresentationMap();
    expect(sessionStorage.getItem(PRESENTATION_MAP_KEY)).toBeNull();
    expect(isPresentationActive()).toBe(true);                                          // the mode itself is the person's choice and stays
    expect(maskResponse({ ip: "10.7.7.7" })).toEqual({ ip: "192.0.2.7" });             // a new table: the first prefix is the first stand-in again
    expect(sessionStorage.getItem(PRESENTATION_MAP_KEY)).not.toContain("10.9.9");
  });
});

describe("N4: reading POSTs pass, everything else that is not a GET is still refused", () => {
  it("allows the previews, the diagnostics and the re-reads", () => {
    for (const path of [
      "/hosts/h1/network/changes/preview", "/hosts/h1/network/batches/preview", "/hosts/h1/ha-sync/restart/preview", "/hosts/h1/dhcp/leases/delete/preview",
      "/hosts/h1/maintenance/preview", "/hosts/h1/maintenance/carp-preview", "/hosts/h1/maintenance/check-updates", "/hosts/h1/restore/preview", "/hosts/h1/rule-cleanup/preview",
      "/hosts/h1/diagnostics/dns", "/hosts/h1/diagnostics/ping", "/hosts/h1/diagnostics/portprobe", "/hosts/h1/diagnostics/traceroute", "/dns/resolve", "/hosts/h1/dns/refresh",
      "/hosts/h1/dns/blocklist-test", "/compliance/check", "/hosts/h1/compliance/check", "/groups/g1/preview", "/blueprint-runs/r1/preview", "/rollouts/plans/p1/preview", "/config/import/plan",
    ]) {
      expect(isBlockedInPresentation("POST", path), path).toBe(false);
      expect(isReadOnlyPost(path)).toBe(true);
    }
    expect(isBlockedInPresentation("POST", "/hosts/h1/network/changes/preview?x=1")).toBe(false);
  });

  it("still refuses the writes next to them, other verbs on the same paths and look-alike paths", () => {
    for (const path of [
      "/hosts/h1/network/changes", "/hosts/h1/network/batches", "/hosts/h1/ha-sync/restart", "/hosts/h1/dhcp/leases/delete", "/hosts/h1/maintenance/execute",
      "/rollouts/plans/p1/start", "/rollouts/plans/p1/activate", "/hosts/h1/restore", "/notifications/mutes", "/notifications/problems/p1/ack", "/notifications/test", "/approvals",
      "/hosts/h1/network/changes/preview/x", "/hosts/h1/network/changes/previewx", "/x/hosts/h1/network/changes/preview", "/hosts/h1/h2/network/changes/preview",
    ]) expect(isBlockedInPresentation("POST", path), path).toBe(true);
    for (const verb of ["PUT", "PATCH", "DELETE"]) expect(isBlockedInPresentation(verb, "/hosts/h1/network/changes/preview")).toBe(true);
  });

  it("calls a permission a write unless it is a read or the lease read", () => {
    for (const p of ["hosts.read", "notifications.read", "audit.read", "hosts.leases"]) expect(isWritePermission(p), p).toBe(false);
    for (const p of ["notifications.ack", "hosts.operate", "hosts.prepare", "policy.write", "settings.write", "system.update"]) expect(isWritePermission(p), p).toBe(true);
  });
});

describe("Masker: firewall names the first page shows (live test B, F1/F2)", () => {
  // The real answer of GET /api/audit?group=operation: the firewalls of an operation are small {id, name} objects, no base_url, no cluster name.
  const audit = {
    total: 3, offset: 0, limit: 50,
    items: [
      { correlation_id: "c1", actor: "julian", kind: "network", action: "update", entity_id: "e1", entity_name: "LAN rule", hosts: [{ id: "11111111-1111-1111-1111-111111111111", name: "kunde-fw-1" }], result: "success", message: null },
      { correlation_id: "c2", actor: "julian", kind: "host", action: "delete", entity_id: "e2", entity_name: "geloescht-fw", hosts: [{ id: null, name: "geloescht-fw" }], result: "success", message: "geloescht-fw removed" },
      { correlation_id: "c3", actor: "julian", kind: "user", action: "create", entity_id: "e3", entity_name: "anna.meier", hosts: [], result: "success", message: null },
    ],
  };

  it("replaces the {id, name} firewalls of an operation although no page has named them before", () => {
    const out = new Masker().maskValue(audit);
    expect(out.items[0].hosts[0]).toEqual({ id: "11111111-1111-1111-1111-111111111111", name: "fw-01" });
    expect(out.items[1].hosts[0]).toEqual({ id: null, name: "fw-02" });
    expect(JSON.stringify(out)).not.toMatch(/kunde-fw|geloescht/);
  });

  it("replaces the entity of a host row and of an account row by its kind, and leaves the name of any other entity alone", () => {
    const out = new Masker().maskValue(audit);
    expect(out.items[1].entity_name).toBe("fw-02");
    expect(out.items[2].entity_name).toBe("user-02");       // user-01 is the actor
    expect(out.items[0].entity_name).toBe("LAN rule");
    expect(out.items[1].message).toBe("fw-02 removed");        // learned from the same answer, in either order
  });

  it("replaces the firewall names of the network list of the address page (hosts is a list of strings)", () => {
    const out = new Masker().maskValue({ networks: [{ network: "192.0.2.0/24", hosts: ["test-fw-3", "test-fw-1"], wan: false }, { network: "10.1.2.0/24", hosts: ["test-fw-3"] }] });
    expect(out.networks[0].hosts).toEqual(["fw-01", "fw-02"]);
    expect(out.networks[1].hosts).toEqual(["fw-01"]);
    expect(JSON.stringify(out)).not.toContain("test-fw");
  });

  it("replaces firewall and cluster names in the hint parameters of the address conflicts", () => {
    const answer = {
      conflicts: [
        { id: "addr.same_ip_two_macs_in_cluster", severity: "warning", host_ids: ["a", "b"], params: { cluster: "test-ha", address: "10.1.2.3", hosts: ["test-fw-1", "test-fw-2"], macs: 2 } },
        { id: "addr.same_ip_two_macs_on_firewall", severity: "warning", host_ids: ["a"], params: { address: "10.1.2.3", host: "test-fw-1", macs: 2 } },
        { id: "addr.reservation_is_firewall_address", severity: "warning", host_ids: ["a"], params: { address: "10.1.2.1", host: "test-fw-1", firewall: "test-fw-2" } },
        { id: "dns.name_collision", severity: "info", host_ids: [], params: { host: "test-fw-3", name: "printer.kunde.de" } },
      ],
      personal_data_included: true,
      sources: [{ host_id: "a", host_name: "test-fw-1", fetched_at: null, isc_state: "none", isc_backup_at: null, error: null }],
    };
    const out = new Masker().maskValue(answer) as { conflicts: { params: { cluster?: string; macs?: number; host?: string; hosts?: string[] } }[]; sources: { host_name: string }[] };
    const text = JSON.stringify(out);
    for (const leak of ["test-ha", "test-fw", "kunde", "10.1.2"]) expect(text).not.toContain(leak);
    expect(out.conflicts[0].params.cluster).toBe("cluster-01");
    expect(out.conflicts[0].params.macs).toBe(2);
    // the same firewall is the same stand-in on every line, wherever it is named
    expect(out.conflicts[1].params.host).toBe(out.sources[0].host_name);
    expect(out.conflicts[0].params.hosts?.[0]).toBe(out.sources[0].host_name);
  });

  it("replaces the firewalls of the lease search and of the cluster comparisons, but not the sections that could not be read", () => {
    const out = new Masker().maskValue({ hits: [], truncated: false, unavailable: ["test-fw-2"], throttled: ["test-fw-3"] });
    expect(out.unavailable).toEqual(["fw-01"]);
    expect(out.throttled).toEqual(["fw-02"]);
    const sections = new Masker().maskValue({ host_name: "test-fw-1", unavailable: ["kea", "dnsmasq"], dns: [] });
    expect(sections.unavailable).toEqual(["kea", "dnsmasq"]);
    const drift = new Masker().maskValue({ name: "test-ha", hosts: ["test-fw-1", "test-fw-2"], compared: ["test-fw-1"], unreachable: ["test-fw-2"] });
    expect(drift).toEqual({ name: "cluster-01", hosts: ["fw-01", "fw-02"], compared: ["fw-01"], unreachable: ["fw-02"] });
  });

  it("replaces firewall names of the plugin and IDS findings and keeps ids of host lists as they are", () => {
    const out = new Masker().maskValue({ findings: [{ kind: "ids_off", cluster_name: "test-ha", host_ids: ["11111111-1111-1111-1111-111111111111"], host_names: ["test-fw-1", "test-fw-2"] }], hosts: ["11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222"] });
    expect(out.findings[0]).toMatchObject({ cluster_name: "cluster-01", host_names: ["fw-01", "fw-02"], host_ids: ["11111111-1111-1111-1111-111111111111"] });
    expect(out.hosts).toEqual(["11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222"]);
  });

  it("replaces the firewalls named in the context of an alarm", () => {
    const out = new Masker().maskValue({ context: { request_id: "x", firewalls: ["test-fw-1", "test-fw-2"], requested_by: "bob" } });
    expect(out.context.firewalls).toEqual(["fw-01", "fw-02"]);
  });

  it("does not turn the interface map of a variable role or the name of an interface into a firewall", () => {
    const out = new Masker().maskValue({ roles: [{ name: "wan", hosts: { "11111111-1111-1111-1111-111111111111": "igb0" } }], interface: { name: "lan" } });
    expect(out.roles[0]).toEqual({ name: "wan", hosts: { "11111111-1111-1111-1111-111111111111": "igb0" } });
    expect(out.interface.name).toBe("lan");
  });
});

describe("primeHostNames", () => {
  beforeEach(() => { resetPresentationForTests(); setPresentationActive(true); });
  afterEach(() => resetPresentationForTests());

  it("learns the firewalls of the instance once, so their names in a sentence of the first page are replaced", async () => {
    const load = vi.fn(async () => [{ id: "1", name: "kunde-fw-7", base_url: "https://10.9.8.7", cluster_name: "kunde-ha" }]);
    await primeHostNames(load);
    await primeHostNames(load);
    expect(load).toHaveBeenCalledTimes(1);
    expect(maskResponse({ message: "Deploy to kunde-fw-7 in kunde-ha finished" }).message).toBe("Deploy to fw-01 in cluster-01 finished");
  });

  it("stays quiet when the list cannot be read (not signed in) and does not try again within a few seconds", async () => {
    const load = vi.fn(async () => { throw new Error("hosts 401"); });
    await primeHostNames(load);
    await primeHostNames(load);
    expect(load).toHaveBeenCalledTimes(1);
    expect(maskResponse({ message: "kunde-fw-7" }).message).toBe("kunde-fw-7");   // nothing known: the field rules still apply to named fields
  });

  it("reads nothing while the mode is off", async () => {
    setPresentationActive(false);
    const load = vi.fn(async () => []);
    await primeHostNames(load);
    expect(load).not.toHaveBeenCalled();
  });
});
