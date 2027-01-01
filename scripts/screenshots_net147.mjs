// Fabricated demo data for the 1.47 documentation screenshots: firewall accounts and groups (with the secret dialogs), categories, IDS/IPS profiles and
// roll-outs in waves, baselines, scheduled reports, plugin jobs, the dashboard with its new cards, Settings > Approvals / Git export, the roll-out of
// settings (tunables, syslog) and the NPTv6 tab. Used by scripts/generate_website_screenshots.mjs (like screenshots_net144.mjs and screenshots_net146.mjs).
// Everything here is invented: documentation address ranges only (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32), example.com names, the demo
// firewalls fw-edge-a and so on. Nothing is read from a real firewall. A password, a one-time seed or an API key shown in a picture is visibly fake
// ("DEMO-..."). The handler answers the GET calls of the pages and the few POST calls whose answer a page shows (a preview, a one-time reveal); the generator
// answers them in the page, nothing leaves the browser.

const MIN = 60000, HOUR = 3600000, DAY = 86400000;

/** Every right of the built-in administrator (the catalogue of backend/app/permissions.py). The dashboard scenes hold less on purpose, to show the lock. */
export const DEMO_PERMISSIONS_147 = [
  "accounts.deploy", "accounts.write", "approvals.decide", "approvals.read", "approvals.request", "audit.export", "audit.read", "backups.baseline", "backups.download",
  "backups.read", "backups.run", "backups.settings", "certificates.deploy", "certificates.read", "certificates.write", "config.apply", "config.export", "governance.read",
  "ha.manage", "ha.status", "hosts.accounts", "hosts.gui", "hosts.leases", "hosts.manage", "hosts.operate", "hosts.prepare", "hosts.read", "ids.deploy", "ids.write",
  "logs.read", "logs.settings", "maintenance.execute", "maintenance.plan", "maintenance.read", "metrics.read", "notifications.ack", "notifications.read",
  "policy.cleanup", "policy.deploy", "policy.read", "policy.recertify", "policy.write", "reports.plan", "reports.read", "roles.manage", "security.check", "security.read",
  "settings.read", "settings.view", "settings.write", "system.read", "system.status", "system.update", "system_settings.read", "tokens.manage", "users.manage", "users.read",
  "vpn.deploy", "vpn.read", "vpn.write",
];

/** The shots this module answers for. For any other shot every call is left to the other modules. */
export const SHOTS_147 = new Set([
  "acc-list", "acc-detail", "acc-rollout", "acc-fleet", "acc-groups", "acc-secret-password", "acc-secret-otp", "acc-secret-apikey", "acc-reveal-otp", "acc-reveal-apikey",
  "cat-list", "cat-rules", "cat-editor",
  "ids-overview", "ids-profiles", "ids-profile", "ids-waves", "ids-plan", "ids-rollout-review", "ids-rollout-running",
  "bl-overview", "bl-host", "bl-fix", "bl-history",
  "rep-schedules", "rep-dialog", "rep-recert",
  "plug-jobs", "plug-install", "plug-lock",
  "dash-cards", "dash-customize",
  "set-approvals", "set-git", "setroll-matrix", "setroll-dialog", "setroll-running",
  "nat-npt",
]);

export function buildNet147(lang, d, now, net144) {
  const L = (de, en) => (lang === "de" ? de : en);
  const iso = (ms = 0) => new Date(now - ms).toISOString();
  const ahead = (ms) => new Date(now + ms).toISOString();
  const [edgeA, edgeB, dcA, dcB, muc, ham] = d.hosts;
  const uid = (p, n) => `${p}000000-0000-4000-8000-${String(n).padStart(12, "0")}`;
  const GRP = { dc: "g-dc", edge: "g-edge", branch: "g-branch" };
  const ALL_GROUPS = [GRP.dc, GRP.edge, GRP.branch];
  const counts = (targets, o = {}) => ({ targets, active_targets: targets, changes: 0, pending: 0, errors: 0, retained: 0, ...o });

  // =====================================================================================================================================
  // 1. Firewall accounts and groups
  // =====================================================================================================================================
  const fwDep = (h, status = "success", o = {}) => ({
    host_id: h.id, host_name: h.name, status, message: null, revert_deadline: status === "pending" ? ahead(150000) : null,
    password_state: "set", password_set_at: iso(9 * DAY), password_set_by: "admin", otp_state: "none", otp_set_at: null, ensure: "present", ...o,
  });
  const grpDep = (h, status = "success") => ({ host_id: h.id, host_name: h.name, status, message: null, revert_deadline: null });
  const GROUP_ADMINS = uid("f1", 1), GROUP_OPS = uid("f1", 2), GROUP_MON = uid("f1", 3);
  const key = (type, fingerprint, comment) => ({ type, fingerprint, comment });
  const acc = (n, o) => ({
    id: uid("a1", n), username: "", full_name: "", email: "", comment: "", disabled: false, expires: null, shell: "/bin/sh", privileges: [], admin_group: false,
    memberships_managed: true, ssh_keys_managed: true, ssh_keys: [], group_ids: [], ensure: "present", target_host_ids: [], target_group_ids: [], needs_review: false,
    adopted_from_host_id: null, created_at: iso(60 * DAY), updated_at: iso(2 * DAY), effective_host_ids: [], workflow_state: "synced", workflow_counts: counts(0), deployments: [], ...o,
  });
  const onHosts = (hosts, status = "success", extra = {}) => hosts.map((h) => fwDep(h, status, extra));
  const fourHosts = [edgeA, edgeB, dcA, dcB], sixHosts = [edgeA, edgeB, dcA, dcB, muc, ham];
  const eff = (hosts) => hosts.map((h) => h.id);
  const skeller = acc(1, {
    username: "s.keller", full_name: "Sven Keller", email: "s.keller@example.com", comment: L("Netzwerk-Team, Bereitschaft", "Network team, on call"), privileges: ["page-all"], admin_group: true,
    ssh_keys: [key("ssh-ed25519", "SHA256:Zk3Rm0eV7qfT1u9HqJcL2nXw8bYdA5oPsGhE4iUvK6M", "s.keller@laptop"), key("ssh-ed25519", "SHA256:Qp8WnT2yLd5aRb0cXe7fJm4uHgVs9iKoZtN1xYvB3Ew", "s.keller@yubikey")],
    group_ids: [GROUP_ADMINS], target_group_ids: [GRP.dc, GRP.edge], effective_host_ids: eff(fourHosts), workflow_counts: counts(4),
    deployments: onHosts(fourHosts, "success", { otp_state: "set", otp_set_at: iso(20 * DAY) }),
  });
  const ahuber = acc(2, {
    username: "a.huber", full_name: "Anja Huber", email: "a.huber@example.com", comment: L("Netzwerkbetrieb", "Network operations"),
    privileges: ["page-dashboard-all", "page-diagnostics-log", "page-status-interfaces", "page-firewall-rules"], group_ids: [GROUP_OPS], ssh_keys: [key("ssh-ed25519", "SHA256:Lm5Ty1bC9sPq2zXe4aRd7oWn0uHfVj8kGiN3xYtB6Ec", "a.huber@workstation")],
    target_group_ids: ALL_GROUPS, effective_host_ids: eff(sixHosts), workflow_counts: counts(6), deployments: onHosts(sixHosts, "success", { otp_state: "set", otp_set_at: iso(30 * DAY) }),
  });
  const backup = acc(3, {
    username: "backup-svc", full_name: L("Sicherungsdienst", "Backup service"), email: "", comment: L("Zieht nachts die Konfigurationen per API", "Pulls the configurations by API at night"),
    privileges: ["page-diagnostics-backup", "page-system-firmware"], shell: "/sbin/nologin", ssh_keys: [key("ssh-rsa", "SHA256:Nw6Vx2uD0aSt8pLe3cRb5yHq9oKfJm7gZiT4xWvB1Ea", "backup@srv-backup.example.com")],
    target_group_ids: ALL_GROUPS, effective_host_ids: eff(sixHosts), workflow_state: "draft", workflow_counts: counts(6, { changes: 5 }),
    deployments: onHosts([edgeA, edgeB, dcA, dcB, muc], "success", { password_state: "scrambled", password_set_by: null }),
  });
  const monitoring = acc(4, {
    username: "monitoring", full_name: L("Überwachung (nur lesen)", "Monitoring (read only)"), comment: L("Prometheus und Zabbix", "Prometheus and Zabbix"), privileges: ["page-dashboard-all", "page-status-interfaces"],
    shell: "/sbin/nologin", target_group_ids: ALL_GROUPS, effective_host_ids: eff(sixHosts), workflow_counts: counts(6),
    deployments: onHosts(sixHosts, "success", { password_state: "scrambled", password_set_by: null }),
  });
  const helpdesk = acc(5, {
    username: "helpdesk", full_name: "Helpdesk", email: "helpdesk@example.com", privileges: ["page-dashboard-all", "page-diagnostics-log"], needs_review: true, adopted_from_host_id: muc.id,
    target_host_ids: [muc.id, ham.id], effective_host_ids: eff([muc, ham]), workflow_state: "attention", workflow_counts: counts(2, { errors: 1 }),
    deployments: [fwDep(muc), fwDep(ham, "error", { message: "The firewall did not answer." })],
  });
  const contractor = acc(6, {
    username: "old-contractor", full_name: L("Externer Dienstleister", "External contractor"), email: "contractor@example.org", disabled: true, ensure: "absent", privileges: ["page-firewall-rules"],
    expires: iso(-DAY * 0).slice(0, 10), target_group_ids: [GRP.edge], effective_host_ids: eff([edgeA, edgeB]), workflow_state: "removing", workflow_counts: counts(2, { changes: 2 }),
    deployments: onHosts([edgeA, edgeB]),
  });
  const jnovak = acc(7, {
    username: "j.novak", full_name: "Jana Novak", email: "j.novak@example.com", privileges: ["page-dashboard-all"], group_ids: [GROUP_MON], workflow_state: "unassigned", workflow_counts: counts(0),
  });
  const accounts = [skeller, ahuber, backup, monitoring, helpdesk, contractor, jnovak];
  const grp = (id, o) => ({
    id, name: "", description: "", privileges: [], source_networks: [], target_host_ids: [], target_group_ids: [], ensure: "present", needs_review: false, adopted_from_host_id: null,
    created_at: iso(60 * DAY), updated_at: iso(5 * DAY), effective_host_ids: [], member_count: 0, workflow_state: "synced", workflow_counts: counts(0), deployments: [], ...o,
  });
  const fwGroups = [
    grp(GROUP_ADMINS, { name: "netadmins", description: L("Netzwerk-Administratoren", "Network administrators"), privileges: ["page-all"], source_networks: ["198.51.100.0/24", "2001:db8:0:10::/64"], target_group_ids: [GRP.dc, GRP.edge],
      effective_host_ids: eff(fourHosts), member_count: 1, workflow_counts: counts(4), deployments: fourHosts.map((h) => grpDep(h)) }),
    grp(GROUP_OPS, { name: "netops", description: L("Netzwerkbetrieb", "Network operations"), privileges: ["page-dashboard-all", "page-diagnostics-log", "page-status-interfaces"], target_group_ids: ALL_GROUPS,
      effective_host_ids: eff(sixHosts), member_count: 1, workflow_state: "pending", workflow_counts: counts(6, { pending: 2, changes: 2 }),
      deployments: sixHosts.map((h) => grpDep(h, h === muc || h === ham ? "pending" : "success")).map((x) => (x.status === "pending" ? { ...x, revert_deadline: ahead(140000) } : x)) }),
    grp(GROUP_MON, { name: "readonly", description: L("Nur lesen", "Read only"), privileges: ["page-dashboard-all"], target_group_ids: ALL_GROUPS, effective_host_ids: eff(sixHosts),
      member_count: 1, workflow_state: "draft", workflow_counts: counts(6, { changes: 1 }), deployments: sixHosts.map((h) => grpDep(h)) }),
    grp(uid("f1", 4), { name: "auditors", description: L("Revision, nur Berichte", "Audit, reports only"), privileges: ["page-diagnostics-log"], workflow_state: "unassigned" }),
  ];

  // --- the roll-out of one account (backup-svc): a preview, the read-only check of every firewall, a wave left for later ---
  const prevHost = (h, action, o = {}) => ({ host_id: h.id, host_name: h.name, action, status: null, message: null, can_remove: false, can_retry_rollback: false, ...o });
  const accPreview = {
    token: "demo-preview-token-0001", can_deploy: true, warnings: [{ code: "retained" }], wave: null,
    hosts: [prevHost(edgeA, "update"), prevHost(edgeB, "update"), prevHost(dcA, "update"), prevHost(dcB, "update"), prevHost(muc, "update"),
      prevHost(ham, "retained", { status: "success", message: L("Kein Ziel mehr, das Konto bleibt dort liegen.", "No longer a target; the account stays there."), can_remove: true })],
  };
  const chg = (field, before, after, kind) => ({ field, before, after, ...(kind ? { kind } : {}) });
  const access = (host, o = {}) => ({ management_account: "opnexus-api", management_ok: true, administrators: ["root", "s.keller"], administrators_before: ["root", "s.keller"], lost: [], ...o });
  const hostCheck = (h, o = {}) => ({ host_id: h.id, host_name: h.name, status: "ok", blocks: [], risks: [], warnings: [], changes: [], access_after: access(h), exists_on_host: true, takes_over: false, ...o });
  const accCheck = { hosts: [
    hostCheck(edgeA, {
      risks: [{ code: "accounts_adds_ssh_access", params: { host: edgeA.name, name: "backup-svc", count: 1 } }],
      warnings: [{ code: "accounts_ssh_needs_service", params: { host: edgeA.name } }],
      changes: [chg("priv", "page-diagnostics-backup", "page-diagnostics-backup, page-system-firmware"), chg("authorizedkeys", 0, 1, "count"), chg("shell", "/bin/sh", "/sbin/nologin")],
    }),
    hostCheck(edgeB, {
      risks: [{ code: "accounts_adds_ssh_access", params: { host: edgeB.name, name: "backup-svc", count: 1 } }],
      changes: [chg("priv", "page-diagnostics-backup", "page-diagnostics-backup, page-system-firmware"), chg("authorizedkeys", 0, 1, "count")],
    }),
    hostCheck(dcA, { changes: [chg("priv", "page-diagnostics-backup", "page-diagnostics-backup, page-system-firmware")] }),
    hostCheck(dcB, { changes: [chg("priv", "page-diagnostics-backup", "page-diagnostics-backup, page-system-firmware")] }),
    hostCheck(muc, { exists_on_host: true, takes_over: true,
      risks: [{ code: "accounts_will_take_over", params: { host: muc.name, name: "backup-svc", fields: "priv, shell" } }],
      warnings: [{ code: "accounts_password_not_set", params: { host: muc.name, name: "backup-svc" } }],
      changes: [chg("priv", "page-diagnostics-backup", "page-diagnostics-backup, page-system-firmware"), chg("shell", "/bin/csh", "/sbin/nologin")] }),
  ] };
  const keyList = (hostName) => ({ readable: true, keys: [
    { ref: "demo-ref-1", key_hint: "x7Qz2A", created: Math.floor((now - 120 * DAY) / 1000), descr: L("Zabbix-Abfrage", "Zabbix poll"), is_management: false },
    { ref: "demo-ref-2", key_hint: "m4Kd9T", created: Math.floor((now - 45 * DAY) / 1000), descr: `OPNexus (${hostName})`, is_management: true },
  ] });

  // --- the fleet comparison (every firewall side by side) ---
  const cell = (o = {}) => ({ disabled: false, full_access: false, ssh_keys: 0, expired: false, system: false, password_present: true, otp_present: false, api_key_count: 0, deviates: false, via_ha_sync: false, ...o });
  const fleetHosts = [
    { id: edgeA.id, name: edgeA.name, status: "ok", accounts: 9, management_account: "opnexus-api", ha_sync_role: "source" },
    { id: edgeB.id, name: edgeB.name, status: "ok", accounts: 9, management_account: "opnexus-api", ha_sync_role: "receiver" },
    { id: dcA.id, name: dcA.name, status: "ok", accounts: 8, management_account: "opnexus-api", ha_sync_role: null },
    { id: dcB.id, name: dcB.name, status: "ok", accounts: 8, management_account: "opnexus-api", ha_sync_role: null },
    { id: muc.id, name: muc.name, status: "ok", accounts: 6, management_account: "opnexus-api", ha_sync_role: null },
    { id: ham.id, name: ham.name, status: "forbidden", accounts: 0, management_account: null, ha_sync_role: null },
  ];
  const ok6 = (per) => Object.fromEntries([edgeA, edgeB, dcA, dcB, muc].map((h) => [h.id, per[h.name] ?? null]).filter(([, v]) => v));
  const via = (o = {}) => cell({ via_ha_sync: true, ...o });
  const fleet = { truncated: false, hosts: fleetHosts, accounts: [
    { name: "backup-svc", central_id: backup.id, hosts: ok6({ [edgeA.name]: cell({ ssh_keys: 0, api_key_count: 1, deviates: true }), [edgeB.name]: via({ api_key_count: 1, deviates: true }), [dcA.name]: cell({ api_key_count: 1 }), [dcB.name]: cell({ api_key_count: 1 }), [muc.name]: cell({ api_key_count: 2, deviates: true }) }) },
    { name: "helpdesk", central_id: helpdesk.id, hosts: ok6({ [muc.name]: cell(), [dcA.name]: cell({ password_present: false }) }) },
    { name: "kiosk", central_id: null, hosts: ok6({ [muc.name]: cell({ full_access: true, password_present: true }) }) },
    { name: "monitoring", central_id: monitoring.id, hosts: ok6({ [edgeA.name]: cell({ api_key_count: 1 }), [edgeB.name]: via({ api_key_count: 1 }), [dcA.name]: cell({ api_key_count: 1 }), [dcB.name]: cell({ api_key_count: 1 }), [muc.name]: cell({ api_key_count: 1 }) }) },
    { name: "opnexus-api", central_id: null, hosts: ok6({ [edgeA.name]: cell({ api_key_count: 1 }), [edgeB.name]: via({ api_key_count: 1 }), [dcA.name]: cell({ api_key_count: 1 }), [dcB.name]: cell({ api_key_count: 1 }), [muc.name]: cell({ api_key_count: 1 }) }) },
    { name: "root", central_id: null, hosts: ok6({ [edgeA.name]: cell({ full_access: true, system: true, otp_present: true }), [edgeB.name]: via({ full_access: true, system: true, otp_present: true }), [dcA.name]: cell({ full_access: true, system: true }), [dcB.name]: cell({ full_access: true, system: true }), [muc.name]: cell({ full_access: true, system: true }) }) },
    { name: "s.keller", central_id: skeller.id, hosts: ok6({ [edgeA.name]: cell({ full_access: true, ssh_keys: 2, otp_present: true }), [edgeB.name]: via({ full_access: true, ssh_keys: 2, otp_present: true }), [dcA.name]: cell({ full_access: true, ssh_keys: 2, otp_present: true }), [dcB.name]: cell({ full_access: true, ssh_keys: 2, otp_present: true }) }) },
  ] };

  // --- the one-time reveals: visibly fake values; the QR code is made of the fake URI in the browser ---
  const FAKE_SEED = "DEMOEXAMPLEONLYNOTAREALSEED";
  const otpResult = { hosts: [{ host_id: edgeA.id, host_name: edgeA.name, status: "ok" }, { host_id: edgeB.id, host_name: edgeB.name, status: "ok" }], seed: FAKE_SEED,
    uri: `otpauth://totp/DEMO-OPNsense:s.keller?secret=${FAKE_SEED}&issuer=DEMO-OPNsense` };
  const keyResult = { host_id: dcA.id, host_name: dcA.name, key: "DEMO-KEY-NOT-REAL-0000000000000000", secret: "DEMO-SECRET-NOT-REAL-0000000000000000", key_hint: "000000" };

  // =====================================================================================================================================
  // 2. Categories
  // =====================================================================================================================================
  const cdep = (h, status = "success") => ({ host_id: h.id, host_name: h.name, status, message: null, revert_deadline: status === "pending" ? ahead(140000) : null });
  const cat = (n, name, color, hosts, o = {}) => ({
    id: uid("c1", n), name, color, target_host_ids: [], target_group_ids: ALL_GROUPS, created_at: iso(40 * DAY), updated_at: iso(3 * DAY),
    workflow_state: "synced", workflow_counts: counts(hosts.length), effective_host_ids: hosts.map((h) => h.id), deployments: hosts.map((h) => cdep(h)), ...o,
  });
  const categories = [
    cat(1, "Management", "e11d48", sixHosts),
    cat(2, L("Server-Zugriff", "Server access"), "2563eb", sixHosts),
    cat(3, "Guest", "16a34a", [edgeA, edgeB], { target_group_ids: [GRP.edge] }),
    cat(4, "VPN", "9333ea", sixHosts, { workflow_state: "pending", workflow_counts: counts(6, { pending: 2, changes: 2 }), deployments: sixHosts.map((h) => cdep(h, h === muc || h === ham ? "pending" : "success")) }),
    cat(5, "Legacy", "", [dcA, dcB], { target_group_ids: [GRP.dc], workflow_state: "draft", workflow_counts: counts(2, { changes: 1 }) }),
  ];
  // the rules of the generator get their categories (ids of the categories above)
  const catIds = { r1: [categories[0].id, categories[1].id], r2: [categories[2].id], r3: [categories[1].id, categories[3].id], r4: [], r5: [categories[0].id] };
  const docNet = (v) => (typeof v === "string" ? v.replace(/\b10\.\d+\.\d+\.\d+\/\d+/g, "198.51.100.0/24") : v);      // documentation range only, also for the generator's older sample rules
  const withCategories = (rules) => rules.map((r) => ({ ...r, source_net: docNet(r.source_net), destination_net: docNet(r.destination_net), categories_managed: !!catIds[r.id], category_ids: catIds[r.id] ?? [] }));
  const catPreview = {
    token: "demo-cat-token", can_deploy: true, warnings: [],
    hosts: sixHosts.map((h) => ({ host_id: h.id, host_name: h.name, action: h === muc ? "create" : "update", status: null, message: null, can_remove: false, can_retry_rollback: false,
      changes: [{ field: "color", before: "2563eb", after: "1d4ed8" }] })),
  };

  // =====================================================================================================================================
  // 3. IDS/IPS: profiles, roll-outs in waves, download plan
  // =====================================================================================================================================
  const policy = (key, description, o = {}) => ({ key, description, enabled: true, prio: 1, action: ["alert"], rulesets: [], content: [], new_action: "alert", ...o });
  const profileBase = (n, o) => ({
    id: uid("b1", n), config_key: `opnexus-ids-${n}`, name: "", description: "", enabled: true, mode: "ids", ips_engine: "netmap", interfaces: ["wan"], promisc: false, homenet: ["192.0.2.0/24", "198.51.100.0/24", "2001:db8:0:10::/64"],
    mpm_algo: "ac-ks", detect_profile: "medium", logging: { syslog: true, syslog_eve: true, log_payload: false }, rulesets: ["abuse.ch.feodotracker.rules", "emerging-malware.rules", "emerging-scan.rules"],
    policies: [], user_rules: [], overrides: [], probes: [{ type: "ping", target: "198.51.100.1" }, { type: "tcp", target: "192.0.2.10", port: 443 }], observe_seconds: 180, target_host_ids: [], target_group_ids: [],
    schedule: {}, waves: [], created_at: iso(30 * DAY), updated_at: iso(2 * DAY), token_set: false, workflow_state: "synced", workflow_counts: counts(0), effective_host_ids: [], deployments: [], ...o,
  });
  const idsDep = (h, status, o = {}) => ({ host_id: h.id, host_name: h.name, status, message: null, revert_deadline: null, confirmed_at: status === "success" ? iso(DAY) : null, observe_state: null, observe_reason: null, observe_elapsed: null,
    observe_seconds: null, ...o });
  const edgeProfile = profileBase(1, {
    name: "edge-ips-standard", description: L("IPS-Profil für Internet-Edge und Rechenzentrum", "IPS profile for the internet edge and the data center"), mode: "ips", interfaces: ["wan"],
    policies: [
      policy("policy-1", L("Bekannte Schadsoftware blockieren", "Block known malware"), { prio: 1, action: ["drop"], rulesets: ["abuse.ch.feodotracker.rules", "emerging-malware.rules"], new_action: "drop" }),
      policy("policy-2", L("Scans nur melden", "Only report scans"), { prio: 2, action: ["alert"], rulesets: ["emerging-scan.rules"], new_action: "alert" }),
      policy("policy-3", L("Veraltete Protokolle abschalten", "Switch off legacy protocols"), { prio: 3, action: ["disable"], rulesets: ["emerging-malware.rules"], content: ["telnet"], new_action: "disable" }),
    ],
    overrides: [{ sid: 2024897, action: "alert" }, { sid: 2100498, action: "disable" }],
    schedule: { enabled: true, hour: 3, minute: 0, stagger_minutes: 10, canary_earlier_hours: 2, token_property: "emerging-malware.token" },
    waves: [
      { label: L("Canary", "Canary"), host_ids: [edgeA.id], group_ids: [], soak_minutes: 30 },
      { label: L("Edge und Rechenzentrum", "Edge and data center"), host_ids: [edgeB.id, dcA.id], group_ids: [], soak_minutes: 60 },
      { label: L("Rest", "The rest"), host_ids: [dcB.id, muc.id], group_ids: [], soak_minutes: 0 },
    ],
    target_group_ids: [GRP.edge, GRP.dc], target_host_ids: [muc.id], effective_host_ids: eff([edgeA, edgeB, dcA, dcB, muc]), workflow_state: "pending", workflow_counts: counts(5, { pending: 1, changes: 4 }),
    token_set: true, deployments: [
      idsDep(edgeA, "success", { job_id: uid("d1", 1), wave: 0 }),
      idsDep(edgeB, "pending", { job_id: uid("d1", 1), wave: 1, observe_state: "running", observe_elapsed: 95, observe_seconds: 180, revert_deadline: ahead(7 * MIN) }),
    ],
  });
  const branchProfile = profileBase(2, {
    name: "branch-ids", description: L("Nur erkennen, für die Außenstellen", "Detection only, for the branch offices"), mode: "ids", interfaces: ["wan", "lan"],
    policies: [policy("policy-1", L("Alle Regelsätze melden", "Report every rule set"), { action: ["alert"], rulesets: ["emerging-malware.rules"] })],
    target_group_ids: [GRP.branch], effective_host_ids: eff([muc, ham]), workflow_counts: counts(2), deployments: [idsDep(muc, "success"), idsDep(ham, "success")],
  });
  const profiles = [edgeProfile, branchProfile];
  const pointers = [edgeA, edgeB, dcA, dcB, muc];
  const rItem = (n, h, wave, position, status, o = {}) => ({
    id: uid("i1", n), host_id: h.id, host_name: h.name, wave, position, status, phase: null, started_at: null, finished_at: null, code: null, params: {}, attempts: 0, revert_deadline: null,
    deployment_status: null, observe_state: null, observe_elapsed: null, observe_seconds: null, observe_reason: null, deployment_deadline: null, ...o,
  });
  const rWaves = [
    { index: 0, label: L("Canary", "Canary"), soak_minutes: 30, host_ids: [edgeA.id] },
    { index: 1, label: L("Edge und Rechenzentrum", "Edge and data center"), soak_minutes: 60, host_ids: [edgeB.id, dcA.id] },
    { index: 2, label: L("Rest", "The rest"), soak_minutes: 0, host_ids: [dcB.id, muc.id] },
  ];
  const runningJob = {
    id: uid("d1", 1), profile_id: edgeProfile.id, profile_name: edgeProfile.name, mode: "ips", risky: true, status: "paused", end_reason: null, pause_reason: "wave_done", pause_detail: { wave: 0 }, current_wave: 0, waves: rWaves,
    acknowledged_risks: ["ids_mode_to_ips", "ids_new_drop"], created_by: "s.keller", created_at: iso(3 * HOUR), started_by: "s.keller", started_at: iso(2 * HOUR), finished_at: null, confirm_deadline: null,
    counts: { confirmed: 1, queued: 4 }, items: [
      rItem(1, edgeA, 0, 0, "confirmed", { started_at: iso(2 * HOUR), finished_at: iso(HOUR + 20 * MIN), code: "confirmed", deployment_status: "success", observe_state: "passed", observe_elapsed: 180, observe_seconds: 180 }),
      rItem(2, edgeB, 1, 0, "queued"), rItem(3, dcA, 1, 1, "queued"), rItem(4, dcB, 2, 0, "queued"), rItem(5, muc, 2, 1, "queued"),
    ],
  };
  const doneJob = { ...runningJob, id: uid("d1", 2), profile_id: branchProfile.id, profile_name: branchProfile.name, mode: "ids", risky: false, status: "done", pause_reason: null, pause_detail: null, current_wave: 1,
    waves: [{ index: 0, label: L("Canary", "Canary"), soak_minutes: 15, host_ids: [muc.id] }, { index: 1, label: L("Rest", "The rest"), soak_minutes: 0, host_ids: [ham.id] }], acknowledged_risks: [],
    created_at: iso(8 * DAY), started_at: iso(8 * DAY - 5 * MIN), finished_at: iso(8 * DAY - 80 * MIN), counts: { confirmed: 2 },
    items: [rItem(11, muc, 0, 0, "confirmed", { code: "confirmed", finished_at: iso(8 * DAY - 40 * MIN) }), rItem(12, ham, 1, 0, "confirmed", { code: "confirmed", finished_at: iso(8 * DAY - 80 * MIN) })] };
  const draftJob = { ...runningJob, id: uid("d1", 3), status: "draft", pause_reason: null, pause_detail: null, current_wave: 0, started_by: null, started_at: null, acknowledged_risks: [], counts: { queued: 5 },
    created_by: "s.keller", created_at: iso(10 * MIN), items: [
      rItem(21, edgeA, 0, 0, "queued"), rItem(22, edgeB, 1, 0, "queued"), rItem(23, dcA, 1, 1, "queued"), rItem(24, dcB, 2, 0, "queued"), rItem(25, muc, 2, 1, "queued")] };
  const prow = (h, wave, position, canary, o = {}) => ({ host_id: h.id, host_name: h.name, cluster_name: h.cluster_name, wave, position, canary, blocks: [], risks: [], ...o });
  const idsReview = {
    token: "demo-ids-rollout-token", profile: { id: edgeProfile.id, name: edgeProfile.name }, mode: "ips", risky: true,
    rows: [prow(edgeA, 0, 0, true), prow(edgeB, 1, 0, false), prow(dcA, 1, 1, false), prow(dcB, 2, 0, false), prow(muc, 2, 1, false)], waves: rWaves,
    blocks: [], risks: [
      { code: "ids_mode_to_ips", params: { host: edgeA.name }, host: edgeA.name }, { code: "ids_new_drop", params: { host: edgeA.name }, host: edgeA.name },
    ],
    warnings: [{ code: "ids_undo_limits", params: {} }, { code: "ids_download_needs_internet", params: { host: dcA.name, count: 2 }, host: dcA.name }],
    can_execute: true, requires_acknowledgement: true, acknowledge: ["ids_mode_to_ips", "ids_new_drop"], needs_confirm_name: true, observe_seconds: 180,
    download_plan: [
      { host_id: edgeA.id, host_name: edgeA.name, canary: true, enabled: true, hour: 1, minute: 0 }, { host_id: edgeB.id, host_name: edgeB.name, canary: false, enabled: true, hour: 3, minute: 0 },
      { host_id: dcA.id, host_name: dcA.name, canary: false, enabled: true, hour: 3, minute: 10 }, { host_id: dcB.id, host_name: dcB.name, canary: false, enabled: true, hour: 3, minute: 20 },
      { host_id: muc.id, host_name: muc.name, canary: false, enabled: true, hour: 3, minute: 30 },
    ], download_bytes: 187 * 1024 * 1024, token_property: "emerging-malware.token", token_set: true,
  };
  const downloadPlan = { managed: true, schedule: edgeProfile.schedule, bytes_per_run: idsReview.download_bytes, token_set: true, token_property: "emerging-malware.token", rows: idsReview.download_plan };
  const idsProps = { host_id: edgeA.id, properties: [{ name: "abuse.ch.feodotracker.token", set: false }, { name: "emerging-malware.token", set: true }] };
  const idsPreviewOne = { token: "demo-ids-token", can_deploy: true, warnings: [], hosts: [] };

  // =====================================================================================================================================
  // 4. Baselines
  // =====================================================================================================================================
  const stored = (area, severity, c = {}, o = {}) => ({ area, severity, changed: 0, added: 0, removed: 0, reordered: 0, rekeyed: 0, suppressed: 0, truncated: false, expected: 0, fp: null, paths: [], ...c, ...o });
  const rec = (n, o = {}) => ({ id: uid("e1", n), snapshot_id: "20261201T020311000000.xml", sha256: "9f2c61d0a47be5983c7d1e0f6a24b8cd53e97f10a6b2d84c05e7f3a91b6d2c48", approved_by: "s.keller", approved_at: iso(18 * DAY), note: L("Nach dem Umbau der Außenstelle freigegeben", "Approved after the branch rebuild"), active: true, deactivated_at: null, deactivated_by: null, ...o });
  const bState = (state, sections = [], o = {}) => ({ state, code: null, severity: null, alarm: false, generation: 4, compared_at: iso(5 * HOUR), compared_snapshot_id: "20261219T020502000000.xml", sections, unknown_count: 0, sync_source: null, partner_name: null, duration_ms: 420, ...o });
  const bRow = (h, baseline, state, o = {}) => ({ host_id: h.id, name: h.name, cluster_name: h.cluster_name, enabled: true, baseline, marks: null, ...state, ...o });
  const dcAState = bState("drift", [
    stored("rules", "high", { changed: 1, added: 1, removed: 0 }, { paths: ["filter/rule/…"] }), stored("nat", "medium", { added: 1 }), stored("users", "medium", { added: 1 }), stored("unbound", "low", { changed: 2 }, { suppressed: 4 }),
  ], { severity: "high", alarm: true });
  const overview = {
    alarm_level: "medium", counts: { high: 1, medium: 1, low: 0, clean: 3, no_baseline: 1, error: 0, other: 0 }, hosts: [
      bRow(edgeA, rec(1), bState("clean")),
      bRow(edgeB, rec(2), bState("clean", [], { sync_source: false, partner_name: edgeA.name })),
      bRow(dcA, rec(3, { approved_at: iso(30 * DAY) }), dcAState),
      bRow(dcB, rec(4), bState("drift", [stored("hasync", "medium", { changed: 1 }), stored("system", "low", { changed: 1 })], { severity: "medium", alarm: true })),
      bRow(muc, rec(5), bState("clean")),
      bRow(ham, null, bState("no_baseline", [], { compared_at: null, compared_snapshot_id: null })),
    ],
  };
  const hostDetail = {
    host_id: dcA.id, name: dcA.name, cluster_name: dcA.cluster_name, enabled: true, alarm_level: "medium", baseline: rec(3, { approved_at: iso(30 * DAY), snapshot_id: "20261119T021104000000.xml" }),
    state: dcAState, marks: null, history: [
      rec(3, { approved_at: iso(30 * DAY), snapshot_id: "20261119T021104000000.xml" }),
      rec(31, { approved_at: iso(120 * DAY), snapshot_id: "20260821T020933000000.xml", note: L("Erste Freigabe nach der Installation", "First approval after the installation"), active: false, deactivated_at: iso(30 * DAY), deactivated_by: "s.keller" }),
    ],
  };
  const dEntry = (id, severity, reason, path, o = {}) => ({ id, severity, reason, path, ...o });
  const section = (severity, reason, counts2, o = {}) => ({ severity, reason, counts: counts2, truncated: false, suppressed: 0, values_hidden: false, changed: [], added: [], removed: [], reordered: [], rekeyed: [], ...o });
  const hostDiff = {
    host_id: dcA.id, baseline: hostDetail.baseline, snapshot_id: "20261219T020502000000.xml", clean: false, unknown: [], noise_fields: ["updated", "revision/time"], order: ["rules", "nat", "users", "unbound"],
    sections: {
      rules: section("high", "rules", { changed: 1, added: 1 }, {
        changed: [dEntry("bd-1", "high", "action", "filter/rule/Allow SSH from admins/source_net", { before: "Trusted_Admins", after: "any" })],
        added: [dEntry("bd-2", "high", "added", "filter/rule/Temporary any-any (test)", { value: { action: "pass", source_net: "any", destination_net: "any", enabled: "1" } })],
      }),
      nat: section("medium", "nat", { added: 1 }, { added: [dEntry("bd-3", "medium", "added", "nat/port_forward/HTTPS to 192.0.2.80", { value: { protocol: "tcp", destination_port: "443", target: "192.0.2.80" } })] }),
      users: section("medium", "users", { added: 1 }, { values_hidden: false, added: [dEntry("bd-4", "medium", "added", "system/user/kiosk", { value: { descr: "Kiosk", priv: "page-all", password: "‹secret›" } })] }),
      unbound: section("low", "unbound", { changed: 2 }, { suppressed: 4, changed: [
        dEntry("bd-5", "low", "changed", "unbound/hosts/wiki.corp.example.com/server", { before: "192.0.2.41", after: "192.0.2.42" }),
        dEntry("bd-6", "low", "changed", "unbound/general/cacheflush", { before: "0", after: "1" }),
      ] }),
    },
  };
  const fixPlan = {
    host_id: dcA.id, baseline_id: hostDetail.baseline.id, snapshot_id: hostDiff.snapshot_id, other: 1, capped: 0, fingerprint: "demo-fix-fingerprint", max_actions: 10,
    entries: [
      { id: "bd-1", area: "rules", change: "changed", path: "filter/rule/Allow SSH from admins", kind: "rule", way: "reassert", reason: null, action_id: "fa-1" },
      { id: "bd-2", area: "rules", change: "added", path: "filter/rule/Temporary any-any (test)", kind: "rule", way: "none", reason: "not_resolvable", action_id: null },
      { id: "bd-5", area: "unbound", change: "changed", path: "unbound/hosts/wiki.corp.example.com", kind: "dns_host", way: "network_batch", reason: null, action_id: "fn-1" },
    ],
    actions: [{ id: "fa-1", kind: "rule", object_id: d.rules[0].id, title: d.rules[0].description, entry_ids: ["bd-1"] }],
    network_actions: [{ id: "fn-1", kind: "dns_host", op: "set", title: "wiki.corp.example.com", entry_ids: ["bd-5"] }],
  };
  const fixPreview = {
    host_id: dcA.id, token: "demo-fix-token", needs_acknowledge: true, can_execute: true,
    actions: [{ id: "fa-1", kind: "rule", title: d.rules[0].description, entry_ids: ["bd-1"],
      fields: [{ field: "source_net", live: "any", desired: "Trusted_Admins" }],
      risks: [{ code: "MANAGEMENT_PATH_AT_RISK", params: { hosts: dcA.name } }], blocks: [] }],
  };
  const history = { items: [
    { ...rec(3, { approved_at: iso(30 * DAY) }), host_id: dcA.id, host_name: dcA.name },
    { ...rec(1, { approved_at: iso(18 * DAY) }), host_id: edgeA.id, host_name: edgeA.name },
    { ...rec(2, { approved_at: iso(18 * DAY) }), host_id: edgeB.id, host_name: edgeB.name },
    { ...rec(4, { approved_at: iso(12 * DAY), note: L("Nach dem Firmware-Update", "After the firmware update") }), host_id: dcB.id, host_name: dcB.name },
    { ...rec(5, { approved_at: iso(25 * DAY), note: null }), host_id: muc.id, host_name: muc.name },
    { ...rec(31, { approved_at: iso(120 * DAY), active: false, deactivated_at: iso(30 * DAY), deactivated_by: "s.keller" }), host_id: dcA.id, host_name: dcA.name },
  ] };

  // =====================================================================================================================================
  // 5. Scheduled reports
  // =====================================================================================================================================
  const sched = (n, o) => ({ id: uid("r1", n), name: "", kind: "changes", cadence: "weekly", weekday: 0, day_of_month: null, hour_utc: 6, recipients: [], language: lang, group_id: null, group_name: null, enabled: true,
    planned_by: "s.keller", next_run_at: ahead(2 * DAY), last_run_at: iso(5 * DAY), last_status: "sent", last_reason: null, version: `v${n}`, ...o });
  const schedules = [
    sched(1, { name: L("Wochenbericht Änderungen", "Weekly change report"), kind: "changes", cadence: "weekly", weekday: 0, hour_utc: 6, recipients: ["netz-team@example.com", "revision@example.com"], next_run_at: ahead(2 * DAY + 3 * HOUR) }),
    sched(2, { name: L("Monatliche Rezertifizierung", "Monthly recertification"), kind: "recertification", cadence: "monthly", weekday: null, day_of_month: 1, hour_utc: 7, recipients: ["revision@example.com"], next_run_at: ahead(12 * DAY), last_run_at: iso(18 * DAY) }),
    sched(3, { name: L("Sicherheitslage Rechenzentrum", "Security posture, data center"), kind: "security", cadence: "weekly", weekday: 4, hour_utc: 15, recipients: ["netz-team@example.com"], group_id: GRP.dc, group_name: L("Rechenzentrum", "Data center"), next_run_at: ahead(5 * DAY), last_status: "failed", last_reason: "send_failed", last_run_at: iso(2 * DAY) }),
    sched(4, { name: L("Baselines täglich", "Daily baselines"), kind: "baselines", cadence: "daily", weekday: null, hour_utc: 5, recipients: ["netz-team@example.com"], next_run_at: ahead(8 * HOUR), last_run_at: iso(16 * HOUR) }),
    sched(5, { name: L("Quartalsbericht (aus)", "Quarterly report (off)"), kind: "changes", cadence: "monthly", weekday: null, day_of_month: 15, hour_utc: 8, recipients: ["management@example.com"], enabled: false, last_status: null, last_run_at: null }),
  ];
  const reportSchedules = {
    items: schedules, smtp_configured: true, known_recipients: ["netz-team@example.com", "revision@example.com", "management@example.com"], may_enter_recipients: true,
    groups: [{ id: GRP.dc, name: L("Rechenzentrum", "Data center") }, { id: GRP.edge, name: L("Internet-Edge", "Internet edge") }, { id: GRP.branch, name: L("Außenstellen", "Branch offices") }], max_schedules: 20, max_recipients: 10,
    kinds: [{ kind: "changes", right: "audit.read", allowed: true }, { kind: "security", right: "security.read", allowed: true }, { kind: "recertification", right: "policy.read", allowed: true }, { kind: "baselines", right: "backups.read", allowed: true }],
  };
  const reportSummary = { total: 5, enabled: 4, problems: 1,
    next: [{ id: schedules[3].id, name: schedules[3].name, kind: "baselines", next_run_at: schedules[3].next_run_at, last_status: "sent", last_reason: null },
      { id: schedules[0].id, name: schedules[0].name, kind: "changes", next_run_at: schedules[0].next_run_at, last_status: "sent", last_reason: null },
      { id: schedules[2].id, name: schedules[2].name, kind: "security", next_run_at: schedules[2].next_run_at, last_status: "failed", last_reason: "send_failed" }],
    problem_items: [{ id: schedules[2].id, name: schedules[2].name, kind: "security", next_run_at: schedules[2].next_run_at, last_status: "failed", last_reason: "send_failed" }] };
  const lc = (n, desc, iface, o = {}) => ({ rule_id: uid("l1", n), description: desc, interface: iface, action: "pass", enabled: true, targets: [L("Rechenzentrum", "Data center")], owner: "s.keller", ticket: `CHG-${1040 + n}`,
    review_on: iso(-0).slice(0, 10), reviewed_at: iso(190 * DAY), reviewed_by: "a.huber", expires_at: null, auto_disable: false, expiry_state: "none", reason: null, review_state: "due", expiring: false, expired: false, updated_at: iso(DAY), ...o });
  const dayStr = (offset) => new Date(now + offset * DAY).toISOString().slice(0, 10);
  const recert = { filter: "review_due", generated_at: iso(MIN), total: 5, counts: { all: 24, review_due: 5, review_overdue: 2, expiring: 1, expired: 0, problem: 1, no_owner: 3 }, items: [
    lc(1, L("Admins: SSH-Zugriff aus Vertrauensnetz", "Admins: SSH access from trusted network"), "lan", { review_on: dayStr(-12), review_state: "overdue" }),
    lc(2, L("Zweigstelle München: Zugriff auf ERP freigeben", "Munich branch: allow access to ERP"), "wan", { owner: "a.huber", ticket: "CHG-1051", review_on: dayStr(-3), review_state: "overdue", reviewed_at: iso(170 * DAY) }),
    lc(3, L("DNS nur zu den internen Resolvern", "DNS only to the internal resolvers"), "lan", { owner: "s.keller", ticket: null, review_on: dayStr(4), review_state: "due" }),
    lc(4, L("Monitoring aus dem Management-Netz", "Monitoring from the management network"), "opt1", { owner: "a.huber", review_on: dayStr(9), review_state: "due", expires_at: iso(-20 * DAY), expiry_state: "scheduled", expiring: true }),
    lc(5, L("Gast-WLAN von internen Netzen isolieren", "Isolate guest Wi-Fi from internal networks"), "opt3", { action: "block", owner: null, ticket: null, review_on: dayStr(13), review_state: "due", reviewed_at: null, reviewed_by: null, targets: [L("Internet-Edge", "Internet edge")] }),
  ] };

  // =====================================================================================================================================
  // 6. Plugin jobs
  // =====================================================================================================================================
  const pItem = (n, h, wave, position, action, status, o = {}) => ({
    id: uid("p1", n), host_id: h.id, host_name: h.name, wave, position, action, status, phase: null, started_at: iso(40 * MIN), finished_at: null, code: null, params: {}, log_excerpt: [], attempts: 1,
    before: { installed: false, locked: false }, after: {}, host_operation_id: null, ...o,
  });
  const pJob = (n, kind, action, plugin, status, o = {}) => ({
    id: uid("p2", n), kind, action, plugin, undo_of: null, status, end_reason: null, pause_reason: null, pause_detail: null, current_wave: 0, wave_count: 1, options: {}, acknowledged_risks: [],
    created_by: "s.keller", created_at: iso(2 * HOUR), started_by: "s.keller", started_at: iso(100 * MIN), finished_at: null, counts: {}, items: [], ...o,
  });
  const pluginJobs = { jobs: [
    pJob(1, "plugin_install", "install", "os-frr", "paused", {
      pause_reason: "item_failed", pause_detail: { host: dcB.name }, wave_count: 2, current_wave: 1, options: { canary_host_id: dcA.id, wave_size: 1, pause_after_wave: false }, counts: { done: 1, failed: 1, queued: 1 }, items: [
        pItem(1, dcA, 0, 0, "install", "done", { code: "ok", finished_at: iso(70 * MIN), before: { installed: false }, after: { installed: true, version: "1.43" } }),
        pItem(2, dcB, 1, 0, "install", "failed", { code: "core_outdated", params: { host: dcB.name }, attempts: 2, finished_at: iso(30 * MIN),
          log_excerpt: ["pkg: Repository OPNsense missing. 'pkg update' required", "pkg: Newer FreeBSD version for package os-frr:", "pkg: - package: 14.3", "pkg: - running kernel: 14.2"] }),
        pItem(3, muc, 1, 1, "install", "queued", { started_at: null }),
      ] }),
    pJob(2, "plugin_lock", "lock", "os-qemu-guest-agent", "done", { finished_at: iso(DAY), created_at: iso(DAY + 20 * MIN), started_at: iso(DAY + 10 * MIN), counts: { done: 2, unchanged: 1 }, items: [
      pItem(11, edgeA, 0, 0, "lock", "done", { code: "ok", finished_at: iso(DAY), before: { locked: false }, after: { locked: true } }),
      pItem(12, edgeB, 0, 1, "lock", "done", { code: "ok", finished_at: iso(DAY), before: { locked: false }, after: { locked: true } }),
      pItem(13, dcA, 0, 2, "lock", "unchanged", { code: "unchanged", finished_at: iso(DAY), before: { locked: true }, after: { locked: true } }),
    ] }),
    pJob(3, "plugin_install", "install", "os-wol", "done", { finished_at: iso(6 * DAY), created_at: iso(6 * DAY + HOUR), started_at: iso(6 * DAY + 50 * MIN), counts: { done: 2 }, items: [
      pItem(21, muc, 0, 0, "install", "done", { code: "ok", finished_at: iso(6 * DAY), after: { installed: true, version: "2.4" } }),
      pItem(22, dcB, 0, 1, "install", "done", { code: "reboot_required", finished_at: iso(6 * DAY), after: { installed: true, version: "2.4" } }),
    ] }),
  ] };
  const jRow = (h, action, o = {}) => ({ host_id: h.id, host_name: h.name, cluster_name: h.cluster_name, role: h.carp_status ? h.carp_status.toLowerCase() : null, wave: 0, position: 0, action,
    change: true, online: "online", read_status: "ok", installed: false, locked: false, version_before: null, version_new: "1.43", flatsize: "3.2MiB", tier: "2", comment: "Routing (BGP, OSPF)", product_version: "26.7.10",
    firmware_status: "ok", running: "26.7.10", ...o });
  const installPreview = {
    token: "demo-plugin-token", kind: "plugin_install", plugin: "os-frr", action: "install", waves: [[dcB.name], [dcA.name]],
    rows: [jRow(dcB, "install", { wave: 0, position: 0 }), jRow(dcA, "install", { change: false, installed: true, version_before: "1.43", wave: 1, position: 0 })],
    blocks: [], risks: [], warnings: [], can_execute: true, requires_acknowledgement: false, acknowledge: [],
  };
  const lockPreview = {
    token: "demo-plugin-lock-token", kind: "plugin_lock", plugin: "os-qemu-guest-agent", action: "lock", waves: [[edgeA.name, edgeB.name]],
    rows: [jRow(edgeA, "lock", { installed: true, locked: false, version_before: "1.0", version_new: "1.0", comment: L("Gast-Agent für virtuelle Maschinen", "Guest agent for virtual machines"), flatsize: "112KiB" }),
      jRow(edgeB, "lock", { installed: true, locked: false, position: 1, version_before: "1.0", version_new: "1.0", comment: L("Gast-Agent für virtuelle Maschinen", "Guest agent for virtual machines"), flatsize: "112KiB" })],
    blocks: [], risks: [], warnings: [], can_execute: true, requires_acknowledgement: false, acknowledge: [],
  };

  // =====================================================================================================================================
  // 7. Dashboard
  // =====================================================================================================================================
  const DASH_LAYOUT = { v: 1, tiles: ["hosts", "online", "pending", "warnings", "approvals"], cards: ["fleet", "baseline_drift", "reports_due", "approvals", "posture", "warnings", "activity"] };
  const approvalReq = (n, route, summaryParams, by, ago, hosts) => ({ id: uid("q1", n), status: "open", route_key: route, summary: { code: `approvals.summary.${route}`, params: summaryParams }, comment: "", requested_by_name: by, requested_at: iso(ago),
    expires_at: ahead(70 * HOUR), host_ids: hosts.map((h) => h.id), items: [] });
  const approvalsOpen = [
    approvalReq(1, "fw_accounts.deploy", { name: "backup-svc" }, "a.huber", 3 * HOUR, [edgeA, edgeB]),
    approvalReq(2, "ids_profile.deploy", { name: "edge-ips-standard", host: edgeA.name }, "s.keller", 5 * HOUR, [edgeA]),
    approvalReq(3, "plugin_jobs.start_install", { name: "os-frr", count: 2 }, "a.huber", DAY, [dcA, dcB]),
  ];
  const approvalSummary = { enabled: true, mode: "all", applies_to: "everyone", exempt: false, host_ids: [], areas: ["policy", "vpn", "certificates", "network", "accounts", "system", "plugins", "ids"], open: 3, waiting_for_me: 3, mine_open: 0 };

  // =====================================================================================================================================
  // 8. Settings: approvals by area, Git export, roll-out of settings
  // =====================================================================================================================================
  const approvalSettings = { mode: "all", applies_to: "everyone", allow_self_approval: false, expiry_hours: 72, host_ids: [], effective_host_ids: [],
    areas: ["policy", "vpn", "certificates", "network", "accounts", "ids"], available_areas: ["policy", "vpn", "certificates", "network", "accounts", "system", "plugins", "ids"], approver_accounts: 3, version: "demo-v1", updated_at: iso(6 * DAY), updated_by: "s.keller" };
  const gitHost = (h, n, ago) => ({ host_id: h.id, host_name: h.name, last_commit: `a${n}c4e91`, last_commit_at: iso(ago), last_run_at: iso(HOUR), last_error: null, commits: 40 + n * 3 });
  const gitExport = {
    enabled: true, remote_url: "https://git.example.com/netops/opnsense-configs.git", remote_branch: "main", auth_kind: "token", auth_user: "opnexus-export", token_set: true, ssh_key_set: false, last_run_at: iso(HOUR), last_ok_at: iso(HOUR), last_commits: 2,
    last_error: null, push_pending: false, last_push_at: iso(HOUR), last_push_error: null, git_available: true,
    hosts: [gitHost(edgeA, 1, 5 * HOUR), gitHost(edgeB, 2, 5 * HOUR), gitHost(dcA, 3, 26 * HOUR), gitHost(dcB, 4, 3 * DAY), gitHost(muc, 5, 2 * DAY), { ...gitHost(ham, 6, 9 * DAY), last_error: L("Kein lesbares Backup", "No readable backup") }], version: "demo-git-v1",
  };
  const FH = (h) => ({ id: h.id, name: h.name, cluster: h.cluster_name, groups: [], backup: { state: h === ham ? "none" : "ok", at: h === ham ? null : iso(5 * HOUR) } });
  const fhosts = d.hosts.map(FH);
  const cellsOf = (vals) => Object.fromEntries(d.hosts.filter((h) => h !== ham).map((h) => [h.id, vals[h.name] ?? null]));
  const fleetRow = (key, kind, type, name, cells, o = {}) => ({ key, area: "tunables", kind, type, name, note: null, compare: true, cells: cellsOf(cells), differs: false, baseline: null, tie: false, deviating: [], reference: false, ...o });
  const tun = (name, vals, o = {}) => fleetRow(`tunable:${name}`, "tunable", "tunable", name, vals, o);
  const sysl = (name, vals, o = {}) => fleetRow(`syslog:${name}`, "syslog", "text", name, vals, { area: "logging", ...o });
  const A1 = { [edgeA.name]: "262144", [edgeB.name]: "262144", [dcA.name]: "262144", [dcB.name]: "262144", [muc.name]: "65536" };
  const fleetMatrix = { hosts: fhosts, reference: null, truncated: [], rows: [
    tun("net.inet.tcp.recvspace", A1, { differs: true, baseline: "262144", deviating: [muc.id] }),
    tun("net.inet.tcp.sendspace", { [edgeA.name]: "262144", [edgeB.name]: "262144", [dcA.name]: "262144", [dcB.name]: "262144", [muc.name]: "262144" }, { baseline: "262144" }),
    tun("kern.ipc.maxsockbuf", { [edgeA.name]: "16777216", [edgeB.name]: "16777216", [dcA.name]: "8388608", [dcB.name]: "8388608", [muc.name]: null }, { differs: true, baseline: "16777216", tie: true, deviating: [dcA.id, dcB.id] }),
    sysl("udp4 192.0.2.10:514", { [edgeA.name]: "udp4 192.0.2.10:514", [edgeB.name]: "udp4 192.0.2.10:514", [dcA.name]: "udp4 192.0.2.10:514", [dcB.name]: "udp4 192.0.2.10:514", [muc.name]: null }, { differs: true, baseline: "udp4 192.0.2.10:514", deviating: [muc.id] }),
  ] };
  const sItem = (n, h, wave, position, status, action, o = {}) => ({ id: uid("s2", n), host_id: h.id, host_name: h.name, wave, position, action, status, phase: null, started_at: iso(HOUR), finished_at: null, code: null, params: {}, attempts: 0, revert_deadline: null,
    before: { value: "65536" }, send: { value: "262144" }, type: "t", health: null, reboot_needed: false, ...o });
  const settingJob = {
    id: uid("s1", 1), kind: "tunable", key: "net.inet.tcp.recvspace", mode: "apply", desired: { value: "262144" }, source: { type: "host", host_name: edgeA.name }, undo_of: null, skipped_unchanged: [edgeA.name, edgeB.name, dcA.name, dcB.name], skipped_changed: [],
    status: "awaiting_confirm", end_reason: null, pause_reason: null, pause_detail: null, current_wave: 0, wave_count: 1, options: { confirm_minutes: 10 }, created_by: "s.keller", created_at: iso(20 * MIN), started_by: "s.keller", started_at: iso(18 * MIN),
    finished_at: null, confirm_deadline: ahead(8 * MIN), counts: { pending_confirm: 1, unchanged: 4 }, boot_tunable: false, items: [
      sItem(1, muc, 0, 0, "pending_confirm", "set", { code: "written", finished_at: iso(15 * MIN), revert_deadline: ahead(8 * MIN), health: "ok" }),
    ],
  };
  const oldSettingJob = { ...settingJob, id: uid("s1", 2), key: "udp4|192.0.2.10|514", kind: "syslog_destination", status: "done", created_at: iso(5 * DAY), started_at: iso(5 * DAY - 2 * MIN), finished_at: iso(5 * DAY - 25 * MIN), confirm_deadline: null, counts: { confirmed: 2 },
    desired: { hostname: "192.0.2.10", port: "514" }, items: [sItem(11, dcA, 0, 0, "confirmed", "add", { code: "confirmed", finished_at: iso(5 * DAY - 25 * MIN) }), sItem(12, dcB, 0, 1, "confirmed", "add", { code: "confirmed", finished_at: iso(5 * DAY - 25 * MIN) })] };

  const sRow = (h, wave, position, action, before, o = {}) => ({ host_id: h.id, host_name: h.name, cluster_name: h.cluster_name, wave, position, action, change: action !== "none", uuid: null, status: "ok", type: "t", default: "65536",
    sync_role: h === edgeA ? "source" : h === edgeB ? "receiver" : "none", sync_source: h === edgeB ? edgeA.name : null, before, send: { value: "262144" }, reboot_needed: false, changed_since_preview: false, blocks: [], ...o });
  const settingPreview = {
    token: "demo-setting-token", kind: "tunable", key: "net.inet.tcp.recvspace", mode: "apply", desired: { tunable: "net.inet.tcp.recvspace", value: "262144" },
    rows: [sRow(muc, 0, 0, "set", { value: "65536" }), sRow(edgeA, 1, 0, "none", { value: "262144" }, { change: false }), sRow(edgeB, 1, 1, "none", { value: "262144" }, { change: false }),
      sRow(dcA, 1, 2, "none", { value: "262144" }, { change: false }), sRow(dcB, 1, 3, "none", { value: "262144" }, { change: false })], waves: [[muc.name], [edgeA.name, edgeB.name, dcA.name, dcB.name]],
    options: { canary_host_id: muc.id, wave_size: null, confirm_minutes: 10 }, blocks: [], risks: [], warnings: [], can_execute: true, requires_acknowledgement: false, acknowledge: [], boot_tunable: false,
    source: { type: "host", host_name: edgeA.name }, skipped_unchanged: [edgeA.name, edgeB.name, dcA.name, dcB.name],
  };
  const settingRows = { kind: "tunable", key: "net.inet.tcp.recvspace", rows: [edgeA, edgeB, dcA, dcB, muc].map((h) => ({ host_id: h.id, host_name: h.name, cluster_name: h.cluster_name, status: "ok", present: true, ambiguous: 0,
    fields: { value: h === muc ? "65536" : "262144" }, default: "65536", type: "t", sync_role: h === edgeA ? "source" : h === edgeB ? "receiver" : "none", sync_source: h === edgeB ? edgeA.name : null })) };

  // =====================================================================================================================================
  // 9. NPTv6
  // =====================================================================================================================================
  const nptDep = (h, status = "success") => ({ host_id: h.id, host_name: h.name, status, message: null, revert_deadline: status === "pending" ? ahead(150000) : null });
  const npt = (n, desc, iface, src, dst, hosts, o = {}) => ({
    id: uid("n1", n), config_key: `opnexus-npt-${n}`, description: desc, interface: iface, source_net: src, destination_net: dst, trackif: "", enabled: true, log: false, target_host_ids: [], target_group_ids: [GRP.edge],
    policy_hierarchy_group_id: null, created_at: iso(40 * DAY), updated_at: iso(2 * DAY), workflow_state: "synced", workflow_counts: counts(hosts.length), effective_host_ids: hosts.map((h) => h.id), deployments: hosts.map((h) => nptDep(h)), ...o,
  });
  const npts = [
    npt(1, L("Büro-Netz über Provider A", "Office network via provider A"), "wan", "2001:db8:10::/64", "2001:db8:a10::/64", [edgeA, edgeB]),
    npt(2, L("Server-Netz über Provider B", "Server network via provider B"), "opt2", "2001:db8:20::/64", "2001:db8:b20::/64", [edgeA, edgeB], { log: true, workflow_state: "pending", workflow_counts: counts(2, { pending: 2, changes: 2 }), deployments: [nptDep(edgeA, "pending"), nptDep(edgeB, "pending")] }),
    npt(3, L("Gäste (Präfix folgt der Schnittstelle)", "Guests (prefix follows the interface)"), "opt3", "2001:db8:30::/64", "", [edgeA, edgeB], { trackif: "wan" }),
    npt(4, L("Außenstelle München", "Munich branch"), "wan", "2001:db8:40::/64", "2001:db8:c40::/64", [muc], { target_group_ids: [GRP.branch], workflow_state: "draft", workflow_counts: counts(1, { changes: 1 }) }),
  ];

  // =====================================================================================================================================
  // answers
  // =====================================================================================================================================
  const accountById = (id) => accounts.find((a) => a.id === id);
  /** GET/POST answers of the 1.47 pages; undefined = not ours. */
  function answer(p, method, url, scene) {
    const shot = scene.shot === "plugins-ids" ? "ids-overview" : scene.shot;      // "plugins-ids" is the /ids overview since 1.47 (the old tab on /plugins is gone)
    if (!SHOTS_147.has(shot)) return undefined;
    let m;
    const heldAll = shot.startsWith("dash-") ? DEMO_PERMISSIONS_147.filter((x) => !["security.read", "settings.write", "users.read"].includes(x)) : DEMO_PERMISSIONS_147;
    if (p === "/auth/me" && method === "GET") return { authenticated: true, username: "admin", role: "admin", read_only: false, permissions: heldAll };
    if (p === "/approvals/summary") return shot.startsWith("dash-") || shot === "set-approvals" ? approvalSummary : { ...approvalSummary, enabled: false, open: 0, waiting_for_me: 0 };
    if (p === "/approvals" && method === "GET") return shot === "dash-cards" || shot === "dash-customize" ? approvalsOpen : [];

    // ----- 1. accounts ---------------------------------------------------------------------------------------------------------
    if (p === "/fw-accounts" && method === "GET") return accounts;
    if (p === "/fw-groups" && method === "GET") return fwGroups;
    if (p === "/fw-accounts/fleet") return fleet;
    if (p === "/fw-accounts/privileges") return [];
    if ((m = p.match(/^\/fw-accounts\/([^/]+)$/)) && method === "GET") return accountById(m[1]);
    if ((m = p.match(/^\/fw-accounts\/([^/]+)\/preview$/))) return accPreview;
    if ((m = p.match(/^\/fw-accounts\/([^/]+)\/target-check$/))) return accCheck;
    if ((m = p.match(/^\/fw-accounts\/([^/]+)\/secret-tickets$/)) && method === "GET") return [];
    if ((m = p.match(/^\/fw-accounts\/([^/]+)\/revisions$/))) return [];
    if ((m = p.match(/^\/fw-accounts\/([^/]+)\/hosts\/([^/]+)\/api-keys$/))) {
      if (method === "GET") return keyList(d.hosts.find((h) => h.id === m[2])?.name ?? "");
      return keyResult;                       // POST: the one-time reveal (invented key and secret)
    }
    if ((m = p.match(/^\/fw-accounts\/([^/]+)\/otp\/new$/)) && method === "POST") return otpResult;
    if ((m = p.match(/^\/fw-accounts\/([^/]+)\/password$/)) && method === "POST") return { hosts: [] };

    // ----- 2. categories -------------------------------------------------------------------------------------------------------
    if (p === "/categories" && method === "GET") return categories;
    if ((m = p.match(/^\/categories\/([^/]+)\/(preview)$/))) return catPreview;
    if ((m = p.match(/^\/categories\/([^/]+)\/target-check$/))) return { hosts: sixHosts.map((h) => ({ host_id: h.id, host_name: h.name, status: "ok", blocks: [], warnings: [] })) };
    if (p === "/rules" && method === "GET" && (shot === "cat-rules" || shot === "cat-editor")) return withCategories(d.rules);

    // ----- 3. IDS/IPS ----------------------------------------------------------------------------------------------------------
    if (p === "/ids/profiles" && method === "GET") return profiles;
    if ((m = p.match(/^\/ids\/profiles\/([^/]+)\/download-plan$/))) return downloadPlan;
    if ((m = p.match(/^\/ids\/hosts\/([^/]+)\/properties$/))) return idsProps;
    if ((m = p.match(/^\/ids\/profiles\/([^/]+)\/(revisions)$/))) return [];
    if ((m = p.match(/^\/ids\/profiles\/([^/]+)\/preview$/))) return idsPreviewOne;
    if (p === "/ids/rollouts" && method === "GET") {
      if (shot === "ids-rollout-review") return { jobs: [draftJob, doneJob] };
      if (shot === "ids-overview") return { jobs: [runningJob] };
      return { jobs: [runningJob, doneJob] };
    }
    if ((m = p.match(/^\/ids\/rollouts\/([^/]+)\/preview$/))) return idsReview;

    // ----- 4. baselines --------------------------------------------------------------------------------------------------------
    if (p === "/baselines") return overview;
    if (p === "/baselines/history") return history;
    if (p === `/hosts/${dcA.id}/baseline`) return hostDetail;
    if (p === `/hosts/${dcA.id}/baseline/diff`) return hostDiff;
    if (p === `/hosts/${dcA.id}/baseline/fix-plan`) return fixPlan;
    if (p === `/hosts/${dcA.id}/baseline/fix/preview` && method === "POST") return fixPreview;

    // ----- 5. reports ----------------------------------------------------------------------------------------------------------
    if (p === "/report-schedules" && method === "GET") return reportSchedules;
    if (p === "/report-schedules/summary") return reportSummary;
    if (p === "/rules/lifecycle") return recert;
    if (p === "/settings/governance") return { guarded_change_enabled: true, operators_may_deploy: true, require_deploy_comment: false, cleanup_max_rules: 10, cleanup_delete_min_days: 7, cleanup_management_sources: [], cleanup_management_sources_configured: true,
      rule_lifecycle_enabled: true, rule_review_days: 180, rule_expiry_notice_days: 14 };

    // ----- 6. plugin jobs ------------------------------------------------------------------------------------------------------
    if (p === "/plugin-jobs" && method === "GET") return pluginJobs;
    if (p === "/plugin-jobs/preview" && method === "POST") return shot === "plug-lock" ? lockPreview : installPreview;

    // ----- 7. dashboard --------------------------------------------------------------------------------------------------------
    if (p === "/settings/dashboard" && method === "GET") return { layout: DASH_LAYOUT, source: "user", role: "admin" };
    if (p === "/roles") return [];
    if (p === "/settings/dashboard-defaults") return { defaults: [], factory: { v: 1, tiles: ["hosts", "online", "pending", "warnings"], cards: ["fleet", "gateways", "posture", "pending", "warnings", "activity"] }, version: "demo-d1" };

    // ----- 8. settings ---------------------------------------------------------------------------------------------------------
    if (p === "/settings/approvals" && method === "GET") return approvalSettings;
    if (p === "/settings/git-export" && method === "GET") return gitExport;
    if (p === "/fleet-settings" || p.startsWith("/fleet-settings?")) return fleetMatrix;
    if (p === "/fleet-settings/accounts") return { rows: [], truncated: [] };
    if (p === "/setting-rollouts/preview" && method === "POST") return settingPreview;
    if (p === "/setting-rollouts/rows") return settingRows;
    if (p === "/setting-rollouts" && method === "GET") return { jobs: shot === "setroll-running" ? [settingJob, oldSettingJob] : [] };

    // ----- 9. NPTv6 ------------------------------------------------------------------------------------------------------------
    if (p === "/npt" && method === "GET") return npts;
    if ((m = p.match(/^\/npt\/([^/]+)\/target-check$/))) return { hosts: [edgeA, edgeB].map((h) => ({ host_id: h.id, host_name: h.name, status: "ok", blocks: [], warnings: [] })) };
    if (p === "/policy-hierarchy/groups") return [];
    return undefined;
  }
  return { answer, accounts, profiles, fwGroups, categories, ids: { runningJob: runningJob.id, draftJob: draftJob.id, doneJob: doneJob.id } };
}
