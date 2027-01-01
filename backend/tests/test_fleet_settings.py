"""1.47 A-7: the fleet settings matrix ("setting x firewalls") from the newest stored config.xml of every firewall.

Pinned here: which setting is read from which place of the file, that nothing is asked of a firewall, that the user and group rows are names only (marker
strings in a password, API key, SSH key, OTP seed, e-mail, full name never turn up in an answer), that those rows need `hosts.accounts` and are not
in the main answer at all, the deviation per row (reference firewall or majority), a firewall without a backup, and the MCP refusal.
All addresses are from the documentation ranges."""
import json
import uuid

import httpx
import pytest
from sqlalchemy import select

from app import permissions
from app.models.audit import AuditEvent
from app.services import backup_store, config_sections, fleet_settings
from tests.test_api_tokens import _bearer, _make
from tests.test_dhcp_leases import _account

# markers: they must turn up nowhere in an answer, the audit trail or a log
M_HASH = "MARKHASHzz91"
M_APIKEY = "MARKAPIKEYzz92"
M_SSHKEY = "MARKSSHKEYzz93"
M_OTP = "MARKOTPSEEDzz94"
M_MAIL = "markmailzz95@example.test"
M_FULL = "Markfullnamezz96"
M_COMMENT = "markcommentzz97"
M_SUBSCR = "MARKSUBSCRzz98"
SECRETS = (M_HASH, M_APIKEY, M_SSHKEY, M_OTP, M_MAIL, M_FULL, M_COMMENT, M_SUBSCR)


def _user(name, *, uid, disabled=False, otp=False, scope="user"):
    return f"""<user><uid>{uid}</uid><name>{name}</name><disabled>{1 if disabled else 0}</disabled><scope>{scope}</scope>
      <authorizedkeys>{M_SSHKEY}</authorizedkeys><otp_seed>{M_OTP if otp else ''}</otp_seed><password>{M_HASH}</password>
      <apikeys><item><key>{M_APIKEY}</key><secret>{M_HASH}</secret></item></apikeys><email>{M_MAIL}</email><descr>{M_FULL}</descr>
      <comment>{M_COMMENT}</comment><priv>page-all</priv></user>"""


def config(*, hostname="fw-a", domain="lan.example.test", timezone="Europe/Berlin", language="en_US", dns=("192.0.2.53",), ntp="0.pool.example.test 1.pool.example.test",
           protocol="https", port="", certref="c1", ssh_enabled=True, ssh_port="22", ssh_root=False, ssh_pass=True, firmware_type="", users=None, groups=None,
           tunables=(), syslog=(), cron=(), categories=(), certs=(("c1", "web-cert"), ("c2", "other-cert"))) -> bytes:
    users = [("root", 0, False, False), ("alice", 2000, False, True)] if users is None else users
    groups = [("admins", "0,2000")] if groups is None else groups
    parts = [f"<hostname>{hostname}</hostname><domain>{domain}</domain><timezone>{timezone}</timezone><language>{language}</language>"]
    parts += [f"<dnsserver>{d}</dnsserver>" for d in dns]
    parts += [f"<dnsallowoverride>1</dnsallowoverride><timeservers>{ntp}</timeservers>"]
    parts += [f"<webgui><protocol>{protocol}</protocol><ssl-certref>{certref}</ssl-certref><port>{port}</port></webgui>"]
    parts += [f"<ssh><enabled>{'enabled' if ssh_enabled else ''}</enabled><port>{ssh_port}</port>{'<permitrootlogin>1</permitrootlogin>' if ssh_root else ''}"
              f"{'<passwordauth>1</passwordauth>' if ssh_pass else ''}</ssh>"]
    parts += [f"<firmware version=\"1.0.1\"><type>{firmware_type}</type><flavour/><subscription>{M_SUBSCR}</subscription><plugins>os-acme-client</plugins></firmware>"]
    parts += [_user(n, uid=uid, disabled=dis, otp=otp) for n, uid, dis, otp in users]
    parts += [f"<group><gid>1999</gid><name>{n}</name><member>{m}</member><priv>page-all</priv></group>" for n, m in groups]
    items = "".join(f"<item uuid=\"{uuid.uuid4()}\"><tunable>{n}</tunable><value>{v}</value><descr>d</descr></item>" for n, v in tunables)
    dests = "".join(f"<destination uuid=\"{uuid.uuid4()}\"><enabled>{e}</enabled><transport>{t}</transport><hostname>{h}</hostname><port>{p}</port></destination>"
                    for t, h, p, e in syslog)
    jobs = "".join(f"<job uuid=\"{uuid.uuid4()}\"><enabled>1</enabled><minutes>{m}</minutes><hours>{h}</hours><days>*</days><months>*</months><weekdays>*</weekdays>"
                   f"<who>root</who><command>{c}</command><parameters/></job>" for m, h, c in cron)
    cats = "".join(f"<category uuid=\"{uuid.uuid4()}\"><name>{n}</name><auto>0</auto></category>" for n in categories)
    certs_xml = "".join(f"<cert><refid>{r}</refid><descr>{d}</descr><crt>MARKCRTzz</crt><prv>MARKPRVzz</prv></cert>" for r, d in certs)
    return (f"<?xml version=\"1.0\"?><opnsense><system>{''.join(parts)}</system><sysctl>{items}</sysctl>{certs_xml}"
            f"<OPNsense><Syslog><destinations>{dests}</destinations></Syslog><cron><jobs>{jobs}</jobs></cron>"
            f"<Firewall><Category><categories>{cats}</categories></Category></Firewall></OPNsense></opnsense>").encode()


# ── extraction (pure) ────────────────────────────────────────────────────────────────────────────────────

def _rows(xml, **kw):
    return {row["key"]: row for row in fleet_settings.extract(xml, **kw)}


def test_the_scalar_rows_come_from_the_documented_places():
    got = fleet_settings.extract(config())["values"]
    assert got["system.hostname"] == "fw-a" and got["system.domain"] == "lan.example.test"
    assert got["system.timezone"] == "Europe/Berlin" and got["system.language"] == "en_US"
    assert got["system.dns"] == "192.0.2.53" and got["system.dns_override"] == "on"
    assert got["system.ntp"] == "0.pool.example.test, 1.pool.example.test"
    assert got["access.webgui_protocol"] == "https" and got["access.webgui_port"] == "443"       # empty port: the default of the protocol
    assert got["access.webgui_cert"] == "web-cert"                                                 # the certificate by its name, not the reference
    assert (got["access.ssh_enabled"], got["access.ssh_port"], got["access.ssh_root"], got["access.ssh_password"]) == ("on", "22", "off", "on")
    assert got["system.firmware_type"] == ""


def test_several_dns_servers_keep_their_order_and_a_missing_value_is_not_a_guess():
    got = fleet_settings.extract(config(dns=("192.0.2.53", "198.51.100.53"), protocol="http", port="8080", certref="zz"))["values"]
    assert got["system.dns"] == "192.0.2.53, 198.51.100.53"
    assert (got["access.webgui_protocol"], got["access.webgui_port"]) == ("http", "8080")
    assert got["access.webgui_cert"] == "zz"                                                       # no such certificate in the file: the reference itself
    assert fleet_settings.extract(config(dns=()))["values"]["system.dns"] == ""


def test_tunables_syslog_cron_and_categories_become_one_row_each():
    xml = config(tunables=[("kern.ipc.tls.enable", "0"), ("net.inet.tcp.x", "1")], syslog=[("udp4", "192.0.2.10", "514", 1), ("tcp6", "2001:db8::10", "", 0)],
                 cron=[("0", "3", "firmware auto-update"), ("*/5", "*", "health")], categories=["web", "voip"])
    items = fleet_settings.extract(xml)["items"]
    assert items["tunable"] == {"kern.ipc.tls.enable": "0", "net.inet.tcp.x": "1"}
    assert items["syslog"] == {"udp4 192.0.2.10:514": "on", "tcp6 [2001:db8::10]:514": "off"}      # empty port: 514; an IPv6 address in brackets
    assert items["cron"] == {"firmware auto-update": "0 3 * * * (root)", "health": "*/5 * * * * (root)"}
    assert items["category"] == {"web": "on", "voip": "on"}


def test_users_and_groups_are_names_with_state_only_and_paired_by_name():
    xml = config(users=[("root", 0, False, False), ("alice", 2000, True, True), ("bob", 2001, False, False)], groups=[("admins", "0,2000,2001"), ("empty", "")])
    accounts = fleet_settings.extract(xml)["accounts"]
    assert accounts["user"] == {"root": "enabled", "alice": "disabled|2fa", "bob": "enabled"}
    assert accounts["group"] == {"admins": "alice, bob, root", "empty": ""}                       # members by name, not by number


def test_nothing_secret_or_personal_is_in_the_extraction():
    xml = config(users=[("alice", 2000, False, True)], tunables=[("kern.x", "1")], syslog=[("udp4", "192.0.2.10", "514", 1)])
    dump = json.dumps(fleet_settings.extract(xml))
    for marker in SECRETS + ("MARKCRTzz", "MARKPRVzz"):
        assert marker not in dump, marker


def test_every_source_path_is_one_the_section_table_knows():
    assert fleet_settings.SOURCES
    for path in fleet_settings.SOURCES:
        assert config_sections.is_known(path), path
    assert {config_sections.section_of(path) for path in fleet_settings.ACCOUNT_SOURCES} == {"users"}      # the personal rows are exactly the users area
    assert not {config_sections.section_of(path) for path in fleet_settings.SOURCES if path not in fleet_settings.ACCOUNT_SOURCES} & {"users"}


def test_a_file_that_is_no_config_is_unreadable_and_an_entity_bomb_does_not_expand():
    for raw in (b"", b"<html/>", b"not xml", b"<!DOCTYPE x [<!ENTITY a \"aaaa\"><!ENTITY b \"&a;&a;&a;&a;\">]><opnsense>&b;</opnsense>"):
        with pytest.raises(fleet_settings.Unreadable):
            fleet_settings.extract(raw)


def test_a_flood_of_rows_is_cut_and_marked():
    xml = config(tunables=[(f"kern.t{i}", "1") for i in range(fleet_settings.MAX_ITEMS + 25)])
    out = fleet_settings.extract(xml)
    assert len(out["items"]["tunable"]) == fleet_settings.MAX_ITEMS and "tunable" in out["truncated"]


# ── deviation (pure) ─────────────────────────────────────────────────────────────────────────────────────

def _matrix(configs, *, reference=None, accounts=False):
    hosts = {f"h{i}": {"state": "ok", "extract": fleet_settings.extract(c)} for i, c in enumerate(configs)}
    return fleet_settings.build_rows(hosts, reference=reference, accounts=accounts)


def test_the_odd_one_out_deviates_from_the_majority_and_the_hostname_never_does():
    rows = {r["key"]: r for r in _matrix([config(hostname="a"), config(hostname="b"), config(hostname="c", timezone="UTC")])}
    tz = rows["system.timezone"]
    assert tz["differs"] and tz["baseline"] == "Europe/Berlin" and tz["deviating"] == ["h2"]
    assert rows["system.hostname"]["differs"] is False and rows["system.hostname"]["deviating"] == []     # unique by nature
    assert rows["system.domain"]["differs"] is False


def test_a_reference_firewall_is_the_baseline_and_a_tie_without_one_marks_everybody():
    rows = {r["key"]: r for r in _matrix([config(timezone="UTC"), config(timezone="Europe/Berlin")], reference="h0")}
    assert rows["system.timezone"]["baseline"] == "UTC" and rows["system.timezone"]["deviating"] == ["h1"] and rows["system.timezone"]["reference"] is True
    tie = {r["key"]: r for r in _matrix([config(timezone="UTC"), config(timezone="Europe/Berlin")])}["system.timezone"]
    assert tie["baseline"] is None and tie["deviating"] == ["h0", "h1"]


def test_a_row_that_only_some_firewalls_have_is_a_deviation_and_matching_rows_are_left_to_the_filter():
    rows = {r["key"]: r for r in _matrix([config(tunables=[("kern.a", "1")]), config(), config()])}
    row = rows["tunable:kern.a"]
    assert row["cells"] == {"h0": "1", "h1": None, "h2": None} and row["differs"] and row["deviating"] == ["h0"] and row["baseline"] is None
    same = {r["key"]: r for r in _matrix([config(), config()])}
    assert same["system.timezone"]["differs"] is False and same["system.timezone"]["deviating"] == []


def test_rows_of_a_firewall_without_a_backup_have_no_cell_and_do_not_count():
    hosts = {"h0": {"state": "ok", "extract": fleet_settings.extract(config())}, "h1": {"state": "none"}, "h2": {"state": "ok", "extract": fleet_settings.extract(config(timezone="UTC"))}}
    row = {r["key"]: r for r in fleet_settings.build_rows(hosts, reference=None, accounts=False)}["system.timezone"]
    assert set(row["cells"]) == {"h0", "h2"} and row["differs"]


def test_the_account_rows_are_only_built_when_asked_for():
    keys = [r["key"] for r in _matrix([config(), config()])]
    assert not [k for k in keys if k.startswith(("user:", "group:"))]
    acc = _matrix([config(), config(users=[("root", 0, False, False)])], accounts=True)
    assert [r["key"] for r in acc] == ["user:alice", "user:root", "group:admins"]
    assert all(r["area"] == "accounts" for r in acc) and set({r["key"]: r for r in acc}["user:alice"]["deviating"]) == {"h0", "h1"}      # one against one: no majority, both are marked


def test_only_the_rows_with_a_reason_say_display_only():
    rows = {r["key"]: r for r in _matrix([config(), config()])}
    for key in ("system.ntp", "system.timezone", "system.hostname", "system.domain"):
        assert rows[key]["note"] == "guarded_change", key
    for key in ("access.webgui_protocol", "access.webgui_port", "access.webgui_cert", "access.ssh_enabled", "access.ssh_port"):
        assert rows[key]["note"] == "management_path", key
    assert rows["system.language"]["note"] is None and rows["system.dns"]["note"] is None


# ── the routes ───────────────────────────────────────────────────────────────────────────────────────────

async def _host(client, respx_mock, name, cluster=None):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    body = {"name": name, "base_url": f"https://{name}.test", "api_key": "k", "api_secret": "s"}
    if cluster:
        body["cluster_name"] = cluster
    resp = await client.post("/api/hosts", json=body)
    assert resp.status_code in (200, 201), resp.text
    return resp.json()["id"]


def _backup(host_id, xml):
    backup_store.save_snapshot(uuid.UUID(host_id), xml)


async def _world(client, respx_mock, tag):
    a = await _host(client, respx_mock, f"fw-{tag}-a", cluster=f"ha-{tag}")
    b = await _host(client, respx_mock, f"fw-{tag}-b", cluster=f"ha-{tag}")
    c = await _host(client, respx_mock, f"fw-{tag}-c")
    _backup(a, config(hostname="a", users=[("alice", 2000, False, True), ("root", 0, False, False)], tunables=[("kern.x", "1")]))
    _backup(b, config(hostname="b", timezone="UTC", users=[("root", 0, False, False)]))
    return a, b, c


async def _role_client(client, permission_names):
    role = f"fleet-{uuid.uuid4().hex[:8]}"
    assert (await client.post("/api/roles", json={"name": role, "permissions": permission_names})).status_code == 201
    return await _account(client, f"user-{uuid.uuid4().hex[:6]}", role)


@pytest.mark.asyncio
async def test_the_matrix_has_a_column_per_firewall_and_says_which_has_no_backup(client, respx_mock):
    a, b, c = await _world(client, respx_mock, "m1")
    # live finding (1.47): with a device group the answer was a 500 (lazy load of group.hosts outside the session); the group names belong to the columns
    assert (await client.post("/api/groups", json={"name": "Branch", "host_ids": [a, c]})).status_code == 201
    calls = len(respx_mock.calls)
    resp = await client.get("/api/fleet-settings")
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert len(respx_mock.calls) == calls, "nothing is asked of a firewall"
    hosts = {h["id"]: h for h in data["hosts"]}
    assert {h["name"] for h in hosts.values()} == {"fw-m1-a", "fw-m1-b", "fw-m1-c"}
    assert hosts[a]["cluster"] == "ha-m1" and hosts[b]["cluster"] == "ha-m1" and hosts[c]["cluster"] is None
    assert hosts[a]["groups"] == ["Branch"] and hosts[b]["groups"] == [] and hosts[c]["groups"] == ["Branch"]
    assert hosts[a]["backup"]["state"] == "ok" and hosts[a]["backup"]["at"] and hosts[c]["backup"] == {"state": "none", "at": None}
    rows = {r["key"]: r for r in data["rows"]}
    tz = rows["system.timezone"]
    assert set(tz["cells"]) == {a, b} and tz["differs"] is True and c not in tz["cells"]
    assert rows["tunable:kern.x"]["cells"] == {a: "1", b: None}
    assert data["reference"] is None and data["truncated"] == []
    assert not [k for k in rows if k.startswith(("user:", "group:"))], "the personal rows are not in this answer"


@pytest.mark.asyncio
async def test_a_reference_firewall_is_the_baseline_and_an_unknown_one_is_refused(client, respx_mock):
    a, b, c = await _world(client, respx_mock, "m2")
    data = (await client.get(f"/api/fleet-settings?reference_host_id={b}")).json()
    tz = {r["key"]: r for r in data["rows"]}["system.timezone"]
    assert data["reference"] == {"host_id": b, "state": "ok"} and tz["baseline"] == "UTC" and tz["deviating"] == [a]
    no_backup = (await client.get(f"/api/fleet-settings?reference_host_id={c}")).json()
    assert no_backup["reference"] == {"host_id": c, "state": "none"}          # no baseline from it: the majority counts
    missing = await client.get(f"/api/fleet-settings?reference_host_id={uuid.uuid4()}")
    assert missing.status_code == 404 and missing.json()["detail"]["code"] == "HOST_NICHT_GEFUNDEN"


@pytest.mark.asyncio
async def test_a_damaged_backup_is_a_state_not_an_error_and_only_the_newest_counts(client, respx_mock):
    a, b, c = await _world(client, respx_mock, "m3")
    _backup(c, b"<html>not a config</html>")
    _backup(a, config(hostname="a", timezone="Asia/Tokyo"))                 # newer than the one from _world
    data = (await client.get("/api/fleet-settings")).json()
    hosts = {h["id"]: h for h in data["hosts"]}
    assert hosts[c]["backup"]["state"] == "unreadable" and hosts[c]["backup"]["at"]
    assert {r["key"]: r for r in data["rows"]}["system.timezone"]["cells"][a] == "Asia/Tokyo"


@pytest.mark.asyncio
async def test_a_disabled_firewall_is_not_part_of_the_fleet(client, respx_mock):
    a, b, c = await _world(client, respx_mock, "m4")
    assert (await client.patch(f"/api/hosts/{c}", json={"enabled": False})).status_code == 200
    names = {h["name"] for h in (await client.get("/api/fleet-settings")).json()["hosts"]}
    assert names == {"fw-m4-a", "fw-m4-b"}


@pytest.mark.asyncio
async def test_the_account_rows_need_hosts_accounts_and_the_main_answer_never_holds_them(client, respx_mock):
    a, b, c = await _world(client, respx_mock, "m5")
    main = await client.get("/api/fleet-settings")
    assert main.status_code == 200 and "alice" not in main.text
    accounts = await client.get("/api/fleet-settings/accounts")
    assert accounts.status_code == 200, accounts.text
    rows = {r["key"]: r for r in accounts.json()["rows"]}
    assert rows["user:alice"]["cells"] == {a: "enabled|2fa", b: None} and rows["user:alice"]["area"] == "accounts"
    assert set(rows["user:alice"]["deviating"]) == {a, b} and rows["group:admins"]["cells"][a] == "alice, root"
    for marker in SECRETS:
        assert marker not in accounts.text and marker not in main.text, marker

    reader = await _role_client(client, ["hosts.read"])                   # may see the fleet, not the people
    try:
        assert (await reader.get("/api/fleet-settings")).status_code == 200
        denied = await reader.get("/api/fleet-settings/accounts")
        assert denied.status_code == 403 and denied.json()["detail"]["params"]["permission"] == "hosts.accounts" and "alice" not in denied.text
    finally:
        await reader.aclose()
    holder = await _role_client(client, ["hosts.read", "hosts.accounts"])
    try:
        assert (await holder.get("/api/fleet-settings/accounts")).status_code == 200
    finally:
        await holder.aclose()


@pytest.mark.asyncio
async def test_no_token_below_admin_reads_the_account_rows(client, respx_mock):
    await _world(client, respx_mock, "m6")
    for scope in ("read", "deploy"):
        token = await _make(client, scope=scope, name=f"fs-{scope}")
        async with _bearer(token["token"]) as api:
            assert (await api.get("/api/fleet-settings")).status_code == 200
            denied = await api.get("/api/fleet-settings/accounts")
            assert denied.status_code == 403 and "alice" not in denied.text
    admin = await _make(client, scope="admin", name="fs-admin")
    async with _bearer(admin["token"]) as api:
        assert (await api.get("/api/fleet-settings/accounts")).status_code == 200


@pytest.mark.asyncio
async def test_looking_at_the_accounts_is_audited_without_a_name(client, respx_mock):
    await _world(client, respx_mock, "m7")
    assert (await client.get("/api/fleet-settings/accounts")).status_code == 200
    from app.database import SessionLocal
    async with SessionLocal() as db:
        events = (await db.scalars(select(AuditEvent).where(AuditEvent.action == "accounts.view"))).all()
    assert len(events) == 1 and events[0].status == "ok"
    assert events[0].kind == "fleet_settings", "a read of the settings matrix is no backup export (U-T2 F4)"
    dump = json.dumps(events[0].details) + (events[0].host_name or "") + (events[0].entity_name or "")
    assert "alice" not in dump and "root" not in dump
    assert events[0].details["hosts"] == 2 and events[0].details["rows"] >= 1
    await client.get("/api/fleet-settings")
    async with SessionLocal() as db:
        assert len((await db.scalars(select(AuditEvent).where(AuditEvent.action == "accounts.view"))).all()) == 1, "the main answer holds no personal data: not audited"


# ── the permission and the route table ───────────────────────────────────────────────────────────────────

def test_the_permission_is_a_secret_read_tier_right_in_every_built_in_role():
    perm = permissions.BY_NAME["hosts.accounts"]
    assert (perm.tier, perm.secret, perm.admin_only) == ("read", True, False)
    for may_deploy in (True, False):
        for role in permissions.BUILTIN_ROLES:
            assert "hosts.accounts" in permissions.builtin_permissions(role, operators_may_deploy=may_deploy), role
    admin = permissions.builtin_permissions("admin", operators_may_deploy=True)
    assert "hosts.accounts" not in permissions.effective(admin, "read") and "hosts.accounts" not in permissions.effective(admin, "deploy")
    assert "hosts.accounts" in permissions.effective(admin, "admin")


def test_the_routes_are_in_the_table_with_the_right_permissions():
    from app.route_permissions import ROUTES
    table = {(m, p): perm for m, p, perm, _ in ROUTES}
    assert table[("GET", "/api/fleet-settings")] == "hosts.read"
    assert table[("GET", "/api/fleet-settings/accounts")] == "hosts.accounts"


@pytest.mark.asyncio
async def test_a_custom_role_does_not_get_the_permission_by_itself(client):
    assert (await client.post("/api/roles", json={"name": "Everything read 2", "permissions": ["hosts.read", "policy.read"]})).status_code == 201
    mine = next(r for r in (await client.get("/api/roles")).json() if r["name"] == "Everything read 2")
    assert "hosts.accounts" not in mine["permissions"]
