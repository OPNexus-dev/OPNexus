"""DNS consistency report (1.44, WP-19): the pure rules of services/dns_consistency.evaluate and the read route GET /api/dns/consistency.

Every rule has a positive and a negative case; the cases that must stay silent (a productive-like pair, a pair that disagrees with itself, a name that
exists on one site only) are as important as the ones that fire. Example data only: example.test, 192.0.2.x, 198.51.100.x.
"""
import uuid
from datetime import datetime, timezone

import pytest

from app.database import SessionLocal
from app.models.alias import FirewallAlias
from app.models.host import OpnsenseHost
from app.models.network_inventory import NetworkInventory
from app.schemas.dns import DnsForward, DnsHostAlias, DnsmasqDns, DnsOverride, HostDnsData
from app.services import dns_consistency as dc
from app.services import dns_inventory as inv
from tests.opnsense_fixtures import load
from tests.test_api_tokens import _bearer, _login, _make
from tests.test_network import _host

PW = "wp19-role-password-1"


# ── Builders ─────────────────────────────────────────────────────────────────────────────────────────────────────

def ov(hostname: str, server: str = "192.0.2.10", *, domain: str = "example.test", rr: str = "A", addptr: bool = False, enabled: bool = True,
       aliases: tuple[str, ...] = (), mx: str = "", mxprio: int | None = None, txtdata: str = "") -> DnsOverride:
    return DnsOverride(uuid=str(uuid.uuid4()), hostname=hostname, domain=domain, rr=rr, server=server, addptr=addptr, enabled=enabled, mx=mx,
                       mxprio=mxprio, txtdata=txtdata,
                       aliases=[DnsHostAlias(uuid=str(uuid.uuid4()), hostname=name, domain=domain) for name in aliases])


def fwd(domain: str, server: str = "198.51.100.53", port: int | None = 53, *, enabled: bool = True, kind: str = "forward") -> DnsForward:
    return DnsForward(uuid=str(uuid.uuid4()), kind=kind, enabled=enabled, domain=domain, server=server, port=port)


def inventory(*overrides: DnsOverride, forwards=(), dnsmasq: DnsmasqDns | None = None, unavailable=()) -> HostDnsData:
    return HostDnsData(overrides=list(overrides), forwards=list(forwards), dnsmasq=dnsmasq, unavailable=list(unavailable))


def fleet(**named: HostDnsData) -> tuple[dict, dict]:
    """({host id: inventory}, ids by name)."""
    ids = {name: uuid.uuid4() for name in named}
    return {ids[name]: data for name, data in named.items()}, ids


def run(inventories, clusters=None, aliases=(), ids=None):
    findings = dc.evaluate(inventories, clusters or {}, aliases)
    return findings


def codes(findings) -> list[str]:
    return [f.code for f in findings]


# ── name_different_targets ───────────────────────────────────────────────────────────────────────────────────────

def test_same_name_two_sites_two_ips_is_exactly_one_finding():
    inventories, ids = fleet(a=inventory(ov("host-a", "192.0.2.10")), b=inventory(ov("host-a", "198.51.100.10")))
    findings = run(inventories)
    assert len(findings) == 1
    f = findings[0]
    assert (f.code, f.name, f.rr) == ("name_different_targets", "host-a.example.test", "A")
    assert {(e.host_id, e.value) for e in f.entries} == {(ids["a"], "192.0.2.10"), (ids["b"], "198.51.100.10")}


def test_same_name_same_target_on_two_sites_is_no_finding():
    inventories, _ = fleet(a=inventory(ov("host-a")), b=inventory(ov("host-a")))
    assert run(inventories) == []


def test_a_name_that_only_one_site_holds_is_no_finding():
    inventories, _ = fleet(a=inventory(ov("host-a")), b=inventory(ov("host-b")))
    assert run(inventories) == []


def test_pair_members_are_never_compared():
    """Two nodes of one cluster hold the same name with different targets (sync pending, a drift for the pair view): no finding, in either order."""
    inventories, ids = fleet(a=inventory(ov("host-a", "192.0.2.10")), b=inventory(ov("host-a", "198.51.100.10")))
    clusters = {ids["a"]: "pair-1", ids["b"]: "pair-1"}
    assert run(inventories, clusters) == []
    assert run(inventories, {ids["a"]: "pair-1", ids["b"]: "pair-1"}) == []
    # the same two firewalls without a cluster are two sites: the finding comes back
    assert codes(run(inventories, {ids["a"]: None, ids["b"]: None})) == ["name_different_targets"]
    assert codes(run(inventories, {ids["a"]: "", ids["b"]: ""})) == ["name_different_targets"]    # an empty name is no cluster either


def test_a_pair_that_disagrees_with_itself_is_left_out_of_the_comparison_with_other_sites():
    """The pair's own disagreement is the drift check's business: a third site that differs from one node says nothing about the site."""
    inventories, ids = fleet(a1=inventory(ov("host-a", "192.0.2.10")), a2=inventory(ov("host-a", "192.0.2.11")), c=inventory(ov("host-a", "198.51.100.10")))
    clusters = {ids["a1"]: "pair-1", ids["a2"]: "pair-1", ids["c"]: None}
    assert run(inventories, clusters) == []


def test_a_pair_against_another_site_lists_both_nodes():
    inventories, ids = fleet(a1=inventory(ov("host-a", "192.0.2.10")), a2=inventory(ov("host-a", "192.0.2.10")), c=inventory(ov("host-a", "198.51.100.10")))
    clusters = {ids["a1"]: "pair-1", ids["a2"]: "pair-1"}
    (f,) = run(inventories, clusters)
    assert {e.host_id for e in f.entries} == {ids["a1"], ids["a2"], ids["c"]}


def test_three_sites_two_agree_is_one_finding_with_all_three():
    inventories, ids = fleet(a=inventory(ov("host-a")), b=inventory(ov("host-a")), c=inventory(ov("host-a", "198.51.100.10")))
    (f,) = run(inventories)
    assert {e.host_id for e in f.entries} == set(ids.values())


def test_record_types_are_compared_apart_and_addresses_in_their_canonical_form():
    inventories, _ = fleet(a=inventory(ov("host-a", "2001:DB8:0:0:0:0:0:1", rr="AAAA"), ov("host-a", "192.0.2.10")),
                           b=inventory(ov("host-a", "2001:db8::1", rr="AAAA"), ov("HOST-A", "192.0.2.10")))
    assert run(inventories) == []


def test_several_targets_of_one_name_are_one_set():
    inventories, _ = fleet(a=inventory(ov("host-a", "192.0.2.10"), ov("host-a", "192.0.2.11")), b=inventory(ov("host-a", "192.0.2.11"), ov("host-a", "192.0.2.10")))
    assert run(inventories) == []
    inventories, _ = fleet(a=inventory(ov("host-a", "192.0.2.10"), ov("host-a", "192.0.2.11")), b=inventory(ov("host-a", "192.0.2.10")))
    assert codes(run(inventories)) == ["name_different_targets"]


def test_a_disabled_override_says_nothing():
    inventories, _ = fleet(a=inventory(ov("host-a", "192.0.2.10")), b=inventory(ov("host-a", "198.51.100.10", enabled=False)))
    assert run(inventories) == []


def test_a_disabled_alias_name_says_nothing():
    inventories, _ = fleet(a=inventory(DnsOverride(uuid="o1", hostname="host-a", domain="example.test", server="192.0.2.10",
                                                   aliases=[DnsHostAlias(uuid="a1", enabled=False, hostname="www", domain="example.test")])),
                           b=inventory(ov("www", "198.51.100.10")))
    assert run(inventories) == []


def test_an_alias_name_answers_what_its_override_answers():
    inventories, ids = fleet(a=inventory(ov("host-a", "192.0.2.10", aliases=("www",))), b=inventory(ov("www", "198.51.100.10")))
    (f,) = run(inventories)
    assert (f.code, f.name) == ("name_different_targets", "www.example.test")
    assert {e.host_id for e in f.entries} == set(ids.values())


def test_mx_and_txt_targets_are_compared_too():
    inventories, _ = fleet(a=inventory(ov("example.test", "", domain="", rr="MX", mx="mail-a.example.test", mxprio=10)),
                           b=inventory(ov("example.test", "", domain="", rr="MX", mx="mail-b.example.test", mxprio=10)))
    assert [(f.code, f.rr) for f in run(inventories)] == [("name_different_targets", "MX")]
    inventories, _ = fleet(a=inventory(ov("host-a", "", rr="TXT", txtdata="v=one")), b=inventory(ov("host-a", "", rr="TXT", txtdata="v=one")))
    assert run(inventories) == []


# ── duplicate ────────────────────────────────────────────────────────────────────────────────────────────────────

def test_the_same_name_type_and_target_twice_on_one_firewall_is_a_duplicate():
    inventories, ids = fleet(a=inventory(ov("host-a"), ov("host-a")), b=inventory(ov("host-a")))
    (f,) = run(inventories)
    assert (f.code, f.name, f.rr) == ("duplicate", "host-a.example.test", "A")
    assert [e.host_id for e in f.entries] == [ids["a"]]


def test_two_targets_for_one_name_are_no_duplicate():
    inventories, _ = fleet(a=inventory(ov("host-a", "192.0.2.10"), ov("host-a", "192.0.2.11")))
    assert run(inventories) == []


def test_a_disabled_copy_is_no_duplicate_and_the_same_name_with_another_type_neither():
    inventories, _ = fleet(a=inventory(ov("host-a"), ov("host-a", enabled=False), ov("host-a", "2001:db8::1", rr="AAAA")))
    assert run(inventories) == []


def test_an_alias_that_repeats_an_override_name_is_a_duplicate():
    inventories, _ = fleet(a=inventory(ov("host-a", aliases=("www",)), ov("www")))
    assert codes(run(inventories)) == ["duplicate"]


# ── ambiguous_ptr ────────────────────────────────────────────────────────────────────────────────────────────────

def test_two_names_with_ptr_for_one_address_are_ambiguous():
    inventories, ids = fleet(a=inventory(ov("host-a", "192.0.2.10", addptr=True), ov("host-b", "192.0.2.10", addptr=True)))
    (f,) = run(inventories)
    assert (f.code, f.name) == ("ambiguous_ptr", "192.0.2.10")
    assert [(e.host_id, e.value) for e in f.entries] == [(ids["a"], "host-a.example.test"), (ids["a"], "host-b.example.test")]


def test_ptr_negative_cases():
    # one of the two without PTR; one name for two addresses; the same name twice (a duplicate, not an ambiguous PTR); the same address on two firewalls
    inventories, _ = fleet(a=inventory(ov("host-a", "192.0.2.10", addptr=True), ov("host-b", "192.0.2.10"),
                                       ov("host-c", "192.0.2.11", addptr=True), ov("host-c", "192.0.2.12", addptr=True)),
                           b=inventory(ov("host-d", "192.0.2.10", addptr=True)))
    assert run(inventories) == []
    inventories, _ = fleet(a=inventory(ov("host-a", "192.0.2.10", addptr=True), ov("host-a", "192.0.2.10", addptr=True)))
    assert codes(run(inventories)) == ["duplicate"]


def test_ptr_ignores_disabled_overrides_and_other_types():
    inventories, _ = fleet(a=inventory(ov("host-a", "192.0.2.10", addptr=True), ov("host-b", "192.0.2.10", addptr=True, enabled=False),
                                       ov("host-c", "", rr="TXT", addptr=True, txtdata="x")))
    assert run(inventories) == []


# ── override_under_forward ───────────────────────────────────────────────────────────────────────────────────────

def test_an_override_under_a_forwarded_domain_is_a_hint():
    inventories, ids = fleet(a=inventory(ov("host-a", domain="lab.example.test"), forwards=[fwd("example.test"), fwd("lab.example.test")]))
    (f,) = run(inventories)
    assert (f.code, f.name) == ("override_under_forward", "host-a.lab.example.test")
    assert [(e.host_id, e.value) for e in f.entries] == [(ids["a"], "lab.example.test")]     # the most specific forward is named


def test_under_forward_negative_cases():
    inventories, _ = fleet(a=inventory(
        ov("host-a", domain="example.test"), ov("host-b", domain="notexample.test"), ov("host-c", domain="example.test", enabled=False),
        forwards=[fwd("other.test"), fwd("example.test", enabled=False), fwd("")]))    # other domain; forward off; a forward without a domain takes everything
    assert run(inventories) == []
    inventories, _ = fleet(a=inventory(ov("host-a"), forwards=[fwd("example.test")], unavailable=["forwards"]))
    assert run(inventories) == []


def test_a_domain_that_only_ends_with_the_same_letters_is_not_under_the_forward():
    inventories, _ = fleet(a=inventory(ov("host-a", domain="notexample.test"), forwards=[fwd("example.test")]))
    assert run(inventories) == []


def test_under_forward_accepts_dot_entries_and_trailing_dots_and_the_domain_itself():
    inventories, _ = fleet(a=inventory(ov("", domain="example.test"), forwards=[fwd("Example.Test.", kind="dot", port=853)]))
    assert codes(run(inventories)) == ["override_under_forward"]


# ── forward_to_dnsmasq_dns_off ───────────────────────────────────────────────────────────────────────────────────

def test_a_forward_to_the_dnsmasq_port_while_dnsmasq_answers_no_dns_is_a_hint():
    for dnsmasq in (DnsmasqDns(enabled=True, port=0), DnsmasqDns(enabled=False, port=53053), DnsmasqDns(enabled=False, port=0)):
        inventories, ids = fleet(a=inventory(forwards=[fwd("internal", "127.0.0.1", 53053)], dnsmasq=dnsmasq))
        (f,) = run(inventories)
        assert (f.code, f.name) == ("forward_to_dnsmasq_dns_off", "127.0.0.1:53053"), dnsmasq
        assert [(e.host_id, e.value) for e in f.entries] == [(ids["a"], "internal")]


def test_the_configured_dnsmasq_port_counts_as_the_dnsmasq_port_too():
    inventories, _ = fleet(a=inventory(forwards=[fwd("internal", "::1", 5300)], dnsmasq=DnsmasqDns(enabled=False, port=5300)))
    assert codes(run(inventories)) == ["forward_to_dnsmasq_dns_off"]


def test_dnsmasq_forward_negative_cases():
    cases = [
        inventory(forwards=[fwd("internal", "127.0.0.1", 53053)], dnsmasq=DnsmasqDns(enabled=True, port=53053)),           # dnsmasq answers
        inventory(forwards=[fwd("internal", "127.0.0.1", 53053)], dnsmasq=None),                                           # not known: no statement
        inventory(forwards=[fwd("internal", "127.0.0.1", 53053)], dnsmasq=DnsmasqDns(), unavailable=["dnsmasq"]),          # not delivered
        inventory(forwards=[fwd("internal", "192.0.2.53", 53053)], dnsmasq=DnsmasqDns(enabled=False, port=0)),             # not a loopback address
        inventory(forwards=[fwd("internal", "127.0.0.1", 5353)], dnsmasq=DnsmasqDns(enabled=False, port=0)),               # another local resolver
        inventory(forwards=[fwd("internal", "127.0.0.1", 53)], dnsmasq=DnsmasqDns(enabled=False, port=0)),                 # Unbound itself
        inventory(forwards=[fwd("internal", "127.0.0.1", None)], dnsmasq=DnsmasqDns(enabled=False, port=0)),               # no port = 53
        inventory(forwards=[fwd("internal", "127.0.0.1", 53)], dnsmasq=DnsmasqDns(enabled=False, port=53)),               # port 53 is never dnsmasq's
        inventory(forwards=[fwd("internal", "127.0.0.1", 53053, enabled=False)], dnsmasq=DnsmasqDns(enabled=False, port=0)),   # the forward is off
    ]
    for i, data in enumerate(cases):
        inventories, _ = fleet(a=data)
        assert run(inventories) == [], i


def test_the_lab_pair_and_the_lab_single_firewall_from_the_fixtures():
    """The lab pair forwards its local domain to dnsmasq and dnsmasq answers (no hint); the single lab firewall runs dnsmasq with DNS port 0 (hint)."""
    data = inv.parse_settings(load("unbound_settings_get"))
    data.dnsmasq = inv.parse_dnsmasq(load("dnsmasq_settings_get"))
    assert data.dnsmasq.port == 53053 and [f.port for f in data.forwards] == [53053]
    inventories, _ = fleet(a=data)
    assert run(inventories) == []
    data.dnsmasq = DnsmasqDns(enabled=True, port=0)
    inventories, _ = fleet(c=data)
    assert codes(run(inventories)) == ["forward_to_dnsmasq_dns_off"]


# ── override_hits_central_alias ──────────────────────────────────────────────────────────────────────────────────

def test_an_override_on_a_name_a_central_host_alias_holds_is_a_hint():
    inventories, ids = fleet(a=inventory(ov("host-a", aliases=("www",))), b=inventory(ov("other")))
    findings = run(inventories, aliases=[("WEB_BACKENDS", "192.0.2.5\nWWW.example.test.\n198.51.100.0/24")])
    (f,) = findings
    assert (f.code, f.name) == ("override_hits_central_alias", "WEB_BACKENDS")
    assert [(e.host_id, e.value) for e in f.entries] == [(ids["a"], "www.example.test")]     # an alias NAME of the override counts as well


def test_central_alias_negative_cases():
    inventories, _ = fleet(a=inventory(ov("host-a", "192.0.2.10"), ov("host-b", "192.0.2.11", enabled=False), ov("nas", "192.0.2.12", domain="")))
    assert run(inventories, aliases=[("IPS", "192.0.2.10\n192.0.2.11"), ("NETS", "192.0.2.0/24"), ("SHORT", "nas"),     # a name without a dot is no FQDN
                                     ("OTHER", "host-z.example.test"), ("DISABLED_OVERRIDE", "host-b.example.test"), ("EMPTY", "")]) == []


def test_central_aliases_alone_do_not_need_inventories():
    assert run({}, aliases=[("A", "host-a.example.test")]) == []


# ── The silent cases and the whole picture ───────────────────────────────────────────────────────────────────────

def _prod_like() -> HostDnsData:
    """The shape of a productive pair node (DESIGN-DNS 1.5): seven A records with PTR on one domain, no alias, no forward, dnsmasq off."""
    return inventory(*(ov(f"host-{i}", f"192.0.2.{10 + i}", addptr=True) for i in range(7)), dnsmasq=DnsmasqDns(enabled=False, port=0))


def test_prod_like_inventory_has_no_finding():
    inventories, ids = fleet(a=_prod_like(), b=_prod_like())
    clusters = {ids["a"]: "pair-1", ids["b"]: "pair-1"}
    assert run(inventories, clusters, aliases=[("SERVERS", "192.0.2.10\n192.0.2.11"), ("NETS", "192.0.2.0/24")]) == []
    # a node on its own (pair not recognised) and the same data on a second site: still silent, the sites agree
    assert run(inventories) == []


def test_prod_like_inventory_through_the_parser_has_no_finding():
    raw = load("unbound_settings_get")
    a_record = lambda i: {"enabled": "1", "hostname": f"host-{i}", "domain": "example.test", "rr": {"A": {"value": "A", "selected": 1}},  # noqa: E731
                          "server": f"192.0.2.{10 + i}", "addptr": "1", "description": ""}
    raw["unbound"]["hosts"] = {"host": {f"h{i}": a_record(i) for i in range(7)}}
    raw["unbound"]["dots"] = {"dot": []}
    data = inv.parse_settings(raw)
    data.dnsmasq = DnsmasqDns(enabled=False, port=0)
    assert len(data.overrides) == 7
    inventories, ids = fleet(a=data, b=data.model_copy(deep=True))
    assert run(inventories, {ids["a"]: "pair-1", ids["b"]: "pair-1"}) == []


def test_findings_are_sorted_by_rule_then_name_and_the_function_changes_nothing():
    a = inventory(ov("host-b", "192.0.2.10"), ov("host-a", "192.0.2.10"), ov("host-a", "192.0.2.10"), forwards=[fwd("example.test")])
    b = inventory(ov("host-b", "198.51.100.10"))
    inventories, _ = fleet(a=a, b=b)
    before = {k: v.model_dump() for k, v in inventories.items()}
    findings = run(inventories, aliases=[("X", "host-a.example.test")])
    assert codes(findings) == ["name_different_targets", "duplicate", "override_under_forward", "override_under_forward", "override_hits_central_alias"]
    assert [f.name for f in findings if f.code == "override_under_forward"] == ["host-a.example.test", "host-b.example.test"]
    assert {k: v.model_dump() for k, v in inventories.items()} == before


def test_the_entries_of_a_finding_come_in_a_fixed_order_whatever_the_order_of_the_input():
    ids = [uuid.UUID(int=n) for n in (3, 1, 2)]
    inventories = {ids[0]: inventory(ov("host-a", "198.51.100.10")), ids[1]: inventory(ov("host-a", "192.0.2.10")), ids[2]: inventory(ov("host-a", "192.0.2.11"))}
    (f,) = run(inventories)
    assert [e.host_id for e in f.entries] == sorted(ids, key=str)


# ── The route: from the cache only ───────────────────────────────────────────────────────────────────────────────

BASE = "https://fw-consistency.test"


async def _store(host_id: str, data: HostDnsData | None, *, cluster: str | None = None, error: str | None = None):
    async with SessionLocal() as db:
        host = await db.get(OpnsenseHost, uuid.UUID(host_id))
        host.cluster_name = cluster
        if data is not None:
            db.add(NetworkInventory(host_id=host.id, area="dns", data=data.model_dump(mode="json"), fetched_at=datetime.now(timezone.utc), error=error))
        await db.commit()


async def _account(client, username, role):
    resp = await client.post("/api/users", json={"username": username, "password": PW, "role": role})
    assert resp.status_code == 201, resp.text
    return await _login(username, PW)


@pytest.mark.asyncio
async def test_the_route_reports_from_the_cache_names_the_firewalls_and_asks_no_firewall(client, respx_mock):
    a = await _host(client, respx_mock, base=BASE, name="fw-a")
    b = await _host(client, respx_mock, base="https://fw-consistency-b.test", name="fw-b")
    never = await _host(client, respx_mock, base="https://fw-consistency-c.test", name="fw-c")
    await _store(a, inventory(ov("host-a", "192.0.2.10")))
    await _store(b, inventory(ov("host-a", "198.51.100.10")))
    await _store(never, None)
    asked_before = len(respx_mock.calls)
    resp = await client.get("/api/dns/consistency")
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert [f["code"] for f in body["findings"]] == ["name_different_targets"]
    assert {e["host_id"] for e in body["findings"][0]["entries"]} == {a, b}
    assert {h["host_name"] for h in body["checked"]} == {"fw-a", "fw-b"} and [h["host_name"] for h in body["unchecked"]] == ["fw-c"]
    assert len(respx_mock.calls) == asked_before       # nothing went to a firewall


@pytest.mark.asyncio
async def test_the_route_does_not_compare_the_nodes_of_one_cluster(client, respx_mock):
    a = await _host(client, respx_mock, base=BASE, name="fw-a")
    b = await _host(client, respx_mock, base="https://fw-consistency-b.test", name="fw-b")
    await _store(a, inventory(ov("host-a", "192.0.2.10")), cluster="pair-1")
    await _store(b, inventory(ov("host-a", "198.51.100.10")), cluster="pair-1")
    assert (await client.get("/api/dns/consistency")).json()["findings"] == []


@pytest.mark.asyncio
async def test_only_central_enabled_host_aliases_with_a_fqdn_are_looked_at(client, respx_mock):
    a = await _host(client, respx_mock, base=BASE, name="fw-a")
    await _store(a, inventory(ov("host-a"), ov("host-b"), ov("host-c")))
    async with SessionLocal() as db:
        db.add_all([FirewallAlias(name="HOST_A", type="host", content="host-a.example.test", enabled=True),
                    FirewallAlias(name="HOST_B", type="host", content="host-b.example.test", enabled=False),        # switched off
                    FirewallAlias(name="NET_C", type="network", content="host-c.example.test", enabled=True)])      # not a host alias
        await db.commit()
    findings = (await client.get("/api/dns/consistency")).json()["findings"]
    assert [(f["code"], f["name"]) for f in findings] == [("override_hits_central_alias", "HOST_A")]


@pytest.mark.asyncio
async def test_a_firewall_that_is_switched_off_is_not_part_of_the_report(client, respx_mock):
    a = await _host(client, respx_mock, base=BASE, name="fw-a")
    b = await _host(client, respx_mock, base="https://fw-consistency-b.test", name="fw-b")
    await _store(a, inventory(ov("host-a", "192.0.2.10")))
    await _store(b, inventory(ov("host-a", "198.51.100.10")))
    async with SessionLocal() as db:
        (await db.get(OpnsenseHost, uuid.UUID(b))).enabled = False
        await db.commit()
    body = (await client.get("/api/dns/consistency")).json()
    assert body["findings"] == [] and [h["host_name"] for h in body["checked"]] == ["fw-a"]


@pytest.mark.asyncio
async def test_a_role_without_hosts_read_gets_403_and_a_read_only_session_and_a_read_token_may_read(client, respx_mock):
    await _host(client, respx_mock, base=BASE, name="fw-a")
    resp = await client.post("/api/roles", json={"name": "nodns19", "permissions": ["audit.read"]})
    assert resp.status_code == 201, resp.text
    other = await _account(client, "user-nodns19", "nodns19")
    assert (await other.get("/api/dns/consistency")).status_code == 403
    viewer = await _account(client, "viewer-dns19", "read_only")
    assert (await viewer.get("/api/dns/consistency")).status_code == 200
    token = (await _make(client, scope="read", name="dns19-read"))["token"]
    async with _bearer(token) as bearer:
        assert (await bearer.get("/api/dns/consistency")).status_code == 200
        assert (await bearer.post("/api/dns/consistency")).status_code in (403, 405)       # there is no write verb on it
    await other.aclose()
    await viewer.aclose()


# ── The rule that names central aliases needs `policy.read` (review M-1) ─────────────────────────────────────────

async def _alias_report_setup(client, respx_mock):
    a = await _host(client, respx_mock, base=BASE, name="fw-a")
    b = await _host(client, respx_mock, base="https://fw-consistency-b.test", name="fw-b")
    await _store(a, inventory(ov("host-a", "192.0.2.10")))
    await _store(b, inventory(ov("host-a", "198.51.100.10")))
    async with SessionLocal() as db:
        db.add(FirewallAlias(name="SECRET_ALIAS_NAME", type="host", content="host-a.example.test", enabled=True))
        await db.commit()


@pytest.mark.asyncio
async def test_a_role_with_hosts_read_but_without_policy_read_does_not_learn_central_alias_names(client, respx_mock):
    await _alias_report_setup(client, respx_mock)
    assert (await client.post("/api/roles", json={"name": "hostsonly19", "permissions": ["hosts.read"]})).status_code == 201
    narrow = await _account(client, "user-hostsonly19", "hostsonly19")
    try:
        resp = await narrow.get("/api/dns/consistency")
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert "SECRET_ALIAS_NAME" not in resp.text
        assert [f["code"] for f in body["findings"]] == ["name_different_targets"], "the other rules still run"
        assert body["rules_not_checked"] == ["override_hits_central_alias"], "the page can say that the rule was not checked"
    finally:
        await narrow.aclose()


@pytest.mark.asyncio
async def test_a_caller_with_policy_read_gets_the_central_alias_rule_and_nothing_is_listed_as_not_checked(client, respx_mock):
    await _alias_report_setup(client, respx_mock)
    for who in (client, await _account(client, "viewer-alias19", "read_only")):
        body = (await who.get("/api/dns/consistency")).json()
        assert {(f["code"], f["name"]) for f in body["findings"]} == {("name_different_targets", "host-a.example.test"),
                                                                   ("override_hits_central_alias", "SECRET_ALIAS_NAME")}
        assert body["rules_not_checked"] == []


@pytest.mark.asyncio
async def test_the_report_without_central_aliases_does_not_even_read_them(client, respx_mock, monkeypatch):
    await _alias_report_setup(client, respx_mock)
    seen = []
    monkeypatch.setattr(dc, "evaluate", lambda inventories, clusters, aliases: (seen.append(list(aliases)), [])[1])
    async with SessionLocal() as db:
        out = await dc.report(db, central_aliases=False)
        assert out.rules_not_checked == ["override_hits_central_alias"] and seen == [[]]
        await dc.report(db)
    assert seen[1] == [("SECRET_ALIAS_NAME", "host-a.example.test")]
