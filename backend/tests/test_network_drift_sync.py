"""Cluster comparison, 1.44 WP-10: DNS forwards between HA nodes and the state "sync_pending" (a difference only on a node that
receives the section by OPNsense's HA config sync: no alarm)."""
import httpx
import pytest

from app.database import SessionLocal
from app.schemas.network import NetDnsForward
from app.models.notification import NotificationProblem
from app.services import ha_sync_service, network_drift_cache, network_drift_service, notification_checks, notification_delivery, notification_settings_service
from app.services.ha_sync_service import DNSMASQ, KEA, UNBOUND
from tests import opnsense_fixtures as fx
from tests.test_network import INTERFACES_INFO
from tests.test_network_drift import _host, _net, _serve


def _forward(**over) -> NetDnsForward:
    row = {"uuid": "f1", "kind": "forward", "enabled": True, "domain": "internal", "server": "192.0.2.53", "port": "53",
           "verify": "", "description": ""}
    row.update(over)
    return NetDnsForward(**row)


def _dns_host(**over) -> dict:
    row = {"uuid": "d1", "hostname": "host-a", "domain": "example.test", "record_type": "A", "server": "192.0.2.10", "enabled": True,
           "description": ""}
    row.update(over)
    return row


def _rows(a, b, sync=None):
    return network_drift_service.compare({"a": a, "b": b}, sync=sync)


# ── dns_forwards ─────────────────────────────────────────────────────────────────────────────────────────────────────

def test_forward_missing_on_a_node_is_reported():
    rows = _rows(_net(dns_forwards=[_forward(), _forward(uuid="f2", domain="other.test")]), _net(dns_forwards=[_forward()]))
    assert [(r["category"], r["key"], r["status"], r["present_on"], r["missing_from"]) for r in rows] == [
        ("dns_forwards", "forward:other.test|192.0.2.53@53", "missing", ["a"], ["b"])]


def test_a_forward_and_a_dot_upstream_with_the_same_address_are_two_objects():
    a = _net(dns_forwards=[_forward(domain="", port="853"), _forward(uuid="f2", kind="dot", domain="", port="853", verify="dns.example.test")])
    b = _net(dns_forwards=[_forward(domain="", port="853")])
    assert [(r["key"], r["status"]) for r in _rows(a, b)] == [("dot:|192.0.2.53@853", "missing")]


@pytest.mark.parametrize("over", [{"enabled": False}, {"verify": "dns.example.test"}], ids=["enabled", "verify"])
def test_a_forward_that_is_switched_off_or_verified_differently_differs(over):
    rows = _rows(_net(dns_forwards=[_forward()]), _net(dns_forwards=[_forward(**over)]))
    assert [(r["key"], r["status"]) for r in rows] == [("forward:internal|192.0.2.53@53", "different")]
    assert rows[0]["signatures"]["a"] != rows[0]["signatures"]["b"]


def test_the_description_and_uuid_of_a_forward_do_not_matter():
    assert _rows(_net(dns_forwards=[_forward()]), _net(dns_forwards=[_forward(uuid="zz", description="other text")])) == []


def test_forwards_are_skipped_when_a_node_cannot_read_them():
    a, b = _net(dns_forwards=[_forward()]), _net(unavailable=["dns_forwards"])
    assert _rows(a, b) == []


@pytest.mark.asyncio
async def test_the_inventory_reads_forwards_and_dot_upstreams(client, respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    await _host(client, "fw-ga", "https://203.0.113.1", cluster="hg1")
    _serve(respx_mock, "https://203.0.113.1")
    host_id = (await client.get("/api/hosts")).json()[0]["id"]
    data = (await client.get(f"/api/hosts/{host_id}/network")).json()
    assert data["unavailable"] == []
    assert [(f["kind"], f["domain"], f["server"], f["port"], f["verify"], f["enabled"]) for f in data["dns_forwards"]] == [
        ("forward", "internal", "127.0.0.1", "53053", "", True), ("dot", "", "198.51.100.53", "853", "dns.example.test", True)]
    # picked by name: nothing but the listed fields
    assert set(data["dns_forwards"][0]) == {"uuid", "kind", "enabled", "domain", "server", "port", "verify", "description"}


@pytest.mark.asyncio
@pytest.mark.parametrize("broken", ["/unbound/settings/search_forward", "/unbound/settings/search_dot"])
@pytest.mark.parametrize("status", [403, 404])
async def test_a_forward_list_the_firewall_cannot_deliver_is_reported_not_hidden(client, respx_mock, broken, status):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    await _host(client, f"fw-gb{status}{broken[-3:]}", "https://203.0.113.2", cluster="hg2")
    _serve(respx_mock, "https://203.0.113.2")
    respx_mock.get(f"https://203.0.113.2/api{broken}").mock(return_value=httpx.Response(status, json={"errorMessage": "no"}))
    host_id = (await client.get("/api/hosts")).json()[0]["id"]
    data = (await client.get(f"/api/hosts/{host_id}/network")).json()
    assert data["unavailable"] == ["dns_forwards"] and data["dns_forwards"] == []   # half a list would show a difference that is none
    assert len(data["interfaces"]) == 3


async def _pair(client, respx_mock, a_name, b_name, base_a, base_b, cluster, *, a_hasync=None, b_hasync=None, b_forwards=None, **b_replace):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    await _host(client, a_name, base_a, cluster=cluster)
    await _host(client, b_name, base_b, cluster=cluster)
    _serve(respx_mock, base_a)
    if b_forwards is not None:
        b_replace["/unbound/settings/search_forward"] = b_forwards
    _serve(respx_mock, base_b, **b_replace)
    for base, answer in ((base_a, a_hasync), (base_b, b_hasync)):
        if answer is not None:
            reply = httpx.Response(answer, json={}) if isinstance(answer, int) else httpx.Response(200, json=answer)
            respx_mock.get(f"{base}/api/core/hasync/get").mock(return_value=reply)


ON_EVERY_NODE = INTERFACES_INFO["rows"][0]["ipv4"][0]["ipaddr"].split("/")[0]   # an address of every mocked node in these tests


def _source(*items, target=ON_EVERY_NODE):
    """A sync SOURCE answer. ``target``: the address it syncs to; the default is on every mocked node of these tests (INTERFACES_INFO), so
    the other node of a pair owns it. Tests that need to tell nodes apart give each node its own address (see _own_address)."""
    answer = fx.load("core_hasync_get_source")
    answer["hasync"]["synchronizetoip"] = target
    for key, option in answer["hasync"]["syncitems"].items():
        option["selected"] = int(key in items)
    answer["hasync"]["password"] = "must-never-appear-anywhere"   # a shape of the answer the service must not pass on
    return answer


NO_FORWARD = {"rows": []}


@pytest.mark.asyncio
async def test_endpoint_and_alarm_report_a_forward_missing_on_one_node(client, respx_mock):
    await _pair(client, respx_mock, "fw-gc1", "fw-gc2", "https://203.0.113.11", "https://203.0.113.12", "hg3", b_forwards=NO_FORWARD)
    cluster = next(c for c in (await client.get("/api/network/drift")).json()["clusters"] if c["name"] == "hg3")
    assert [(d["key"], d["status"], d["missing_from"]) for d in cluster["differences"]] == [("forward:internal|127.0.0.1@53053", "missing", ["fw-gc2"])]
    async with SessionLocal() as db:
        problems = await notification_checks.check_network_drift(db)
    problem = problems["hg3:dns_forwards:forward:internal|127.0.0.1@53053"]
    assert problem["object"] == "DNS-Weiterleitung forward:internal|127.0.0.1@53053" and problem["missing_from"] == ["fw-gc2"]
    english = notification_delivery.render_message(NotificationProblem(problem_type="network_drift", dedup_key="k", context=problem), "opened", "en")[1]
    assert "object: DNS forward forward:internal|127.0.0.1@53053" in english


# ── sync_pending ─────────────────────────────────────────────────────────────────────────────────────────────────────

def test_difference_on_the_sync_receiver_is_sync_pending():
    a, b = _net(dns_forwards=[_forward()]), _net(dns_forwards=[])
    row = _rows(a, b, {"b": frozenset({"dns_forwards"})})[0]
    assert (row["status"], row["sync_receivers"], row["missing_from"], row["present_on"]) == ("sync_pending", ["b"], ["b"], ["a"])
    a, b = _net(dns_forwards=[_forward()]), _net(dns_forwards=[_forward(enabled=False)])
    row = _rows(a, b, {"b": frozenset({"dns_forwards"})})[0]
    assert (row["status"], row["sync_receivers"]) == ("sync_pending", ["b"])
    assert row["signatures"]["a"] != row["signatures"]["b"]          # the row still says what differs


# ── source_empty (H-fixes F-I1, live test I): the last entries of an area stay on the partner ─────────────────────────────

def _host_entry(**over):
    from app.schemas.network import NetDhcpHost
    row = {"uuid": "h1", "host": "pc1", "domain": "example.com", "ip": "192.0.2.20", "hwaddr": "", "lease_time": "", "description": ""}
    row.update(over)
    return NetDhcpHost(**row)


def _range_entry(**over):
    from tests.test_network_drift import _range
    return _range(**over)


SYNC_B = {"b": frozenset({"dhcp_hosts", "dhcp_ranges", "dns_hosts"})}


def test_the_areas_whose_last_entries_stay_are_named_when_the_sender_has_none_and_the_receiver_has_some():
    a, b = _net(dhcp_hosts=[]), _net(dhcp_hosts=[_host_entry()])
    assert network_drift_service.source_empty({"a": a, "b": b}, SYNC_B) == ["dhcp_hosts"]
    a, b = _net(dhcp_ranges=[]), _net(dhcp_ranges=[_range_entry()])
    assert network_drift_service.source_empty({"a": a, "b": b}, SYNC_B) == ["dhcp_ranges"]


def test_an_area_where_the_sender_still_has_an_entry_or_the_receiver_has_none_or_nobody_syncs_is_not_named():
    one, two = _host_entry(), _host_entry(uuid="h2", host="pc2")
    assert network_drift_service.source_empty({"a": _net(dhcp_hosts=[one]), "b": _net(dhcp_hosts=[one, two])}, SYNC_B) == [], "the sync removes the second one"
    assert network_drift_service.source_empty({"a": _net(dhcp_hosts=[]), "b": _net(dhcp_hosts=[])}, SYNC_B) == []
    assert network_drift_service.source_empty({"a": _net(dhcp_hosts=[]), "b": _net(dhcp_hosts=[one])}, {}) == [], "no sync, no receiver"
    assert network_drift_service.source_empty({"a": _net(dhcp_hosts=[]), "b": _net(dhcp_hosts=[one])}, {"b": frozenset({"dns_hosts"})}) == []
    assert network_drift_service.source_empty({"a": _net(dhcp_hosts=[], unavailable=["dhcp_hosts"]), "b": _net(dhcp_hosts=[one])}, SYNC_B) == [], "unreadable: no verdict"


def test_a_range_that_is_node_specific_does_not_count_as_an_entry_of_the_sender():
    only_here = _range_entry(nosync=True)
    assert network_drift_service.source_empty({"a": _net(dhcp_ranges=[only_here]), "b": _net(dhcp_ranges=[_range_entry(uuid="r2")])}, SYNC_B) == ["dhcp_ranges"]


def test_unbound_hosts_are_never_named_their_last_entry_does_reach_the_partner():
    """Measured live (test I and the Unbound sync test): the last Unbound host and the last Kea reservation are removed from the partner."""
    from app.schemas.network import NetDnsHost
    assert "dns_hosts" not in network_drift_service.LAST_ENTRIES_STAY and "kea_reservations" not in network_drift_service.LAST_ENTRIES_STAY
    host = NetDnsHost(uuid="d1", hostname="app", domain="example.com", record_type="A", server="192.0.2.10", enabled=True, description="")
    assert network_drift_service.source_empty({"a": _net(dns_hosts=[]), "b": _net(dns_hosts=[host])}, SYNC_B) == []


async def test_compute_cluster_hands_the_notes_back_to_the_caller_that_asks(client, respx_mock, monkeypatch):
    from app.services import dhcp_service

    async def nets(host):
        return _net(dhcp_hosts=[] if host.name == "a" else [_host_entry()])

    async def detect(host, **kw):
        from app.schemas.dhcp import DhcpServices, DhcpServiceState
        off = DhcpServiceState(installed=False, enabled=False, running=False)
        return DhcpServices(backend="none", dnsmasq=off, kea=off, isc=off)

    class H:
        def __init__(self, name):
            self.name, self.cluster_name, self.id = name, "ha", name

    async def items(hosts):
        return {"b": frozenset({network_drift_service.ha_sync_service.DNSMASQ})}

    monkeypatch.setattr(network_drift_service.network_service, "get_host_network", nets)
    monkeypatch.setattr(network_drift_service.dhcp_service, "detect", detect)
    monkeypatch.setattr(network_drift_service.ha_sync_service, "receiver_items", items)
    notes: dict = {}
    rows, compared, _ = await network_drift_service.compute_cluster([H("a"), H("b")], None, notes=notes)
    assert compared == ["a", "b"] and notes == {"source_empty": ["dhcp_hosts"]} and [r["category"] for r in rows] == ["dhcp_hosts"], rows
    plain, _c, _u = await network_drift_service.compute_cluster([H("a"), H("b")], None)
    assert plain == rows, "without the out-parameter nothing changes"


def test_without_sync_the_same_difference_is_missing():
    a, b = _net(dns_forwards=[_forward()]), _net(dns_forwards=[])
    assert [r["status"] for r in _rows(a, b)] == ["missing"]
    assert [r["status"] for r in _rows(a, b, {})] == ["missing"]
    assert [r["status"] for r in _rows(a, b, {"b": frozenset()})] == ["missing"]
    a, b = _net(dns_forwards=[_forward()]), _net(dns_forwards=[_forward(enabled=False)])
    assert [r["status"] for r in _rows(a, b)] == ["different"] and "sync_receivers" not in _rows(a, b)[0]


def test_a_receiver_of_another_section_is_not_pending():
    a, b = _net(dns_forwards=[_forward()]), _net(dns_forwards=[])
    assert [r["status"] for r in _rows(a, b, {"b": frozenset({"dhcp_ranges", "dns_hosts"})})] == ["missing"]


def test_the_source_node_is_never_the_pending_one():
    a, b = _net(dns_forwards=[_forward()]), _net(dns_forwards=[])
    # a receives, b is the source: b lacks what a has (an entry made on the receiver); that is not the sync's to even out
    rows = _rows(a, b, {"a": frozenset({"dns_forwards"})})
    assert rows[0]["status"] == "missing" and rows[0]["missing_from"] == ["b"]


def test_an_entry_that_exists_only_on_the_receiver_is_still_reported():
    a, b = _net(dns_forwards=[]), _net(dns_forwards=[_forward()])
    assert [r["status"] for r in _rows(a, b, {"b": frozenset({"dns_forwards"})})] == ["missing"]


@pytest.mark.parametrize("category,make", [
    ("dns_hosts", lambda: {"dns_hosts": [_dns_host()]}),
    ("dns_forwards", lambda: {"dns_forwards": [_forward()]}),
])
def test_the_pending_state_follows_the_category(category, make):
    row = _rows(_net(**make()), _net(), {"b": frozenset({category})})[0]
    assert (row["category"], row["status"]) == (category, "sync_pending")
    assert _rows(_net(**make()), _net(), {"b": frozenset({"routes"})})[0]["status"] == "missing"


def test_categories_that_are_no_synced_section_are_never_pending():
    vlan = {"uuid": "1", "parent": "vtnet1", "tag": "10", "pcp": "0", "description": "", "device": "d"}
    everything = frozenset(network_drift_service.CATEGORIES)
    assert [r["status"] for r in _rows(_net(vlans=[vlan]), _net(), {"b": everything})] == ["missing"]
    assert network_drift_service.SYNC_ITEM == {
        "dns_hosts": UNBOUND, "dns_forwards": UNBOUND, "dhcp_hosts": DNSMASQ, "dhcp_ranges": DNSMASQ, "kea_subnets": KEA, "kea_reservations": KEA,
        "kea_ha": KEA}      # P2-09
    assert network_drift_service.receiving_categories({"b": frozenset({UNBOUND, "rules"})}) == {"b": frozenset({"dns_hosts", "dns_forwards"})}
    assert network_drift_service.receiving_categories({"b": frozenset({KEA})}) == {"b": frozenset({"kea_subnets", "kea_reservations", "kea_ha"})}
    assert network_drift_service.receiving_categories({"b": frozenset({DNSMASQ})}) == {"b": frozenset({"dhcp_hosts", "dhcp_ranges"})}


def test_with_three_nodes_only_a_difference_confined_to_receivers_is_pending():
    nets = {"a": _net(dns_forwards=[_forward()]), "b": _net(dns_forwards=[]), "c": _net(dns_forwards=[])}
    sync = {"b": frozenset({"dns_forwards"}), "c": frozenset({"dns_forwards"})}
    assert [r["status"] for r in network_drift_service.compare(nets, sync=sync)] == ["sync_pending"]
    assert network_drift_service.compare(nets, sync=sync)[0]["sync_receivers"] == ["b", "c"]
    # b receives, c does not: c lacks it too, and nothing syncs to c
    assert [r["status"] for r in network_drift_service.compare(nets, sync={"b": frozenset({"dns_forwards"})})] == ["missing"]
    # the nodes that are no receivers disagree among themselves: that is a real difference
    nets = {"a": _net(dns_forwards=[_forward()]), "b": _net(dns_forwards=[_forward(enabled=False)]), "c": _net(dns_forwards=[_forward(verify="x.example.test")])}
    assert [r["status"] for r in network_drift_service.compare(nets, sync={"c": frozenset({"dns_forwards"})})] == ["different"]


def test_a_pending_row_does_not_hide_a_real_one():
    a = _net(dns_forwards=[_forward()], dns_hosts=[_dns_host()])
    b = _net(dns_forwards=[], dns_hosts=[])
    rows = _rows(a, b, {"b": frozenset({"dns_forwards"})})
    assert {(r["category"], r["status"]) for r in rows} == {("dns_forwards", "sync_pending"), ("dns_hosts", "missing")}


# ── ha_sync_service.receiver_items ───────────────────────────────────────────────────────────────────────────────────

async def _hosts_of(client, respx_mock, names_bases, cluster):
    from sqlalchemy import select
    from app.models.host import OpnsenseHost
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    for name, base in names_bases:
        await _host(client, name, base, cluster=cluster)
        _own_address(respx_mock, base, base.removeprefix("https://"))
    async with SessionLocal() as db:
        return list((await db.scalars(select(OpnsenseHost).where(OpnsenseHost.cluster_name == cluster).order_by(OpnsenseHost.name))).all())


def _own_address(respx_mock, base, address):
    """The interface list of a node that has exactly one address."""
    rows = {"rows": [{"device": "vtnet0", "identifier": "wan", "description": "WAN", "status": "up", "is_physical": True,
                      "ipv4": [{"ipaddr": f"{address}/24"}], "ipv6": []}]}
    respx_mock.get(f"{base}/api/interfaces/overview/interfacesInfo").mock(return_value=httpx.Response(200, json=rows))


def _hasync(respx_mock, base, answer):
    reply = httpx.Response(answer, json={}) if isinstance(answer, int) else httpx.Response(200, json=answer)
    respx_mock.get(f"{base}/api/core/hasync/get").mock(return_value=reply)


@pytest.mark.asyncio
async def test_receiver_items_names_what_each_node_receives(client, respx_mock):
    hosts = await _hosts_of(client, respx_mock, [("fw-hr1", "https://198.51.100.1"), ("fw-hr2", "https://198.51.100.2")], "hr1")
    _hasync(respx_mock, "https://198.51.100.1", _source(UNBOUND, "rules", target="198.51.100.2"))
    _hasync(respx_mock, "https://198.51.100.2", fx.load("core_hasync_get_receiver"))
    got = await ha_sync_service.receiver_items(hosts)
    assert got == {"fw-hr1": frozenset(), "fw-hr2": frozenset({UNBOUND, "rules"})}
    assert "must-never-appear-anywhere" not in repr(got)


@pytest.mark.asyncio
async def test_receiver_items_treats_ticked_items_without_a_target_as_no_source(client, respx_mock):
    hosts = await _hosts_of(client, respx_mock, [("fw-hr3", "https://198.51.100.3"), ("fw-hr4", "https://198.51.100.4")], "hr2")
    answer = fx.load("core_hasync_get_receiver")
    answer["hasync"]["syncitems"]["dnsresolver"]["selected"] = 1          # ticked, but this node syncs nowhere
    _hasync(respx_mock, "https://198.51.100.3", answer)
    _hasync(respx_mock, "https://198.51.100.4", fx.load("core_hasync_get_receiver"))
    assert await ha_sync_service.receiver_items(hosts) == {"fw-hr3": frozenset(), "fw-hr4": frozenset()}


@pytest.mark.asyncio
async def test_receiver_items_gives_a_receiver_with_leftover_ticks_what_the_source_syncs(client, respx_mock):
    """A receiver that still has the item ticked from an earlier setup (but syncs nowhere) receives it all the same."""
    hosts = await _hosts_of(client, respx_mock, [("fw-hrb", "https://198.51.100.61"), ("fw-hrc", "https://198.51.100.62")], "hr6")
    _hasync(respx_mock, "https://198.51.100.61", _source(UNBOUND, target="198.51.100.62"))
    leftover = fx.load("core_hasync_get_receiver")
    leftover["hasync"]["syncitems"]["dnsresolver"]["selected"] = 1
    _hasync(respx_mock, "https://198.51.100.62", leftover)
    assert await ha_sync_service.receiver_items(hosts) == {"fw-hrb": frozenset(), "fw-hrc": frozenset({UNBOUND})}


@pytest.mark.asyncio
async def test_receiver_items_still_knows_a_receiver_whose_own_settings_cannot_be_read(client, respx_mock):
    hosts = await _hosts_of(client, respx_mock, [("fw-hr5", "https://198.51.100.5"), ("fw-hr6", "https://198.51.100.6")], "hr3")
    _hasync(respx_mock, "https://198.51.100.5", _source(UNBOUND, target="198.51.100.6"))
    _hasync(respx_mock, "https://198.51.100.6", 403)
    assert await ha_sync_service.receiver_items(hosts) == {"fw-hr5": frozenset(), "fw-hr6": frozenset({UNBOUND})}


@pytest.mark.asyncio
async def test_receiver_items_knows_nothing_when_the_source_cannot_be_read(client, respx_mock):
    hosts = await _hosts_of(client, respx_mock, [("fw-hr7", "https://198.51.100.7"), ("fw-hr8", "https://198.51.100.8")], "hr4")
    _hasync(respx_mock, "https://198.51.100.7", 403)
    _hasync(respx_mock, "https://198.51.100.8", fx.load("core_hasync_get_receiver"))
    assert await ha_sync_service.receiver_items(hosts) == {"fw-hr7": frozenset(), "fw-hr8": frozenset()}


@pytest.mark.asyncio
async def test_receiver_items_of_nodes_that_sync_each_other_is_empty_for_the_shared_item(client, respx_mock):
    hosts = await _hosts_of(client, respx_mock, [("fw-hr9", "https://198.51.100.9"), ("fw-hra", "https://198.51.100.10")], "hr5")
    _hasync(respx_mock, "https://198.51.100.9", _source(UNBOUND, target="198.51.100.10"))
    _hasync(respx_mock, "https://198.51.100.10", _source(UNBOUND, KEA, target="198.51.100.9"))
    assert await ha_sync_service.receiver_items(hosts) == {"fw-hr9": frozenset({KEA}), "fw-hra": frozenset()}


# ── the whole way: HA settings -> comparison -> endpoint -> alarm ─────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_forward_missing_on_the_unbound_receiver_is_sync_pending_in_the_endpoint(client, respx_mock):
    await _pair(client, respx_mock, "fw-ia1", "fw-ia2", "https://203.0.113.101", "https://203.0.113.102", "hi1",
                a_hasync=_source(UNBOUND), b_hasync=fx.load("core_hasync_get_receiver"), b_forwards=NO_FORWARD)
    cluster = next(c for c in (await client.get("/api/network/drift")).json()["clusters"] if c["name"] == "hi1")
    [row] = cluster["differences"]
    assert (row["category"], row["status"], row["sync_receivers"], row["missing_from"]) == ("dns_forwards", "sync_pending", ["fw-ia2"], ["fw-ia2"])


@pytest.mark.asyncio
async def test_sync_pending_raises_no_alarm(client, respx_mock):
    await _pair(client, respx_mock, "fw-ib1", "fw-ib2", "https://203.0.113.103", "https://203.0.113.104", "hi2",
                a_hasync=_source(UNBOUND), b_hasync=fx.load("core_hasync_get_receiver"), b_forwards=NO_FORWARD)
    async with SessionLocal() as db:
        problems = await notification_checks.check_network_drift(db)
    assert not [k for k in problems if k.startswith("hi2:")]
    assert "hi2:" not in problems.preserve_prefixes                # evaluated, not "cannot be evaluated"


@pytest.mark.asyncio
async def test_the_alarm_stays_for_a_real_difference_next_to_a_pending_one(client, respx_mock):
    await _pair(client, respx_mock, "fw-ic1", "fw-ic2", "https://203.0.113.105", "https://203.0.113.106", "hi3",
                a_hasync=_source(UNBOUND), b_hasync=fx.load("core_hasync_get_receiver"), b_forwards=NO_FORWARD,
                **{"/routes/routes/searchroute": {"rows": []}})
    async with SessionLocal() as db:
        problems = await notification_checks.check_network_drift(db)
    assert [k for k in problems if k.startswith("hi3:")] == ["hi3:routes:10.9.0.0/16"]


@pytest.mark.asyncio
async def test_without_sync_the_same_difference_is_missing_in_the_endpoint_and_alarms(client, respx_mock):
    await _pair(client, respx_mock, "fw-id1", "fw-id2", "https://203.0.113.107", "https://203.0.113.108", "hi4", b_forwards=NO_FORWARD)
    cluster = next(c for c in (await client.get("/api/network/drift")).json()["clusters"] if c["name"] == "hi4")
    assert [(d["category"], d["status"]) for d in cluster["differences"]] == [("dns_forwards", "missing")]
    async with SessionLocal() as db:
        assert list((await notification_checks.check_network_drift(db))) == ["hi4:dns_forwards:forward:internal|127.0.0.1@53053"]


@pytest.mark.asyncio
async def test_a_sync_of_another_section_does_not_make_a_forward_pending(client, respx_mock):
    await _pair(client, respx_mock, "fw-ie1", "fw-ie2", "https://203.0.113.109", "https://203.0.113.110", "hi5",
                a_hasync=_source("rules", "nat"), b_hasync=fx.load("core_hasync_get_receiver"), b_forwards=NO_FORWARD)
    cluster = next(c for c in (await client.get("/api/network/drift")).json()["clusters"] if c["name"] == "hi5")
    assert [d["status"] for d in cluster["differences"]] == ["missing"]


@pytest.mark.asyncio
async def test_unreadable_ha_settings_leave_the_difference_a_difference(client, respx_mock):
    await _pair(client, respx_mock, "fw-if1", "fw-if2", "https://203.0.113.111", "https://203.0.113.112", "hi6",
                a_hasync=403, b_hasync=403, b_forwards=NO_FORWARD)
    cluster = next(c for c in (await client.get("/api/network/drift")).json()["clusters"] if c["name"] == "hi6")
    assert [d["status"] for d in cluster["differences"]] == ["missing"]


# ── P2-02: the state of the comparison (Q7-04/S-1, H-1) ──────────────────────────────────────────────────────────────

from datetime import datetime, timedelta, timezone    # noqa: E402

from sqlalchemy import select, text    # noqa: E402

from app.models.network_drift_seen import NetworkDriftSeen    # noqa: E402
from app.services.network_drift_service import Seen    # noqa: E402

NOW = datetime(2026, 12, 9, 12, 0, tzinfo=timezone.utc)
FWD = ("dns_forwards", "forward:internal|192.0.2.53@53")
B_RECEIVES = {"b": frozenset({"dns_forwards"})}


def _eval(a, b, seen=None, sync=B_RECEIVES, now=NOW, grace=timedelta(hours=24)):
    return network_drift_service.evaluate({"a": a, "b": b}, sync=sync, seen=seen, now=now, grace=grace)


def test_delete_on_source_is_pending_after_equal_seen():
    """H-1: the entry was the same on both nodes before; now only the receiver has it: the sync will remove it."""
    seen = {FWD: Seen("equal", NOW - timedelta(hours=2), NOW - timedelta(hours=2))}
    [row] = network_drift_service.compare({"a": _net(), "b": _net(dns_forwards=[_forward()])}, sync=B_RECEIVES, seen=seen, now=NOW)
    assert (row["status"], row["reason"], row["sync_receivers"], row["present_on"], row["missing_from"]) == (
        "sync_pending", "deleted_on_source", ["b"], ["b"], ["a"])


def test_object_only_on_receiver_never_seen_equal_is_missing():
    """Made by hand on the receiver: nothing in the state says it was ever on the source."""
    for seen in (None, {}, {FWD: Seen("missing", NOW, None)}):
        [row] = network_drift_service.compare({"a": _net(), "b": _net(dns_forwards=[_forward()])}, sync=B_RECEIVES, seen=seen, now=NOW)
        assert row["status"] == "missing" and "reason" not in row


def test_the_deleted_on_source_rule_needs_a_receiver_that_holds_the_entry():
    seen = {FWD: Seen("equal", NOW, NOW)}
    # the entry only on the SOURCE (a node that is no receiver): somebody added it there, the sync will copy it: plain pending, no reason
    [row] = network_drift_service.compare({"a": _net(dns_forwards=[_forward()]), "b": _net()}, sync=B_RECEIVES, seen=seen, now=NOW)
    assert row["status"] == "sync_pending" and "reason" not in row
    # without any known receiver the delete cannot be put down to a sync
    [row] = network_drift_service.compare({"a": _net(), "b": _net(dns_forwards=[_forward()])}, sync={}, seen=seen, now=NOW)
    assert row["status"] == "missing"
    # a section that nothing syncs (a VLAN) never gets the rule, whatever the state says
    vlan = {"uuid": "1", "parent": "vtnet1", "tag": "10", "pcp": "0", "description": "", "device": "d"}
    seen = {("vlans", "10@vtnet1"): Seen("equal", NOW, NOW)}
    [row] = network_drift_service.compare({"a": _net(), "b": _net(vlans=[vlan])}, sync={"b": frozenset(network_drift_service.CATEGORIES)}, seen=seen, now=NOW)
    assert row["status"] == "missing"


def test_a_delete_is_only_recognised_when_the_entry_is_on_receivers_alone():
    """Three nodes, only c receives: the entry is on a and c but not on b. b is no receiver, so nothing will bring it there: a real difference."""
    seen = {FWD: Seen("equal", NOW, NOW)}
    nets = {"a": _net(dns_forwards=[_forward()]), "b": _net(), "c": _net(dns_forwards=[_forward()])}
    [row] = network_drift_service.compare(nets, sync={"c": frozenset({"dns_forwards"})}, seen=seen, now=NOW)
    assert row["status"] == "missing" and row["missing_from"] == ["b"]
    # on c alone it is a delete on the source(s) a and b
    nets = {"a": _net(), "b": _net(), "c": _net(dns_forwards=[_forward()])}
    [row] = network_drift_service.compare(nets, sync={"c": frozenset({"dns_forwards"})}, seen=seen, now=NOW)
    assert (row["status"], row["reason"]) == ("sync_pending", "deleted_on_source")


@pytest.mark.asyncio
async def test_the_grace_period_is_the_setting(client):
    assert network_drift_service.grace_period() == timedelta(hours=24)
    assert (await client.put("/api/settings/system", json={"values": {"network_sync_grace_hours": 36}})).status_code == 200
    assert network_drift_service.grace_period() == timedelta(hours=36)
    assert (await client.put("/api/settings/system", json={"values": {"network_sync_grace_hours": None}})).status_code == 200
    assert network_drift_service.grace_period() == timedelta(hours=24)


def test_pending_longer_than_grace_alarms():
    """Q7-04: a sync that never runs must not keep the difference silent for ever."""
    pending = Seen("sync_pending", NOW - timedelta(hours=24, minutes=1), None)
    for reason_seen, net_b in ((pending, _net()), (Seen("sync_pending", pending.since, NOW - timedelta(days=3)), _net(dns_forwards=[_forward()]))):
        a = _net(dns_forwards=[_forward()]) if not net_b.dns_forwards else _net()
        [row] = network_drift_service.compare({"a": a, "b": net_b}, sync=B_RECEIVES, seen={FWD: reason_seen}, now=NOW)
        assert row["status"] == "sync_overdue" and row["sync_receivers"] == ["b"] and row["since"] == pending.since.isoformat()


def test_pending_within_grace_is_silent():
    for age in (timedelta(0), timedelta(hours=23, minutes=59), timedelta(hours=24)):          # exactly the grace period is still within it
        [row] = network_drift_service.compare({"a": _net(dns_forwards=[_forward()]), "b": _net()}, sync=B_RECEIVES,
                                              seen={FWD: Seen("sync_pending", NOW - age, None)}, now=NOW)
        assert row["status"] == "sync_pending", age


def test_the_grace_period_is_the_one_given():
    seen = {FWD: Seen("sync_pending", NOW - timedelta(hours=3), None)}
    rows = lambda grace: network_drift_service.compare({"a": _net(dns_forwards=[_forward()]), "b": _net()}, sync=B_RECEIVES, seen=seen, now=NOW, grace=grace)   # noqa: E731
    assert rows(timedelta(hours=2))[0]["status"] == "sync_overdue" and rows(timedelta(hours=4))[0]["status"] == "sync_pending"


def test_the_state_is_built_up_over_the_runs_and_cleaned_when_the_rows_are_gone():
    both = _net(dns_forwards=[_forward()])
    rows, state = _eval(both, both)                                      # run 1: equal everywhere
    assert rows == [] and state == {FWD: Seen("equal", NOW, NOW)}
    later = NOW + timedelta(minutes=1)
    rows, state2 = _eval(both, both, state, now=later)                   # run 2: unchanged, nothing to write
    assert state2 == state
    t3 = NOW + timedelta(minutes=2)
    rows, state3 = _eval(_net(), both, state2, now=t3)                   # the entry is deleted on the source
    assert [(r["status"], r["reason"]) for r in rows] == [("sync_pending", "deleted_on_source")]
    assert state3 == {FWD: Seen("sync_pending", t3, NOW)}              # all_equal_seen_at is kept, `since` starts now
    t4 = NOW + timedelta(hours=25)
    rows, state4 = _eval(_net(), both, state3, now=t4)                   # the sync never ran
    assert [r["status"] for r in rows] == ["sync_overdue"] and state4[FWD].since == t3
    rows, state5 = _eval(_net(), _net(), state4, now=t4 + timedelta(minutes=1))    # the sync ran: gone on both nodes
    assert rows == [] and state5 == {}                                   # rows the last run did not see again are dropped


def test_a_new_difference_has_no_since_and_no_overdue_before_it_was_stored():
    rows, state = _eval(_net(dns_forwards=[_forward()]), _net(), {}, now=NOW)
    assert rows[0]["status"] == "sync_pending" and "since" not in rows[0] and state[FWD] == Seen("sync_pending", NOW, None)


def test_a_status_change_restarts_since():
    old = {FWD: Seen("missing", NOW - timedelta(days=9), None)}
    rows, state = _eval(_net(dns_forwards=[_forward()]), _net(), old, now=NOW)
    assert rows[0]["status"] == "sync_pending" and state[FWD].since == NOW         # the 9 days were "missing", not "pending"


def test_only_sync_categories_are_remembered_as_equal():
    vlan = {"uuid": "1", "parent": "vtnet1", "tag": "10", "pcp": "0", "description": "", "device": "d"}
    both = _net(dns_forwards=[_forward()], vlans=[vlan])
    _rows_, state = _eval(both, both)
    assert set(state) == {FWD}


def test_a_category_that_could_not_be_compared_keeps_its_state():
    seen = {FWD: Seen("equal", NOW - timedelta(days=1), NOW - timedelta(days=1))}
    _rows_, state = _eval(_net(unavailable=["dns_forwards"]), _net(dns_forwards=[_forward()]), seen)
    assert state == seen                                               # not read this time: nothing learned, nothing forgotten


def test_the_state_is_bounded(monkeypatch):
    monkeypatch.setattr(network_drift_service, "MAX_SEEN_ROWS", 3)
    forwards = [_forward(uuid=f"f{i}", domain=f"d{i}.example.test") for i in range(5)]
    rows, state = _eval(_net(dns_forwards=forwards[:4]), _net(dns_forwards=forwards[:3]), None)    # 3 equal rows and 1 difference, room for 3
    assert len(state) == 3 and [r["status"] for r in rows] == ["sync_pending"]                      # the difference is kept, an equal row gives way
    assert any(k[1].startswith("forward:d3.example.test") for k in state)
    _rows_, state = _eval(_net(dns_forwards=forwards), _net(dns_forwards=forwards), None)
    assert len(state) == 3


# ── the state in the database, the check and the page ────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_store_and_load_round_trip_writes_only_the_difference(client):
    old = {("dns_hosts", "k1"): Seen("equal", NOW, NOW), ("dns_hosts", "k2"): Seen("equal", NOW, NOW)}
    async with SessionLocal() as db:
        await network_drift_service.store_seen(db, "ha-x", {}, old)
        assert await network_drift_service.load_seen(db, "ha-x") == old
        assert await network_drift_service.load_seen(db, "ha-y") == {}
        new = {("dns_hosts", "k1"): Seen("equal", NOW, NOW), ("dns_hosts", "k3"): Seen("sync_pending", NOW, NOW)}
        await network_drift_service.store_seen(db, "ha-x", old, new)
        assert await network_drift_service.load_seen(db, "ha-x") == new          # k2 deleted, k3 added, k1 untouched
        await network_drift_service.store_seen(db, "ha-x", new, {("dns_hosts", "k1"): Seen("sync_pending", NOW, NOW)})
        assert await network_drift_service.load_seen(db, "ha-x") == {("dns_hosts", "k1"): Seen("sync_pending", NOW, NOW)}
        await network_drift_service.purge_clusters(db, {"ha-other"})
        assert await network_drift_service.load_seen(db, "ha-x") == {}


@pytest.mark.asyncio
async def test_nothing_is_written_when_nothing_changed(client):
    state = {("dns_hosts", "k1"): Seen("equal", NOW, NOW), ("dns_hosts", "k2"): Seen("sync_pending", NOW, NOW)}
    async with SessionLocal() as db:
        await network_drift_service.store_seen(db, "ha-w", {}, state)
        seen = await network_drift_service.load_seen(db, "ha-w")
        statements = []
        real_execute = db.execute

        async def spy(statement, *args, **kwargs):
            statements.append(str(statement)[:30])
            return await real_execute(statement, *args, **kwargs)
        db.execute = spy
        await network_drift_service.store_seen(db, "ha-w", seen, dict(seen))
        assert statements == []                                            # the steady state costs no write
        await network_drift_service.store_seen(db, "ha-w", seen, {**seen, ("dns_hosts", "k3"): Seen("equal", NOW, NOW)})
        assert len(statements) == 1 and statements[0].startswith("INSERT")  # only the new row


async def _rows_in_db(cluster):
    async with SessionLocal() as db:
        return {(r.category, r.key): r for r in (await db.scalars(select(NetworkDriftSeen).where(NetworkDriftSeen.cluster_name == cluster))).all()}


@pytest.mark.asyncio
async def test_the_page_reads_the_state_but_writes_nothing(client, respx_mock):
    await _pair(client, respx_mock, "fw-ja1", "fw-ja2", "https://203.0.113.121", "https://203.0.113.122", "hj1",
                a_hasync=_source(UNBOUND), b_hasync=fx.load("core_hasync_get_receiver"), b_forwards=NO_FORWARD)
    assert (await client.get("/api/network/drift")).status_code == 200
    assert await _rows_in_db("hj1") == {}


@pytest.mark.asyncio
async def test_the_whole_way_delete_on_source_pending_then_overdue_alarm(client, respx_mock, monkeypatch):
    """Both nodes equal -> the entry is deleted on the source -> pending and silent -> still pending after the grace period: alarm."""
    await _pair(client, respx_mock, "fw-jb1", "fw-jb2", "https://203.0.113.123", "https://203.0.113.124", "hj2",
                a_hasync=_source(UNBOUND), b_hasync=fx.load("core_hasync_get_receiver"))
    key = "hj2:dns_forwards:forward:internal|127.0.0.1@53053"
    async with SessionLocal() as db:
        assert not await notification_checks.check_network_drift(db)         # run 1: equal everywhere, remembered
    state = await _rows_in_db("hj2")
    assert ("dns_forwards", "forward:internal|127.0.0.1@53053") in state and state[("dns_forwards", "forward:internal|127.0.0.1@53053")].status == "equal"

    respx_mock.get("https://203.0.113.123/api/unbound/settings/search_forward").mock(return_value=httpx.Response(200, json=NO_FORWARD))   # replaces the route
    async with SessionLocal() as db:
        assert not await notification_checks.check_network_drift(db)         # run 2: deleted on the source: pending, silent
    pending = (await _rows_in_db("hj2"))[("dns_forwards", "forward:internal|127.0.0.1@53053")]
    assert pending.status == "sync_pending" and pending.all_equal_seen_at is not None
    cluster = next(c for c in (await client.get("/api/network/drift")).json()["clusters"] if c["name"] == "hj2")
    [row] = cluster["differences"]
    assert (row["status"], row["reason"], row["sync_receivers"], cluster["grace_hours"]) == ("sync_pending", "deleted_on_source", ["fw-jb2"], 24)

    async with SessionLocal() as db:                                         # the sync never runs: 25 hours later
        await db.execute(text("UPDATE network_drift_seen SET since = now() - interval '25 hours' WHERE cluster_name = 'hj2'"))
        await db.commit()
    network_drift_cache.clear()                                              # 25 hours are far longer than the 45 s the banner read is kept
    async with SessionLocal() as db:
        problems = await notification_checks.check_network_drift(db)
    assert problems[key]["status"] == "Sync steht seit über 24 h aus"
    assert problems[key]["missing_from"] == ["fw-jb1"] and problems[key]["present_on"] == ["fw-jb2"]
    english = notification_delivery.render_message(NotificationProblem(problem_type="network_drift", dedup_key="k", context=problems[key]), "opened", "en")[1]
    assert "status: sync pending for over 24 h" in english
    # 1.46: the alarm says what to do (the trigger "sync with the partner now"), in both languages; a row that is only pending carries no hint
    assert problems[key]["hinweis"] == notification_checks._SYNC_OVERDUE_HINT and "Jetzt mit dem Partner abgleichen" in problems[key]["hinweis"] and "Netzwerk › Abgleich" in problems[key]["hinweis"] and "Vergleich" not in problems[key]["hinweis"]      # H-fixes F-H4: the tab is called Abgleich
    assert "hint: The partner has not received the change yet" in english and 'choose "Sync with the partner now"' in english
    cluster = next(c for c in (await client.get("/api/network/drift")).json()["clusters"] if c["name"] == "hj2")
    assert cluster["differences"][0]["status"] == "sync_overdue" and cluster["differences"][0]["since"]
    # 1.46: the names with their ids (the banner opens the sync of the source), and the filter of the DNS page: only the cluster of that firewall
    assert set(cluster["host_ids"]) == {"fw-jb1", "fw-jb2"}
    only = (await client.get("/api/network/drift", params={"host_id": cluster["host_ids"]["fw-jb1"]})).json()["clusters"]
    assert [c["name"] for c in only] == ["hj2"]
    assert (await client.get("/api/network/drift", params={"host_id": "00000000-0000-4000-8000-000000000001"})).json() == {"clusters": []}

    monkeypatch.setattr(notification_checks.network_drift_service, "grace_period", lambda: timedelta(hours=12))
    async with SessionLocal() as db:
        assert (await notification_checks.check_network_drift(db))[key]["status"] == "Sync steht seit über 12 h aus"   # the text names the setting
    monkeypatch.setattr(notification_checks.network_drift_service, "grace_period", lambda: timedelta(hours=48))
    async with SessionLocal() as db:
        assert not await notification_checks.check_network_drift(db)         # a longer grace period: silent again


@pytest.mark.asyncio
async def test_the_state_of_a_cluster_that_is_gone_is_removed_by_the_check(client, respx_mock):
    async with SessionLocal() as db:
        await network_drift_service.store_seen(db, "hj-gone", {}, {("dns_hosts", "k"): Seen("equal", NOW, NOW)})
    async with SessionLocal() as db:
        await notification_checks.check_network_drift(db)
    assert await _rows_in_db("hj-gone") == {}


@pytest.mark.asyncio
async def test_an_unreachable_node_leaves_the_state_alone(client, respx_mock):
    await _pair(client, respx_mock, "fw-jc1", "fw-jc2", "https://203.0.113.125", "https://203.0.113.126", "hj3",
                a_hasync=_source(UNBOUND), b_hasync=fx.load("core_hasync_get_receiver"))
    async with SessionLocal() as db:
        await notification_checks.check_network_drift(db)
    before = await _rows_in_db("hj3")
    assert before
    respx_mock.get("https://203.0.113.126/api/interfaces/overview/interfacesInfo").mock(return_value=httpx.Response(500, json={}))
    async with SessionLocal() as db:
        problems = await notification_checks.check_network_drift(db)
    assert "hj3:" in problems.preserve_prefixes
    assert {k: (r.status, r.since) for k, r in (await _rows_in_db("hj3")).items()} == {k: (r.status, r.since) for k, r in before.items()}


# ── S-2: who receives is decided by the target address ───────────────────────────────────────────────────────────────

async def _three(client, respx_mock, cluster, targets):
    """Three nodes 198.51.100.21..23 (own addresses 192.0.2.21..23 on their interfaces); node k syncs UNBOUND to targets[k] (None: syncs nothing)."""
    nodes = [(f"fw-{cluster}{i}", f"https://198.51.100.{20 + i}") for i in (1, 2, 3)]
    hosts = await _hosts_of(client, respx_mock, nodes, cluster)
    for i, (_name, base) in enumerate(nodes, start=1):
        _own_address(respx_mock, base, f"192.0.2.{20 + i}")
        target = targets[i - 1]
        _hasync(respx_mock, base, _source(UNBOUND, target=target) if target else fx.load("core_hasync_get_receiver"))
    return hosts


@pytest.mark.asyncio
async def test_three_nodes_only_the_target_receives(client, respx_mock):
    hosts = await _three(client, respx_mock, "s2a", [ "192.0.2.22", None, None])       # 1 syncs to the address of 2
    assert await ha_sync_service.receiver_items(hosts) == {"fw-s2a1": frozenset(), "fw-s2a2": frozenset({UNBOUND}), "fw-s2a3": frozenset()}
    async with SessionLocal() as db:
        assert await _role_of(db, "fw-s2a2") == ha_sync_service.SyncRole("receiver", source_host="fw-s2a1")
        assert await _role_of(db, "fw-s2a3") == ha_sync_service.SyncRole("none")         # an uninvolved node is no receiver, and no "unknown"
        assert await _role_of(db, "fw-s2a1") == ha_sync_service.SyncRole("source")


async def _role_of(db, name, item=UNBOUND):
    from app.models.host import OpnsenseHost
    return await ha_sync_service.sync_role(db, await db.scalar(select(OpnsenseHost).where(OpnsenseHost.name == name)), item)


@pytest.mark.asyncio
async def test_sync_target_not_a_peer_address_is_unknown(client, respx_mock):
    hosts = await _three(client, respx_mock, "s2b", ["192.0.2.99", None, None])        # an address of none of the three
    assert await ha_sync_service.receiver_items(hosts) == {h.name: frozenset() for h in hosts}
    async with SessionLocal() as db:
        for name in ("fw-s2b2", "fw-s2b3"):
            role = await _role_of(db, name)
            assert (role.role, role.reason, role.source_host, role.unreadable) == ("unknown", "sync_target_not_a_peer", "fw-s2b1", ())
        assert (await _role_of(db, "fw-s2b1")).role == "source"


@pytest.mark.asyncio
async def test_a_target_that_is_no_address_is_not_a_peer_either(client, respx_mock):
    hosts = await _three(client, respx_mock, "s2c", ["backup.example.test", None, None])
    assert await ha_sync_service.receiver_items(hosts) == {h.name: frozenset() for h in hosts}
    async with SessionLocal() as db:
        assert (await _role_of(db, "fw-s2c2")).reason == "sync_target_not_a_peer"


@pytest.mark.asyncio
async def test_the_target_may_be_any_interface_address_of_the_receiver_and_the_management_address(client, respx_mock):
    hosts = await _hosts_of(client, respx_mock, [("fw-s2d1", "https://198.51.100.31"), ("fw-s2d2", "https://198.51.100.32")], "s2d")
    rows = {"rows": [{"device": "vtnet0", "identifier": "wan", "ipv4": [{"ipaddr": "192.0.2.40/24"}], "ipv6": [{"ipaddr": "2001:db8::40/64"}]},
                     {"device": "vtnet1", "identifier": "lan", "ipv4": [{"ipaddr": "198.18.30.40/24"}], "ipv6": []}]}
    respx_mock.get("https://198.51.100.32/api/interfaces/overview/interfacesInfo").mock(return_value=httpx.Response(200, json=rows))
    ha_sync_service.clear_address_cache()
    for target in ("192.0.2.40", "2001:db8::40", " 198.18.30.40 ", "198.51.100.32"):
        _hasync(respx_mock, "https://198.51.100.31", _source(UNBOUND, target=target))
        _hasync(respx_mock, "https://198.51.100.32", fx.load("core_hasync_get_receiver"))
        assert (await ha_sync_service.receiver_items(hosts))["fw-s2d2"] == frozenset({UNBOUND}), target
    _hasync(respx_mock, "https://198.51.100.31", _source(UNBOUND, target="192.0.2.199"))     # an address of neither list: foreign, not a receiver
    assert (await ha_sync_service.receiver_items(hosts))["fw-s2d2"] == frozenset()


@pytest.mark.asyncio
async def test_the_node_addresses_are_read_once_in_five_minutes_and_never_returned(client, respx_mock, monkeypatch):
    hosts = await _hosts_of(client, respx_mock, [("fw-s2e1", "https://198.51.100.41"), ("fw-s2e2", "https://198.51.100.42")], "s2e")
    _hasync(respx_mock, "https://198.51.100.41", _source(UNBOUND, target="198.51.100.42"))
    _hasync(respx_mock, "https://198.51.100.42", fx.load("core_hasync_get_receiver"))
    route = respx_mock.get("https://198.51.100.42/api/interfaces/overview/interfacesInfo")
    ha_sync_service.clear_address_cache()
    await ha_sync_service.receiver_items(hosts)
    await ha_sync_service.receiver_items(hosts)
    assert route.call_count == 1
    clock = {"t": 1000.0}
    monkeypatch.setattr(ha_sync_service.time, "monotonic", lambda: clock["t"])
    ha_sync_service.clear_address_cache()
    await ha_sync_service.receiver_items(hosts)
    clock["t"] += ha_sync_service.ADDRESS_TTL_SECONDS + 1
    await ha_sync_service.receiver_items(hosts)
    assert route.call_count == 3
    assert "198.51.100" not in repr(await ha_sync_service.receiver_items(hosts))


@pytest.mark.asyncio
async def test_an_unreadable_interface_list_falls_back_to_the_management_address_and_is_not_cached(client, respx_mock):
    hosts = await _hosts_of(client, respx_mock, [("fw-s2f1", "https://198.51.100.51"), ("fw-s2f2", "https://198.51.100.52")], "s2f")
    _hasync(respx_mock, "https://198.51.100.51", _source(UNBOUND, target="198.51.100.52"))
    _hasync(respx_mock, "https://198.51.100.52", fx.load("core_hasync_get_receiver"))
    route = respx_mock.get("https://198.51.100.52/api/interfaces/overview/interfacesInfo").mock(return_value=httpx.Response(500, json={}))
    ha_sync_service.clear_address_cache()
    assert (await ha_sync_service.receiver_items(hosts))["fw-s2f2"] == frozenset({UNBOUND})
    await ha_sync_service.receiver_items(hosts)
    assert route.call_count == 2                                         # a failed read is retried, not remembered


@pytest.mark.asyncio
async def test_a_foreign_sync_target_leaves_the_comparison_without_a_receiver(client, respx_mock):
    """The alarm side of S-2: a source that syncs to something else makes no node a receiver, so the difference is reported as it is."""
    await _pair(client, respx_mock, "fw-jd1", "fw-jd2", "https://203.0.113.131", "https://203.0.113.132", "hj4",
                a_hasync=_source(UNBOUND, target="192.0.2.250"), b_hasync=fx.load("core_hasync_get_receiver"), b_forwards=NO_FORWARD)
    cluster = next(c for c in (await client.get("/api/network/drift")).json()["clusters"] if c["name"] == "hj4")
    assert [d["status"] for d in cluster["differences"]] == ["missing"]


# ── P2-02 review follow-up: S1 (a failed read never makes a receiver "unknown"), S2, S3, address details ──────────

def _unreadable_interfaces(respx_mock, base, status=403):
    respx_mock.get(f"{base}/api/interfaces/overview/interfacesInfo").mock(return_value=httpx.Response(status, json={}))


@pytest.mark.asyncio
async def test_a_node_whose_interface_list_cannot_be_read_still_counts_as_receiver(client, respx_mock):
    """S1: the target (a dedicated sync link) is on no readable node and node 2 cannot be read: it may own it, so as before P2-02 it is the receiver."""
    hosts = await _three(client, respx_mock, "s1a", ["192.0.2.99", None, None])
    _unreadable_interfaces(respx_mock, "https://198.51.100.22")
    ha_sync_service.clear_address_cache()
    assert await ha_sync_service.receiver_items(hosts) == {"fw-s1a1": frozenset(), "fw-s1a2": frozenset({UNBOUND}), "fw-s1a3": frozenset()}
    async with SessionLocal() as db:
        assert await _role_of(db, "fw-s1a2") == ha_sync_service.SyncRole("receiver", source_host="fw-s1a1")
        assert await _role_of(db, "fw-s1a3") == ha_sync_service.SyncRole("none")      # read, and it does not own the target: not involved, not "foreign"


@pytest.mark.asyncio
async def test_a_node_that_is_known_to_own_the_target_wins_over_one_that_cannot_be_read(client, respx_mock):
    hosts = await _three(client, respx_mock, "s1b", ["192.0.2.23", None, None])
    _unreadable_interfaces(respx_mock, "https://198.51.100.22")
    ha_sync_service.clear_address_cache()
    assert await ha_sync_service.receiver_items(hosts) == {"fw-s1b1": frozenset(), "fw-s1b2": frozenset(), "fw-s1b3": frozenset({UNBOUND})}
    async with SessionLocal() as db:
        assert (await _role_of(db, "fw-s1b2")).role == "none"
        assert (await _role_of(db, "fw-s1b3")).role == "receiver"


@pytest.mark.asyncio
async def test_a_foreign_target_is_not_proven_while_another_node_cannot_be_read(client, respx_mock):
    """Node 3 is read and does not own the target; node 2 cannot be read, so "foreign" is not proven: no warning, no receiver for node 3."""
    hosts = await _three(client, respx_mock, "s1c", ["192.0.2.99", None, None])
    _unreadable_interfaces(respx_mock, "https://198.51.100.22")
    ha_sync_service.clear_address_cache()
    async with SessionLocal() as db:
        role = await _role_of(db, "fw-s1c3")
    assert (role.role, role.reason) == ("none", None)


@pytest.mark.asyncio
async def test_a_readable_list_with_a_foreign_target_is_unknown_even_with_a_management_fallback(client, respx_mock):
    hosts = await _hosts_of(client, respx_mock, [("fw-s1d1", "https://198.51.100.61"), ("fw-s1d2", "https://198.51.100.62")], "s1d")
    _hasync(respx_mock, "https://198.51.100.61", _source(UNBOUND, target="192.0.2.77"))
    _hasync(respx_mock, "https://198.51.100.62", fx.load("core_hasync_get_receiver"))
    ha_sync_service.clear_address_cache()
    async with SessionLocal() as db:
        assert (await _role_of(db, "fw-s1d2")).reason == "sync_target_not_a_peer"
    _unreadable_interfaces(respx_mock, "https://198.51.100.62")          # the same target, but the list cannot be read: the block stays
    ha_sync_service.clear_address_cache()
    assert (await ha_sync_service.receiver_items(hosts))["fw-s1d2"] == frozenset({UNBOUND})
    async with SessionLocal() as db:
        assert await _role_of(db, "fw-s1d2") == ha_sync_service.SyncRole("receiver", source_host="fw-s1d1")


@pytest.mark.asyncio
async def test_loopback_and_carp_addresses_are_no_node_addresses(client, respx_mock):
    hosts = await _hosts_of(client, respx_mock, [("fw-s1e1", "https://198.51.100.71"), ("fw-s1e2", "https://198.51.100.72")], "s1e")
    rows = {"rows": [{"device": "lo0", "identifier": "lo0", "ipv4": [{"ipaddr": "127.0.0.1/8"}], "ipv6": [{"ipaddr": "::1/128"}]},
                     {"device": "vtnet0", "identifier": "lan", "ipv4": [{"ipaddr": "192.0.2.60/24", "vhid": "9"}, {"ipaddr": "192.0.2.61/24"}], "ipv6": []}]}
    respx_mock.get("https://198.51.100.72/api/interfaces/overview/interfacesInfo").mock(return_value=httpx.Response(200, json=rows))
    for target, receives in (("127.0.0.1", False), ("::1", False), ("192.0.2.60", False), ("192.0.2.61", True)):
        _hasync(respx_mock, "https://198.51.100.71", _source(UNBOUND, target=target))
        _hasync(respx_mock, "https://198.51.100.72", fx.load("core_hasync_get_receiver"))
        ha_sync_service.clear_address_cache()
        assert ((await ha_sync_service.receiver_items(hosts))["fw-s1e2"] == frozenset({UNBOUND})) is receives, target
        async with SessionLocal() as db:
            assert ((await _role_of(db, "fw-s1e2")).role == "receiver") is receives, target


@pytest.mark.asyncio
async def test_an_ipv6_scope_is_not_part_of_the_address(client, respx_mock):
    from app.services import network_service
    import ipaddress
    assert network_service._address_ip("2001:db8::7%vtnet0") == ipaddress.ip_address("2001:db8::7")
    assert network_service._address_ip("2001:db8::7%vtnet0/64") == ipaddress.ip_address("2001:db8::7")
    hosts = await _hosts_of(client, respx_mock, [("fw-s1f1", "https://198.51.100.81"), ("fw-s1f2", "https://198.51.100.82")], "s1f")
    rows = {"rows": [{"device": "vtnet0", "identifier": "lan", "ipv4": [], "ipv6": [{"ipaddr": "2001:db8::7%vtnet0"}]}]}
    respx_mock.get("https://198.51.100.82/api/interfaces/overview/interfacesInfo").mock(return_value=httpx.Response(200, json=rows))
    for target in ("2001:db8::7", "2001:db8::7%vtnet0"):
        _hasync(respx_mock, "https://198.51.100.81", _source(UNBOUND, target=target))
        _hasync(respx_mock, "https://198.51.100.82", fx.load("core_hasync_get_receiver"))
        ha_sync_service.clear_address_cache()
        assert (await ha_sync_service.receiver_items(hosts))["fw-s1f2"] == frozenset({UNBOUND}), target


def _long_host(length=600):
    return _dns_host(hostname="h" * length)


def test_a_key_that_does_not_fit_the_column_is_remembered_under_a_hash():
    rows, state = _eval(_net(dns_hosts=[_long_host()]), _net(dns_hosts=[]), None, sync={"b": frozenset({"dns_hosts"})})
    [(category, key)] = list(state)
    assert category == "dns_hosts" and key.startswith("h:") and len(key) <= network_drift_service.MAX_KEY_LENGTH and "hhhh" not in key
    assert rows[0]["key"].startswith("hhhh")                    # the row itself keeps the real key
    assert network_drift_service.state_key("short") == "short"
    assert network_drift_service.state_key("h" * 512) == "h" * 512 and network_drift_service.state_key("h" * 513) != "h" * 513
    again, _s = _eval(_net(dns_hosts=[_long_host()]), _net(dns_hosts=[]), {(category, key): Seen("missing", NOW - timedelta(days=2), None)}, sync={})
    assert again[0]["since"] == (NOW - timedelta(days=2)).isoformat()   # found again by the hash


@pytest.mark.asyncio
async def test_an_oversize_key_is_stored_without_an_error(client):
    _rows_, state = _eval(_net(dns_hosts=[_long_host(2000)]), _net(dns_hosts=[]), None)
    async with SessionLocal() as db:
        assert await network_drift_service.store_seen(db, "ha-long", {}, state) is True
        assert set(await network_drift_service.load_seen(db, "ha-long")) == set(state)


@pytest.mark.asyncio
async def test_a_database_error_while_storing_costs_only_the_state_of_this_cycle(client):
    """S2: the session is shared with the other checks; a failing write must leave it usable and keep what it held."""
    async with SessionLocal() as db:
        db.add(NetworkDriftSeen(cluster_name="ha-keep", category="dns_hosts", key="k", status="equal", since=NOW))
        await db.flush()                                              # pending work of an earlier check in the same session
        bad = {("c" * 40, "k"): Seen("equal", NOW, NOW)}              # a category longer than its column: a real DataError
        assert await network_drift_service.store_seen(db, "ha-bad", {}, bad) is False
        assert await db.scalar(select(1)) == 1
        await db.commit()
    assert ("dns_hosts", "k") in await _rows_in_db("ha-keep")
    assert await _rows_in_db("ha-bad") == {}
    async with SessionLocal() as db:
        assert await network_drift_service.store_seen(db, "ha-bad", {}, {("dns_hosts", "k"): Seen("equal", NOW, NOW)}) is True


@pytest.mark.asyncio
async def test_a_failing_purge_does_not_abort_the_session_or_the_other_checks(client, respx_mock, monkeypatch):
    from sqlalchemy.exc import OperationalError
    from app.services.notification_service import run_notification_checks
    respx_mock.get("https://fw-dn.test/api/diagnostics/interface/get_vip_status").mock(side_effect=httpx.ConnectError("no route to host"))
    await _host(client, "fw-dn", "https://fw-dn.test")
    def broken(*_a, **_k):
        raise OperationalError("DELETE", {}, Exception("boom"))
    monkeypatch.setattr(network_drift_service, "delete", broken)
    async with SessionLocal() as db:
        row = await notification_settings_service.get_settings(db)
        row.network_drift_enabled = False                            # the purge of the state runs for a disabled check
        for flag in ("cert_expiring_enabled", "rule_drift_enabled", "revert_failed_enabled", "maintenance_unknown_enabled"):
            setattr(row, flag, False)
        await db.commit()
        assert (await run_notification_checks(db))["opened"] == 1     # host_offline, which runs after the drift check, still ran


@pytest.mark.asyncio
async def test_the_state_is_dropped_while_the_check_is_off_so_nothing_is_overdue_after_it_is_switched_on(client, respx_mock):
    """S3: the state would age while nobody updates it. The check being off clears it; after switching on again nothing is overdue."""
    from app.services.notification_service import run_notification_checks
    await _pair(client, respx_mock, "fw-jo1", "fw-jo2", "https://203.0.113.141", "https://203.0.113.142", "hj-off",
                a_hasync=_source(UNBOUND), b_hasync=fx.load("core_hasync_get_receiver"), b_forwards=NO_FORWARD)
    stale = ("dns_forwards", "forward:internal|127.0.0.1@53053")
    async with SessionLocal() as db:
        await network_drift_service.store_seen(db, "hj-off", {}, {stale: Seen("sync_pending", NOW - timedelta(days=9), None)})
        row = await notification_settings_service.get_settings(db)
        row.network_drift_enabled = False
        await db.commit()
        await run_notification_checks(db)
    assert await _rows_in_db("hj-off") == {}
    async with SessionLocal() as db:
        row = await notification_settings_service.get_settings(db)
        row.network_drift_enabled = True
        await db.commit()
        assert not await notification_checks.check_network_drift(db)    # pending again from now on: no overdue, no alarm
    assert (await _rows_in_db("hj-off"))[stale].since > NOW
