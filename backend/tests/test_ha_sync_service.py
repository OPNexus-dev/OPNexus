"""Which node of an HA pair syncs which section to the other (1.44, WP-03; app/services/ha_sync_service.py)."""
import json
import logging

import httpx
import pytest

from app.database import SessionLocal
from app.models.host import OpnsenseHost
from app.services import ha_sync_service
from app.services.ha_sync_service import SyncRole
from tests import opnsense_fixtures as fx

A, B = "https://10.20.30.71", "https://10.20.30.72"


def _hasync(respx_mock, base, answer=None, *, status=200):
    reply = httpx.Response(status, json=answer if answer is not None else {})
    return respx_mock.get(f"{base}/api/core/hasync/get").mock(return_value=reply)


def _to(answer, base):
    """The source answer, syncing to the node at `base`: the receiver is the node that owns that address (P2-02/S-2)."""
    answer["hasync"]["synchronizetoip"] = base.removeprefix("https://")
    return answer


async def _add(client, respx_mock, name, base, cluster="pair-1"):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    # The interface list is not readable here: the node is known by the address OPNexus reaches it by.
    respx_mock.get(f"{base}/api/interfaces/overview/interfacesInfo").mock(return_value=httpx.Response(500, json={}))
    body = {"name": name, "base_url": base, "api_key": "k", "api_secret": "s"}
    if cluster:
        body["cluster_name"] = cluster
    resp = await client.post("/api/hosts", json=body)
    assert resp.status_code == 201, resp.text
    return resp.json()["id"]


async def _role(host_name, item=ha_sync_service.UNBOUND):
    from sqlalchemy import select
    async with SessionLocal() as db:
        host = await db.scalar(select(OpnsenseHost).where(OpnsenseHost.name == host_name))
        return await ha_sync_service.sync_role(db, host, item)


def _source(**items):   # syncs to B
    """The sync-source answer of the fixtures, with exactly the given ids ticked (default: the fixture's own selection)."""
    answer = _to(fx.load("core_hasync_get_source"), B)
    if items:
        for key, option in answer["hasync"]["syncitems"].items():
            option["selected"] = int(items.get(key, False))
    return answer


@pytest.mark.parametrize("answer,expected_items,expected_target", [
    (fx.load("core_hasync_get_source"), {"aliases", "dnsresolver", "nat", "rules"}, True),
    (fx.load("core_hasync_get_receiver"), set(), False),
    ({"hasync": {"synchronizetoip": "  ", "syncitems": {"dnsresolver": {"selected": 1}}}}, {"dnsresolver"}, False),
    ({"hasync": {"synchronizetoip": "192.0.2.3", "syncitems": {"dnsresolver": {"selected": "1"}, "kea": {"selected": 0}}}}, {"dnsresolver"}, True),
    ({"synchronizetoip": "192.0.2.3", "syncitems": {"dnsresolver": {"selected": 1}}}, {"dnsresolver"}, True),   # the bare object
    ({"hasync": {"syncitems": "broken"}}, set(), False),
    ({}, set(), False), (None, set(), False), ([], set(), False),
])
def test_sync_items_and_target_read_the_answer_in_every_shape(answer, expected_items, expected_target):
    assert ha_sync_service.sync_items(answer) == frozenset(expected_items)
    assert ha_sync_service.has_sync_target(answer) is expected_target


def test_the_ids_of_relay_and_radvd_are_the_ids_of_the_firewalls_own_sync_list():
    """1.46 V0: the two constants name items of the live list (fixture core_hasync_get_source); a typo would make every role "none"."""
    live = set(fx.load("core_hasync_get_source")["hasync"]["syncitems"])
    assert (ha_sync_service.DHCRELAY, ha_sync_service.RADVD) == ("dhcrelay", "radvd")
    assert {ha_sync_service.DHCRELAY, ha_sync_service.RADVD, ha_sync_service.KEA, ha_sync_service.UNBOUND, ha_sync_service.DNSMASQ} <= live


@pytest.mark.asyncio
async def test_role_is_source_when_this_node_syncs_the_item(client, respx_mock):
    await _add(client, respx_mock, "fw-s1", A)
    await _add(client, respx_mock, "fw-s2", B)
    _hasync(respx_mock, A, _to(fx.load("core_hasync_get_source"), B))
    peer = _hasync(respx_mock, B, fx.load("core_hasync_get_receiver"))
    assert await _role("fw-s1") == SyncRole("source")
    assert not peer.called, "a node that syncs the item itself needs no look at its partner"


@pytest.mark.asyncio
async def test_role_is_receiver_when_a_peer_syncs_the_item_to_it(client, respx_mock):
    await _add(client, respx_mock, "fw-r1", A)
    await _add(client, respx_mock, "fw-r2", B)
    _hasync(respx_mock, A, _to(fx.load("core_hasync_get_source"), B))
    _hasync(respx_mock, B, fx.load("core_hasync_get_receiver"))
    assert await _role("fw-r2") == SyncRole("receiver", source_host="fw-r1")


@pytest.mark.asyncio
async def test_role_is_none_without_cluster(client, respx_mock):
    await _add(client, respx_mock, "fw-n1", A, cluster=None)
    answer = _hasync(respx_mock, A, _to(fx.load("core_hasync_get_source"), B))
    assert await _role("fw-n1") == SyncRole("none")
    assert not answer.called, "no cluster, nothing to read"


@pytest.mark.asyncio
async def test_role_is_none_when_the_peer_syncs_other_items_only(client, respx_mock):
    await _add(client, respx_mock, "fw-o1", A)
    await _add(client, respx_mock, "fw-o2", B)
    _hasync(respx_mock, A, _source(rules=True, aliases=True))
    _hasync(respx_mock, B, fx.load("core_hasync_get_receiver"))
    assert await _role("fw-o1") == SyncRole("none")
    assert await _role("fw-o2") == SyncRole("none")
    # ... but the sections it does sync are found for the other item ids
    assert (await _role("fw-o2", "rules")) == SyncRole("receiver", source_host="fw-o1")


@pytest.mark.asyncio
async def test_a_sync_target_without_the_item_ticked_is_no_source(client, respx_mock):
    await _add(client, respx_mock, "fw-t1", A)
    await _add(client, respx_mock, "fw-t2", B)
    _hasync(respx_mock, A, _source(dnsresolver=False, rules=True))
    _hasync(respx_mock, B, fx.load("core_hasync_get_receiver"))
    assert (await _role("fw-t2")).role == "none"


@pytest.mark.asyncio
async def test_ticked_items_without_a_sync_target_make_no_source(client, respx_mock):
    """A receiver may still have the item ticked from an earlier setup: without a target it syncs nothing, the partner does."""
    await _add(client, respx_mock, "fw-x1", A)
    await _add(client, respx_mock, "fw-x2", B)
    _hasync(respx_mock, A, _to(fx.load("core_hasync_get_source"), B))
    leftover = fx.load("core_hasync_get_receiver")
    leftover["hasync"]["syncitems"]["dnsresolver"]["selected"] = 1
    _hasync(respx_mock, B, leftover)
    assert await _role("fw-x2") == SyncRole("receiver", source_host="fw-x1")


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", ["403", "404", "500", "timeout"])
async def test_role_is_unknown_when_a_peer_is_unreadable(client, respx_mock, failure):
    await _add(client, respx_mock, "fw-u1", A)
    await _add(client, respx_mock, "fw-u2", B)
    _hasync(respx_mock, A, fx.load("core_hasync_get_receiver"))
    if failure == "timeout":
        respx_mock.get(f"{B}/api/core/hasync/get").mock(side_effect=httpx.ReadTimeout("slow"))
    else:
        _hasync(respx_mock, B, {}, status=int(failure))
    assert await _role("fw-u1") == SyncRole("unknown", unreadable=("fw-u2",))


@pytest.mark.asyncio
async def test_an_unreadable_peer_does_not_hide_a_source_that_is_readable(client, respx_mock):
    await _add(client, respx_mock, "fw-v1", A)
    await _add(client, respx_mock, "fw-v2", B)
    await _add(client, respx_mock, "fw-v3", "https://10.20.30.73")
    _hasync(respx_mock, A, fx.load("core_hasync_get_receiver"))
    _hasync(respx_mock, B, {}, status=403)
    _hasync(respx_mock, "https://10.20.30.73", _to(fx.load("core_hasync_get_source"), A))
    assert await _role("fw-v1") == SyncRole("receiver", source_host="fw-v3")


@pytest.mark.asyncio
async def test_a_disabled_peer_is_not_asked(client, respx_mock):
    await _add(client, respx_mock, "fw-d1", A)
    peer_id = await _add(client, respx_mock, "fw-d2", B)
    assert (await client.patch(f"/api/hosts/{peer_id}", json={"enabled": False})).status_code == 200
    _hasync(respx_mock, A, fx.load("core_hasync_get_receiver"))
    peer = _hasync(respx_mock, B, fx.load("core_hasync_get_source"))
    assert await _role("fw-d1") == SyncRole("none")
    assert not peer.called


@pytest.mark.asyncio
async def test_the_sync_password_never_leaves_the_service(client, respx_mock, caplog):
    secret = "SYNC-PASSWORD-DO-NOT-LEAK"
    await _add(client, respx_mock, "fw-p1", A)
    await _add(client, respx_mock, "fw-p2", B)
    source = _to(fx.load("core_hasync_get_source"), B)
    source["hasync"]["password"] = secret
    receiver = fx.load("core_hasync_get_receiver")
    receiver["hasync"]["password"] = secret
    _hasync(respx_mock, A, source)
    _hasync(respx_mock, B, receiver)
    with caplog.at_level(logging.DEBUG):
        roles = [await _role("fw-p1"), await _role("fw-p2")]
    assert secret not in repr(roles) and secret not in json.dumps([r.__dict__ for r in roles])
    assert secret not in caplog.text
