"""Tunables and log targets in an HA pair: the receiver of the config sync is blocked (1.47, B-5; docs/PLAN-1.47-DESIGN-B5.md 3.4)."""
import copy

import httpx
import pytest
from sqlalchemy import select

from app.database import SessionLocal
from app.models.host import OpnsenseHost
from app.services import network_change_service as ncs
from tests import opnsense_fixtures as fx
from tests.system_support import FakeSystem, source_answer
from tests.test_network import INTERFACES_INFO
from tests.test_network_changes import _execute, _preview

A, B = "https://198.51.100.71", "https://198.51.100.72"
TUNABLE = {"tunable": "net.inet.icmp.icmplim", "value": "250"}
TARGET = {"transport": "udp4", "hostname": "192.0.2.10", "port": "514", "description": "central"}


def info_of(address: str) -> dict:
    info = copy.deepcopy(INTERFACES_INFO)
    info["rows"][0]["ipv4"] = [{"ipaddr": f"{address}/24"}]
    return info


async def pair(client, respx_mock, *, items=("sysctl", "syslog-ng"), source_hasync=None, receiver_hasync=None, a_name="fw-a", b_name="fw-b"):
    """Node A syncs ``items`` to node B. Returns (a_id, b_id, a_system, b_system)."""
    from tests.test_network_changes import _mock, _unbound_status
    out = []
    for name, base, hasync in ((a_name, A, source_hasync or source_answer(B, *items)), (b_name, B, receiver_hasync or fx.load("core_hasync_get_receiver"))):
        system = FakeSystem(respx_mock, base, hasync=hasync)
        respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
        created = await client.post("/api/hosts", json={"name": name, "base_url": base, "api_key": "k", "api_secret": "s", "cluster_name": "pair-1"})
        assert created.status_code == 201, created.text
        _mock(respx_mock, base=base, info=info_of(base.removeprefix("https://")))
        _unbound_status(respx_mock, base)
        out.append((created.json()["id"], system))
    return out[0][0], out[1][0], out[0][1], out[1][1]


def codes(plan, section):
    return [x["code"] for x in plan[section]]


@pytest.mark.asyncio
async def test_the_receiver_of_the_sync_cannot_change_tunables_or_log_targets(client, respx_mock):
    a_id, b_id, a_sys, b_sys = await pair(client, respx_mock)
    tunable = (await _preview(client, b_id, kind="tunable", action="add", fields=TUNABLE)).json()
    assert codes(tunable, "blocks") == ["system_ha_sync_receiver"] and tunable["can_execute"] is False
    assert tunable["blocks"][0]["params"] == {"host": "fw-b", "item": "System Tunables", "source": "fw-a"}
    assert tunable["ha_sync"] == {"role": "receiver", "source_host": "fw-a"}
    syslog = (await _preview(client, b_id, kind="syslog_destination", action="add", fields=TARGET)).json()
    assert codes(syslog, "blocks") == ["system_ha_sync_receiver"] and syslog["blocks"][0]["params"]["item"] == "System logging"


@pytest.mark.asyncio
async def test_a_blocked_receiver_is_not_written_to(client, respx_mock):
    a_id, b_id, a_sys, b_sys = await pair(client, respx_mock)
    plan = (await _preview(client, b_id, kind="tunable", action="add", fields=TUNABLE)).json()
    refused = await _execute(client, b_id, plan["token"], True, kind="tunable", action="add", fields=TUNABLE)
    assert refused.status_code == 409 and "system_ha_sync_receiver" in refused.json()["detail"]["params"]["reasons"]
    assert b_sys.item_writes == [] and b_sys.applies == 0


@pytest.mark.asyncio
async def test_the_source_warns_that_the_sync_copies_the_change_to_the_partner(client, respx_mock):
    a_id, b_id, *_ = await pair(client, respx_mock)
    plan = (await _preview(client, a_id, kind="tunable", action="add", fields=TUNABLE)).json()
    assert codes(plan, "blocks") == [] and "system_sync_copies_to_partner" in codes(plan, "warnings")
    warning = next(w for w in plan["warnings"] if w["code"] == "system_sync_copies_to_partner")
    assert warning["params"] == {"host": "fw-a", "item": "System Tunables", "receivers": "fw-b"} and plan["ha_sync"]["role"] == "source"


@pytest.mark.asyncio
async def test_an_item_that_is_not_ticked_blocks_nothing(client, respx_mock):
    a_id, b_id, *_ = await pair(client, respx_mock, items=("aliases",))
    for kind, fields in (("tunable", TUNABLE), ("syslog_destination", TARGET)):
        for host_id in (a_id, b_id):
            plan = (await _preview(client, host_id, kind=kind, action="add", fields=fields)).json()
            assert not any(c.startswith("system_") for c in codes(plan, "blocks") + codes(plan, "warnings")), (kind, host_id)


@pytest.mark.asyncio
async def test_only_the_tunables_item_counts_for_tunables_and_only_syslog_ng_for_log_targets(client, respx_mock):
    a_id, b_id, *_ = await pair(client, respx_mock, items=("sysctl",))
    assert codes((await _preview(client, b_id, kind="tunable", action="add", fields=TUNABLE)).json(), "blocks") == ["system_ha_sync_receiver"]
    assert codes((await _preview(client, b_id, kind="syslog_destination", action="add", fields=TARGET)).json(), "blocks") == []


@pytest.mark.asyncio
async def test_netflow_insight_is_not_the_item_of_the_log_targets(client, respx_mock):
    """`syslog` is "Netflow / Insight" on the sync page: ticking it leaves the log targets alone."""
    a_id, b_id, *_ = await pair(client, respx_mock, items=("syslog",))
    plan = (await _preview(client, b_id, kind="syslog_destination", action="add", fields=TARGET)).json()
    assert codes(plan, "blocks") == [] and not any(c.startswith("system_") for c in codes(plan, "warnings"))


@pytest.mark.asyncio
async def test_an_unreadable_partner_is_a_warning_not_a_block(client, respx_mock):
    a_id, b_id, a_sys, b_sys = await pair(client, respx_mock)
    respx_mock.get(f"{A}/api/core/hasync/get").mock(return_value=httpx.Response(403, json={"errorMessage": "Forbidden"}))
    plan = (await _preview(client, b_id, kind="tunable", action="add", fields=TUNABLE)).json()
    assert codes(plan, "blocks") == [] and "system_ha_sync_unclear" in codes(plan, "warnings")
    assert next(w for w in plan["warnings"] if w["code"] == "system_ha_sync_unclear")["params"]["unreadable"] == "fw-a"


@pytest.mark.asyncio
async def test_a_firewall_outside_a_cluster_never_asks_for_the_sync(client, respx_mock):
    from tests.test_network_changes import _setup
    system = FakeSystem(respx_mock, "https://198.51.100.73")
    host_id = await _setup(client, respx_mock, "fw-solo", base="https://198.51.100.73")
    plan = (await _preview(client, host_id, kind="tunable", action="add", fields=TUNABLE)).json()
    assert plan["ha_sync"] is None and not any(c.startswith("system_") for c in codes(plan, "blocks") + codes(plan, "warnings"))


@pytest.mark.asyncio
async def test_a_job_that_writes_the_source_too_may_write_the_receiver(client, respx_mock):
    """A-13: the receiver is not blocked when its source is written by the same job (the source goes first), and the partner is not warned about."""
    a_id, b_id, *_ = await pair(client, respx_mock)
    async with SessionLocal() as db:
        b = await db.scalar(select(OpnsenseHost).where(OpnsenseHost.name == "fw-b"))
        a = await db.scalar(select(OpnsenseHost).where(OpnsenseHost.name == "fw-a"))
        alone = await ncs.preview(db, b, "tunable", "add", None, TUNABLE)
        together = await ncs.preview(db, b, "tunable", "add", None, TUNABLE, written_too=frozenset({"fw-a"}))
        source = await ncs.preview(db, a, "tunable", "add", None, TUNABLE, written_too=frozenset({"fw-b"}))
    assert codes(alone, "blocks") == ["system_ha_sync_receiver"] and codes(together, "blocks") == []
    assert "system_sync_copies_to_partner" not in codes(source, "warnings")
