"""1.46.0 edge points (the leftovers of live rounds I and J and of the Opus review): the delete hint on the sync target (F-J4), the label of an automatic CARP
confirmation (F-I5) and the short cache of the comparison banner (review K9). The other edge points have their tests next to their code
(test_ha_sync_restart.py: F-J3; test_ha_sync_unbound.py: F-I2, K4, K5). Nothing is written to a firewall; the mock firewalls answer what the real ones would."""
import time

import httpx
import pytest

from app.services import audit_service, network_drift_cache, network_drift_service
from tests.test_network_changes import (  # noqa: F401  (opnexus_seen is an autouse fixture of that module)
    PAIR, _item, _pair, _preview, _syncs, _url, opnexus_seen,
)

HOST_ROW = {"host": "host-a", "domain": "example.test", "ip": "192.0.2.50", "hwaddr": "00:00:5e:00:53:01"}


def _codes(plan):
    return [w["code"] for w in plan["warnings"]]


async def _delete_on_the_receiver(client, respx_mock, tag, *, source_rows):
    ids = await _pair(client, respx_mock, tag)
    _syncs(respx_mock, PAIR["a"], "dnsforwarder")
    if source_rows is not None:
        respx_mock.get(_url("/dnsmasq/settings/searchHost", PAIR["a"])).mock(return_value=httpx.Response(source_rows[0], json=source_rows[1]))
    _item(respx_mock, "/dnsmasq/settings/getHost/dh1", "host", HOST_ROW, base=PAIR["b"])
    return (await _preview(client, ids["b"], kind="dhcp_host", action="del", uuid="dh1")).json()


# ── F-J4: deleting on the partner is the way when the source has nothing of the area left ──────────────────────────────────

@pytest.mark.asyncio
async def test_deleting_the_last_entries_on_the_partner_is_not_told_to_be_done_on_the_source(client, respx_mock):
    plan = await _delete_on_the_receiver(client, respx_mock, "j41", source_rows=(200, {"rows": []}))
    assert "dhcp_ha_sync_target_last" in _codes(plan) and "dhcp_ha_sync_target" not in _codes(plan)
    assert {"code": "dhcp_ha_sync_target_last", "params": {"service": "dnsmasq", "source": "fw-j411"}} in plan["warnings"]
    assert plan["blocks"] == [] and plan["can_execute"] is True


@pytest.mark.asyncio
async def test_while_the_source_still_has_entries_the_hint_stays_change_it_on_the_source(client, respx_mock):
    plan = await _delete_on_the_receiver(client, respx_mock, "j42", source_rows=None)      # the standard mock firewall holds one DHCP host
    assert "dhcp_ha_sync_target" in _codes(plan) and "dhcp_ha_sync_target_last" not in _codes(plan)


@pytest.mark.asyncio
@pytest.mark.parametrize("rows", [(500, {}), (403, {})])
async def test_a_source_that_cannot_be_read_keeps_the_general_hint(client, respx_mock, rows):
    plan = await _delete_on_the_receiver(client, respx_mock, f"j43{rows[0]}", source_rows=rows)
    assert "dhcp_ha_sync_target" in _codes(plan) and "dhcp_ha_sync_target_last" not in _codes(plan), "no guess: an unreadable source is not an empty one"


@pytest.mark.asyncio
async def test_only_a_delete_gets_the_second_wording(client, respx_mock):
    ids = await _pair(client, respx_mock, "j44")
    _syncs(respx_mock, PAIR["a"], "dnsforwarder")
    respx_mock.get(_url("/dnsmasq/settings/searchHost", PAIR["a"])).mock(return_value=httpx.Response(200, json={"rows": []}))
    plan = (await _preview(client, ids["b"], kind="dhcp_host", action="add", fields={**HOST_ROW})).json()
    assert "dhcp_ha_sync_target" in _codes(plan) and "dhcp_ha_sync_target_last" not in _codes(plan)


@pytest.mark.asyncio
async def test_unbound_hosts_and_kea_never_get_the_second_wording(client, respx_mock):
    """Their last entries DO go away through the sync (live round I), and a Kea or Unbound change on the partner is blocked anyway."""
    ids = await _pair(client, respx_mock, "j45")
    _syncs(respx_mock, PAIR["a"], "dnsresolver", "kea")
    _item(respx_mock, "/unbound/settings/get_host_override/x1", "host", {"enabled": "1", "hostname": "x", "domain": "example.test", "rr": "A", "server": "192.0.2.1", "description": ""}, base=PAIR["b"])
    plan = (await _preview(client, ids["b"], kind="dns_host", action="del", uuid="x1")).json()
    assert "dhcp_ha_sync_target_last" not in _codes(plan) and "dhcp_ha_sync_target_last" not in [b["code"] for b in plan["blocks"]]


# ── F-I5: the dashboard says "automatic" for a CARP handover that OPNexus confirmed itself ─────────────────────────────────

async def _activity(client):
    body = (await client.get("/api/dashboard")).json()
    return {(i["message"] or i["status"]): i for i in body["recent_activity"]}


@pytest.mark.asyncio
async def test_an_automatically_confirmed_handover_is_marked_and_a_manual_one_is_not(client):
    await audit_service.persist(kind="host", action="carp_enter", status="acknowledged", host_name="fw-1", message="auto", details={"observed_roles": [], "automatic": True})
    await audit_service.persist(kind="host", action="carp_enter", status="acknowledged", host_name="fw-1", message="manual", details={})
    await audit_service.persist(kind="host", action="carp_enter", status="success", host_name="fw-1", message="other", details={"automatic": True})
    rows = await _activity(client)
    assert rows["auto"]["automatic"] is True
    assert rows["manual"]["automatic"] is False, "a manual confirmation keeps its meaning"
    assert rows["other"]["automatic"] is False, "only an acknowledged step can be 'completed automatically'"


# ── review K9: the comparison a page reads is kept for a short time and dropped by every network change ───────────────────

@pytest.fixture
def counted(monkeypatch):
    state = {"calls": 0}

    async def compute(hosts, db=None, **kw):
        state["calls"] += 1
        return [], sorted(h.name for h in hosts), []

    monkeypatch.setattr(network_drift_service, "compute_cluster", compute)
    return state


async def _drift_pair(client, respx_mock, tag):
    ids = await _pair(client, respx_mock, tag)
    return ids["a"]


@pytest.mark.asyncio
async def test_the_comparison_of_a_cluster_is_read_once_for_everybody_who_asks_within_the_time(client, respx_mock, counted):
    a = await _drift_pair(client, respx_mock, "k91")
    first = (await client.get(f"/api/network/drift?host_id={a}")).json()
    second = (await client.get(f"/api/network/drift?host_id={a}")).json()
    assert counted["calls"] == 1 and first == second and first["clusters"][0]["compared"]


@pytest.mark.asyncio
async def test_the_cache_is_dropped_by_a_network_change_or_a_sync(client, respx_mock, counted):
    a = await _drift_pair(client, respx_mock, "k92")
    await client.get(f"/api/network/drift?host_id={a}")
    await audit_service.persist(kind="network", action="ha_sync.restart", status="applied", host_name="fw-1")
    await client.get(f"/api/network/drift?host_id={a}")
    assert counted["calls"] == 2, "the reload right after a sync reads the firewalls again"
    await audit_service.persist(kind="dhcp", action="lease.delete", status="applied", host_name="fw-1")
    await client.get(f"/api/network/drift?host_id={a}")
    assert counted["calls"] == 3
    await audit_service.persist(kind="diagnostic", action="diag.dns", status="ok", host_name="fw-1")
    await client.get(f"/api/network/drift?host_id={a}")
    assert counted["calls"] == 3, "a diagnostics entry changes nothing on the firewalls"


@pytest.mark.asyncio
async def test_the_cache_expires(client, respx_mock, counted, monkeypatch):
    a = await _drift_pair(client, respx_mock, "k93")
    await client.get(f"/api/network/drift?host_id={a}")
    real = time.monotonic
    monkeypatch.setattr(network_drift_cache.time, "monotonic", lambda: real() + network_drift_cache.TTL_SECONDS + 1)
    await client.get(f"/api/network/drift?host_id={a}")
    assert counted["calls"] == 2


@pytest.mark.asyncio
async def test_a_change_during_the_read_makes_the_answer_stale_on_arrival(client, respx_mock, monkeypatch):
    """A change that is written while the firewalls are being read must not leave the old picture in the cache."""
    a = await _drift_pair(client, respx_mock, "k94")
    state = {"calls": 0}

    async def compute(hosts, db=None, **kw):
        state["calls"] += 1
        if state["calls"] == 1:
            await audit_service.persist(kind="network", action="vlan.add", status="applied", host_name="fw-1")      # the change lands during the read
        return [], sorted(h.name for h in hosts), []

    monkeypatch.setattr(network_drift_service, "compute_cluster", compute)
    await client.get(f"/api/network/drift?host_id={a}")
    await client.get(f"/api/network/drift?host_id={a}")
    assert state["calls"] == 2


@pytest.mark.asyncio
async def test_another_grace_period_or_pair_is_another_entry(client, respx_mock, counted):
    from app import runtime_settings
    a = await _drift_pair(client, respx_mock, "k95")
    await client.get(f"/api/network/drift?host_id={a}")
    runtime_settings._cache["network_sync_grace_hours"] = 5
    body = (await client.get(f"/api/network/drift?host_id={a}")).json()
    assert counted["calls"] == 2 and body["clusters"][0]["grace_hours"] == 5
