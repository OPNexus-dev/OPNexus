"""The checks of remote syslog targets (1.47, B-5; app/services/syslog_guard.py, docs/PLAN-1.47-DESIGN-B5.md 3.3)."""
import json

import pytest

from tests.system_support import FakeSystem
from tests.test_network_changes import _execute, _preview, _setup

BASE = "https://198.51.100.62"
UDP = {"transport": "udp4", "hostname": "192.0.2.10", "port": "514", "description": "central log"}


async def fw(client, respx_mock, name="fw-sl", base=BASE, **kw):
    system = FakeSystem(respx_mock, base, **kw)
    return await _setup(client, respx_mock, name, base=base), system


def codes(plan, section):
    return [x["code"] for x in plan[section]]


async def plan_of(client, host_id, action, fields, uuid=None, status=200):
    response = await _preview(client, host_id, kind="syslog_destination", action=action, uuid=uuid, fields=fields)
    assert response.status_code == status, response.text
    return response.json()


@pytest.mark.asyncio
async def test_the_same_target_twice_is_blocked_and_names_the_other_one(client, respx_mock):
    host_id, system = await fw(client, respx_mock, destinations=[UDP])
    plan = await plan_of(client, host_id, "add", {"transport": "udp4", "hostname": "192.0.2.10", "port": "514", "description": "second"})
    assert codes(plan, "blocks") == ["syslog_destination_duplicate"] and plan["can_execute"] is False
    assert plan["blocks"][0]["params"] == {"host": "fw-sl", "transport": "udp4", "hostname": "192.0.2.10", "port": "514", "other": "central log"}


@pytest.mark.asyncio
async def test_an_empty_port_is_514_and_so_is_the_same_target(client, respx_mock):
    host_id, _ = await fw(client, respx_mock, destinations=[UDP])
    plan = await plan_of(client, host_id, "add", {"transport": "udp4", "hostname": "192.0.2.10", "port": ""})
    assert codes(plan, "blocks") == ["syslog_destination_duplicate"]


@pytest.mark.asyncio
async def test_another_port_transport_or_host_is_not_a_duplicate(client, respx_mock):
    host_id, _ = await fw(client, respx_mock, destinations=[UDP])
    for other in ({"transport": "udp4", "hostname": "192.0.2.10", "port": "515"}, {"transport": "tcp4", "hostname": "192.0.2.10", "port": "514"},
                  {"transport": "udp4", "hostname": "192.0.2.11", "port": "514"}):
        assert codes(await plan_of(client, host_id, "add", other), "blocks") == [], other


@pytest.mark.asyncio
async def test_an_edit_of_a_target_is_not_a_duplicate_of_itself_but_of_another(client, respx_mock):
    host_id, system = await fw(client, respx_mock, destinations=[UDP, {"transport": "udp4", "hostname": "192.0.2.20", "port": "514", "description": "other"}])
    mine = system.dest_uuid("192.0.2.10")
    assert codes(await plan_of(client, host_id, "set", {"description": "renamed"}, mine), "blocks") == []
    clash = await plan_of(client, host_id, "set", {"hostname": "192.0.2.20"}, mine)
    assert codes(clash, "blocks") == ["syslog_destination_duplicate"] and clash["blocks"][0]["params"]["other"] == "other"


@pytest.mark.asyncio
async def test_deleting_a_target_has_no_checks_and_needs_no_acknowledgement(client, respx_mock):
    host_id, system = await fw(client, respx_mock, destinations=[UDP])
    plan = await plan_of(client, host_id, "del", {}, system.dest_uuid("192.0.2.10"))
    assert plan["blocks"] == [] and plan["warnings"] == [] and plan["risks"] == [] and plan["requires_acknowledgement"] is False and plan["can_execute"] is True


@pytest.mark.asyncio
@pytest.mark.parametrize("port", ["0", "65536", "99999", "abc", "-1", "5 1"])
async def test_a_port_outside_1_to_65535_is_a_422_with_the_field(client, respx_mock, port):
    host_id, _ = await fw(client, respx_mock)
    response = await _preview(client, host_id, kind="syslog_destination", action="add", fields={"transport": "udp4", "hostname": "192.0.2.10", "port": port})
    assert response.status_code == 422 and response.json()["detail"]["params"]["field"] == "port"


@pytest.mark.asyncio
async def test_cleartext_transports_warn_and_tls_warns_about_the_client_certificate(client, respx_mock):
    host_id, _ = await fw(client, respx_mock)
    for transport in ("udp4", "udp6", "tcp4", "tcp6"):
        plan = await plan_of(client, host_id, "add", {"transport": transport, "hostname": "192.0.2.10", "port": "6514"})
        assert codes(plan, "warnings") == ["syslog_cleartext"] and plan["warnings"][0]["params"] == {"transport": transport}
    for transport in ("tls4", "tls6"):
        plan = await plan_of(client, host_id, "add", {"transport": transport, "hostname": "192.0.2.10", "port": "6514"})
        assert codes(plan, "warnings") == ["syslog_tls_without_client_cert"]
    assert plan["risks"] == [] and plan["requires_acknowledgement"] is False


@pytest.mark.asyncio
async def test_a_target_that_stays_tls_does_not_warn_again_but_one_that_becomes_tls_does(client, respx_mock):
    host_id, system = await fw(client, respx_mock, destinations=[{**UDP, "transport": "tls4", "port": "6514"}, {"transport": "udp4", "hostname": "192.0.2.30", "port": "514"}])
    stays = await plan_of(client, host_id, "set", {"description": "x"}, system.dest_uuid("192.0.2.10"))
    assert codes(stays, "warnings") == []
    becomes = await plan_of(client, host_id, "set", {"transport": "tls4", "port": "6514"}, system.dest_uuid("192.0.2.30"))
    assert codes(becomes, "warnings") == ["syslog_tls_without_client_cert"]


@pytest.mark.asyncio
async def test_a_firewall_without_the_log_target_api_blocks(client, respx_mock):
    host_id, _ = await fw(client, respx_mock, syslog_api=False)
    plan = await plan_of(client, host_id, "add", UDP)
    assert codes(plan, "blocks") == ["syslog_api_missing"] and plan["blocks"][0]["params"] == {"host": "fw-sl"}


@pytest.mark.asyncio
async def test_the_client_certificate_can_never_be_sent(client, respx_mock):
    host_id, system = await fw(client, respx_mock)
    response = await _preview(client, host_id, kind="syslog_destination", action="add", fields={**UDP, "certificate": "abc"})
    assert response.status_code == 422 and response.json()["detail"]["params"]["field"] == "certificate"
    plan = await plan_of(client, host_id, "add", {**UDP, "transport": "tls4"})
    done = await _execute(client, host_id, plan["token"], False, kind="syslog_destination", action="add", fields={**UDP, "transport": "tls4"})
    assert done.status_code == 200, done.text
    # nothing that is not in the whitelist went out
    import httpx
    sent = [json.loads(c.request.content) for c in respx_mock.calls if c.request.method == "POST" and c.request.url.path.endswith("/addDestination")]
    assert len(sent) == 1 and "certificate" not in sent[0]["destination"] and system.dest_uuid("192.0.2.10", "tls4")


@pytest.mark.asyncio
async def test_a_duplicate_is_refused_at_execute_without_a_write(client, respx_mock):
    host_id, system = await fw(client, respx_mock, destinations=[UDP])
    plan = await plan_of(client, host_id, "add", UDP)
    refused = await _execute(client, host_id, plan["token"], True, kind="syslog_destination", action="add", fields=UDP)
    assert refused.status_code == 409 and system.item_writes == [] and len(system.dests) == 1
