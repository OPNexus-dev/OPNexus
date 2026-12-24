"""1.47 A-12 (S15): the DNS rows of a deviation as the body of the existing batch change.

Nothing here writes: the plan turns Unbound host overrides, forwards and DNS over TLS entries into rows (`set` with the baseline's row, `del` of an object only the
firewall has, `add` of one only the baseline has), the page hands them to the batch review, which has its own checks, token and approval. Everything else in the
network areas (DHCP, Kea, ACLs, settings, ...) has no verified translation: it is counted and never offered."""
import uuid

import pytest

from app.database import SessionLocal
from app.models.host import OpnsenseHost
from app.services import backup_store, baseline_service
from tests.network_batch_support import FakeFirewall
from tests.test_baseline_map import _xml
from tests.test_network import _host, _mock
from tests.test_network_changes import MGMT, _unbound_status, opnexus_seen  # noqa: F401 - the fixture is used implicitly

HOST_A = "aaaaaaaa-0000-4000-8000-000000000001"
HOST_B = "aaaaaaaa-0000-4000-8000-000000000002"
HOST_C = "aaaaaaaa-0000-4000-8000-000000000003"
DOT_A = "bbbbbbbb-0000-4000-8000-000000000001"


def _host_el(ident, hostname="www", server="192.0.2.10", **over):
    fields = {"enabled": "1", "hostname": hostname, "domain": "example.test", "rr": "A", "mxprio": "", "mx": "", "ttl": "", "server": server, "txtdata": "", "addptr": "1",
              "description": f"{hostname} entry", **over}
    return f'<host uuid="{ident}">' + "".join(f"<{k}>{v}</{k}>" for k, v in fields.items()) + "</host>"


def _dot_el(ident, type_="dot", server="198.51.100.53", **over):
    fields = {"enabled": "1", "type": type_, "domain": "", "server": server, "port": "853", "verify": "dns.example.test", "forward_tcp_upstream": "0",
              "forward_first": "0", "description": "upstream", **over}
    return f'<dot uuid="{ident}">' + "".join(f"<{k}>{v}</{k}>" for k, v in fields.items()) + "</dot>"


def _config(hosts="", dots="", extra="") -> bytes:
    return _xml().replace(b"</OPNsense>", (
        f"<unboundplus version=\"1.0.0\"><general><enabled>1</enabled></general><hosts>{hosts}</hosts><dots>{dots}</dots></unboundplus>{extra}</OPNsense>").encode(), 1)


async def _world(client, respx_mock, baseline: bytes, newest: bytes, name="fw-dnsfix"):
    host_id = await _host(client, respx_mock, base=MGMT, name=name)
    fw = FakeFirewall(respx_mock, MGMT)
    _mock(respx_mock, base=MGMT)
    _unbound_status(respx_mock, MGMT)
    snap = backup_store.save_snapshot(uuid.UUID(host_id), baseline)
    async with SessionLocal() as db:
        await baseline_service.set_baseline(db, await db.get(OpnsenseHost, uuid.UUID(host_id)), snap, "alice")
    backup_store.save_snapshot(uuid.UUID(host_id), newest)
    return host_id, fw


async def _plan(client, host_id):
    resp = await client.get(f"/api/hosts/{host_id}/baseline/fix-plan")
    assert resp.status_code == 200, resp.text
    return resp.json()


async def _body(client, host_id, ids):
    return await client.post(f"/api/hosts/{host_id}/baseline/fix/network-batch", json={"action_ids": ids})


@pytest.mark.asyncio
async def test_a_hand_changed_host_override_becomes_a_set_row_with_the_baselines_fields(client, respx_mock):
    host_id, fw = await _world(client, respx_mock, _config(_host_el(HOST_A)), _config(_host_el(HOST_A, server="192.0.2.99")))
    plan = await _plan(client, host_id)
    assert plan["actions"] == [] and [(a["kind"], a["op"]) for a in plan["network_actions"]] == [("dns_host", "set")]
    assert all(e["way"] == "network_batch" and e["reason"] is None for e in plan["entries"]) and plan["other"] == 0
    body = (await _body(client, host_id, [plan["network_actions"][0]["id"]])).json()
    assert body["source"] == "api" and body["label"] == "baseline" and len(body["items"]) == 1
    row = body["items"][0]
    assert (row["kind"], row["action"], row["uuid"]) == ("dns_host", "set", HOST_A)
    assert row["fields"]["server"] == "192.0.2.10" and row["fields"]["hostname"] == "www" and set(row["fields"]) <= {
        "enabled", "hostname", "domain", "rr", "server", "mx", "mxprio", "addptr", "ttl", "txtdata", "description"}
    assert fw.writes == []                                                                  # building the body writes nothing


@pytest.mark.asyncio
async def test_the_body_is_accepted_by_the_preview_of_the_existing_batch_change(client, respx_mock, monkeypatch):
    from app.services import network_batch_service as svc
    monkeypatch.setattr(svc, "PREVIEW_INTERVAL", 0)
    host_id, fw = await _world(client, respx_mock, _config(_host_el(HOST_A)), _config(_host_el(HOST_A, server="192.0.2.99")))
    fw.seed("dns_host", HOST_A, enabled="1", hostname="www", domain="example.test", rr="A", server="192.0.2.99", addptr="1", description="www entry")
    plan = await _plan(client, host_id)
    body = (await _body(client, host_id, [plan["network_actions"][0]["id"]])).json()
    preview = await client.post(f"/api/hosts/{host_id}/network/batches/preview", json=body)
    assert preview.status_code == 200, preview.text
    assert preview.json()["token"] and not preview.json()["blocks"]
    assert fw.writes == []


@pytest.mark.asyncio
async def test_an_object_only_the_firewall_has_is_deleted_and_one_only_the_baseline_has_is_added(client, respx_mock):
    keep = _host_el(HOST_C, hostname="keep", server="192.0.2.30")
    host_id, fw = await _world(client, respx_mock, _config(_host_el(HOST_A) + keep), _config(keep + _host_el(HOST_B, hostname="extra", server="192.0.2.77")))
    plan = await _plan(client, host_id)
    assert sorted(a["op"] for a in plan["network_actions"]) == ["add", "del"]
    body = (await _body(client, host_id, [a["id"] for a in plan["network_actions"]])).json()
    assert [r["action"] for r in body["items"]] == ["add", "del"]                          # the deletion last
    assert "uuid" not in body["items"][0] and body["items"][0]["fields"]["hostname"] == "www"
    assert body["items"][1] == {"kind": "dns_host", "action": "del", "uuid": HOST_B, "fields": {}}


@pytest.mark.asyncio
async def test_the_type_of_a_forward_entry_decides_its_kind(client, respx_mock):
    host_id, fw = await _world(client, respx_mock, _config(dots=_dot_el(DOT_A, "forward", port="53") ), _config(dots=_dot_el(DOT_A, "forward", port="5353")))
    plan = await _plan(client, host_id)
    assert [(a["kind"], a["op"]) for a in plan["network_actions"]] == [("dns_forward", "set")]
    row = (await _body(client, host_id, [plan["network_actions"][0]["id"]])).json()["items"][0]
    assert row["kind"] == "dns_forward" and row["fields"]["port"] == "53" and "verify" not in row["fields"]


@pytest.mark.asyncio
async def test_a_changed_type_or_a_field_outside_the_api_is_not_fixable(client, respx_mock):
    host_id, fw = await _world(client, respx_mock, _config(dots=_dot_el(DOT_A, "dot") + "", hosts=_host_el(HOST_A)),
                               _config(dots=_dot_el(DOT_A, "forward"), hosts=_host_el(HOST_A).replace("</host>", "<extra>1</extra></host>")))
    plan = await _plan(client, host_id)
    assert plan["network_actions"] == []
    assert {e["reason"] for e in plan["entries"]} == {"kind_unsupported", "field_not_managed"}


@pytest.mark.asyncio
async def test_dhcp_and_the_other_network_objects_are_counted_and_not_offered(client, respx_mock):
    kea = lambda net: f"<Kea><dhcp4><subnets><subnet4 uuid=\"cccccccc-0000-4000-8000-000000000001\"><subnet>{net}</subnet></subnet4></subnets></dhcp4></Kea>"   # noqa: E731
    host_id, fw = await _world(client, respx_mock, _config(extra=kea("192.0.2.0/24")), _config(extra=kea("198.51.100.0/24")))
    plan = await _plan(client, host_id)
    assert plan["network_actions"] == [] and plan["actions"] == [] and plan["other"] >= 1


@pytest.mark.asyncio
async def test_the_plan_names_no_dns_value(client, respx_mock):
    host_id, fw = await _world(client, respx_mock, _config(_host_el(HOST_A)), _config(_host_el(HOST_A, server="192.0.2.99")))
    text = (await client.get(f"/api/hosts/{host_id}/baseline/fix-plan")).text
    assert "192.0.2" not in text and HOST_A not in text and '"item"' not in text and '"fields"' not in text        # a title is the name of the object, no field value


@pytest.mark.asyncio
async def test_the_body_route_refuses_nothing_selected_and_unknown_ids(client, respx_mock):
    host_id, fw = await _world(client, respx_mock, _config(_host_el(HOST_A)), _config(_host_el(HOST_A, server="192.0.2.99")))
    assert (await _body(client, host_id, [])).status_code == 422
    unknown = await _body(client, host_id, ["n" + "0" * 15])
    assert unknown.status_code == 409 and unknown.json()["detail"]["code"] == "BASELINE_FIX_ACTION_GONE"
