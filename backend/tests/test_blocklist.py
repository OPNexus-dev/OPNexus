"""The block list (1.48, N2): set-up, protection of the ways in, roll-out through the alias deploy, expiry, ending connections."""
import json
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from httpx import AsyncClient
from sqlalchemy import select, update

from app.database import SessionLocal
from app.models.alias_deployment import AliasDeployment
from app.models.audit import AuditEvent
from app.models.blocklist import BlocklistEntry, BlocklistSettings
from app.services import blocklist_service
from tests.test_rules import _create_host

FW = "https://fw1.test"
BAD = "93.184.216.34"
NAME = blocklist_service.ALIAS_NAME


@pytest.fixture(autouse=True)
def _no_wait(monkeypatch):
    monkeypatch.setattr(blocklist_service, "VERIFY_WAIT_SECONDS", 0)


def _firewall(respx_mock) -> None:
    """A firewall whose other reads fail or stay unanswered: the protection check then says "not checked" (a note to accept)."""
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    respx_mock.get(url__regex=r".*/diagnostics/firewall/pf_states").mock(return_value=httpx.Response(403, json={}))


class _Alias:
    """The alias on the firewall: remembers the content of the last write."""

    def __init__(self, respx_mock):
        self.writes: list[str] = []
        self.add = respx_mock.post(f"{FW}/api/firewall/alias/addItem").mock(side_effect=self._write("u-1"))
        self.set = respx_mock.post(f"{FW}/api/firewall/alias/setItem/u-1").mock(side_effect=self._write(None))
        respx_mock.get(f"{FW}/api/firewall/alias/getItem/u-1").mock(return_value=httpx.Response(200, json={"alias": {}}))
        respx_mock.post(f"{FW}/api/firewall/alias/reconfigure").mock(return_value=httpx.Response(200, json={"status": "ok"}))
        respx_mock.get(f"{FW}/api/firewall/alias/searchItem").mock(side_effect=self._search)

    def _write(self, uuid_):
        def handler(request):
            self.writes.append(json.loads(request.content)["alias"]["content"])
            return httpx.Response(200, json={"result": "saved", **({"uuid": uuid_} if uuid_ else {})})
        return handler

    def _search(self, request):
        rows = [{"uuid": "u-1", "name": NAME, "content": self.writes[-1]}] if self.writes else []
        return httpx.Response(200, json={"rows": rows})


async def _setup(client: AsyncClient) -> tuple[dict, str]:
    host = await _create_host(client, "fw1", FW)
    response = await client.post("/api/blocklist/setup", json={"target_host_ids": [host["id"]]})
    assert response.status_code == 201, response.text
    return host, response.json()["alias_id"]


async def _block(client, address=BAD, **extra):
    return await client.post("/api/blocklist/entries", json={"address": address, "reason": "scanning", "acknowledge": True, **extra})


async def _roll_out(client, alias_id):
    deployed = await client.post(f"/api/aliases/{alias_id}/deploy")
    assert deployed.status_code == 200, deployed.text
    assert deployed.json()["deployments"][0]["status"] == "pending", deployed.text
    assert (await client.post(f"/api/aliases/{alias_id}/confirm")).status_code == 200


async def test_setup_creates_alias_and_block_rules_on_top(client: AsyncClient, respx_mock):
    _firewall(respx_mock)
    assert (await client.get("/api/blocklist")).json()["configured"] is False
    refused = await _block(client)
    assert refused.json()["detail"]["code"] == "BLOCKLIST_NOT_SET_UP"
    host, alias_id = await _setup(client)
    rules = (await client.get("/api/rules")).json()
    assert sorted((r["ipprotocol"], r["action"], r["source_net"], r["interface"], r["placement"], r["log"]) for r in rules) == [
        ("inet", "block", NAME, "wan", "top", True), ("inet6", "block", NAME, "wan", "top", True)]
    body = (await client.get("/api/blocklist")).json()
    assert body["configured"] and body["alias"]["id"] == alias_id and body["entries"] == []
    again = await client.post("/api/blocklist/setup", json={"target_host_ids": [host["id"]]})
    assert again.json()["detail"]["code"] == "BLOCKLIST_ALREADY_SET_UP"


async def test_add_and_remove_change_the_alias_draft(client: AsyncClient, respx_mock):
    _firewall(respx_mock)
    _, alias_id = await _setup(client)
    fw = _Alias(respx_mock)
    first = await _block(client)
    assert first.status_code == 201, first.text
    expires = datetime.fromisoformat(first.json()["expires_at"])
    assert timedelta(hours=23) < expires - datetime.now(timezone.utc) <= timedelta(hours=24)
    assert (await _block(client, "8.8.4.4/32", hours=None)).json()["address"] == "8.8.4.4"
    assert (await _block(client)).json()["detail"]["code"] == "BLOCKLIST_ALREADY_LISTED"
    alias = next(a for a in (await client.get("/api/aliases")).json() if a["id"] == alias_id)
    assert alias["content"] == f"{BAD}\n8.8.4.4"
    assert fw.writes == []                                   # nothing reaches a firewall without the roll-out

    await _roll_out(client, alias_id)
    assert fw.writes == [f"{BAD}\n8.8.4.4"]
    body = (await client.get("/api/blocklist")).json()
    assert [e["active_on"] for e in body["entries"]] == [1, 1] and body["hosts"][0]["missing"] == []

    removed = await client.delete(f"/api/blocklist/entries/{first.json()['id']}")
    assert removed.status_code == 204, removed.text
    body = (await client.get("/api/blocklist")).json()
    assert body["hosts"][0]["extra"] == [BAD]                 # still on the firewall until the roll-out


@pytest.mark.parametrize("address,code", [
    ("not-an-address", "BLOCKLIST_ADDRESS_INVALID"),
    ("::ffff:8.8.8.8", "BLOCKLIST_ADDRESS_INVALID"),
    ("8.0.0.0/7", "BLOCKLIST_ADDRESS_TOO_WIDE"),
    ("2001:db8::/15", "BLOCKLIST_ADDRESS_TOO_WIDE"),
    ("127.0.0.1", "BLOCKLIST_ADDRESS_PROTECTED"),            # loopback, and the address this request comes from
    ("224.0.0.1", "BLOCKLIST_ADDRESS_PROTECTED"),
])
async def test_refused_addresses(client: AsyncClient, respx_mock, address, code):
    _firewall(respx_mock)
    await _setup(client)
    response = await _block(client, address)
    assert response.json()["detail"]["code"] == code, response.text


async def test_ways_in_are_protected(client: AsyncClient, respx_mock, monkeypatch):
    _firewall(respx_mock)
    await _setup(client)

    async def view(host):
        return {"own": "203.0.113.7", "addresses": ["198.51.100.10", "192.168.1.1"], "networks": ["198.51.100.0/24"], "readable": True}

    monkeypatch.setattr(blocklist_service, "_host_view", view)
    monkeypatch.setattr(blocklist_service.app_settings, "ha_peer_ip", "203.0.113.50")
    for address, what in (("203.0.113.7", "opnexus"), ("203.0.113.0/28", "opnexus"), ("198.51.100.10", "firewall"),
                          ("203.0.113.50", "standby")):
        detail = (await _block(client, address)).json()["detail"]
        assert detail["code"] == "BLOCKLIST_ADDRESS_PROTECTED" and detail["params"]["what"] == what, (address, detail)

    check = await client.post("/api/blocklist/check", json={"address": "198.51.100.99"})
    assert check.json()["warnings"] == [{"code": "connected", "host": "fw1"}], check.text
    refused = await client.post("/api/blocklist/entries", json={"address": "198.51.100.99", "reason": "x"})
    assert refused.json()["detail"]["code"] == "BLOCKLIST_ACKNOWLEDGE_REQUIRED"
    assert (await _block(client, "198.51.100.99")).status_code == 201


async def test_the_alias_is_locked_while_set_up(client: AsyncClient, respx_mock):
    _firewall(respx_mock)
    host, alias_id = await _setup(client)
    alias = next(a for a in (await client.get("/api/aliases")).json() if a["id"] == alias_id)
    edit = {"name": NAME, "type": "network", "content": "8.8.8.8", "description": "", "target_host_ids": [host["id"]],
            "expected_updated_at": alias["updated_at"]}
    assert (await client.put(f"/api/aliases/{alias_id}", json=edit)).json()["detail"]["code"] == "BLOCKLIST_ALIAS_LOCKED"
    assert (await client.delete(f"/api/aliases/{alias_id}")).json()["detail"]["code"] == "BLOCKLIST_ALIAS_LOCKED"
    edit.update(content="", description="kept")
    assert (await client.put(f"/api/aliases/{alias_id}", json=edit)).status_code == 200

    text = (await client.get("/api/config/export")).text.replace("entries: []", "entries:\n  - 8.8.8.8", 1)
    plan = (await client.post("/api/config/import/plan", json={"yaml": text})).json()
    assert not plan["applicable"] and plan["items"][0]["reasons"] == ["blocklist_managed"], plan

    assert (await client.post("/api/blocklist/release")).status_code == 204
    assert (await client.get("/api/blocklist")).json()["configured"] is False
    assert any(a["id"] == alias_id for a in (await client.get("/api/aliases")).json())


async def _make_due(address: str) -> None:
    async with SessionLocal() as db:
        await db.execute(update(BlocklistEntry).where(BlocklistEntry.address == address)
                         .values(expires_at=datetime.now(timezone.utc) - timedelta(minutes=1)))
        await db.commit()


async def _run_job() -> dict:
    async with SessionLocal() as db:
        return await blocklist_service.run_expiry(db)


async def test_expiry_takes_the_entry_off_the_firewall(client: AsyncClient, respx_mock):
    _firewall(respx_mock)
    _, alias_id = await _setup(client)
    fw = _Alias(respx_mock)
    await _block(client)
    await _block(client, "8.8.4.4", hours=None)
    await _roll_out(client, alias_id)

    assert await _run_job() == {}
    await _make_due(BAD)
    assert await _run_job() == {"expired": [BAD], "hosts": ["fw1"]}
    assert fw.writes[-1] == "8.8.4.4"
    async with SessionLocal() as db:
        deployment = await db.scalar(select(AliasDeployment))
        row = await db.get(BlocklistSettings, 1)
        events = (await db.execute(select(AuditEvent).where(AuditEvent.actor == blocklist_service.ACTOR))).scalars().all()
    assert deployment.status == "success" and deployment.revert_deadline is None and row.expired == []
    assert {("blocklist", "expired")} <= {(e.kind, e.action) for e in events}
    assert await _run_job() == {}


async def test_expiry_never_releases_what_nobody_rolled_out(client: AsyncClient, respx_mock):
    _firewall(respx_mock)
    _, alias_id = await _setup(client)
    fw = _Alias(respx_mock)
    await _block(client)
    await _roll_out(client, alias_id)
    await _block(client, "8.8.4.4")                           # a new block that is only a draft
    await _make_due(BAD)
    writes = len(fw.writes)
    assert await _run_job() == {"expired": [BAD], "hosts": ["fw1"]}
    assert fw.writes[writes:] == [""]                        # the expired one is off; the draft with 8.8.4.4 waits for a person
    async with SessionLocal() as db:
        assert (await db.get(BlocklistSettings, 1)).expired == []
    await _roll_out(client, alias_id)
    assert fw.writes[-1] == "8.8.4.4"
    assert await _run_job() == {}
    async with SessionLocal() as db:
        assert (await db.get(BlocklistSettings, 1)).expired == []


async def test_failed_removal_backs_off(client: AsyncClient, respx_mock):
    _firewall(respx_mock)
    _, alias_id = await _setup(client)
    _Alias(respx_mock)
    await _block(client)
    await _block(client, "8.8.4.4", hours=None)
    await _roll_out(client, alias_id)
    respx_mock.post(f"{FW}/api/firewall/alias/setItem/u-1").mock(return_value=httpx.Response(500, json={}))
    await _make_due(BAD)
    assert await _run_job() == {"expired": [BAD]}
    async with SessionLocal() as db:
        row = await db.get(BlocklistSettings, 1)
    (entry,) = row.failures.values()
    assert datetime.fromisoformat(entry["retry_after"]) > datetime.now(timezone.utc) and entry["count"] == 1 and row.expired == [BAD]
    assert await _run_job() == {}                             # not again before the pause is over


async def test_end_connections(client: AsyncClient, respx_mock):
    _firewall(respx_mock)
    _, alias_id = await _setup(client)
    _Alias(respx_mock)
    kill = respx_mock.post(f"{FW}/api/diagnostics/firewall/kill_states").mock(
        return_value=httpx.Response(200, json={"result": "ok", "dropped_states": 3}))
    await _block(client)
    early = await client.post("/api/blocklist/end-connections", json={"address": BAD})
    assert early.json()["detail"]["code"] == "BLOCKLIST_NOT_ROLLED_OUT"
    await _roll_out(client, alias_id)
    other = await client.post("/api/blocklist/end-connections", json={"address": "8.8.8.8"})
    assert other.json()["detail"]["code"] == "BLOCKLIST_ENTRY_NOT_FOUND" and kill.call_count == 0
    done = await client.post("/api/blocklist/end-connections", json={"address": BAD})
    assert done.json()["hosts"][0]["dropped"] == 3, done.text
    assert json.loads(kill.calls[0].request.content) == {"filter": BAD}
