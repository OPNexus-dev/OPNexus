"""An alias that exists on the firewalls already: the hint when creating it, linking although only the description differs, and
deleting a never rolled out record that rules already use."""
import httpx
import pytest

from tests.helpers import deploy_approved
from tests.test_adopt_link import A, B, _live_writes, _search, two  # noqa: F401  (fixture)
from tests.test_alias_usage import _alias, _rule
from tests.test_object_adopt import alias_row


def _live(uuid, description="Infrapanel Server", content="10.0.0.34"):
    return alias_row("Infrapanel", "host", content, uuid=uuid, description=description)


async def _draft(client, host_ids):
    r = await client.post("/api/aliases", json={"name": "Infrapanel", "type": "host", "content": "10.0.0.34", "target_host_ids": host_ids})
    assert r.status_code == 201, r.text
    return r.json()


@pytest.mark.asyncio
async def test_name_on_firewalls_lists_the_holders(client, respx_mock, two):
    _search(respx_mock, A, "alias/searchItem", [_live("uuid-a")])
    respx_mock.get(f"{B}/api/firewall/alias/searchItem").mock(return_value=httpx.Response(500))
    r = await client.get("/api/aliases/on-firewalls?name=Infrapanel")
    assert r.status_code == 200, r.text
    assert [h["host_name"] for h in r.json()] == ["fw-link-a"]
    assert (await client.get("/api/aliases/on-firewalls?name=nobody")).json() == []


@pytest.mark.parametrize("source, expected, action", [("firewall", "Infrapanel Server", "unchanged"), ("central", "", "update")])
@pytest.mark.asyncio
async def test_description_only_difference_can_be_linked(client, respx_mock, two, source, expected, action):
    a, _ = two
    _search(respx_mock, A, "alias/searchItem", [_live("uuid-a")])
    draft = await _draft(client, [a])
    row = (await client.get(f"/api/aliases/unmanaged?host_id={a}")).json()[0]
    assert row["linkable"] is False and row["bulk_action"] == "skip" and row["similar"][0]["choose"] == ["description"]
    body = {"host_id": a, "uuid": "uuid-a", "link_to": draft["id"]}
    assert (await client.post("/api/aliases/adopt", json=body)).status_code == 409      # never without saying which one counts
    r = await client.post("/api/aliases/adopt", json={**body, "description_from": source})
    assert r.status_code == 201, r.text
    assert r.json()["description"] == expected
    preview = (await client.get(f"/api/aliases/{draft['id']}/preview")).json()
    assert [h["action"] for h in preview["hosts"]] == [action]
    assert not _live_writes(respx_mock)


@pytest.mark.asyncio
async def test_other_differences_stay_unlinkable(client, respx_mock, two):
    a, _ = two
    _search(respx_mock, A, "alias/searchItem", [_live("uuid-a", content="10.0.0.99")])
    draft = await _draft(client, [a])
    row = (await client.get(f"/api/aliases/unmanaged?host_id={a}")).json()[0]
    assert row["similar"][0]["choose"] == []
    r = await client.post("/api/aliases/adopt", json={"host_id": a, "uuid": "uuid-a", "link_to": draft["id"], "description_from": "firewall"})
    assert r.status_code == 409 and r.json()["detail"]["code"] == "ADOPT_LINK_TARGET_CHANGED"


@pytest.mark.asyncio
async def test_used_draft_is_deletable_when_every_firewall_has_the_alias(client, respx_mock, two):
    a, b = two
    draft = await _draft(client, [a])
    await _rule(client, {"id": b}, "to infrapanel", destination_net="Infrapanel")      # the rule reaches B, the alias only A
    _search(respx_mock, A, "alias/searchItem", [_live("uuid-a")])

    _search(respx_mock, B, "alias/searchItem", [])          # B lacks it: the rule would lose its alias
    r = await client.delete(f"/api/aliases/{draft['id']}?keep_on_firewall=true")
    assert r.status_code == 409 and r.json()["detail"]["code"] == "ALIAS_STILL_USED"

    _search(respx_mock, B, "alias/searchItem", [_live("uuid-b", content="10.0.0.77")])
    r = await client.delete(f"/api/aliases/{draft['id']}")
    assert r.status_code == 409 and r.json()["detail"]["code"] == "ALIAS_STILL_USED_KEEPABLE"
    assert r.json()["detail"]["params"] == {"count": 1, "names": "to infrapanel", "hosts": "fw-link-a, fw-link-b", "differs": "fw-link-b"}

    assert (await client.delete(f"/api/aliases/{draft['id']}?keep_on_firewall=true")).status_code == 204
    assert not _live_writes(respx_mock)


@pytest.mark.asyncio
async def test_a_rolled_out_alias_in_use_stays_protected(client, respx_mock, two):
    a, _ = two
    respx_mock.get(f"{A}/api/firewall/alias/searchItem").mock(return_value=httpx.Response(200, json={"rows": []}))
    draft = await _draft(client, [a])
    respx_mock.post(url__regex=r".*/alias/addItem").mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": "uuid-a"}))
    respx_mock.post(url__regex=r".*/alias/reconfigure").mock(return_value=httpx.Response(200, json={"status": "ok"}))
    assert (await deploy_approved(client, f"/api/aliases/{draft['id']}/deploy")).status_code == 200
    assert (await client.post(f"/api/aliases/{draft['id']}/confirm")).status_code == 200
    await _rule(client, {"id": a}, "to infrapanel", destination_net="Infrapanel")
    _search(respx_mock, A, "alias/searchItem", [_live("uuid-a")])
    r = await client.delete(f"/api/aliases/{draft['id']}?keep_on_firewall=true")
    assert r.status_code == 409 and r.json()["detail"]["code"] == "ALIAS_STILL_USED"
