"""GeoIP, URL and URL table aliases (1.48, N1): secret addresses, settings per type, GeoIP database, loaded table, config file."""
import json

import httpx
import pytest
import yaml
from httpx import AsyncClient

from app.services import alias_secrets
from app.services.backup_diff_service import diff
from tests.test_rules import _create_host

FW = "https://fw1.test"
SECRET = "s3cretTokenValue123456"
URL = f"https://lists.example.org/drop.txt?token={SECRET}"
MASKED = "https://lists.example.org/drop.txt?token=***"


@pytest.mark.parametrize("url,masked", [
    (URL, MASKED),
    ("https://bob:pw@host.test/list", "https://***@host.test/list"),
    ("https://host.test/api/key/abc123def/ips.txt", "https://host.test/api/key/***/ips.txt"),
    ("https://host.test/a1b2c3d4e5f6a7b8c9/ips", "https://host.test/***/ips"),
    ("https://host.test/files/firehol_level1.netset", "https://host.test/files/firehol_level1.netset"),
    ("https://host.test/x#frag", "https://host.test/x#***"),
])
def test_mask_url(url, masked):
    assert alias_secrets.mask_url(url) == masked


def test_unmask_restores_and_refuses():
    assert alias_secrets.unmask_content(MASKED, [URL]) == URL
    with pytest.raises(alias_secrets.MaskedAddress):
        alias_secrets.unmask_content("https://other.example.org/drop.txt?token=***", [URL])


def test_backup_diff_hides_the_token_and_still_shows_a_change():
    def xml(url):
        return f"<opnsense><OPNsense><Firewall><Alias><geoip><url>{url}</url></geoip></Alias></Firewall></OPNsense></opnsense>".encode()

    out = diff(xml("https://dl.example.org/x?license_key=AAAA1111"), xml("https://dl.example.org/x?license_key=BBBB2222"))
    text = "\n".join(out["lines"])
    assert not out["identical"] and "license_key=***" in text
    assert "AAAA1111" not in text and "BBBB2222" not in text


def _payload(host_id: str, **overrides) -> dict:
    body = {"name": "Blocklist_Feed", "type": "urltable", "content": URL, "target_host_ids": [host_id]}
    body.update(overrides)
    return body


def _quiet(respx_mock) -> None:
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))


def _mock_push(respx_mock):
    added = respx_mock.post(f"{FW}/api/firewall/alias/addItem").mock(
        return_value=httpx.Response(200, json={"result": "saved", "uuid": "u-1"}))
    respx_mock.post(f"{FW}/api/firewall/alias/reconfigure").mock(return_value=httpx.Response(200, json={"status": "ok"}))
    return added


def _geoip(respx_mock, count: int, url: str = ""):
    respx_mock.get(f"{FW}/api/firewall/alias/getGeoIP").mock(return_value=httpx.Response(200, json={"alias": {"geoip": {
        "url": url, "address_count": str(count), "file_count": "1", "timestamp": "2026-12-27T00:00:00"}}}))


async def test_token_never_leaves_opnexus(client: AsyncClient, respx_mock):
    _quiet(respx_mock)
    host = await _create_host(client, "fw1", FW)
    created = await client.post("/api/aliases", json=_payload(host["id"]))
    assert created.status_code == 201, created.text
    alias = created.json()
    assert alias["content"] == MASKED and alias["update_days"] == 1.0 and alias["proto"] is None
    alias_id = alias["id"]

    added = _mock_push(respx_mock)
    assert (await client.post(f"/api/aliases/{alias_id}/deploy")).status_code == 200
    sent = json.loads(added.calls[0].request.content)["alias"]
    assert sent["content"] == URL and sent["updatefreq"] == "1"          # the firewall gets the full address

    for path in ("/api/aliases", f"/api/aliases/{alias_id}/preview", f"/api/aliases/{alias_id}/revisions",
                 "/api/search?q=lists", f"/api/search?q={SECRET}", "/api/config/export", "/api/audit?limit=100"):
        response = await client.get(path)
        assert response.status_code == 200, (path, response.text)
        assert SECRET not in response.text.replace(f'"query":"{SECRET}"', ""), path


async def test_edit_keeps_the_stored_address(client: AsyncClient, respx_mock):
    _quiet(respx_mock)
    host = await _create_host(client, "fw1", FW)
    alias = (await client.post("/api/aliases", json=_payload(host["id"]))).json()
    edit = {**_payload(host["id"], content=MASKED, description="feed"), "expected_updated_at": alias["updated_at"]}
    saved = await client.put(f"/api/aliases/{alias['id']}", json=edit)
    assert saved.status_code == 200, saved.text
    added = _mock_push(respx_mock)
    await client.post(f"/api/aliases/{alias['id']}/deploy")
    assert json.loads(added.calls[0].request.content)["alias"]["content"] == URL


async def test_a_changed_masked_line_is_refused(client: AsyncClient, respx_mock):
    _quiet(respx_mock)
    host = await _create_host(client, "fw1", FW)
    alias = (await client.post("/api/aliases", json=_payload(host["id"]))).json()
    edit = {**_payload(host["id"], content="https://evil.example.org/drop.txt?token=***"), "expected_updated_at": alias["updated_at"]}
    response = await client.put(f"/api/aliases/{alias['id']}", json=edit)
    assert response.status_code == 400 and response.json()["detail"]["code"] == "ALIAS_ADDRESS_MASKED", response.text
    copy = await client.post("/api/aliases", json=_payload(host["id"], name="Copy", content=MASKED))
    assert copy.json()["detail"]["code"] == "ALIAS_ADDRESS_MASKED"


async def test_validation_never_repeats_the_address(client: AsyncClient, respx_mock):
    _quiet(respx_mock)
    host = await _create_host(client, "fw1", FW)
    response = await client.post("/api/aliases", json=_payload(host["id"], content=f"ftp://x.test/list?token={SECRET}"))
    assert response.status_code == 422 and "Zeile 1" in response.text and SECRET not in response.text
    for bad in ({"type": "geoip", "content": "Germany"}, {"type": "geoip", "content": ""}, {"type": "url", "content": ""}):
        assert (await client.post("/api/aliases", json=_payload(host["id"], **bad))).status_code == 422, bad


async def test_geoip_settings_are_sent_and_cleared(client: AsyncClient, respx_mock):
    _quiet(respx_mock)
    host = await _create_host(client, "fw1", FW)
    created = await client.post("/api/aliases", json=_payload(host["id"], name="Geo", type="geoip", content="de\nAT\nde", proto=["IPv6", "IPv4"]))
    assert created.status_code == 201, created.text
    alias = created.json()
    assert alias["content"] == "DE\nAT" and alias["proto"] == ["IPv4", "IPv6"] and alias["update_days"] is None

    _geoip(respx_mock, 100)
    added = _mock_push(respx_mock)
    assert (await client.post(f"/api/aliases/{alias['id']}/deploy")).status_code == 200
    sent = json.loads(added.calls[0].request.content)["alias"]
    assert sent["proto"] == "IPv4,IPv6" and "updatefreq" not in sent
    await client.post(f"/api/aliases/{alias['id']}/confirm")

    respx_mock.get(f"{FW}/api/firewall/alias/getItem/u-1").mock(return_value=httpx.Response(200, json={"alias": {}}))
    changed = respx_mock.post(f"{FW}/api/firewall/alias/setItem/u-1").mock(return_value=httpx.Response(200, json={"result": "saved"}))
    current = next(a for a in (await client.get("/api/aliases")).json() if a["id"] == alias["id"])
    edit = {**_payload(host["id"], name="Geo", type="network", content="192.0.2.0/24"), "expected_updated_at": current["updated_at"]}
    assert (await client.put(f"/api/aliases/{alias['id']}", json=edit)).status_code == 200
    assert (await client.post(f"/api/aliases/{alias['id']}/deploy")).status_code == 200
    assert json.loads(changed.calls[0].request.content)["alias"]["proto"] == ""


@pytest.mark.parametrize("url,state", [("", "missing"), ("https://dl.test/x?license_key=KEYSECRET", "not_downloaded")])
async def test_geoip_without_database_blocks(client: AsyncClient, respx_mock, url, state):
    _quiet(respx_mock)
    host = await _create_host(client, "fw1", FW)
    alias = (await client.post("/api/aliases", json=_payload(host["id"], name="Geo", type="geoip", content="DE"))).json()
    _geoip(respx_mock, 0, url)
    preview = await client.get(f"/api/aliases/{alias['id']}/preview")
    assert preview.json()["can_deploy"] is False and preview.json()["geoip"][0]["state"] == state
    status = await client.get("/api/aliases/geoip-status")
    assert status.json()["hosts"][0]["state"] == state
    assert "KEYSECRET" not in preview.text + status.text
    added = _mock_push(respx_mock)
    refused = await client.post(f"/api/aliases/{alias['id']}/deploy")
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "GEOIP_NOT_CONFIGURED", refused.text
    assert added.call_count == 0


async def test_geoip_state_unknown_does_not_block(client: AsyncClient, respx_mock):
    _quiet(respx_mock)
    host = await _create_host(client, "fw1", FW)
    alias = (await client.post("/api/aliases", json=_payload(host["id"], name="Geo", type="geoip", content="DE"))).json()
    respx_mock.get(f"{FW}/api/firewall/alias/getGeoIP").mock(return_value=httpx.Response(403, json={"status": 403}))
    _mock_push(respx_mock)
    response = await client.post(f"/api/aliases/{alias['id']}/deploy")
    assert response.status_code == 200 and response.json()["deployments"][0]["status"] == "pending", response.text


async def test_loaded_check_finds_the_own_address(client: AsyncClient, respx_mock):
    _quiet(respx_mock)
    host = await _create_host(client, "fw1", FW)
    alias = (await client.post("/api/aliases", json=_payload(host["id"]))).json()
    assert (await client.get(f"/api/aliases/{alias['id']}/loaded-check")).json() == {"hosts": []}     # nothing written yet
    _mock_push(respx_mock)
    await client.post(f"/api/aliases/{alias['id']}/deploy")
    respx_mock.get(f"{FW}/api/firewall/alias/get_table_size").mock(return_value=httpx.Response(200, json={
        "status": "ok", "size": 1000, "used": 3, "details": {"Blocklist_Feed": {"count": 3}}}))
    respx_mock.get(f"{FW}/api/diagnostics/firewall/pf_states").mock(return_value=httpx.Response(403, json={}))
    respx_mock.post(f"{FW}/api/firewall/alias_util/findReferences").mock(
        return_value=httpx.Response(200, json={"status": "ok", "matches": ["bogons", "Blocklist_Feed"]}))
    row = (await client.get(f"/api/aliases/{alias['id']}/loaded-check")).json()["hosts"][0]
    assert row["entries"] == 3 and row["hits"] == [{"who": "you", "address": "127.0.0.1"}]
    assert row["checked"] == ["you"] and "opnexus" in row["unchecked"]


async def test_config_file_masks_and_keeps_the_address(client: AsyncClient, respx_mock):
    _quiet(respx_mock)
    host = await _create_host(client, "fw1", FW)
    await client.post("/api/aliases", json=_payload(host["id"], update_days=0.5))
    await client.post("/api/aliases", json=_payload(host["id"], name="Geo", type="geoip", content="DE", proto=["IPv4"]))
    text = (await client.get("/api/config/export")).text
    assert SECRET not in text and "token=***" in text

    plan = (await client.post("/api/config/import/plan", json={"yaml": text})).json()
    assert "items" in plan, (plan, text)
    assert plan["items"] == [] and plan["applicable"], plan              # the masked file is the unchanged state

    data = yaml.safe_load(text)
    feed = next(a for a in data["aliases"] if a["name"] == "Blocklist_Feed")
    assert feed["update_hours"] == 12
    feed["description"] = "changed"
    changed = yaml.safe_dump(data, sort_keys=False)
    plan = (await client.post("/api/config/import/plan", json={"yaml": changed})).json()
    response = await client.post("/api/config/import/apply", json={"yaml": changed, "plan_token": plan["token"]})
    assert response.status_code == 200, response.text
    added = _mock_push(respx_mock)
    alias = next(a for a in (await client.get("/api/aliases")).json() if a["name"] == "Blocklist_Feed")
    assert alias["update_days"] == 0.5
    await client.post(f"/api/aliases/{alias['id']}/deploy")
    assert json.loads(added.calls[0].request.content)["alias"]["content"] == URL
    confirmed = await client.post(f"/api/aliases/{alias['id']}/confirm")     # an open rollout would block the next plans
    assert confirmed.status_code == 200, confirmed.text

    feed["entries"] = ["https://other.test/list?token=***"]
    plan = (await client.post("/api/config/import/plan", json={"yaml": yaml.safe_dump(data, sort_keys=False)})).json()
    assert not plan["applicable"] and "masked_address" in plan["items"][0]["reasons"], plan

    feed["entries"] = [f"https://other.test/list?token={SECRET}"]
    plan = await client.post("/api/config/import/plan", json={"yaml": yaml.safe_dump(data, sort_keys=False)})
    assert plan.json()["applicable"] and SECRET not in plan.text, plan.text      # a new address in the file is not echoed back
