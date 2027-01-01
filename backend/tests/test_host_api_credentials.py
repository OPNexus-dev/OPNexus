"""1.48 P0-4: the API key and secret of an existing host can be replaced; they are tried on the firewall first, stored only when that works."""
import base64
import json

import httpx
import pytest

from app.database import SessionLocal
from app.models.host import OpnsenseHost
from app.services import opnsense_secret_store

from tests.test_rules import _create_host

VIP = "https://fw1.test/api/diagnostics/interface/get_vip_status"
NEW = {"api_key": "new-key-123", "api_secret": "new-secret-456"}


def _accepts(key: str, secret: str):
    wanted = "Basic " + base64.b64encode(f"{key}:{secret}".encode()).decode()
    return lambda request: httpx.Response(200, json={"rows": []}) if request.headers["authorization"] == wanted else httpx.Response(401, json={})


async def _stored(host_id):
    import uuid
    async with SessionLocal() as db:
        host = await db.get(OpnsenseHost, uuid.UUID(host_id))
        return host.api_key, opnsense_secret_store.read_secret(host.id)


@pytest.mark.asyncio
async def test_working_credentials_are_tried_and_stored_and_never_returned(client, respx_mock):
    respx_mock.get(VIP).mock(return_value=httpx.Response(200, json={"rows": []}))
    host = await _create_host(client, "fw1", "https://fw1.test")
    respx_mock.get(VIP).mock(side_effect=_accepts(NEW["api_key"], NEW["api_secret"]))
    resp = await client.put(f"/api/hosts/{host['id']}/api-credentials", json=NEW)
    assert resp.status_code == 200, resp.text
    assert resp.json()["status"] == "online" and NEW["api_secret"] not in resp.text
    assert await _stored(host["id"]) == (NEW["api_key"], NEW["api_secret"])
    audit = json.dumps((await client.get("/api/audit", params={"kind": "host"})).json())
    assert "api-credentials" in audit and NEW["api_secret"] not in audit and NEW["api_key"] not in audit


@pytest.mark.asyncio
async def test_refused_credentials_change_nothing(client, respx_mock, caplog):
    respx_mock.get(VIP).mock(return_value=httpx.Response(200, json={"rows": []}))
    host = await _create_host(client, "fw1", "https://fw1.test")
    before = await _stored(host["id"])
    respx_mock.get(VIP).mock(side_effect=_accepts("other", "other"))
    resp = await client.put(f"/api/hosts/{host['id']}/api-credentials", json=NEW)
    assert resp.status_code == 422 and resp.json()["detail"]["code"] == "HOST_CONNECTION_FAILED"
    assert resp.json()["detail"]["params"]["reason"] == "credentials"
    assert NEW["api_secret"] not in resp.text and NEW["api_secret"] not in caplog.text
    assert await _stored(host["id"]) == before


@pytest.mark.asyncio
async def test_a_blank_secret_is_refused_without_echo_and_without_a_call(client, respx_mock):
    respx_mock.get(VIP).mock(return_value=httpx.Response(200, json={"rows": []}))
    host = await _create_host(client, "fw1", "https://fw1.test")
    calls = len(respx_mock.calls)
    resp = await client.put(f"/api/hosts/{host['id']}/api-credentials", json={"api_key": "new-key-123", "api_secret": "   "})
    assert resp.status_code == 422 and "new-key-123" not in resp.text
    assert len(respx_mock.calls) == calls
