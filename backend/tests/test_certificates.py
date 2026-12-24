import httpx
import pytest

from httpx import AsyncClient


async def _create_host(client: AsyncClient, name: str, base_url: str) -> dict:
    resp = await client.post(
        "/api/hosts",
        json={"name": name, "base_url": base_url, "api_key": "key", "api_secret": "secret", "verify_tls": False},
    )
    assert resp.status_code == 201, resp.text
    return resp.json()


def _cert_payload(host_id: str, **overrides) -> dict:
    payload = {
        "host_id": host_id,
        "action": "import",
        "description": "Imported web cert",
        "commonname": "",
        "country": "DE",
        "state": "",
        "city": "",
        "organization": "",
        "email": "",
        "key_type": "2048",
        "digest": "sha256",
        "cert_type": "server_cert",
        "lifetime": 397,
        "caref": None,
        "csr_payload": None,
        "crt_payload": "-----BEGIN CERTIFICATE-----\nMIIB...\n-----END CERTIFICATE-----",
    }
    payload.update(overrides)
    return payload


@pytest.mark.asyncio
async def test_create_managed_certificate(client, respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    host = await _create_host(client, "fw1", "https://fw1.test")

    resp = await client.post("/api/certificates/managed", json=_cert_payload(host["id"], private_key="FAKE-PRIVATE-KEY"))
    assert resp.status_code == 201, resp.text
    body = resp.json()
    assert body["status"] == "draft"
    assert body["private_key_set"] is True
    assert "private_key" not in body


@pytest.mark.asyncio
async def test_import_requires_crt_payload(client, respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    host = await _create_host(client, "fw1", "https://fw1.test")
    resp = await client.post("/api/certificates/managed", json=_cert_payload(host["id"], crt_payload=None))
    assert resp.status_code == 422


@pytest.mark.asyncio
async def test_internal_action_requires_commonname(client, respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    host = await _create_host(client, "fw1", "https://fw1.test")
    resp = await client.post(
        "/api/certificates/managed", json=_cert_payload(host["id"], action="internal", crt_payload=None, commonname="")
    )
    assert resp.status_code == 422


@pytest.mark.asyncio
async def test_internal_action_with_commonname_accepted(client, respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    host = await _create_host(client, "fw1", "https://fw1.test")
    resp = await client.post(
        "/api/certificates/managed",
        json=_cert_payload(host["id"], action="internal", crt_payload=None, commonname="fw1.example.com"),
    )
    assert resp.status_code == 201, resp.text


@pytest.mark.asyncio
async def test_private_key_only_allowed_for_import_action(client, respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    host = await _create_host(client, "fw1", "https://fw1.test")
    resp = await client.post(
        "/api/certificates/managed", json=_cert_payload(host["id"], action="manual", private_key="not-allowed-here")
    )
    assert resp.status_code == 422


@pytest.mark.asyncio
async def test_push_managed_certificate(client, respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    host = await _create_host(client, "fw1", "https://fw1.test")
    resp = await client.post("/api/certificates/managed", json=_cert_payload(host["id"]))
    cert_id = resp.json()["id"]

    respx_mock.post(url__regex=r".*/trust/cert/add$").mock(
        return_value=httpx.Response(200, json={"result": "saved", "uuid": "cert-uuid-1"})
    )
    resp = await client.post(f"/api/certificates/managed/{cert_id}/push")
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["status"] == "success"
    assert body["opnsense_uuid"] == "cert-uuid-1"


@pytest.mark.asyncio
async def test_push_is_noop_when_nothing_changed(client, respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    host = await _create_host(client, "fw1", "https://fw1.test")
    resp = await client.post("/api/certificates/managed", json=_cert_payload(host["id"]))
    cert_id = resp.json()["id"]

    add_route = respx_mock.post(url__regex=r".*/trust/cert/add$").mock(
        return_value=httpx.Response(200, json={"result": "saved", "uuid": "cert-uuid-1"})
    )
    resp1 = await client.post(f"/api/certificates/managed/{cert_id}/push")
    assert resp1.json()["status"] == "success"
    resp2 = await client.post(f"/api/certificates/managed/{cert_id}/push")
    assert resp2.json()["status"] == "success"
    # Second push touched nothing on the firewall — no-op re-push, same
    # rule ipsec_deploy_service.py/openvpn_deploy_service.py apply.
    assert add_route.call_count == 1


@pytest.mark.asyncio
async def test_a_push_that_changes_nothing_says_so_and_the_list_marks_what_is_in_sync(client, respx_mock):
    """RV30 (audit 6): `in_sync` (list and answers) lets the page disable Push; the no-op push answers `nothing_to_change`, a real one does not."""
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    host = await _create_host(client, "fw1", "https://fw1.test")
    cert = (await client.post("/api/certificates/managed", json=_cert_payload(host["id"]))).json()
    assert cert["in_sync"] is False and cert["nothing_to_change"] is False
    respx_mock.post(url__regex=r".*/trust/cert/add$").mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": "cert-uuid-1"}))
    first = (await client.post(f"/api/certificates/managed/{cert['id']}/push")).json()
    assert first["in_sync"] is True and first["nothing_to_change"] is False
    assert [c["in_sync"] for c in (await client.get("/api/certificates/managed")).json()] == [True]
    again = (await client.post(f"/api/certificates/managed/{cert['id']}/push")).json()
    assert again["nothing_to_change"] is True and again["in_sync"] is True and again["status"] == "success"


@pytest.mark.asyncio
async def test_an_edit_resets_the_status_badge_of_the_old_content(client, respx_mock):
    """RV30 (audit 6): green "rolled out" must not stay on a draft that differs from what the firewall holds; the same edit back keeps it."""
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    host = await _create_host(client, "fw1", "https://fw1.test")
    cert = (await client.post("/api/certificates/managed", json=_cert_payload(host["id"]))).json()
    respx_mock.post(url__regex=r".*/trust/cert/add$").mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": "cert-uuid-1"}))
    pushed = (await client.post(f"/api/certificates/managed/{cert['id']}/push")).json()
    assert pushed["status"] == "success"
    same = await client.put(f"/api/certificates/managed/{cert['id']}", json=_cert_payload(host["id"], expected_updated_at=pushed["updated_at"]))
    assert same.status_code == 200 and same.json()["status"] == "success" and same.json()["in_sync"] is True
    edited = await client.put(f"/api/certificates/managed/{cert['id']}", json=_cert_payload(host["id"], description="Renamed", expected_updated_at=same.json()["updated_at"]))
    assert edited.status_code == 200, edited.text
    assert edited.json()["status"] == "draft" and edited.json()["in_sync"] is False and edited.json()["message"] is None
    respx_mock.post(url__regex=r".*/trust/cert/set/.*").mock(return_value=httpx.Response(200, json={"result": "saved"}))
    again = (await client.post(f"/api/certificates/managed/{cert['id']}/push")).json()
    assert again["status"] == "success" and again["nothing_to_change"] is False


@pytest.mark.asyncio
async def test_delete_before_ever_pushed_skips_firewall_call(client, respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    host = await _create_host(client, "fw1", "https://fw1.test")
    resp = await client.post("/api/certificates/managed", json=_cert_payload(host["id"]))
    cert_id = resp.json()["id"]

    resp = await client.delete(f"/api/certificates/managed/{cert_id}")
    assert resp.status_code == 204

    resp = await client.get("/api/certificates/managed")
    assert all(c["id"] != cert_id for c in resp.json())


@pytest.mark.asyncio
async def test_delete_in_use_certificate_returns_stable_error_code(client, respx_mock):
    """OPNsense itself blocks deleting an in-use cert (checkAndThrowValueInUse
    inside CertController::delAction()) — this app does not pre-check that,
    it must pass the firewall's own error text straight through."""
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    host = await _create_host(client, "fw1", "https://fw1.test")
    resp = await client.post("/api/certificates/managed", json=_cert_payload(host["id"]))
    cert_id = resp.json()["id"]

    respx_mock.post(url__regex=r".*/trust/cert/add$").mock(
        return_value=httpx.Response(200, json={"result": "saved", "uuid": "cert-uuid-1"})
    )
    await client.post(f"/api/certificates/managed/{cert_id}/push")

    respx_mock.post(url__regex=r".*/trust/cert/del/.*").mock(
        # shape captured from a real OPNsense 26.7.5 (cert used by an OpenVPN instance)
        return_value=httpx.Response(
            500,
            json={"errorMessage": "OpenVPN - roadwarrior {OpenVPN.Instances.Instance.abc}\n", "errorTitle": "Item in use by", "errorLevel": "error"},
        )
    )
    resp = await client.delete(f"/api/certificates/managed/{cert_id}")
    assert resp.status_code == 502
    detail = resp.json()["detail"]
    assert detail["code"] == "UPSTREAM_REJECTED"
    assert "Item in use by" in detail["params"]["reason"]
    assert "roadwarrior" in detail["params"]["reason"]


async def test_a_ca_cannot_be_requested_through_the_managed_certificate_api(client, respx_mock):
    """T3 (1.31.0 test run): cert_type=v3_ca created a certificate with the CA extension, not a usable CA."""
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    host = await _create_host(client, "fw-ca", "https://fw-ca.test")
    resp = await client.post("/api/certificates/managed", json=_cert_payload(host["id"], cert_type="v3_ca"))
    assert resp.status_code == 422
    for allowed in ("usr_cert", "server_cert", "combined_server_client"):
        assert (await client.post("/api/certificates/managed", json=_cert_payload(host["id"], cert_type=allowed))).status_code == 201


@pytest.mark.asyncio
async def test_target_host_of_a_deployed_certificate_is_fixed_but_free_before_the_first_push(client, respx_mock):
    """Audit AUD-03: re-pointing a deployed certificate reported success for a host that never received it."""
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    a = await _create_host(client, "fix-a", "https://fix-a.test")
    b = await _create_host(client, "fix-b", "https://fix-b.test")
    cert = (await client.post("/api/certificates/managed", json=_cert_payload(a["id"]))).json()
    moved = await client.put(f"/api/certificates/managed/{cert['id']}", json=_cert_payload(b["id"], expected_updated_at=cert["updated_at"]))
    assert moved.status_code == 200 and moved.json()["host_id"] == b["id"]  # never pushed: still free to move

    add = respx_mock.post("https://fix-b.test/api/trust/cert/add").mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": "uuid-on-b"}))
    pushed = (await client.post(f"/api/certificates/managed/{cert['id']}/push")).json()
    assert pushed["status"] == "success" and add.call_count == 1

    calls = len(respx_mock.calls)
    refused = await client.put(f"/api/certificates/managed/{cert['id']}", json=_cert_payload(a["id"], expected_updated_at=pushed["updated_at"]))
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "ZIEL_HOST_NACH_AUSROLLEN_FEST"
    assert len(respx_mock.calls) == calls  # nothing was sent anywhere
    same_host = await client.put(f"/api/certificates/managed/{cert['id']}", json=_cert_payload(b["id"], description="renamed", expected_updated_at=pushed["updated_at"]))
    assert same_host.status_code == 200  # everything else stays editable
