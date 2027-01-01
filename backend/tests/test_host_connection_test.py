"""The test of a firewall before it is added (1.48 A3): what it reports, and that it stores nothing."""
import httpx
import pytest

BODY = {"base_url": "https://ct.test", "api_key": "k", "api_secret": "s"}


def _answers(respx_mock, first, rest=httpx.Response(200, json={"rows": []})):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(**({"side_effect": first} if isinstance(first, Exception) else {"return_value": first}))
    return respx_mock.get(url__regex=r"https://ct\.test/api/.*").mock(return_value=rest)


async def _test(client):
    resp = await client.post("/api/hosts/connection-test", json=BODY)
    assert resp.status_code == 200, resp.text
    assert (await client.get("/api/hosts")).json() == []  # nothing is stored, whatever the outcome
    return resp.json()


@pytest.mark.asyncio
async def test_a_working_key_reports_every_right(client, respx_mock):
    _answers(respx_mock, httpx.Response(200, json={"rows": []}))
    result = await _test(client)
    assert result["can_connect"] is True and result["reason"] is None
    assert (result["reachable"], result["certificate"], result["credentials"]) == ("ok", "ok", "ok")
    assert [r["state"] for r in result["rights"]] == ["ok"] * 6
    assert all(call.request.method == "GET" for call in respx_mock.calls)  # a test never writes to the firewall


@pytest.mark.asyncio
async def test_missing_rights_are_named(client, respx_mock):
    respx_mock.get(url__regex=r".*/searchRule.*").mock(return_value=httpx.Response(403, json={"status": 403}))
    _answers(respx_mock, httpx.Response(200, json={"rows": []}))
    result = await _test(client)
    assert result["can_connect"] is True  # the firewall can be added, one function will not work
    assert [r for r in result["rights"] if r["state"] != "ok"] == [{"name": "Firewall: Rules [new]", "state": "missing"}]


@pytest.mark.asyncio
@pytest.mark.parametrize("answer,reason,states", [
    (httpx.Response(401, json={"status": 401}), "credentials", ("ok", "ok", "failed")),
    (httpx.Response(403, json={"status": 403}), "forbidden", ("ok", "ok", "ok")),
    (httpx.ConnectError("no route"), "unreachable", ("failed", "skipped", "skipped")),
    (httpx.ConnectError("[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed"), "tls", ("ok", "failed", "skipped")),
    (httpx.Response(500, text="boom"), "other", ("ok", "ok", "unknown")),
])
async def test_why_it_cannot_be_added(client, respx_mock, answer, reason, states):
    _answers(respx_mock, answer)
    result = await _test(client)
    assert result["can_connect"] is False and result["reason"] == reason
    assert (result["reachable"], result["certificate"], result["credentials"]) == states


@pytest.mark.asyncio
async def test_plain_http_is_refused_before_any_credential_is_sent(client, respx_mock):
    resp = await client.post("/api/hosts/connection-test", json={**BODY, "base_url": "http://ct.test"})
    assert resp.status_code == 422
    assert not respx_mock.calls
