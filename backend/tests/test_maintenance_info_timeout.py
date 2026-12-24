"""1.47 live re-test S (D6): a firewall whose package list (`core/firmware/info`) does not answer (broken package repository, seen on a lab firewall) used to fail the whole
maintenance card after the full timeout with "Connection to X failed:" and an EMPTY reason. Now the version comes from the status, the card loads, and an error text always
says what failed."""
import re

import httpx
import pytest

from tests.test_maintenance import mock_reads, preview
from tests.test_rules import _create_host

BASE = "https://fw1.test"


def _slow_info(respx_mock, status_version="26.7.10"):
    mock_reads(respx_mock)
    respx_mock.get(f"{BASE}/api/core/firmware/info").mock(side_effect=httpx.ReadTimeout(""))        # httpx gives an EMPTY text for a timeout
    respx_mock.get(f"{BASE}/api/core/firmware/status").respond(200, json={"status": "update", "all_packages": {}, "status_msg": "cached", "product_version": status_version})


@pytest.mark.asyncio
async def test_an_unanswered_package_list_does_not_fail_the_card(client, respx_mock):
    _slow_info(respx_mock)
    host = await _create_host(client, "fw1", BASE)
    body = (await client.get(f"/api/hosts/{host['id']}/maintenance")).json()
    assert body["error"] is None and body["state"] is not None
    assert body["state"]["version"] == "26.7.10"                                    # from the status
    assert not any("Version konnte nicht gelesen" in b for b in body["state"]["actions"]["update"])
    # the actions that do not need the package list are all there
    assert body["state"]["actions"]["reboot"] == [] and (await preview(client, host)).status_code == 200


@pytest.mark.asyncio
async def test_without_any_version_the_updates_are_locked_but_the_card_and_the_reboot_stay(client, respx_mock):
    _slow_info(respx_mock)
    respx_mock.get(f"{BASE}/api/core/firmware/status").respond(200, json={"status": "update", "all_packages": {}, "status_msg": "cached"})
    host = await _create_host(client, "fw1", BASE)
    state = (await client.get(f"/api/hosts/{host['id']}/maintenance")).json()["state"]
    assert state["version"] is None and state["actions"]["reboot"] == []   # null, not a German word: the page writes "unknown" itself
    for action in ("update", "major_update"):
        assert any("Version konnte nicht gelesen" in b for b in state["actions"][action]), action
    assert (await client.post(f"/api/hosts/{host['id']}/maintenance/preview", json={"action": "update"})).status_code == 409


@pytest.mark.asyncio
async def test_a_failed_status_read_is_still_an_error_not_a_guess(client, respx_mock):
    mock_reads(respx_mock)
    respx_mock.get(f"{BASE}/api/core/firmware/status").mock(side_effect=httpx.ReadTimeout(""))
    host = await _create_host(client, "fw1", BASE)
    body = (await client.get(f"/api/hosts/{host['id']}/maintenance")).json()
    assert body["state"] is None and body["error"]
    assert not body["error"].rstrip().endswith(":"), body["error"]                  # never a bare colon
    assert "/core/firmware/status" in body["error"] and "Zeitüberschreitung" in body["error"]


@pytest.mark.asyncio
@pytest.mark.parametrize("exc,expect", [
    (httpx.ReadTimeout(""), r"Zeitüberschreitung: keine Antwort von /core/firmware/running innerhalb von \d+ s"),
    (httpx.ConnectTimeout(""), r"Zeitüberschreitung: keine Antwort von /core/firmware/running"),
    (httpx.ReadError(""), r"ReadError$"),
    (httpx.ConnectError("[Errno 113] No route to host"), r"No route to host$"),
])
async def test_a_connection_error_always_names_its_reason(client, respx_mock, exc, expect):
    from app.models import OpnsenseHost
    from app.services import opnsense_client
    from app.database import SessionLocal
    import uuid
    mock_reads(respx_mock)
    respx_mock.get(f"{BASE}/api/core/firmware/running").mock(side_effect=exc)
    created = await _create_host(client, "fw1", BASE)
    async with SessionLocal() as db:
        host = await db.get(OpnsenseHost, uuid.UUID(created["id"]))
        with pytest.raises(opnsense_client.OpnsenseAPIError) as raised:
            await opnsense_client.get_firmware_running(host)
    text = str(raised.value)
    assert text.startswith("Verbindung zu fw1 fehlgeschlagen: ") and re.search(expect, text), text
    assert not text.rstrip().endswith(":")


# ── RV2: the version of the state is one normalised value whichever read gave it, and the package list wins over the cached status ─────────────────────────

@pytest.mark.asyncio
async def test_the_package_list_wins_over_a_stale_status_and_the_value_is_normalised(client, respx_mock):
    mock_reads(respx_mock, version=" 26.7.10 ")
    respx_mock.get(f"{BASE}/api/core/firmware/status").respond(200, json={"status": "none", "all_packages": {}, "status_msg": "cached", "product_version": "26.7.3"})
    host = await _create_host(client, "fw1", BASE)
    state = (await client.get(f"/api/hosts/{host['id']}/maintenance")).json()["state"]
    assert state["version"] == "26.7.10"


@pytest.mark.asyncio
async def test_a_preview_stays_valid_when_the_version_comes_from_the_other_source_at_execute(client, respx_mock):
    """The preview read the version from the package list, the execute (list slow this time) from the status with a note and another case: the same value, no refusal."""
    from tests.test_maintenance import execute
    mock_reads(respx_mock, version="26.7.10")
    respx_mock.get(f"{BASE}/api/core/firmware/status").respond(200, json={"status": "none", "all_packages": {}, "status_msg": "cached", "product_version": "26.7.10 (cached)"})
    host = await _create_host(client, "fw1", BASE)
    planned = await preview(client, host)
    assert planned.status_code == 200, planned.text
    respx_mock.get(f"{BASE}/api/core/firmware/info").mock(side_effect=httpx.ReadTimeout(""))
    respx_mock.post(f"{BASE}/api/core/system/reboot").respond(200, json={"status": "ok"})
    done = await execute(client, host, planned.json())
    assert done.status_code == 200, done.text
