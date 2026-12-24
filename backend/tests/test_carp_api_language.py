"""F-L2 (live round L, 1.46): the answer of a CARP handover is written in the language of the account that asks, not always in German.

The stored text (operation record, audit trail) stays the German source text: the web interface translates it with its own table. The
API answer of the maintenance routes is what a script (curl) reads, so it follows the language the account saved in its settings."""
import uuid
from datetime import datetime, timedelta, timezone

import pytest

from app.database import SessionLocal
from app.models import HostOperation
from tests.test_carp_auto_revert import _make_cluster, _stateful_cluster  # noqa: F401  (the autouse fixture below switches the self-confirmation off)

GERMAN = ("CARP-Übergabe", "Normalen CARP-Betrieb", "Abschluss", "Rollen", "Wartungsmodus")


@pytest.fixture(autouse=True)
def _hand_confirmation(monkeypatch):
    from app.routers import maintenance as router
    monkeypatch.setattr(router, "AUTO_CONFIRM_ATTEMPTS", 0)


async def _language(client, language):
    r = await client.put("/api/settings", json={"language": language})
    assert r.status_code == 200, r.text


async def _execute(client, host):
    plan = (await client.post(f"/api/hosts/{host['id']}/maintenance/carp-preview")).json()
    resp = await client.post(
        f"/api/hosts/{host['id']}/maintenance/carp-execute",
        json={"preview_id": plan["preview_id"], "confirm_name": host["name"], "acknowledge_downtime": True},
    )
    assert resp.status_code == 200, resp.text
    return resp.json()


@pytest.mark.asyncio
async def test_carp_execute_answer_follows_the_account_language(client, respx_mock):
    _stateful_cluster(respx_mock)
    primary, _ = await _make_cluster(client)
    await _language(client, "en")
    answer = await _execute(client, primary)
    assert answer["message"] == "CARP handover requested. Check that the partner is MASTER and this host is BACKUP."
    assert not any(word in answer["message"] for word in GERMAN)
    # the record keeps the German source text (the interface translates it, the audit trail stays as it always was)
    async with SessionLocal() as db:
        op = await db.get(HostOperation, uuid.UUID(answer["id"]))
    assert op.message.startswith("CARP-Übergabe angefordert")


@pytest.mark.asyncio
async def test_carp_execute_answer_stays_german_for_a_german_account(client, respx_mock):
    _stateful_cluster(respx_mock)
    primary, _ = await _make_cluster(client)
    await _language(client, "de")
    answer = await _execute(client, primary)
    assert answer["message"].startswith("CARP-Übergabe angefordert")


@pytest.mark.asyncio
async def test_hand_confirmation_and_the_list_answer_in_the_account_language(client, respx_mock):
    _stateful_cluster(respx_mock)
    primary, _ = await _make_cluster(client)
    await _language(client, "en")
    answer = await _execute(client, primary)
    async with SessionLocal() as db:
        op = await db.get(HostOperation, uuid.UUID(answer["id"]))
        op.started_at = datetime.now(timezone.utc) - timedelta(seconds=6)
        await db.commit()
    done = await client.post(f"/api/hosts/{primary['id']}/maintenance/{answer['id']}/acknowledge", json={"confirm_name": primary["name"]})
    assert done.status_code == 200, done.text
    assert done.json()["message"] == "Completion manually verified and confirmed."
    # the status route reads the firmware state too; here it is unreadable on purpose: the operations are listed all the same
    respx_mock.get("https://fw-primary.test/api/core/firmware/info").respond(500, json={})
    respx_mock.get("https://fw-primary.test/api/core/firmware/status").respond(500, json={})      # (the version alone no longer makes the state unreadable: the status has it too)
    listed = (await client.get(f"/api/hosts/{primary['id']}/maintenance")).json()["operations"]
    assert [o["message"] for o in listed] == ["Completion manually verified and confirmed."]
