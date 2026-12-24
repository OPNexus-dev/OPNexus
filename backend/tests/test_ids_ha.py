"""IDS/IPS in an HA pair (1.47 B-3b, design 3.7 rule 3): no config sync (the button AND the automatic one) while an IDS/IPS roll-out of the pair is open, because the sync
copies every ticked item, "Intrusion Detection" included, and would carry a state nobody confirmed to the partner."""
import uuid

import pytest

from app.database import SessionLocal
from app.models.ids_profile import IdsProfile, IdsProfileDeployment
from app.models.host import OpnsenseHost
from sqlalchemy import select
from tests.test_ha_sync_restart import _firewall, _pair, _preview, kea_facts  # noqa: F401 - kea_facts is an autouse fixture of the helpers
from tests.test_ha_sync_service import _source


async def _open_deployment(host_id: str, status: str = "pending", revert_in_future: bool = True) -> None:
    from datetime import datetime, timedelta, timezone
    async with SessionLocal() as db:
        profile = IdsProfile(name="pair-ids", mode="ids", interfaces=["lan"])
        db.add(profile)
        await db.flush()
        db.add(IdsProfileDeployment(profile_id=profile.id, host_id=uuid.UUID(host_id), status=status, shape="mode",
                                    revert_deadline=datetime.now(timezone.utc) + timedelta(minutes=5) if revert_in_future else None,
                                    observe={"state": "running"}, last_payload={}, previous_payload={}, item_uuids={}))
        await db.commit()


@pytest.mark.asyncio
async def test_the_sync_is_blocked_while_an_ids_rollout_of_the_pair_is_open(client, respx_mock):
    a, b = await _pair(client, respx_mock, _source(kea=True, suricata=True))
    _firewall(respx_mock)
    await _open_deployment(b)                                          # the RECEIVER's roll-out counts too: the sync would overwrite it
    plan = (await _preview(client, a)).json()
    assert "hasync_ids_pending" in {x["code"] for x in plan["blocks"]} and plan["can_execute"] is False
    assert plan["blocks"][0]["params"]["hosts"] == "fw-b"


@pytest.mark.asyncio
async def test_a_settled_deployment_does_not_block_the_sync(client, respx_mock):
    a, b = await _pair(client, respx_mock, _source(kea=True, suricata=True))
    _firewall(respx_mock)
    await _open_deployment(a, status="success", revert_in_future=False)
    plan = (await _preview(client, a)).json()
    assert "hasync_ids_pending" not in {x["code"] for x in plan["blocks"]} and plan["can_execute"] is True


@pytest.mark.asyncio
async def test_without_the_suricata_item_in_the_sync_nothing_is_blocked(client, respx_mock):
    a, b = await _pair(client, respx_mock, _source(kea=True))
    _firewall(respx_mock)
    await _open_deployment(a)
    plan = (await _preview(client, a)).json()
    assert "hasync_ids_pending" not in {x["code"] for x in plan["blocks"]}


@pytest.mark.asyncio
async def test_the_automatic_sync_skips_with_the_reason_blocked(client, respx_mock):
    from app.services import ha_sync_restart_service as svc
    a, b = await _pair(client, respx_mock, _source(kea=True, suricata=True))
    calls = _firewall(respx_mock)
    await _open_deployment(b)
    async with SessionLocal() as db:
        host = await db.get(OpnsenseHost, uuid.UUID(a))
        out = await svc._auto_one(db, host, "kea")
    assert out["status"] == "skipped" and out["reason"] == "blocked" and not calls["restart"].called
