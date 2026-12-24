"""1.47 A-4 S7: what OPNexus rolled out itself does not raise the baseline alarm (live finding B2 of the 1.47 test: an alias created, deployed and confirmed
through OPNexus raised `baseline_drift`, because the nightly comparison did not know the deployments).

The scenario is the real one: an alias goes through `POST /api/aliases` + deploy + confirm against a mocked firewall, the next backup contains it, the
comparison runs. Then the same with one condition missing at a time (a change by hand afterwards, another firewall, not confirmed, rolled out before the baseline
was approved): each one must keep the alarm."""
from datetime import timedelta

import httpx
import pytest
from sqlalchemy import select, update

from app.database import SessionLocal
from app.models.alias_deployment import AliasDeployment
from app.models.config_baseline import ConfigBaseline
from tests.test_baseline_compare import cfg
from tests.test_baseline_drift import (_baseline, _cycle, _firewalls_answer, _host, _problems, _run, _sent, _setup, _snap, _state,  # noqa: F401 (fixtures)
                                       bd, ntfy, only_baseline)

ALIAS_UUID = "aaaaaaaa-1111-4222-8333-444444444444"


async def _roll_out(client, respx_mock, host_id, base_url, *, uuid_=ALIAS_UUID, **over):
    """The OPNexus way: create the alias, deploy it, confirm it. Returns the last payload that was sent."""
    respx_mock.post(f"{base_url}/api/firewall/alias/addItem").mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": uuid_}))
    respx_mock.post(f"{base_url}/api/firewall/alias/reconfigure").mock(return_value=httpx.Response(200, json={"status": "ok"}))
    body = {"name": "opnexus_test_drift", "type": "host", "content": "192.0.2.77", "description": "test", "target_host_ids": [str(host_id)], **over}
    created = await client.post("/api/aliases", json=body)
    assert created.status_code == 201, created.text
    alias_id = created.json()["id"]
    assert (await client.post(f"/api/aliases/{alias_id}/deploy")).status_code == 200
    assert (await client.post(f"/api/aliases/{alias_id}/confirm")).status_code == 200
    async with SessionLocal() as db:
        row = (await db.scalars(select(AliasDeployment).where(AliasDeployment.host_id == host_id))).one()
        assert row.status == "success" and row.opnsense_alias_uuid == uuid_
        return dict(row.last_payload)


def _alias_element(payload: dict, uuid_=ALIAS_UUID, **changes) -> str:
    fields = {**payload, **changes}
    return f'<alias uuid="{uuid_}">' + "".join(f"<{k}>{v}</{k}>" for k, v in fields.items()) + "</alias>"


def _with_alias(element: str, **kw) -> bytes:
    return cfg(**kw).replace(b"</aliases>", element.encode() + b"</aliases>")


async def _scenario(client, respx_mock, name="fw-x1"):
    host_id, _ = await _setup(client, name)
    payload = await _roll_out(client, respx_mock, host_id, f"https://{name}.test")
    return host_id, payload


async def test_an_alias_rolled_out_and_confirmed_through_opnexus_raises_no_alarm(client, respx_mock, only_baseline, ntfy):
    host_id, payload = await _scenario(client, respx_mock)
    _snap(host_id, _with_alias(_alias_element(payload), ts=1700009999.5))
    await _run()
    state = await _state(host_id)
    assert state.state == bd.CLEAN and state.severity is None and state.fingerprint is None and state.generation == 0
    assert [(s["area"], s["expected"], s["added"], s["fp"]) for s in state.sections] == [("aliases", 1, 0, None)]       # shown, counts for nothing
    await _cycle()
    assert await _problems() == [] and len(ntfy.calls) == 0


async def test_the_page_shows_the_entry_as_rolled_out_by_opnexus_with_the_time(client, respx_mock):
    host_id, payload = await _scenario(client, respx_mock)
    _snap(host_id, _with_alias(_alias_element(payload), ts=1700009999.5))
    body = (await client.get(f"/api/hosts/{host_id}/baseline/diff")).json()
    section = body["sections"]["aliases"]
    entry = section["added"][0]
    assert entry["expected"] is True and entry["severity"] == "expected" and entry["rolled_out_at"] and section["counts"]["expected"] == 1
    assert section["counts"]["added"] == 0 and body["clean"] is True


async def test_the_same_alias_changed_by_hand_afterwards_is_a_deviation_and_alarms(client, respx_mock, only_baseline, ntfy):
    host_id, payload = await _scenario(client, respx_mock)
    _snap(host_id, _with_alias(_alias_element(payload, content="192.0.2.77\n192.0.2.200"), ts=1700009999.5))
    await _run()
    state = await _state(host_id)
    assert state.state == bd.DRIFT and state.severity == "medium"
    assert [(s["area"], s["added"], s["expected"]) for s in state.sections] == [("aliases", 1, 0)]
    await _cycle()
    assert len(ntfy.calls) == 1 and [p.dedup_key for p in await _problems("open")] == [f"{host_id}|g1"]


async def test_an_alias_made_by_hand_with_the_same_content_but_without_a_deployment_alarms(client, respx_mock, only_baseline, ntfy):
    host_id, payload = await _scenario(client, respx_mock)
    async with SessionLocal() as db:
        await db.execute(AliasDeployment.__table__.delete())
        await db.commit()
    _snap(host_id, _with_alias(_alias_element(payload), ts=1700009999.5))
    await _run()
    assert (await _state(host_id)).state == bd.DRIFT
    await _cycle()
    assert len(ntfy.calls) == 1


async def test_an_alias_whose_deployment_is_not_confirmed_yet_is_not_expected(client, respx_mock, only_baseline):
    host_id, payload = await _scenario(client, respx_mock)
    async with SessionLocal() as db:
        await db.execute(update(AliasDeployment).values(status="pending", revert_deadline=None))
        await db.commit()
    _snap(host_id, _with_alias(_alias_element(payload), ts=1700009999.5))
    await _run()
    assert (await _state(host_id)).state == bd.DRIFT


async def test_a_deployment_from_before_the_baseline_was_approved_is_not_expected(client, respx_mock, only_baseline):
    host_id, payload = await _scenario(client, respx_mock)
    async with SessionLocal() as db:
        approved = (await db.scalars(select(ConfigBaseline).where(ConfigBaseline.host_id == host_id))).one().approved_at
        await db.execute(update(AliasDeployment).values(deployed_at=approved - timedelta(hours=1)))
        await db.commit()
    _snap(host_id, _with_alias(_alias_element(payload), ts=1700009999.5))
    await _run()
    assert (await _state(host_id)).state == bd.DRIFT


async def test_a_deployment_to_another_firewall_does_not_make_the_object_expected_here(client, respx_mock, only_baseline):
    other_id = await _host(client, "fw-other")
    host_id, _ = await _setup(client, "fw-x2")
    payload = await _roll_out(client, respx_mock, other_id, "https://fw-other.test")
    _snap(host_id, _with_alias(_alias_element(payload), ts=1700009999.5))
    await _run()
    assert (await _state(host_id)).state == bd.DRIFT


async def test_a_neighbour_made_by_hand_stays_a_deviation_next_to_the_rolled_out_object(client, respx_mock, only_baseline, ntfy):
    host_id, payload = await _scenario(client, respx_mock)
    hand = _alias_element({"enabled": "1", "name": "by_hand", "type": "host", "content": "192.0.2.5", "description": ""}, "bbbbbbbb-1111-4222-8333-444444444444")
    _snap(host_id, _with_alias(_alias_element(payload) + hand, ts=1700009999.5))
    await _run()
    state = await _state(host_id)
    assert state.state == bd.DRIFT and [(s["area"], s["added"], s["expected"]) for s in state.sections] == [("aliases", 1, 1)]
    await _cycle()
    assert len(ntfy.calls) == 1


async def test_a_comparison_without_any_deployment_loads_nothing_extra_and_still_works(client, only_baseline):
    host_id, _ = await _setup(client, "fw-x3")
    _snap(host_id, cfg(ts=1700009999.5, rule_action="block"))
    await _run()
    assert (await _state(host_id)).state == bd.DRIFT
