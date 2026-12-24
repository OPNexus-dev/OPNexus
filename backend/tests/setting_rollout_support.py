"""Helpers of the settings roll-out tests (1.47, A-13): a small fleet of fake firewalls (tests/system_support.py), the API of the roll-outs, the runner's rounds."""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

import httpx
from sqlalchemy import select

from app.database import SessionLocal
from app.models.fleet_job import FleetJob, FleetJobItem
from tests.system_support import FakeSystem
from tests.test_network_changes import _setup

ICMP = "net.inet.icmp.icmplim"
TARGET = {"transport": "udp4", "hostname": "192.0.2.10", "port": "514", "description": "central"}
TARGET_KEY = "udp4|192.0.2.10|514"


async def fleet(client, respx_mock, count: int = 3, *, first_octet: int = 90, **system_args) -> list[tuple[str, FakeSystem, str]]:
    """``count`` single firewalls fw-1 ... with a fake each. Returns [(host_id, system, name)]."""
    out = []
    for n in range(1, count + 1):
        base = f"https://198.51.100.{first_octet + n}"
        system = FakeSystem(respx_mock, base, **system_args)
        host_id = await _setup(client, respx_mock, f"fw-{n}", base=base)
        out.append((host_id, system, f"fw-{n}"))
    return out


def add_own(system: FakeSystem, name: str, value: str, descr: str = "") -> str:
    """An own tunable row on the fake (a row of the firewall's own, not a built-in one); returns its uuid."""
    new = str(uuid.uuid4())
    system.rows[new] = {"tunable": name, "value": value, "descr": descr, "default_value": system._default(name), "type": system._type(name), "builtin": False}
    return new


def spec(kind: str, key: str, mode: str, hosts: list[str], desired: dict | None = None, reference: str | None = None, **options) -> dict:
    body: dict = {"kind": kind, "key": key, "mode": mode, "host_ids": hosts}
    if desired is not None:
        body["desired"] = desired
    if reference:
        body["reference_host_id"] = reference
    if options:
        body["options"] = options
    return body


def tunable_spec(hosts: list[str], value: str = "250", mode: str = "apply", **options) -> dict:
    return spec("tunable", ICMP, mode, hosts, {"tunable": ICMP, "value": value} if mode == "apply" else None, **options)


async def preview(client, body: dict) -> httpx.Response:
    return await client.post("/api/setting-rollouts/preview", json=body)


async def draft(client, body: dict) -> dict:
    response = await client.post("/api/setting-rollouts", json=body)
    assert response.status_code == 201, response.text
    return response.json()


async def start(client, job_id: str, acknowledge: bool = True) -> httpx.Response:
    """Start a draft the way the dialog does: the preview first, then its token and every risk of it acknowledged."""
    plan = (await client.get(f"/api/setting-rollouts/{job_id}/preview")).json()
    body = {"preview_token": plan["token"], "acknowledged_risks": sorted({r["code"] for r in plan["risks"]}) if acknowledge else []}
    return await client.post(f"/api/setting-rollouts/{job_id}/start", json=body)


async def job(client, job_id: str) -> dict:
    response = await client.get(f"/api/setting-rollouts/{job_id}")
    assert response.status_code == 200, response.text
    return response.json()


async def tick(times: int = 1) -> int:
    from app.services import fleet_job_runner as runner
    running = 0
    for _ in range(times):
        async with SessionLocal() as db:
            running = await runner.advance(db)
    return running


async def run_until_idle(limit: int = 40) -> int:
    """Rounds until no job is running (it is done, paused or waits for a decision)."""
    for used in range(1, limit + 1):
        if await tick() == 0:
            return used
    return limit


def status_of(view: dict) -> dict[str, str]:
    return {i["host_name"]: i["status"] for i in view["items"]}


async def expire(job_id: str, minutes: float = 1) -> None:
    """Move the deadline of the waiting wave into the past (the tests do not sleep)."""
    async with SessionLocal() as db:
        for item in (await db.scalars(select(FleetJobItem).where(FleetJobItem.job_id == uuid.UUID(job_id)))).all():
            if item.status == "pending_confirm":
                item.revert_deadline = datetime.now(timezone.utc) - timedelta(minutes=minutes)
        await db.commit()


async def sweep() -> list:
    from app.services import setting_rollout_service
    async with SessionLocal() as db:
        return await setting_rollout_service.sweep_expired(db)


async def job_row(job_id: str) -> FleetJob:
    async with SessionLocal() as db:
        return await db.get(FleetJob, uuid.UUID(job_id))
