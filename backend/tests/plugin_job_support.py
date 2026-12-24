"""A fake firewall for the plugin job tests (1.47, B-4): the firmware API as the code of OPNsense answers it (`FirmwareController`), served by respx.

The behaviour that matters for the jobs is modelled: ``POST core/firmware/install|remove|lock|unlock/<name>`` ALWAYS answers {"status":"ok"} (the silent
failure), the real work happens in the background (``effect``), `running` is "busy" while it runs, `upgradestatus` carries the log. Nothing here is a capture
from a real firewall; the shapes come from the OPNsense core source and are marked UNCHECKED until the live round.

effect:  "works"   the action is applied, `running` says busy for ``busy_polls`` reads, the log ends with "***DONE***"
         "silent"  nothing happens at all (the lock was taken by somebody else, the script never ran): never busy, the plugin list does not change
         "fails"   the script ran and failed: busy for a while, the log says why, the state does not change
         "wrong"   the script ran, the log says done, but the plugin list does not show the wanted state (proof must come from `info`, not from the log)
"""
from __future__ import annotations

import httpx
import pytest

from app.services import plugin_inventory_service as _inventory
from tests.test_plugin_inventory import _info, _plugin

ACTIONS = ("install", "remove", "lock", "unlock")


class FakeFirewall:
    def __init__(self, respx_mock, base: str, *, role: str | None = None, installed=(), available=(), locked=(), version="1.0", product="26.7.10",
                 latest: str | None = None, effect: str = "works", busy_polls: int = 1, busy: bool = False, last_check: str | None = None):
        self.base, self.role, self.effect, self.busy_polls = base, role, effect, busy_polls
        self.rows: dict[str, dict] = {}
        for name in installed:
            self.rows[name] = _plugin(name, version, installed="1", configured="1", locked="1" if name in locked else "0")
        for name in available:
            self.rows[name] = _plugin(name, version, installed="0", configured="0")
        self.product, self.latest, self.last_check = product, latest or product, last_check
        self.busy = busy                       # busy with somebody else's job (an update check, an install of an administrator)
        self.job_polls = 0                     # reads of `running` still to answer "busy" because of OUR action
        self.log = ""
        self.fw_status = "done"
        self.calls: list[tuple[str, str]] = []
        self.offline = False
        self.info_down = False                 # `info` fails (the web interface restarts after an install)
        self.info_slow = False                 # `info` needs about two minutes (no package mirror): a short read gives up, the patient read of a step is answered
        self.forbid_action = False
        self.post_error: str | None = None     # "500" | "timeout": the answer is lost but the action ran; "connect": it never went out
        self._mount(respx_mock)

    # ── the answers ────────────────────────────────────────────────────────────────────────────────────────────
    def info(self) -> dict:
        data = _info(*self.rows.values())
        data["product_version"] = self.product
        data["product"] = {"product_version": self.product}
        return data

    def _mount(self, respx_mock) -> None:
        base = self.base

        def vip(request):
            if self.offline:
                raise httpx.ConnectError("down", request=request)
            self.calls.append(("GET", "vip"))
            rows = [{"interface": "lan", "vhid": "1", "status": self.role}] if self.role else []
            return httpx.Response(200, json={"rows": rows})

        def running(request):
            self.calls.append(("GET", "running"))
            if self.busy:
                return httpx.Response(200, json={"status": "busy"})
            if self.job_polls > 0:
                self.job_polls -= 1
                return httpx.Response(200, json={"status": "busy"})
            return httpx.Response(200, json={"status": "ready"})

        def upgradestatus(request):
            self.calls.append(("GET", "upgradestatus"))
            return httpx.Response(200, json={"status": self.fw_status, "log": self.log})

        def status(request):
            self.calls.append(("GET", "status"))
            body = {"status": "update" if self.latest != self.product else "none", "product_version": self.product, "product_latest": self.latest}
            if self.last_check is not None:
                body["last_check"] = self.last_check
            return httpx.Response(200, json=body)

        def info(request):
            self.calls.append(("GET", "info"))
            if self.info_down:
                return httpx.Response(503, text="restarting")
            if self.info_slow and (request.extensions.get("timeout") or {}).get("read", 0) < 100:
                raise httpx.ReadTimeout("slow", request=request)
            return httpx.Response(200, json=self.info())

        def act(request):
            parts = request.url.path.rsplit("/", 2)
            action, name = parts[-2], parts[-1]
            self.calls.append(("POST", f"{action}/{name}"))
            if self.forbid_action:
                return httpx.Response(403, json={"errorMessage": "Forbidden"})
            if self.post_error == "connect":
                raise httpx.ConnectError("refused", request=request)
            self._effect(action, name)
            if self.post_error == "500":
                return httpx.Response(500, text="boom")
            if self.post_error == "timeout":
                raise httpx.ReadTimeout("slow", request=request)
            return httpx.Response(200, json={"status": "ok", "msg_uuid": "00000000-0000-0000-0000-000000000000"})

        respx_mock.get(url__regex=rf"^{base}/api/diagnostics/interface/get_vip_status.*").mock(side_effect=vip)
        respx_mock.get(f"{base}/api/core/firmware/running").mock(side_effect=running)
        respx_mock.get(f"{base}/api/core/firmware/upgradestatus").mock(side_effect=upgradestatus)
        respx_mock.get(f"{base}/api/core/firmware/status").mock(side_effect=status)
        respx_mock.get(f"{base}/api/core/firmware/info").mock(side_effect=info)
        respx_mock.post(url__regex=rf"^{base}/api/core/firmware/(install|remove|lock|unlock)/.+").mock(side_effect=act)

    def _effect(self, action: str, name: str) -> None:
        if self.effect == "silent":
            return
        if self.effect == "fails":
            self.job_polls, self.fw_status = self.busy_polls, "error"
            self.log = f">>> Installing {name}\nERROR: Installation out of date. The installation requires an update.\n"
            return
        self.job_polls, self.fw_status = self.busy_polls, "done"
        self.log = f">>> {action} {name}\n***DONE***\n"
        if self.effect == "wrong":
            return
        row = self.rows.get(name)
        if action == "install":
            self.rows[name] = _plugin(name, row["version"] if row else "1.0", installed="1", configured="1")
        elif row is not None and action == "remove":
            row.update(installed="0", configured="0", locked="0")
        elif row is not None and action == "lock":
            row["locked"] = "1"
        elif row is not None and action == "unlock":
            row["locked"] = "0"

    # ── what the tests ask afterwards ──────────────────────────────────────────────────────────────────────────
    @property
    def writes(self) -> list[str]:
        return [path for method, path in self.calls if method == "POST"]

    def installed(self, name: str) -> bool:
        row = self.rows.get(name)
        return bool(row and row["installed"] == "1")

    def locked(self, name: str) -> bool:
        row = self.rows.get(name)
        return bool(row and row["installed"] == "1" and row["locked"] == "1")


async def make_host(client, name: str, base: str, cluster: str | None = None) -> str:
    body = {"name": name, "base_url": base, "api_key": "k", "api_secret": "s", "verify_tls": False}
    if cluster:
        body["cluster_name"] = cluster
    response = await client.post("/api/hosts", json=body)
    assert response.status_code == 201, response.text
    return response.json()["id"]


async def tick(times: int = 1) -> int:
    """The leader loop's round, ``times`` times (every round: one step per running job)."""
    from app.database import SessionLocal
    from app.services import fleet_job_runner as runner
    running = 0
    for _ in range(times):
        async with SessionLocal() as db:
            running = await runner.advance(db)
    return running


async def run_until_idle(limit: int = 40) -> int:
    """Rounds until no job is running any more (or ``limit``); returns the rounds used."""
    for used in range(1, limit + 1):
        if await tick() == 0:
            return used
    return limit


async def draft(client, kind: str, plugin: str, host_ids: list[str], **options) -> dict:
    body = {"kind": kind, "plugin": plugin, "host_ids": host_ids}
    if options:
        body["options"] = options
    response = await client.post("/api/plugin-jobs", json=body)
    assert response.status_code == 201, response.text
    return response.json()


async def start(client, job_id: str, acknowledge: bool = True) -> httpx.Response:
    """Start a draft the way the dialog does: the preview first, then its token and every risk of it acknowledged."""
    preview = (await client.get(f"/api/plugin-jobs/{job_id}/preview")).json()
    body = {"preview_token": preview["token"], "acknowledged_risks": sorted({r["code"] for r in preview["risks"]}) if acknowledge else []}
    return await client.post(f"/api/plugin-jobs/{job_id}/start", json=body)


async def job(client, job_id: str) -> dict:
    response = await client.get(f"/api/plugin-jobs/{job_id}")
    assert response.status_code == 200, response.text
    return response.json()


@pytest.fixture(autouse=True)
def fresh_caches():
    """Import this into a test module: the plugin cache and its refresh claims start empty for every test (a job reads the same firewall again and again)."""
    _inventory._cache.clear()
    _inventory._last_ok.clear()
    _inventory._fresh_claims.clear()
    yield
    _inventory._cache.clear()
    _inventory._last_ok.clear()
    _inventory._fresh_claims.clear()


async def backdate(job_id: str, *, phase_since_minutes: float = 0, result: dict | None = None, item_status: str | None = None) -> None:
    """Move the clock of the open item of a job back (the tests do not sleep): its ``phase_since`` and, if given, a few ``result`` keys."""
    import uuid
    from datetime import datetime, timedelta, timezone
    from sqlalchemy import select
    from app.database import SessionLocal
    from app.models.fleet_job import FleetJobItem
    from app.services import fleet_job_runner as runner
    async with SessionLocal() as db:
        for item in (await db.scalars(select(FleetJobItem).where(FleetJobItem.job_id == uuid.UUID(job_id)))).all():
            if item.status in runner.OPEN:
                item.phase_since = datetime.now(timezone.utc) - timedelta(minutes=phase_since_minutes)
                if result:
                    item.result = {**(item.result or {}), **result}
                if item_status:
                    item.status = item_status
        await db.commit()
