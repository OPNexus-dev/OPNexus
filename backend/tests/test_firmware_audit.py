"""1.47 B-8: the log of the firmware updates OPNexus started (copied while the job runs, redacted, size-limited) and the check before an update.

Mock answers follow the shapes in the P2 API probe (`upgradestatus` = {"status", "log"}, `running` = {"status": ready|busy}); UNCHECKED live: the first line
of a real update log (``***GOT REQUEST TO UPDATE***``).
"""
import uuid
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from sqlalchemy import select

from app.database import SessionLocal
from app.models import FirmwareRunLog
from app.services import backup_store, firmware_log_service as fls, plugin_inventory_service as plugins
from tests.test_maintenance import execute, mock_reads, preview
from tests.test_rules import _create_host

BASE = "https://fw1.test"
SECRET_KEY = "SUBSCRIPTIONKEY1234567890abcdef"


@pytest.fixture(autouse=True)
def _fresh_caches():
    plugins._cache.clear()
    plugins._fresh_claims.clear()
    yield
    plugins._cache.clear()


def _progress(respx_mock, *, running="ready", status="done", log="", base=BASE):
    respx_mock.get(f"{base}/api/core/firmware/running").respond(200, json={"status": running})
    respx_mock.get(f"{base}/api/core/firmware/upgradestatus").respond(200, json={"status": status, "log": log})


def _vip(respx_mock, base=BASE):
    """Creating a firewall reads its CARP state once."""
    respx_mock.get(f"{base}/api/diagnostics/interface/get_vip_status").respond(200, json={"rows": []})


async def _open(host, action="update", age=timedelta(seconds=5), **over):
    async with SessionLocal() as db:
        run = FirmwareRunLog(host_id=uuid.UUID(host["id"]), host_name=host["name"], action=action, actor="alice", version_before="26.7.1",
                             started_at=datetime.now(timezone.utc) - age, updated_at=datetime.now(timezone.utc), **over)
        db.add(run)
        await db.commit()
        return run.id


async def _poll():
    async with SessionLocal() as db:
        return await fls.poll_open_runs(db)


async def _run(run_id):
    async with SessionLocal() as db:
        return await db.get(FirmwareRunLog, run_id, populate_existing=True)


# ── redaction (pure) ─────────────────────────────────────────────────────────────────────────────────────────

LOG = f"""***GOT REQUEST TO UPDATE***
Fetching meta.conf: https://pkg.opnsense.org/FreeBSD:14:amd64/26.7/latest/meta.conf ... done
Fetching packagesite: https://user:hunter2@mirror.example.net/{SECRET_KEY}/FreeBSD:14:amd64/26.7/latest/packagesite.pkg
Fetching x: https://mirror.example.net/a/b?auth=abcdef123&x=1 done
Proxy http://203.0.113.5:3128/ used, subscription 123e4567-e89b-12d3-a456-426614174000
api_key = AKEYVALUE and the pair key MYAPIKEY-0001 and secret MYSECRET-0002
-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASC
-----END PRIVATE KEY-----
Installed os-acme-client-4.18.pkg
***DONE***"""


def test_sanitize_removes_every_secret_and_keeps_the_rest():
    text, count = fls.prepare(LOG, ("MYAPIKEY-0001", "MYSECRET-0002"))[:2]
    for secret in ("hunter2", SECRET_KEY, "abcdef123", "123e4567-e89b", "AKEYVALUE", "MYAPIKEY-0001", "MYSECRET-0002", "MIIEvQIBADANBg", "BEGIN PRIVATE KEY"):
        assert secret not in text, secret
    assert count >= 6
    assert "https://pkg.opnsense.org/FreeBSD:14:amd64/26.7/latest/meta.conf" in text          # an ordinary mirror address stays readable
    assert "http://203.0.113.5:3128/" in text and "os-acme-client-4.18.pkg" in text and text.startswith("***GOT REQUEST TO UPDATE***") and text.endswith("***DONE***")
    assert "https://[redacted]@mirror.example.net/[redacted]/FreeBSD:14:amd64/26.7/latest/packagesite.pkg" in text
    assert "https://mirror.example.net/a/b?[redacted]" in text


def test_a_second_look_removes_a_line_the_first_pass_missed(monkeypatch):
    monkeypatch.setattr(fls, "sanitize", lambda text, known=(): (text, 0))          # the first pass fails on purpose
    text, count, _, _ = fls.prepare("ok line\nfetch https://u:p@host.example/x\nPassword: swordfish\nlast", ())
    assert "swordfish" not in text and "u:p@" not in text and text.count(fls.REMOVED_LINE) == 2 and count == 2
    assert text.startswith("ok line") and text.endswith("last")
    assert fls.leftover("x https://a:b@h.example") and not fls.leftover("Fetching https://pkg.opnsense.org/x")


def test_a_long_log_is_cut_and_marked_and_control_characters_go():
    raw = "start\n" + "\n".join(f"line {i} " + "x" * 80 for i in range(3000)) + "\nthe very end\x1b[31m\x00"
    text, _, cut, chars = fls.prepare(raw)
    assert cut and chars == len(raw) and len(text) <= fls.MAX_LOG_CHARS + 100
    assert text.startswith("start") and text.endswith("the very end[31m") and "characters left out" in text and "\x00" not in text and "\x1b" not in text
    assert fls.prepare("short")[2] is False


# ── the loop that copies the log ─────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_the_log_is_copied_redacted_and_the_run_ends_with_what_the_firewall_reported(client, respx_mock):
    _vip(respx_mock)
    host = await _create_host(client, "fw1", BASE)
    run_id = await _open(host)
    _progress(respx_mock, running="busy", status="running", log="***GOT REQUEST TO UPDATE***\nFetching https://u:pw@m.example/x ...")
    assert await _poll() == 1
    run = await _run(run_id)
    assert run.outcome == "running" and run.finished_at is None and run.seen_busy and "pw@" not in run.log_text and "[redacted]@m.example" in run.log_text
    respx_mock.clear()
    _progress(respx_mock, running="ready", status="done", log=LOG)
    assert await _poll() == 0
    run = await _run(run_id)
    assert run.outcome == "done" and run.finished_at is not None and SECRET_KEY not in run.log_text and "hunter2" not in run.log_text
    assert run.log_text.endswith("***DONE***") and run.redactions >= 4 and run.log_chars == len(LOG)
    assert "api_key = AKEYVALUE" not in run.log_text and "AKEYVALUE" not in run.log_text


@pytest.mark.asyncio
async def test_the_api_key_and_secret_of_the_firewall_never_reach_the_stored_log(client, respx_mock):
    _vip(respx_mock)
    host = await _create_host(client, "fw1", BASE)               # created with api_key "key" and api_secret "secret"
    run_id = await _open(host)
    _progress(respx_mock, running="busy", status="running", log="***GOT REQUEST TO UPDATE***\nconfig of key=key secret was secret here")
    await _poll()
    run = await _run(run_id)
    assert "secret was secret" not in run.log_text and "[redacted]" in run.log_text


@pytest.mark.asyncio
async def test_an_old_log_of_a_check_is_not_taken_for_the_update(client, respx_mock):
    _vip(respx_mock)
    host = await _create_host(client, "fw1", BASE)
    run_id = await _open(host, age=timedelta(minutes=2))
    _progress(respx_mock, running="ready", status="done", log="***GOT REQUEST TO CHECK FOR UPDATES***\nChecking... ***DONE***")   # the log of an earlier check
    assert await _poll() == 1
    run = await _run(run_id)
    assert run.log_text == "" and run.finished_at is None
    async with SessionLocal() as db:                                   # nothing of this job is ever seen: the run ends without a log, and says so
        (await db.get(FirmwareRunLog, run_id)).started_at = datetime.now(timezone.utc) - fls.GRACE - timedelta(minutes=1)
        await db.commit()
    assert await _poll() == 0
    run = await _run(run_id)
    assert run.outcome == "no_log" and run.log_text == ""


@pytest.mark.asyncio
async def test_a_log_that_starts_like_an_update_counts_without_having_seen_the_firewall_busy(client, respx_mock):
    _vip(respx_mock)
    host = await _create_host(client, "fw1", BASE)
    run_id = await _open(host, action="major_update")
    _progress(respx_mock, running="ready", status="reboot", log="***GOT REQUEST TO UPGRADE***\nrebooting\n***REBOOT***")   # a short job between two polls
    assert await _poll() == 0
    run = await _run(run_id)
    assert run.outcome == "reboot" and run.log_text.endswith("***REBOOT***") and not run.seen_busy


@pytest.mark.asyncio
async def test_a_firewall_that_does_not_answer_keeps_the_run_open_and_then_ends_it_as_lost(client, respx_mock):
    _vip(respx_mock)
    host = await _create_host(client, "fw1", BASE)
    run_id = await _open(host)
    _progress(respx_mock, running="busy", status="running", log="***GOT REQUEST TO UPDATE***\nstep 1")
    await _poll()
    respx_mock.clear()
    respx_mock.get(f"{BASE}/api/core/firmware/running").mock(side_effect=httpx.ConnectError("restarting"))
    assert await _poll() == 1
    run = await _run(run_id)
    assert run.finished_at is None and run.unreachable_since is not None and "step 1" in run.log_text            # the last copy stays
    async with SessionLocal() as db:
        (await db.get(FirmwareRunLog, run_id)).unreachable_since = datetime.now(timezone.utc) - fls.LOST_AFTER - timedelta(minutes=1)
        await db.commit()
    assert await _poll() == 0
    run = await _run(run_id)
    assert run.outcome == "lost" and "step 1" in run.log_text


@pytest.mark.asyncio
async def test_only_the_last_runs_per_firewall_are_kept(client, respx_mock):
    _vip(respx_mock)
    host = await _create_host(client, "fw1", BASE)
    for i in range(fls.KEEP_PER_HOST + 3):
        await _open(host, age=timedelta(hours=100 - i), outcome="done", finished_at=datetime.now(timezone.utc))
    run_id = await _open(host)
    _progress(respx_mock, running="ready", status="done", log="***GOT REQUEST TO UPDATE***\nok\n***DONE***")
    await _poll()
    async with SessionLocal() as db:
        rows = (await db.scalars(select(FirmwareRunLog).where(FirmwareRunLog.host_id == uuid.UUID(host["id"])))).all()
    assert len(rows) == fls.KEEP_PER_HOST and run_id in {r.id for r in rows}


# ── started from OPNexus ─────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_an_update_opens_a_run_and_a_reboot_does_not(client, respx_mock):
    mock_reads(respx_mock, status="update")
    host = await _create_host(client, "fw1", BASE)
    backup_store.save_snapshot(uuid.UUID(host["id"]), b"<opnsense/>")
    p = await preview(client, host, "update")
    respx_mock.post(f"{BASE}/api/core/firmware/update").respond(200, json={"status": "ok", "msg_uuid": "j1"})
    assert (await execute(client, host, p.json())).json()["status"] == "submitted"
    runs = (await client.get(f"/api/hosts/{host['id']}/maintenance/firmware-runs")).json()
    assert len(runs) == 1 and runs[0]["action"] == "update" and runs[0]["outcome"] == "running" and runs[0]["version_before"] == "26.7.3" and runs[0]["actor"] == "admin"
    assert "log" not in runs[0]
    detail = (await client.get(f"/api/hosts/{host['id']}/maintenance/firmware-runs/{runs[0]['id']}")).json()
    assert detail["log"] == "" and detail["id"] == runs[0]["id"]
    _vip(respx_mock, "https://fw2.test")
    other = await _create_host(client, "fw2", "https://fw2.test")
    assert (await client.get(f"/api/hosts/{other['id']}/maintenance/firmware-runs/{runs[0]['id']}")).status_code == 404      # not through another firewall
    latest = (await client.get("/api/firmware-audit/latest")).json()
    assert [r["host_name"] for r in latest] == ["fw1"]


@pytest.mark.asyncio
async def test_a_reboot_leaves_no_run(client, respx_mock):
    mock_reads(respx_mock)
    host = await _create_host(client, "fw1", BASE)
    p = await preview(client, host, "reboot")
    respx_mock.post(f"{BASE}/api/core/system/reboot").respond(200, json={"status": "ok"})
    assert (await execute(client, host, p.json())).json()["status"] == "submitted"
    assert (await client.get(f"/api/hosts/{host['id']}/maintenance/firmware-runs")).json() == []


# ── the check before the update ──────────────────────────────────────────────────────────────────────────────

def _checks(respx_mock, base, *, used="40", gateways=None, plugin_rows=None, carp=None, status="none", reboot="0", running="ready"):
    respx_mock.get(f"{base}/api/diagnostics/interface/get_vip_status").respond(200, json={"rows": [{"status": carp}] if carp else []})
    respx_mock.get(f"{base}/api/core/firmware/info").respond(200, json={"product_version": "26.7.3", "plugin": plugin_rows or []})
    respx_mock.get(f"{base}/api/core/firmware/status").respond(200, json={"status": status, "status_reboot": reboot, "all_packages": {}, "status_msg": "cached result"})
    respx_mock.get(f"{base}/api/core/firmware/running").respond(200, json={"status": running})
    respx_mock.get(f"{base}/api/diagnostics/system/system_disk").respond(200, json={"devices": [{"mountpoint": "/", "used_pct": used}]})
    respx_mock.get(f"{base}/api/routes/gateway/status").respond(200, json={"items": gateways or [], "status": "ok"})


def _gw(name, status="none", delay="1.2 ms", loss="0.0 %"):
    return {"name": name, "address": "198.51.100.1", "status": status, "loss": loss, "delay": delay, "stddev": "0.1 ms", "monitor": "198.51.100.1"}


def _by_key(body):
    return {i["key"]: i for i in body["items"]}


@pytest.mark.asyncio
async def test_the_checklist_of_a_single_firewall(client, respx_mock):
    _checks(respx_mock, BASE, used="90", gateways=[_gw("WAN_GW"), _gw("BACKUP_GW", status="down", delay="~", loss="100 %")])
    host = await _create_host(client, "fw1", BASE)
    backup_store.save_snapshot(uuid.UUID(host["id"]), b"<opnsense/>")
    r = await client.get(f"/api/hosts/{host['id']}/maintenance/checklist")
    assert r.status_code == 200, r.text
    items = _by_key(r.json())
    assert items["disk"]["status"] == "warn" and items["disk"]["params"] == {"used_pct": 90.0, "free_pct": 10.0}
    assert items["gateways"]["status"] == "warn" and items["gateways"]["params"]["names"] == "BACKUP_GW" and items["gateways"]["params"]["count"] == 2
    assert items["partner"] == {"key": "partner", "status": "info", "params": {"standalone": True}}
    assert items["backup"]["status"] == "ok" and items["firmware_job"]["status"] == "ok" and items["reboot_pending"]["status"] == "ok"
    assert items["management_path"]["status"] == "info" and "plugins" not in items
    assert r.json()["overall"] == "warn"


@pytest.mark.asyncio
async def test_the_checklist_fails_on_what_the_update_center_already_blocks(client, respx_mock):
    _checks(respx_mock, BASE, used="97", status="update", reboot="1", running="busy")
    host = await _create_host(client, "fw1", BASE)               # no backup
    items = _by_key((await client.get(f"/api/hosts/{host['id']}/maintenance/checklist")).json())
    assert items["disk"]["status"] == "fail" and items["backup"]["status"] == "fail" and items["firmware_job"]["status"] == "fail"
    assert items["reboot_pending"]["status"] == "warn"


@pytest.mark.asyncio
async def test_an_unreadable_firewall_gives_unknown_never_ok(client, respx_mock):
    _checks(respx_mock, BASE)
    for spelling in ("system_disk", "systemDisk"):
        respx_mock.get(f"{BASE}/api/diagnostics/system/{spelling}").respond(403, json={"errorMessage": "Forbidden"})
    respx_mock.get(f"{BASE}/api/routes/gateway/status").mock(side_effect=httpx.ReadTimeout("slow"))
    host = await _create_host(client, "fw1", BASE)
    items = _by_key((await client.get(f"/api/hosts/{host['id']}/maintenance/checklist")).json())
    assert items["disk"] == {"key": "disk", "status": "unknown", "params": {"reason": "forbidden"}}
    assert items["gateways"]["status"] == "unknown" and items["gateways"]["params"]["reason"] == "unreadable"


@pytest.mark.asyncio
async def test_an_unreadable_update_center_state_reports_backup_partner_and_restart_as_unknown_not_missing(client, respx_mock):
    _checks(respx_mock, BASE)
    respx_mock.get(f"{BASE}/api/core/firmware/running").mock(side_effect=httpx.ReadTimeout("slow"))
    host = await _create_host(client, "fw1", BASE)
    body = (await client.get(f"/api/hosts/{host['id']}/maintenance/checklist")).json()
    items = _by_key(body)
    for key in ("firmware_job", "backup", "reboot_pending"):
        assert items[key] == {"key": key, "status": "unknown", "params": {"reason": "unreadable"}}, key
    assert items["partner"] == {"key": "partner", "status": "info", "params": {"standalone": True}}      # known without the Update Center: no cluster name
    assert body["overall"] == "warn"                                                                  # never "ok" while the backup is unknown


@pytest.mark.asyncio
async def test_an_unreadable_state_of_a_ha_node_reports_the_partner_as_unknown(client, respx_mock):
    a, b = "https://fw-a.test", "https://fw-b.test"
    _checks(respx_mock, a, carp="BACKUP")
    _checks(respx_mock, b, carp="MASTER")
    respx_mock.get(f"{a}/api/core/firmware/running").mock(side_effect=httpx.ReadTimeout("slow"))
    ha = await _create_host(client, "fw-a", a)
    hb = await _create_host(client, "fw-b", b)
    for h in (ha, hb):
        await client.patch(f"/api/hosts/{h['id']}", json={"cluster_name": "ha"})
    items = _by_key((await client.get(f"/api/hosts/{ha['id']}/maintenance/checklist")).json())
    assert items["partner"] == {"key": "partner", "status": "unknown", "params": {"reason": "unreadable", "cluster": "ha"}}
    assert {"backup", "reboot_pending"} <= set(items) and items["backup"]["status"] == "unknown"


@pytest.mark.asyncio
async def test_the_checklist_of_a_ha_node_compares_plugins_with_the_partner(client, respx_mock):
    a, b = "https://fw-a.test", "https://fw-b.test"
    row = lambda n, v="1.0": {"name": n, "version": v, "installed": "1", "configured": "1", "locked": "0", "comment": "x", "repository": "OPNsense"}
    _checks(respx_mock, a, carp="BACKUP", plugin_rows=[row("os-acme-client"), row("os-wireguard")])
    _checks(respx_mock, b, carp="MASTER", plugin_rows=[row("os-acme-client")])
    ha = await _create_host(client, "fw-a", a)
    hb = await _create_host(client, "fw-b", b)
    for h in (ha, hb):
        await client.patch(f"/api/hosts/{h['id']}", json={"cluster_name": "ha"})
    items = _by_key((await client.get(f"/api/hosts/{ha['id']}/maintenance/checklist")).json())
    assert items["partner"]["status"] == "ok" and items["partner"]["params"]["partner"] == "fw-b"
    assert items["plugins"]["status"] == "warn" and items["plugins"]["params"]["names"] == "os-wireguard" and items["plugins"]["params"]["count"] == 1
    assert items["management_path"]["params"] == {"cluster": True}
    # the MASTER is not the node to update first
    mb = _by_key((await client.get(f"/api/hosts/{hb['id']}/maintenance/checklist")).json())
    assert mb["partner"]["status"] == "fail" and mb["partner"]["params"]["problem"] == "not_backup"


@pytest.mark.asyncio
async def test_a_partner_that_cannot_be_read_is_unknown_not_equal(client, respx_mock):
    a, b = "https://fw-a.test", "https://fw-b.test"
    _checks(respx_mock, a, carp="BACKUP")
    _checks(respx_mock, b, carp="MASTER")
    respx_mock.get(f"{b}/api/core/firmware/info").mock(side_effect=httpx.ReadTimeout("slow"))
    ha = await _create_host(client, "fw-a", a)
    hb = await _create_host(client, "fw-b", b)
    for h in (ha, hb):
        await client.patch(f"/api/hosts/{h['id']}", json={"cluster_name": "ha"})
    items = _by_key((await client.get(f"/api/hosts/{ha['id']}/maintenance/checklist")).json())
    assert items["plugins"]["status"] == "unknown" and "fw-b" in items["plugins"]["params"]["names"]


@pytest.mark.asyncio
async def test_the_checklist_and_the_runs_need_the_read_right_of_the_update_center(client):
    from app.route_permissions import ROUTES
    rows = {(m, p): perm for m, p, perm, _ in ROUTES}
    for path in ("/api/hosts/{host_id}/maintenance/checklist", "/api/hosts/{host_id}/maintenance/firmware-runs",
                 "/api/hosts/{host_id}/maintenance/firmware-runs/{run_id}", "/api/firmware-audit/latest"):
        assert rows[("GET", path)] == "maintenance.read"
