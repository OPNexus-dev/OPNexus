"""1.47 A-3: the configuration baseline (data model and protection): the table, the service, the right and, above all, that no retention run
ever deletes the backup file a live baseline points to."""
import hashlib
import inspect
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path

import pytest
import yaml
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from app import permissions
from app.config_code.export import export_yaml
from app.database import SessionLocal
from app.models.audit import AuditEvent
from app.models.backup_settings import BackupUpload
from app.models.config_baseline import ConfigBaseline
from app.models.host import OpnsenseHost
from app.services import backup_schedule_service as svc, backup_store, baseline_service
from tests.test_backups import CONFIG, _cfg, _mock_fw, _run
from tests.test_rules import _create_host

OTHER = b"<?xml version='1.0'?><opnsense><system><hostname>other</hostname></system></opnsense>"


async def _host(client, name="fw-bl", url="https://fw-bl.test", respx_mock=None) -> dict:
    if respx_mock is not None:
        _mock_fw(respx_mock)
    return await _create_host(client, name, url)


async def _load(host_id) -> OpnsenseHost:
    async with SessionLocal() as db:
        return await db.get(OpnsenseHost, uuid.UUID(str(host_id)))


async def _set(host, snapshot_id, by="alice", note=None) -> ConfigBaseline:
    async with SessionLocal() as db:
        row = await db.get(OpnsenseHost, host.id)
        return await baseline_service.set_baseline(db, row, snapshot_id, by, note)


def _snapshots(host_id, n=1, content=CONFIG):
    ids = [backup_store.save_snapshot(uuid.UUID(str(host_id)), content) for _ in range(n)]
    return ids


# ── the table ───────────────────────────────────────────────────────────────

async def test_exactly_one_active_baseline_per_firewall_is_enforced_by_the_database(client, respx_mock):
    a = await _load((await _host(client, "fw-a", "https://fw-a.test", respx_mock))["id"])
    b = await _load((await _host(client, "fw-b", "https://fw-b.test"))["id"])

    def row(host, active, snap):
        return ConfigBaseline(host_id=host.id, snapshot_id=snap, sha256="0" * 64, approved_by="alice", active=active)

    async with SessionLocal() as db:
        db.add_all([row(a, True, "1.xml"), row(a, False, "2.xml"), row(a, False, "3.xml"), row(b, True, "1.xml")])   # several inactive ones are history
        await db.commit()
    async with SessionLocal() as db:
        db.add(row(a, True, "4.xml"))
        with pytest.raises(IntegrityError):                                    # a second active one for the same firewall: refused by the index, not by the code
            await db.commit()
    async with SessionLocal() as db:
        rows = (await db.scalars(select(ConfigBaseline).where(ConfigBaseline.host_id == a.id))).all()
        assert sorted(r.snapshot_id for r in rows if r.active) == ["1.xml"] and len(rows) == 3
        assert all(r.approved_at is not None for r in rows)


async def test_the_baselines_go_with_their_firewall(client, respx_mock):
    host = await _load((await _host(client, respx_mock=respx_mock))["id"])
    (snap,) = _snapshots(host.id)
    await _set(host, snap)
    async with SessionLocal() as db:
        await db.delete(await db.get(OpnsenseHost, host.id))
        await db.commit()
        assert (await db.scalars(select(ConfigBaseline))).all() == []


# ── the service ─────────────────────────────────────────────────────────────

async def test_set_baseline_records_hash_author_note_and_an_audit_entry(client, respx_mock):
    host = await _load((await _host(client, respx_mock=respx_mock))["id"])
    (snap,) = _snapshots(host.id)
    row = await _set(host, snap, "alice", "  after the\nmaintenance\x1b[31m  ")
    assert row.active and row.snapshot_id == snap and row.approved_by == "alice" and row.approved_at is not None
    assert row.sha256 == hashlib.sha256(CONFIG).hexdigest()
    assert row.note == "after the maintenance[31m"                              # control characters gone, white space folded
    async with SessionLocal() as db:
        got = await baseline_service.get_active(db, host.id)
        assert got is not None and got.id == row.id
        events = (await db.scalars(select(AuditEvent).where(AuditEvent.action == "baseline_set"))).all()
    assert len(events) == 1 and events[0].kind == "backup" and events[0].host_id == str(host.id) and events[0].status == "accepted"
    assert snap in str(events[0].details) and "alice" in str(events[0].details) and row.sha256 in str(events[0].details)
    assert CONFIG.decode() not in str(events[0].details)                       # never the content


async def test_a_new_baseline_makes_the_old_one_history(client, respx_mock):
    host = await _load((await _host(client, respx_mock=respx_mock))["id"])
    first, second = _snapshots(host.id, 2)
    old = await _set(host, first, "alice")
    new = await _set(host, second, "bob")
    async with SessionLocal() as db:
        active = await baseline_service.get_active(db, host.id)
        history = await baseline_service.list_history(db, host.id)
    assert active.id == new.id and [h.id for h in history] == [new.id, old.id]       # newest first, the active one included
    assert [h.active for h in history] == [True, False] and history[1].deactivated_at is not None and history[1].deactivated_by == "bob"


async def test_the_note_is_limited(client, respx_mock):
    host = await _load((await _host(client, respx_mock=respx_mock))["id"])
    (snap,) = _snapshots(host.id)
    row = await _set(host, snap, "alice", "x" * 1000)
    assert len(row.note) == baseline_service.NOTE_LIMIT == 300
    (snap2,) = _snapshots(host.id)
    assert (await _set(host, snap2, "alice", "   ")).note is None


@pytest.mark.parametrize("content,why", [(b"<html>login</html>", "snapshot_invalid"), (b"", "snapshot_invalid"), (b"<opnsense><unclosed>", "snapshot_invalid"),
                                         (b'<!DOCTYPE x [<!ENTITY a "b">]><opnsense>&a;</opnsense>', "snapshot_invalid")])
async def test_a_file_that_is_no_configuration_cannot_become_the_baseline(client, respx_mock, content, why):
    host = await _load((await _host(client, respx_mock=respx_mock))["id"])
    (snap,) = _snapshots(host.id, content=content)
    with pytest.raises(baseline_service.BaselineError) as err:
        await _set(host, snap)
    assert err.value.reason == why
    async with SessionLocal() as db:
        assert await baseline_service.get_active(db, host.id) is None


async def test_a_backup_of_another_firewall_or_a_missing_or_foreign_name_is_refused(client, respx_mock):
    a = await _load((await _host(client, "fw-a", "https://fw-a.test", respx_mock))["id"])
    b = await _load((await _host(client, "fw-b", "https://fw-b.test"))["id"])
    (snap_b,) = _snapshots(b.id)
    for name in (snap_b, "20990101T000000000000.xml", "../" + snap_b, "", "x/" + snap_b):
        with pytest.raises(baseline_service.BaselineError) as err:
            await _set(a, name)
        assert err.value.reason == "snapshot_missing", name
    async with SessionLocal() as db:
        assert await baseline_service.get_active(db, a.id) is None and (await db.scalars(select(AuditEvent).where(AuditEvent.action == "baseline_set"))).all() == []


async def test_a_refused_baseline_keeps_the_old_one(client, respx_mock):
    host = await _load((await _host(client, respx_mock=respx_mock))["id"])
    (good,) = _snapshots(host.id)
    (bad,) = _snapshots(host.id, content=b"junk")
    kept = await _set(host, good)
    with pytest.raises(baseline_service.BaselineError):
        await _set(host, bad)
    async with SessionLocal() as db:
        assert (await baseline_service.get_active(db, host.id)).id == kept.id


async def test_deactivate_ends_the_baseline_with_an_audit_entry_and_a_second_call_changes_nothing(client, respx_mock):
    host = await _load((await _host(client, respx_mock=respx_mock))["id"])
    (snap,) = _snapshots(host.id)
    await _set(host, snap)
    async with SessionLocal() as db:
        row = await baseline_service.deactivate(db, await db.get(OpnsenseHost, host.id), "bob")
        assert row is not None and not row.active and row.deactivated_by == "bob"
        assert await baseline_service.get_active(db, host.id) is None
        assert await baseline_service.deactivate(db, await db.get(OpnsenseHost, host.id), "bob") is None      # nothing active any more
        events = (await db.scalars(select(AuditEvent).where(AuditEvent.action == "baseline_off"))).all()
    assert len(events) == 1


async def test_the_baseline_of_each_node_of_a_pair_is_its_own(client, respx_mock):
    one = await _load((await _host(client, "fw-ha-1", "https://fw-ha-1.test", respx_mock))["id"])
    two = await _load((await _host(client, "fw-ha-2", "https://fw-ha-2.test"))["id"])
    (s1,), (s2,) = _snapshots(one.id), _snapshots(two.id, content=OTHER)
    await _set(one, s1)
    await _set(two, s2)
    async with SessionLocal() as db:
        assert (await baseline_service.get_active(db, one.id)).sha256 == hashlib.sha256(CONFIG).hexdigest()
        assert (await baseline_service.get_active(db, two.id)).sha256 == hashlib.sha256(OTHER).hexdigest()


# ── the protection (mandatory) ──────────────────────────────────────────────

async def test_the_retention_run_never_deletes_the_backup_of_an_active_baseline(client, respx_mock):
    host = await _load((await _host(client, respx_mock=respx_mock))["id"])
    ids = _snapshots(host.id, 6)                       # oldest first
    oldest = ids[0]
    await _cfg(keep_count=3)
    await _set(host, oldest)
    result = await _run()
    left = {s["id"] for s in backup_store.list_snapshots(host.id)}
    assert oldest in left, "the backup the baseline points to was deleted by the retention"
    assert set(ids[3:]) <= left and not set(ids[1:3]) & left          # the newest three stay, the unprotected old ones go
    assert result["pruned"] == 2


async def test_the_forced_run_and_the_direct_call_protect_too_and_the_ledger_of_a_protected_backup_stays(client, respx_mock):
    host = await _load((await _host(client, respx_mock=respx_mock))["id"])
    ids = _snapshots(host.id, 5)
    await _set(host, ids[1])
    async with SessionLocal() as db:
        for snap in ids:
            db.add(BackupUpload(host_id=host.id, snapshot_id=snap, remote_key="k/" + snap, uploaded_at=datetime.now(timezone.utc)))
        await db.commit()
    async with SessionLocal() as db:
        assert await svc._prune(db, await db.get(OpnsenseHost, host.id), 1) == 3          # keep 1 (the newest) + the protected one
        await db.commit()
        ledger = {r.snapshot_id for r in (await db.scalars(select(BackupUpload))).all()}
    assert {s["id"] for s in backup_store.list_snapshots(host.id)} == {ids[1], ids[4]}
    assert ledger == {ids[1], ids[4]}
    await _run(force=True)
    assert ids[1] in {s["id"] for s in backup_store.list_snapshots(host.id)}


async def test_after_the_baseline_is_replaced_or_ended_the_old_file_is_prunable_again(client, respx_mock):
    host = await _load((await _host(client, respx_mock=respx_mock))["id"])
    ids = _snapshots(host.id, 4)
    await _cfg(keep_count=2)
    await _set(host, ids[0])
    await _run()
    assert ids[0] in {s["id"] for s in backup_store.list_snapshots(host.id)}
    await _set(host, ids[3])                                                         # a new baseline: the old file is no longer needed
    await _run()
    assert ids[0] not in {s["id"] for s in backup_store.list_snapshots(host.id)}
    async with SessionLocal() as db:
        await baseline_service.deactivate(db, await db.get(OpnsenseHost, host.id), "bob")
    (extra,) = _snapshots(host.id)
    await _run()
    assert {s["id"] for s in backup_store.list_snapshots(host.id)} == {ids[3], extra}


async def test_the_baselines_of_other_firewalls_do_not_protect_this_one(client, respx_mock):
    a = await _load((await _host(client, "fw-a", "https://fw-a.test", respx_mock))["id"])
    b = await _load((await _host(client, "fw-b", "https://fw-b.test"))["id"])
    ids_a, ids_b = _snapshots(a.id, 4), _snapshots(b.id, 4)
    await _cfg(keep_count=2)
    await _set(b, ids_b[0])
    await _run()
    assert ids_b[0] in {s["id"] for s in backup_store.list_snapshots(b.id)}
    assert len(backup_store.list_snapshots(a.id)) == 2


async def test_a_protected_backup_is_reported_by_is_protected_for_any_future_manual_delete(client, respx_mock):
    host = await _load((await _host(client, respx_mock=respx_mock))["id"])
    first, second = _snapshots(host.id, 2)
    await _set(host, first)
    async with SessionLocal() as db:
        assert await baseline_service.is_protected(db, host.id, first) is True
        assert await baseline_service.is_protected(db, host.id, second) is False
        with pytest.raises(baseline_service.BaselineError) as err:
            await baseline_service.ensure_deletable(db, host.id, first)
        assert err.value.reason == "snapshot_protected"
        await baseline_service.ensure_deletable(db, host.id, second)


def test_the_retention_is_the_only_place_that_deletes_a_stored_backup_and_it_asks_the_baselines_first():
    """Tripwire: a new route or job that deletes a stored backup must go through the same protection. If this fails, route the new caller
    through ``baseline_service.ensure_deletable`` / ``protected_ids`` and add it here."""
    callers = []
    for path in Path(inspect.getfile(svc)).parents[1].rglob("*.py"):
        source = path.read_text()
        if re.search(r"backup_store\.delete_snapshot\(|import[^\n]*\bdelete_snapshot\b|rmtree\(", source) and path.name != "backup_store.py":
            callers.append(path.name)
    callers = [c for c in callers if c != "git_export_service.py"]      # A-11: it only removes the temporary key file of a push (tempfile.mkdtemp), never a stored backup
    assert callers == ["backup_schedule_service.py"], callers
    assert "protected_ids" in inspect.getsource(svc._prune)


# ── the right ───────────────────────────────────────────────────────────────

def test_the_right_backups_baseline_is_in_the_catalogue_and_the_roles():
    p = permissions.BY_NAME["backups.baseline"]
    assert p.tier == "prepare" and not p.secret and not p.admin_only and p.area == "backups"
    assert len(permissions.CATALOGUE) == len(permissions.ALL) == 61
    for deploy in (True, False):
        assert "backups.baseline" in permissions.builtin_permissions("operator", operators_may_deploy=deploy)
    assert "backups.baseline" not in permissions.builtin_permissions("read_only", operators_may_deploy=True)
    assert "backups.baseline" in permissions.builtin_permissions("admin", operators_may_deploy=True)
    assert "backups.baseline" in permissions.scope_permissions("deploy") and "backups.baseline" not in permissions.scope_permissions("read")


# ── not exported as configuration as code ───────────────────────────────────

async def test_baselines_are_state_not_an_object_and_never_part_of_the_configuration_export(client, respx_mock):
    host = await _load((await _host(client, respx_mock=respx_mock))["id"])
    (snap,) = _snapshots(host.id)
    row = await _set(host, snap, "alice", "reference state")
    async with SessionLocal() as db:
        text_out = await export_yaml(db)
    doc = yaml.safe_load(text_out)
    assert not any("baseline" in key for key in doc)
    for needle in (row.sha256, snap, "reference state", "baseline"):
        assert needle not in text_out
    from app.config_code import schema
    assert not any("baseline" in kind for kind in schema.KINDS)
