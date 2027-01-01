"""1.48: what the database keeps stays bounded and is visible. Resource samples are thinned after the detail period (never the ones an
installation had before), the log size limit does not go on deleting after autovacuum, and both report what they take."""
import uuid
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from sqlalchemy import func, select, text

from app.database import SessionLocal, engine
from app.models.log_entry import FirewallLogEntry
from app.models.resource_sample import HostResourceSample
from app.models.runtime_setting import RuntimeSetting
from app.services import log_ingest_service, resource_monitor_service
from tests.test_rules import _create_host


def _now() -> datetime:
    return datetime.now(timezone.utc)


async def _host(client, respx_mock, name="fw-bounds") -> uuid.UUID:
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    return uuid.UUID((await _create_host(client, name, f"https://{name}.test"))["id"])


async def _samples(host_id, moments):
    async with SessionLocal() as db:
        db.add_all([HostResourceSample(host_id=host_id, sampled_at=at, mem_used_pct=1.0, raw={"interfaces": {"a": "x" * 100}}) for at in moments])
        await db.commit()


async def _sample_times(host_id):
    async with SessionLocal() as db:
        return list((await db.scalars(select(HostResourceSample.sampled_at).where(HostResourceSample.host_id == host_id)
                                      .order_by(HostResourceSample.sampled_at))).all())


async def _pretend_introduced(at: datetime):
    """As if thinning had been there since `at`."""
    async with SessionLocal() as db:
        await resource_monitor_service.thinning_state(db)
        row = await db.get(RuntimeSetting, "resource_sample_thinning", populate_existing=True)
        row.value = {"since": at.isoformat(), "until": at.isoformat()}
        await db.commit()


def _quarter_hour(days_ago: float) -> datetime:
    at = _now() - timedelta(days=days_ago)
    return datetime.fromtimestamp(at.timestamp() // 900 * 900, tz=timezone.utc)


@pytest.mark.asyncio
async def test_old_samples_are_thinned_to_one_per_quarter_hour_and_recent_ones_are_kept(client, respx_mock):
    one, two = await _host(client, respx_mock, "fw-thin-a"), await _host(client, respx_mock, "fw-thin-b")
    old, older, recent = _quarter_hour(10), _quarter_hour(12), _quarter_hour(2)
    for host_id in (one, two):
        await _samples(host_id, [base + timedelta(minutes=m) for base in (older, old, recent) for m in range(30)])
    await _pretend_introduced(_now() - timedelta(days=30))

    async with SessionLocal() as db:
        deleted = await resource_monitor_service.thin_old_samples(db, detail_days=7)
    assert deleted == 2 * 2 * 28                       # two hosts, two old half hours, 30 samples -> 2
    for host_id in (one, two):
        kept = await _sample_times(host_id)
        assert [t for t in kept if t < _now() - timedelta(days=7)] == [older, older + timedelta(minutes=15), old, old + timedelta(minutes=15)]
        assert len([t for t in kept if t >= recent]) == 30

    async with SessionLocal() as db:
        assert await resource_monitor_service.thin_old_samples(db, detail_days=7) == 0
    async with SessionLocal() as db:                   # a shorter detail period later thins what is newer
        assert await resource_monitor_service.thin_old_samples(db, detail_days=1) == 2 * 28


@pytest.mark.asyncio
async def test_the_samples_an_installation_already_had_are_never_thinned(client, respx_mock):
    host_id = await _host(client, respx_mock)
    old = _quarter_hour(20)
    await _samples(host_id, [old + timedelta(minutes=m) for m in range(15)])
    async with SessionLocal() as db:                   # first run after the update
        assert await resource_monitor_service.thin_old_samples(db, detail_days=7) == 0
    async with SessionLocal() as db:
        assert await resource_monitor_service.thin_old_samples(db, detail_days=1) == 0
    assert len(await _sample_times(host_id)) == 15


@pytest.mark.asyncio
async def test_samples_from_the_introduction_on_are_thinned_the_ones_before_in_the_same_quarter_hour_stay(client, respx_mock):
    host_id = await _host(client, respx_mock)
    start = _quarter_hour(10)
    await _samples(host_id, [start + timedelta(minutes=m) for m in range(15)])
    await _pretend_introduced(start + timedelta(minutes=5))
    async with SessionLocal() as db:
        assert await resource_monitor_service.thin_old_samples(db, detail_days=7) == 9
    assert await _sample_times(host_id) == [start + timedelta(minutes=m) for m in range(6)]


@pytest.mark.asyncio
async def test_the_thinning_row_is_not_a_setting(client):
    async with SessionLocal() as db:
        await resource_monitor_service.thinning_state(db)
    body = (await client.get("/api/settings/system")).json()
    assert "resource_sample_thinning" not in [i["key"] for i in body["settings"]]
    detail = next(i for i in body["settings"] if i["key"] == "resource_sample_detail_days")
    assert (detail["value"], detail["group"], detail["min"]) == (7, "monitoring", 1)


@pytest.mark.asyncio
async def test_storage_report(client, respx_mock):
    empty = (await client.get("/api/settings/system/storage")).json()
    assert (empty["samples"], empty["expected_bytes"], empty["oldest_at"]) == (0, None, None)

    host_id = await _host(client, respx_mock)
    first = _now() - timedelta(days=3)
    await _samples(host_id, [first + timedelta(minutes=m) for m in range(20)])
    async with engine.connect() as conn:
        await (await conn.execution_options(isolation_level="AUTOCOMMIT")).execute(text("ANALYZE host_resource_samples"))
    body = (await client.get("/api/settings/system/storage")).json()
    assert body["samples"] == 20 and body["used_bytes"] > 0 and body["oldest_at"]
    assert body["disk_free_bytes"] is not None
    # one host, 60 s: 7 days in full, 23 days with one per 15 minutes
    rows = 7 * 1440 + 23 * 96
    assert rows * 200 < body["expected_bytes"] < rows * 2000

    await client.put("/api/settings/system", json={"values": {"resource_sample_detail_days": 30}})
    assert (await client.get("/api/settings/system/storage")).json()["expected_bytes"] > 3 * body["expected_bytes"]


async def _entries(host_id, count, start):
    async with SessionLocal() as db:
        db.add_all([FirewallLogEntry(host_id=host_id, timestamp=start + timedelta(seconds=i), action="block", interface="wan",
                                     source_net="192.0.2.10", destination_net="198.51.100.20", digest=f"b-{i:06d}",
                                     raw={"padding": "x" * 400}) for i in range(count)])
        await db.commit()


async def _vacuum():
    async with engine.connect() as conn:
        await (await conn.execution_options(isolation_level="AUTOCOMMIT")).execute(text("VACUUM ANALYZE firewall_log_entries"))


async def _count():
    async with SessionLocal() as db:
        return await db.scalar(select(func.count()).select_from(FirewallLogEntry))


@pytest.mark.asyncio
async def test_the_log_size_limit_does_not_keep_deleting_after_autovacuum(client, respx_mock):
    """The file keeps its size after a delete. Once autovacuum had removed the dead rows, "share of live rows" said 100 % of the file
    was in use and every round took another slice, down to an almost empty table."""
    async with engine.connect() as conn:                # a file of exactly these rows, whatever ran before
        await (await conn.execution_options(isolation_level="AUTOCOMMIT")).execute(text("VACUUM FULL firewall_log_entries"))
    host_id = await _host(client, respx_mock)
    await _entries(host_id, 6000, _now() - timedelta(hours=3))
    await _vacuum()
    async with SessionLocal() as db:
        usage = await log_ingest_service.storage_usage(db)
    limit_gb = usage["used_bytes"] / 2 / 1024**3
    async with SessionLocal() as db:
        assert await log_ingest_service.enforce_size_limit(db, limit_gb) > 1000
    after_first = await _count()
    assert 1500 < after_first < 4500
    for _ in range(3):
        await _vacuum()
        async with SessionLocal() as db:
            assert await log_ingest_service.enforce_size_limit(db, limit_gb) == 0
    assert await _count() == after_first


@pytest.mark.asyncio
async def test_log_settings_say_what_a_day_needs(client, respx_mock):
    assert (await client.get("/api/logs/settings")).json()["bytes_per_day"] is None
    host_id = await _host(client, respx_mock)
    await _entries(host_id, 200, _now() - timedelta(hours=2))
    await _entries_later(host_id, _now() - timedelta(minutes=1))
    await _vacuum()
    body = (await client.get("/api/logs/settings")).json()
    assert body["newest_at"] > body["oldest_at"]
    # 201 entries of roughly 0.7 to 3 KB in about two hours: twelve times that in a day
    assert 201 * 12 * 500 < body["bytes_per_day"] < 201 * 12 * 6000


async def _entries_later(host_id, at):
    async with SessionLocal() as db:
        db.add(FirewallLogEntry(host_id=host_id, timestamp=at, digest="later", raw={}))
        await db.commit()
