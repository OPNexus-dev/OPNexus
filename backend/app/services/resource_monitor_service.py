"""Periodic host resource sampling (CPU load, memory, disk, interface
counters) — polled by `_resource_poll_loop` in main.py, same "one host's
failure must not block the others" principle as log_ingest_service.py's
poll_all_hosts. v1 deliberately has no admin-editable poll interval (see
config.py) — just a fixed constant, to keep this feature's first cut
small.
"""
import asyncio
import logging
import re
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, func, select, text, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.host import OpnsenseHost
from app.models.resource_sample import HostResourceSample
from app.models.runtime_setting import RuntimeSetting
from app.services import gateway_health_service
from app.services import opnsense_client as client
from app.services.bounded import map_bounded
from app.services.opnsense_client import OpnsenseAPIError, OpnsenseForbiddenError

logger = logging.getLogger(__name__)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _mem_used_pct(resources: dict) -> float | None:
    memory = resources.get("memory") or {}
    try:
        total = int(memory["total"])
        used = int(memory["used"])
    except (KeyError, TypeError, ValueError):
        return None
    if total <= 0:
        return None
    return round(used / total * 100, 1)


def _load_avg_1m(system_time: dict) -> float | None:
    raw = system_time.get("loadavg")
    if not raw:
        return None
    try:
        return float(str(raw).split(",")[0].strip())
    except ValueError:
        return None


def _disk_used_pct(disk: dict) -> float | None:
    for device in disk.get("devices", []):
        if device.get("mountpoint") == "/":
            try:
                return float(device["used_pct"])
            except (KeyError, TypeError, ValueError):
                return None
    return None


def _swap_used_pct(swap) -> float | None:
    """systemSwap: {"swap": [{"device", "total", "used"}]} in KiB; None when there is no swap at all."""
    try:
        rows = swap.get("swap") or []
        total = sum(int(r["total"]) for r in rows)
        used = sum(int(r["used"]) for r in rows)
    except (AttributeError, KeyError, TypeError, ValueError):
        return None
    return round(used / total * 100, 1) if total > 0 else None


_CPU_THREADS = re.compile(r"(\d+)\s+threads?", re.IGNORECASE)
_CPU_CORES = re.compile(r"(\d+)\s+cores?", re.IGNORECASE)


def _cpu_threads(cpu_type) -> int | None:
    """getCPUType: ["<model> (6 cores, 6 threads)"]."""
    text = " ".join(str(x) for x in cpu_type) if isinstance(cpu_type, list) else str(cpu_type or "")
    match = _CPU_THREADS.search(text) or _CPU_CORES.search(text)
    return int(match.group(1)) if match else None


def _services_compact(listing) -> dict[str, int]:
    """{"unbound": 1, "openvpn/<uuid>": 0}: 1 = running. Only services an admin can stop (not 'locked')."""
    result: dict[str, int] = {}
    for row in (listing.get("rows") if isinstance(listing, dict) else None) or []:
        if not isinstance(row, dict) or not row.get("name") or str(row.get("locked")) in ("1", "True", "true"):
            continue
        name, id_ = str(row["name"]), str(row.get("id") or row["name"])
        result[name if id_ == name else f"{name}/{id_}"] = 1 if str(row.get("running")) in ("1", "True", "true") else 0
    return result


async def _optional(operation, name: str, denied: list[str], ok: list[str]):
    """The extra readings must never cost the base sample (older firmware, an endpoint that is missing).
    A refusal by the firewall (403: the API key lacks the privilege) is recorded in ``denied`` so the
    missing right becomes visible; a reading that went through is recorded in ``ok`` (the proof that a right is
    back, whatever the answer contains); any other failure stays "unknown" and is no finding about rights."""
    try:
        result = await operation
        ok.append(name)
        return result
    except OpnsenseForbiddenError:
        denied.append(name)
        logger.debug("Optional measurement %s: API privilege missing", name)
        return None
    except Exception as exc:
        logger.debug("Optional measurement failed: %s", type(exc).__name__)
        return None


async def sample_host(db: AsyncSession, host: OpnsenseHost) -> None:
    db.add(await read_sample(host))


async def read_sample(host: OpnsenseHost) -> HostResourceSample:
    """The readings of one firewall as a sample that is not stored yet: firewall calls only, no database."""
    denied: list[str] = []
    ok: list[str] = []
    try:
        resources = await client.get_system_resources(host)
        system_time = await client.get_system_time(host)
        disk = await client.get_system_disk(host)
        interfaces = await client.get_interface_statistics(host)
        ok.append("base")
    except OpnsenseForbiddenError:
        # Dem API-Schlüssel fehlen schon die Basis-Rechte (Dashboard): ohne Messwerte gäbe es nie einen Messpunkt und
        # der Rechte-Alarm könnte nicht auslösen. Ein leerer Punkt trägt den Befund ("base" in denied); die
        # Schwellenwert-Alarme sehen darin "unbekannt", nicht "in Ordnung".
        logger.warning("Resource sampling for host %s: the API key lacks the basic privileges (403)", host.name)
        return HostResourceSample(host_id=host.id, sampled_at=_now(), mem_used_pct=None, load_avg_1m=None,
                                  disk_used_pct=None, raw={"denied": ["base"], "ok": []})
    swap, cpu_type, gateways, services = await asyncio.gather(
        _optional(client.get_system_swap(host), "swap", denied, ok),
        _optional(client.get_cpu_type(host), "cpu", denied, ok),
        _optional(gateway_health_service.get_gateway_health(host), "gateways", denied, ok),
        _optional(client.search_services(host), "services", denied, ok),
    )
    return HostResourceSample(
        host_id=host.id,
        sampled_at=_now(),
        mem_used_pct=_mem_used_pct(resources),
        load_avg_1m=_load_avg_1m(system_time),
        disk_used_pct=_disk_used_pct(disk),
        raw={
            "memory": resources.get("memory"), "disk": disk.get("devices"), "interfaces": interfaces.get("statistics"),
            # None = not readable this round (the alert checks treat that as "unknown", not as "fine").
            "swap_used_pct": _swap_used_pct(swap) if swap is not None else None,
            "cpu_threads": _cpu_threads(cpu_type) if cpu_type is not None else None,
            "gateways": gateway_health_service.compact(gateways) if gateways is not None else None,
            "services": _services_compact(services) if services is not None else None,
            # Readings the firewall refused (403) because the API key lacks the right; always a list.
            "denied": sorted(denied),
            "ok": sorted(ok),
        },
    )


async def poll_all_hosts(db: AsyncSession) -> dict:
    hosts = list((await db.scalars(select(OpnsenseHost).where(OpnsenseHost.enabled.is_(True)))).all())
    await db.commit()      # no transaction is held open while the firewalls are asked
    samples = await map_bounded(read_sample, hosts)
    sampled = 0
    failed = 0
    for host, sample in zip(hosts, samples):
        host_id, host_name = host.id, host.name
        try:
            if isinstance(sample, BaseException):
                raise sample
            # One savepoint per host (RV27 F-4): a firewall deleted while the poll was reading it makes the insert violate the foreign key; that must cost
            # neither the samples of the other firewalls nor an ERROR line in the log.
            async with db.begin_nested():
                db.add(sample)
                await db.flush()
            sampled += 1
        except IntegrityError:
            if await db.scalar(select(OpnsenseHost.id).where(OpnsenseHost.id == host_id)) is None:
                logger.debug("Resource sampling: host %s was deleted while it was being read, no sample stored", host_name)
            else:
                failed += 1
                logger.exception("Resource sampling for host %s failed", host_name)
        except OpnsenseAPIError:
            failed += 1
            logger.warning("Resource sampling for host %s failed (not reachable?)", host.name)
        except Exception:
            failed += 1
            logger.exception("Resource sampling for host %s failed", host.name)
    await db.commit()
    return {"hosts_polled": len(hosts), "hosts_failed": failed, "sampled": sampled}


async def prune_old_samples(db: AsyncSession, retention_days: int) -> int:
    cutoff = _now() - timedelta(days=retention_days)
    result = await db.execute(delete(HostResourceSample).where(HostResourceSample.sampled_at < cutoff))
    await db.commit()
    return result.rowcount or 0


# ── thinning (1.48) ──────────────────────────────────────────────────────
# Samples older than `resource_sample_detail_days` keep one per firewall and 15 minutes (the first one of the quarter hour: a measured
# reading, not an average). Only samples recorded since this was introduced are thinned: what an installation already had when it was
# updated stays as it was until the retention removes it, so the update itself deletes nothing that the old version would have kept.
THIN_BUCKET_SECONDS = 900
_THINNING_KEY = "resource_sample_thinning"      # a row of runtime_settings that is not a setting (ignored by runtime_settings.load)

_THIN_SQL = text(
    "DELETE FROM host_resource_samples WHERE id IN ("
    "  SELECT id FROM (SELECT id, row_number() OVER (PARTITION BY host_id, floor(extract(epoch FROM sampled_at) / 900) ORDER BY sampled_at, id) AS n"
    "                  FROM host_resource_samples WHERE sampled_at >= :start AND sampled_at < :end) AS ranked"
    "  WHERE n > 1)"
)


def _floor(moment: datetime, seconds: int) -> datetime:
    return datetime.fromtimestamp(moment.timestamp() // seconds * seconds, tz=timezone.utc)


async def thinning_state(db: AsyncSession) -> dict[str, datetime]:
    """{"since": samples recorded before are never thinned, "until": thinned up to here}. Written on the first call."""
    row = await db.get(RuntimeSetting, _THINNING_KEY, populate_existing=True)
    if row is None:
        start = _now().isoformat()
        await db.execute(insert(RuntimeSetting).values(key=_THINNING_KEY, value={"since": start, "until": start}, updated_by="system")
                         .on_conflict_do_nothing(index_elements=["key"]))
        await db.commit()
        row = await db.get(RuntimeSetting, _THINNING_KEY, populate_existing=True)
    return {name: datetime.fromisoformat(row.value[name]) for name in ("since", "until")}


async def thin_old_samples(db: AsyncSession, detail_days: int) -> int:
    """One day of samples per statement and transaction. Returns the number of rows removed."""
    state = await thinning_state(db)
    end = _floor(_now() - timedelta(days=detail_days), THIN_BUCKET_SECONDS)
    start = state["until"]
    deleted = 0
    while start < end:
        step = min(end, _floor(start, 86400) + timedelta(days=1))
        deleted += (await db.execute(_THIN_SQL, {"start": max(_floor(start, THIN_BUCKET_SECONDS), state["since"]), "end": step})).rowcount or 0
        await db.execute(update(RuntimeSetting).where(RuntimeSetting.key == _THINNING_KEY)
                         .values(value={"since": state["since"].isoformat(), "until": step.isoformat()}))
        await db.commit()
        start = step
    return deleted


# ── what the samples take, for the operator ──────────────────────────────
_ROW_OVERHEAD_BYTES = 200   # the columns beside `raw` and the four indexes of one sample
_ROW_SAMPLE = 500
_EXACT_COUNT_BELOW = 100_000


async def storage_report(db: AsyncSession, *, interval_seconds: int, detail_days: int, retention_days: int) -> dict:
    """What the samples take now, and about how much they will take at these settings once the retention has been reached
    (None while there is nothing to measure the size of a sample from)."""
    used = int(await db.scalar(text("SELECT pg_total_relation_size('host_resource_samples')")) or 0)
    count = int(await db.scalar(text("SELECT n_live_tup FROM pg_stat_user_tables WHERE relname = 'host_resource_samples'")) or 0)
    if count < _EXACT_COUNT_BELOW:   # the statistic lags (after a delete or a restore), and counting a small table costs nothing
        count = int(await db.scalar(select(func.count()).select_from(HostResourceSample)) or 0)
    raw_bytes = await db.scalar(text(
        "SELECT avg(pg_column_size(e.raw)) FROM (SELECT raw FROM host_resource_samples ORDER BY sampled_at DESC LIMIT :n) AS e"
    ), {"n": _ROW_SAMPLE})
    hosts = int(await db.scalar(select(func.count()).select_from(OpnsenseHost).where(OpnsenseHost.enabled.is_(True))) or 0)
    expected = None
    if raw_bytes is not None and hosts:
        detail = min(detail_days, retention_days)
        per_host = detail * 86400 / interval_seconds + (retention_days - detail) * 86400 / max(interval_seconds, THIN_BUCKET_SECONDS)
        expected = int(hosts * per_host * (float(raw_bytes) + _ROW_OVERHEAD_BYTES))
    return {"used_bytes": used, "samples": count, "oldest_at": await db.scalar(select(func.min(HostResourceSample.sampled_at))),
            "expected_bytes": expected}
