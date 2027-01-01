"""Times one round of every background poll loop against the simulated fleet (backend stopped, one-off container):
    python /lt/loops.py [rounds]
Prints JSON: per loop wall seconds, CPU seconds, the longest time the event loop was blocked, firewall calls."""
import asyncio
import json
import logging
import ssl
import sys
import time
import urllib.request

sys.path.insert(0, "/app")

from app import models  # noqa: E402,F401
from app.database import SessionLocal  # noqa: E402
from app.services import carp_event_service, log_ingest_service, notification_service, resource_monitor_service  # noqa: E402

logging.basicConfig(level=logging.CRITICAL)


def admin(path: str, data: dict | None = None):
    context = ssl.create_default_context(cafile="/certs/cert.pem")
    context.check_hostname = False
    context.verify_flags &= ~ssl.VERIFY_X509_STRICT
    body = None if data is None else json.dumps(data).encode()
    return json.loads(urllib.request.urlopen(urllib.request.Request(f"https://fw01:8443{path}", data=body), context=context, timeout=30).read())


async def lag_probe(stop: asyncio.Event, out: list):
    while not stop.is_set():
        before = time.perf_counter()
        await asyncio.sleep(0.01)
        out.append(time.perf_counter() - before - 0.01)


async def timed(call):
    stop, lags = asyncio.Event(), []
    probe = asyncio.create_task(lag_probe(stop, lags))
    admin("/_admin/reset", {})
    wall, cpu = time.perf_counter(), time.process_time()
    async with SessionLocal() as db:
        result = await call(db)
    wall, cpu = time.perf_counter() - wall, time.process_time() - cpu
    stop.set()
    await probe
    calls = admin("/_admin/stats")
    return {"wall_s": round(wall, 2), "cpu_s": round(cpu, 2), "max_block_ms": round(max(lags or [0]) * 1000),
            "firewall_calls": sum(calls["calls"].values()), "unknown_paths": calls["unknown"],
            "result": result if isinstance(result, dict) else None}


async def main():
    rounds = int(sys.argv[1]) if len(sys.argv) > 1 else 2
    loops = {
        "log_ingest": log_ingest_service.poll_all_hosts,
        "resource_sampling": resource_monitor_service.poll_all_hosts,
        "notification_checks": notification_service.run_notification_checks,
        "carp_events": carp_event_service.detect_and_record,
    }
    report = {}
    async with SessionLocal() as db:
        per_check = {}
        for name, _flag, check in notification_service._CHECKS:  # noqa: SLF001
            before = time.perf_counter()
            try:
                await check(db)
            except Exception as exc:  # noqa: BLE001
                per_check[name] = f"error: {type(exc).__name__}"
                await db.rollback()
                continue
            seconds = time.perf_counter() - before
            if seconds >= 0.2:
                per_check[name] = round(seconds, 2)
        await db.rollback()
    report["all_up/notification_checks_by_check_s"] = per_check
    print(f"  per check: {per_check}", file=sys.stderr)
    for label, dead in (("all_up", []), ("3_dead", ["fw47", "fw48", "fw49"])):
        admin("/_admin/dead", {"hosts": dead})
        for name, call in loops.items():
            if name == "log_ingest" and dead:
                async with SessionLocal() as db:
                    await call(db)      # warm cursor: the timed round reads a normal backlog, not everything since the last test
            runs = [await timed(call) for _ in range(rounds if label == "all_up" else 1)]
            report[f"{label}/{name}"] = runs[-1]
            print(f"  {label}/{name}: {runs[-1]['wall_s']} s wall, {runs[-1]['cpu_s']} s cpu, block {runs[-1]['max_block_ms']} ms", file=sys.stderr)
    admin("/_admin/dead", {"hosts": []})
    print(json.dumps(report, indent=1))


asyncio.run(main())
