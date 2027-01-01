"""Measures how long rollouts take against real TEST firewalls (PLAN 1.48, table 2.1), with the number of firewall calls.

It WRITES to the named firewalls: it creates a test rule and a test alias (192.0.2.x, documentation addresses), rolls them out,
confirms and deletes them again. Run it only against test firewalls, inside the backend container of a test instance:

    docker compose exec -T backend python - --hosts test-fw-1,test-fw-2,test-fw-3 --user testadmin --i-know-this-writes < scripts/measure_deploy.py

``--parallel 1`` sets the setting ``deploy_parallel_firewalls`` for the run (in this process only) to compare with the old way.
"""
import argparse
import asyncio
import datetime as dt
import sys
import time
from collections import defaultdict

import httpx
from sqlalchemy import delete, select

import app.main  # noqa: F401
from app.config import settings
from app.database import SessionLocal
from app.models.host import OpnsenseHost
from app.models.user import AdminUser, Session
from app.services import auth_service, opnsense_client

calls: list[tuple] = []
_original = opnsense_client._do_request  # noqa: SLF001


async def _record(host, method, path, **kwargs):
    start = time.perf_counter()
    try:
        return await _original(host, method, path, **kwargs)
    finally:
        calls.append((host.name, method, path, time.perf_counter() - start))


async def run(names: list[str], username: str, rules: int) -> None:
    opnsense_client._do_request = _record  # noqa: SLF001
    start = dt.datetime.now(dt.timezone.utc)
    async with SessionLocal() as db:
        hosts = (await db.scalars(select(OpnsenseHost).where(OpnsenseHost.name.in_(names)).order_by(OpnsenseHost.name))).all()
        user = (await db.scalars(select(AdminUser).where(AdminUser.username == username))).first()
        if len(hosts) != len(names) or user is None:
            sys.exit("unknown firewall or user")
        made = await auth_service.create_session(db, user)
        await db.commit()
    token = made[0] if isinstance(made, tuple) else made
    base = "https://127.0.0.1:8000"
    transport = httpx.ASGITransport(app=app.main.app)
    async with httpx.AsyncClient(transport=transport, base_url=f"{base}/api", timeout=600,
                                 cookies={"opnexus-session": token, "__Host-opnexus-session": token},
                                 headers={"Origin": base, "X-Forwarded-Proto": "https"}) as http:
        async def step(label: str, coro):
            calls.clear()
            began = time.perf_counter()
            response = await coro
            total = time.perf_counter() - began
            print(f"{label:<44} {response.status_code}  {total:6.1f} s  {len(calls):4d} firewall calls"
                  + ("" if response.status_code < 300 else f"  {response.text[:200]}"))
            per_call: dict = defaultdict(lambda: [0, 0.0])
            for _host, method, path, took in calls:
                entry = per_call[method + " " + "/".join(path.split("/")[:4])]
                entry[0] += 1
                entry[1] += took
            for key, (count, took) in sorted(per_call.items(), key=lambda item: -item[1][1])[:6]:
                print(f"      {took:6.1f} s {count:4d} x {key}")
            return response

        ids = [str(h.id) for h in hosts]
        rule_ids: list[str] = []
        alias_id = None

        def rule(number: int, targets: list[str]) -> dict:
            return {"description": f"zz measure {number}", "interface": "lan", "direction": "in", "protocol": "tcp", "action": "pass",
                    "source_net": "192.0.2.1", "destination_net": "192.0.2.2", "destination_port": str(4400 + number),
                    "target_host_ids": targets}

        try:
            for count in sorted({1, len(ids)}):
                rule_id = (await http.post("/rules", json=rule(count, ids[:count]))).json()["id"]
                rule_ids.append(rule_id)
                preview = (await http.get(f"/rules/{rule_id}/preview")).json()
                await step(f"rule rollout, {count} firewall(s)", http.post(f"/rules/{rule_id}/deploy", json={"preview_token": preview.get("token")}))
                await http.post(f"/rules/{rule_id}/confirm")
                await step(f"rule delete, {count} firewall(s)", http.delete(f"/rules/{rule_id}"))
                rule_ids.remove(rule_id)
            alias_id = (await http.post("/aliases", json={"name": "ZZ_Measure", "type": "host", "content": "192.0.2.9",
                                                          "target_host_ids": ids})).json()["id"]
            preview = (await http.get(f"/aliases/{alias_id}/preview")).json()
            await step(f"alias rollout, {len(ids)} firewall(s)", http.post(f"/aliases/{alias_id}/deploy", json={"preview_token": preview.get("token")}))
            await http.post(f"/aliases/{alias_id}/confirm")
            await step(f"alias delete, {len(ids)} firewall(s)", http.delete(f"/aliases/{alias_id}"))
            alias_id = None
            if rules:
                for number in range(rules):
                    rule_ids.append((await http.post("/rules", json=rule(10 + number, ids))).json()["id"])
                items = [{"rule_id": r, "preview_token": (await http.get(f"/rules/{r}/preview")).json().get("token")} for r in rule_ids]
                await step(f"bulk rollout, {rules} rules on {len(ids)} firewall(s)", http.post("/rules/bulk/deploy", json={"items": items}))
                await http.post("/rules/bulk/confirm", json={"rule_ids": rule_ids})
                for rule_id in list(rule_ids):
                    await step("  rule delete", http.delete(f"/rules/{rule_id}"))
                    rule_ids.remove(rule_id)
        finally:
            for rule_id in rule_ids:
                print("left over, delete by hand or confirm first:", rule_id, (await http.delete(f"/rules/{rule_id}")).status_code)
            if alias_id:
                print("left over alias:", alias_id, (await http.delete(f"/aliases/{alias_id}")).status_code)
            async with SessionLocal() as db:
                await db.execute(delete(Session).where(Session.user_id == user.id, Session.created_at >= start))
                await db.commit()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--hosts", required=True, help="names of TEST firewalls, comma separated")
    parser.add_argument("--user", required=True, help="an admin of this instance, whose session is used and removed again")
    parser.add_argument("--rules", type=int, default=5, help="rules in the bulk rollout (0 = leave it out)")
    parser.add_argument("--parallel", type=int, help="deploy_parallel_firewalls for this run")
    parser.add_argument("--i-know-this-writes", action="store_true", help="required: this script writes to the firewalls")
    args = parser.parse_args()
    if not args.i_know_this_writes:
        sys.exit("This writes to the named firewalls. Only test firewalls; add --i-know-this-writes.")
    if args.parallel:
        settings.deploy_parallel_firewalls = args.parallel
    asyncio.run(run([n.strip() for n in args.hosts.split(",") if n.strip()], args.user, args.rules))


if __name__ == "__main__":
    main()
