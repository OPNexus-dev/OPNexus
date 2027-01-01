"""Fills the load-test database: 50 firewalls (10 CARP pairs among them), 1000 rules spread over them (deployed, the
simulated firewalls get the same rules), aliases, port forwards, audit history, log entries and resource samples.
Runs inside the backend container after the backend has migrated the schema:  python /lt/seed.py
Environment: FIREWALLS=50 RULES=1000 TARGETS=5 LOG_ENTRIES=600000 SAMPLE_HOURS=24 AUDIT=50000"""
import asyncio
import json
import os
import random
import ssl
import sys
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone

sys.path.insert(0, "/app")

from sqlalchemy import select, text  # noqa: E402

from app.database import SessionLocal, engine  # noqa: E402
from app.models.alias import FirewallAlias  # noqa: E402
from app.models.alias_deployment import AliasDeployment  # noqa: E402
from app.models.host import OpnsenseHost  # noqa: E402
from app.models.rule import FirewallRule  # noqa: E402
from app.models.rule_deployment import RuleDeployment  # noqa: E402
from app.services import opnsense_secret_store, rule_deploy_service  # noqa: E402

FIREWALLS = int(os.environ.get("FIREWALLS", "50"))
RULES = int(os.environ.get("RULES", "1000"))
TARGETS = int(os.environ.get("TARGETS", "5"))
LOG_ENTRIES = int(os.environ.get("LOG_ENTRIES", "600000"))
SAMPLE_HOURS = int(os.environ.get("SAMPLE_HOURS", "24"))
AUDIT = int(os.environ.get("AUDIT", "50000"))


def admin_call(path: str, data: dict) -> None:
    context = ssl.create_default_context(cafile="/certs/cert.pem")
    context.check_hostname = False
    context.verify_flags &= ~ssl.VERIFY_X509_STRICT
    request = urllib.request.Request(f"https://fw01:8443{path}", data=json.dumps(data).encode(), method="POST")
    urllib.request.urlopen(request, context=context, timeout=60).read()


async def main() -> None:
    random.seed(148)
    pem = open("/certs/cert.pem").read()
    async with SessionLocal() as db:
        if await db.scalar(select(OpnsenseHost.id).limit(1)):
            raise SystemExit("already seeded")
        hosts = []
        for n in range(1, FIREWALLS + 1):
            host = OpnsenseHost(id=uuid.uuid4(), name=f"fw{n:02d}", base_url=f"https://fw{n:02d}:8443", api_key=f"key{n}",
                                verify_tls=True, tls_ca_pem=pem, enabled=True,
                                cluster_name=f"pair-{(n + 1) // 2:02d}" if n <= 20 else None)
            db.add(host)
            opnsense_secret_store.save_secret(host.id, "load-test-secret")
            hosts.append(host)
        await db.flush()

        # both nodes of a CARP pair carry the same rules (anything else would be reported as cluster drift)
        units = [hosts[i:i + 2] for i in range(0, min(20, FIREWALLS), 2)] + [[h] for h in hosts[20:]]
        on_firewall: dict[str, list[dict]] = {h.name: [] for h in hosts}
        for i in range(1, RULES + 1):
            targets = [h for unit in random.sample(units, max(1, TARGETS - 1)) for h in unit]
            rule = FirewallRule(
                description=f"Load rule {i:04d} {random.choice(['web', 'dns', 'vpn', 'mail', 'backup', 'monitoring'])}",
                interface=random.choice(["lan", "wan"]), direction="in", ipprotocol="inet",
                protocol=random.choice(["TCP", "UDP"]), action=random.choice(["pass", "pass", "block"]),
                source_net=f"10.{i % 200}.{i % 250}.0/24", destination_net="any", destination_port=str(1000 + i),
                enabled=True, targets=targets, groups=[], categories=[],
            )
            db.add(rule)
            await db.flush()
            for host in targets:
                live = str(uuid.uuid4())
                payload = rule_deploy_service._build_payload(rule)  # noqa: SLF001  (no {{placeholders}} here)
                db.add(RuleDeployment(rule_id=rule.id, host_id=host.id, status="success", opnsense_rule_uuid=live, last_payload=payload))
                on_firewall[host.name].append({
                    "uuid": live, "seq": 100 + 10 * len(on_firewall[host.name]), "action": rule.action, "interface": rule.interface,
                    "proto": rule.protocol, "src": rule.source_net, "dst": "any", "dport": rule.destination_port,
                    "description": rule.description,
                })

        for i in range(1, 201):
            targets = random.sample(hosts, 5)
            alias = FirewallAlias(name=f"lt_alias_{i:03d}", type="host", content="\n".join(f"10.99.{i % 250}.{k}" for k in range(1, 11)),
                                  description=f"Load alias {i}", targets=targets, groups=[], categories=[])
            db.add(alias)
            await db.flush()
            for host in targets:
                db.add(AliasDeployment(alias_id=alias.id, host_id=host.id, status="success", opnsense_alias_uuid=str(uuid.uuid4())))
        await db.commit()
        for name, rows in on_firewall.items():
            admin_call("/_admin/rules", {name: rows})
        host_ids = [str(h.id) for h in hosts]

    now = datetime.now(timezone.utc)
    ids = "ARRAY[" + ",".join(f"'{h}'::uuid" for h in host_ids) + "]"
    async with engine.begin() as conn:
        # log history: spread over the last 7 days (the default retention)
        for start in range(0, LOG_ENTRIES, 200_000):
            end = min(start + 200_000, LOG_ENTRIES)
            await conn.execute(text(f"""
                INSERT INTO firewall_log_entries (id, host_id, timestamp, action, interface, direction, protocol,
                    source_net, source_port, destination_net, destination_port, label, raw, digest)
                SELECT gen_random_uuid(), ({ids})[1 + (g % {FIREWALLS})], now() - (random() * interval '7 days'),
                    (ARRAY['pass','pass','block'])[1 + (g % 3)], (ARRAY['vtnet0','vtnet1'])[1 + (g % 2)], 'in',
                    (ARRAY['tcp','udp'])[1 + (g % 2)], '198.51.' || (g % 256) || '.' || (g % 254 + 1), ((g % 60000) + 1024)::text,
                    '10.20.' || (g % 8) || '.' || (g % 250 + 1), (ARRAY['22','53','80','443','3389','8080'])[1 + (g % 6)],
                    'Load test rule',
                    json_build_object('__digest__', md5(g::text), '__timestamp__', '2026-12-27T10:00:00', 'action', 'pass',
                        'interface', 'vtnet0', 'dir', 'in', 'protoname', 'tcp', 'src', '198.51.100.7', 'srcport', '40000',
                        'dst', '10.20.0.1', 'dstport', '443', 'label', 'Load test rule', 'rid', md5((g % 1000)::text),
                        'ipversion', '4', 'ttl', '63', 'id', g::text, 'length', '60', 'reason', 'match', 'rulenr', '12'),
                    md5(g::text)
                FROM generate_series({start + 1}, {end}) AS g"""))
        sample = json.dumps({
            "memory": {"total": "8589934592", "used": "3221225472", "arc": "0"},
            "disk": [{"device": "/dev/gpt/rootfs", "mountpoint": "/", "used_pct": 11}],
            "interfaces": {f"[{kind}] vtnet{i}": {"name": f"vtnet{i}", "flags": "0x8843", "mtu": 1500, "network": "<Link#1>",
                                                  "address": "bc:24:11:00:00:01", "received-packets": 123456789, "received-errors": 0,
                                                  "dropped-packets": 0, "received-bytes": 123456789012, "sent-packets": 98765432,
                                                  "send-errors": 0, "sent-bytes": 98765432101, "collisions": 0}
                           for i in range(10) for kind in ("Link", "IPv4", "IPv6")},
            "swap_used_pct": 0.0, "cpu_threads": 4,
            "gateways": [{"name": "WAN_GW", "status": "online", "state": "ok", "loss": 0.0, "delay": 1.2, "stddev": 0.1}],
            "services": {s: 1 for s in ("unbound", "dnsmasq", "ntpd", "openssh", "configd", "syslog-ng", "dpinger", "cron")},
            "denied": [], "ok": ["base", "cpu", "gateways", "services", "swap"],
        }).replace("'", "''")
        await conn.execute(text(f"""
            INSERT INTO host_resource_samples (id, host_id, sampled_at, mem_used_pct, load_avg_1m, disk_used_pct, raw)
            SELECT gen_random_uuid(), h, now() - (m * interval '1 minute'), 37.5, 0.35, 11, '{sample}'::json
            FROM unnest({ids}) AS h, generate_series(1, {SAMPLE_HOURS * 60}) AS m""".replace(":", "\\:")))
        await conn.execute(text(f"""
            INSERT INTO audit_events (id, created_at, correlation_id, actor, kind, action, status, entity_id, entity_name,
                host_id, host_name, message, details)
            SELECT gen_random_uuid(), now() - (random() * interval '90 days'), gen_random_uuid()\\:\\:text, 'admin',
                (ARRAY['rule','alias','host','auth'])[1 + (g % 4)], (ARRAY['create','edit','deploy','confirm'])[1 + (g % 4)],
                'success', gen_random_uuid()\\:\\:text, 'Load rule ' || (g % 1000), ({ids})[1 + (g % {FIREWALLS})]\\:\\:text,
                'fw' || (g % {FIREWALLS}), NULL, '{{}}'\\:\\:json
            FROM generate_series(1, {AUDIT}) AS g"""))
    async with engine.connect() as conn:
        raw = await conn.execution_options(isolation_level="AUTOCOMMIT")
        await raw.execute(text("VACUUM ANALYZE"))
    print(json.dumps({"firewalls": FIREWALLS, "rules": RULES, "rule_deployments": sum(len(rows) for rows in on_firewall.values()), "log_entries": LOG_ENTRIES,
                      "resource_samples": FIREWALLS * SAMPLE_HOURS * 60, "audit_events": AUDIT, "seconds": round((datetime.now(timezone.utc) - now).total_seconds())}))


if __name__ == "__main__":
    asyncio.run(main())
