"""Simulated OPNsense fleet for the load test (tools/loadtest/run.sh). One HTTPS server, many firewalls: the Host header
("fw07") picks the firewall. State and answer shapes come from tests/rule_cleanup_fake.py (the fake the backend tests use),
endpoints it does not know are answered here. Every answer is delayed like the PHP API of a real firewall (values taken from
the live measurements of docs/PLAN-1.48.md and the 1.48 lab); the network round trip itself is added by ``tc netem``.

Admin (no delay): POST /_admin/rules {host: [rows]}, POST /_admin/dead {"hosts": [...]}, GET /_admin/stats, POST /_admin/reset.
"""
import asyncio
import hashlib
import json
import os
import random
import sys
import time
from collections import Counter
from datetime import datetime, timezone

sys.path.insert(0, "/app")

import httpx  # noqa: E402
import uvicorn  # noqa: E402

from tests.rule_cleanup_fake import FakeFirewall, rule  # noqa: E402

# seconds of server-side work per call (first matching fragment wins)
LATENCY = [
    ("/filter/apply", 2.5), ("/alias/reconfigure", 3.5), ("/reconfigure", 1.5), ("/searchRule", 0.35),
    ("/alias/searchItem", 0.15), ("/firewall/log", 0.15), ("/core/service/search", 0.25), ("/trust/", 0.12),
    ("/addRule", 0.25), ("/setRule", 0.25), ("/delRule", 0.25), ("/moveRuleBefore", 0.25), ("/toggleRule", 0.25),
    ("/pf_statistics", 0.2), ("/rule_stats", 0.2), ("/interfacesInfo", 0.2), ("/diagnostics/", 0.06),
]
DEFAULT_LATENCY = 0.08
LOG_LINES_PER_SECOND = float(os.environ.get("LOG_LINES_PER_SECOND", "2"))

FLEET: dict[str, FakeFirewall] = {}
DEAD: set[str] = set()
STATS: Counter = Counter()
UNKNOWN: Counter = Counter()
LOG_STATE: dict[str, tuple[float, int]] = {}  # host -> (time of the newest line handed out, its sequence number)


def firewall(name: str) -> FakeFirewall:
    fw = FLEET.get(name)
    if fw is None:
        number = int("".join(c for c in name if c.isdigit()) or 0)
        role = ("MASTER" if number % 2 else "BACKUP") if number <= 20 else None
        fw = FLEET[name] = FakeFirewall(f"https://{name}:8443", role=role,
                                        rules=[rule("aaaaaaaa-0000-4000-8000-000000000001", 10, description="base")])
    return fw


def log_lines(name: str, limit: int, digest: str | None) -> list[dict]:
    now = time.time()
    last, seq = LOG_STATE.get(name, (now - 60, 0))
    count = limit if digest is None else min(limit, int((now - last) * LOG_LINES_PER_SECOND))
    if count <= 0:
        return []
    rids = [r["uuid"] for r in firewall(name).rules] or ["0"]
    rows = []
    for i in range(count):
        seq += 1
        ts = now - (count - i) / LOG_LINES_PER_SECOND
        rows.append({
            "__digest__": hashlib.md5(f"{name}:{seq}".encode()).hexdigest(),
            "__timestamp__": datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S"),
            "action": random.choice(["pass", "pass", "block"]), "interface": random.choice(["vtnet0", "vtnet1"]),
            "dir": "in", "protoname": random.choice(["tcp", "udp"]),
            "src": f"198.51.{random.randrange(256)}.{random.randrange(1, 255)}", "srcport": str(random.randrange(1024, 65000)),
            "dst": f"10.20.{random.randrange(8)}.{random.randrange(1, 255)}", "dstport": str(random.choice([22, 53, 80, 443, 3389, 8080])),
            "label": "Load test rule", "rid": random.choice(rids), "ipversion": "4", "ttl": "63", "id": str(seq),
            "length": "60", "reason": "match", "rulenr": "12", "subrulenr": "", "anchorname": "", "tos": "0x0",
        })
    LOG_STATE[name] = (now, seq)
    rows.reverse()
    return rows


def extra(name: str, path: str, query: dict) -> dict | list | None:
    """Endpoints the test fake does not know."""
    if path == "/diagnostics/firewall/log":
        return log_lines(name, int(query.get("limit", 200)), query.get("digest"))
    if path.endswith(("systemResources", "system_resources")):
        return {"memory": {"total": "8589934592", "used": str(random.randrange(2, 6) * 2**30), "arc": "0"}}
    if path.endswith(("systemTime", "system_time")):
        return {"uptime": "12 days", "datetime": "now", "loadavg": "0.35, 0.30, 0.28"}
    if path.endswith(("systemDisk", "system_disk")):
        return {"devices": [{"device": "/dev/gpt/rootfs", "type": "ufs", "blocks": "112G", "used": "11G", "available": "92G",
                             "used_pct": 11, "mountpoint": "/"},
                            {"device": "devfs", "type": "devfs", "blocks": "1.0K", "used": "1.0K", "available": "0B",
                             "used_pct": 100, "mountpoint": "/dev"}]}
    if path.endswith(("getInterfaceStatistics", "get_interface_statistics")):
        # the live answer has one entry per interface AND address family/link: a firewall with ten interfaces gives 30 entries
        stats = {}
        for i in range(10):
            for kind, address in (("Link", "bc:24:11:00:00:0" + str(i)), ("IPv4", f"10.20.{i}.1"), ("IPv6", f"fe80::{i}")):
                stats[f"[{kind}] vtnet{i} / {address}"] = {
                    "name": f"vtnet{i}", "flags": "0x8843", "mtu": 1500, "network": "<Link#1>", "address": address,
                    "received-packets": random.randrange(10**9), "received-errors": 0, "dropped-packets": 0,
                    "received-bytes": random.randrange(10**12), "sent-packets": random.randrange(10**9), "send-errors": 0,
                    "sent-bytes": random.randrange(10**12), "collisions": 0,
                }
        return {"statistics": stats}
    if path.endswith("system_swap"):
        return {"swap": [{"device": "/dev/da0p3", "total": "8388608", "used": "0"}]}
    if path.endswith("getCPUType"):
        return ["QEMU Virtual CPU (4 cores, 4 threads)"]
    if path == "/routes/gateway/status":
        return {"items": [{"name": "WAN_GW", "address": "203.0.113.1", "status": "none", "status_translated": "Online",
                           "loss": "0.0 %", "delay": "1.2 ms", "stddev": "0.1 ms"}]}
    if path == "/core/service/search":
        return {"rows": [{"id": s, "name": s, "description": s, "running": 1, "locked": 0} for s in
                         ("unbound", "dnsmasq", "ntpd", "openssh", "configd", "syslog-ng", "dpinger", "cron")]}
    if path == "/trust/cert/search":
        later = str(int(time.time()) + 300 * 86400)
        return {"rows": [{"uuid": f"c{i}", "refid": f"r{i}", "descr": f"cert {i}", "commonname": f"{name}.example",
                          "valid_from": "1700000000", "valid_to": later} for i in range(3)]}
    if path == "/firewall/category/searchItem" or path == "/firewall/category/search_item":
        return {"rows": []}
    if path == "/firewall/filter/get_interface_list":
        return {"interfaces": {"items": {"lan": "LAN", "wan": "WAN"}}}
    if path == "/firewall/filter/getRule":
        return {"rule": {"interface": {"lan": {"value": "LAN", "selected": 1}, "wan": {"value": "WAN", "selected": 0}},
                         "protocol": {"any": {"value": "any", "selected": 1}, "TCP": {"value": "TCP", "selected": 0},
                                      "UDP": {"value": "UDP", "selected": 0}}}}
    if path in ("/firewall/one_to_one/searchRule", "/firewall/source_nat/searchRule", "/firewall/npt/searchRule"):
        return {"rows": [], "total": 0}
    return None


async def read_body(receive) -> bytes:
    body = b""
    while True:
        message = await receive()
        body += message.get("body", b"")
        if not message.get("more_body"):
            return body


async def reply(send, status: int, payload: bytes):
    await send({"type": "http.response.start", "status": status,
                "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(payload)).encode())]})
    await send({"type": "http.response.body", "body": payload})


async def app(scope, receive, send):
    if scope["type"] != "http":
        return
    body = await read_body(receive)
    headers = dict(scope["headers"])
    name = headers.get(b"host", b"").decode().split(":")[0].split(".")[0]
    path, method = scope["path"], scope["method"]
    query_string = scope["query_string"].decode()

    if path.startswith("/_admin/"):
        data = json.loads(body) if body else {}
        if path == "/_admin/rules":
            for host, rows in data.items():
                firewall(host).rules = [rule(**row) for row in rows]
            return await reply(send, 200, b"{}")
        if path == "/_admin/dead":
            DEAD.clear()
            DEAD.update(data.get("hosts", []))
            return await reply(send, 200, b"{}")
        if path == "/_admin/reset":
            STATS.clear()
            UNKNOWN.clear()
            return await reply(send, 200, b"{}")
        return await reply(send, 200, json.dumps({"calls": dict(STATS), "unknown": dict(UNKNOWN)}).encode())

    api_path = path.removeprefix("/api")
    STATS[f"{method} {api_path.rsplit('/', 1)[0] if '/getRule/' in api_path or '/delRule/' in api_path or '/setRule/' in api_path else api_path}"] += 1
    if name in DEAD:
        await asyncio.sleep(90)  # longer than any timeout of the client
        return
    delay = next((value for fragment, value in LATENCY if fragment in api_path), DEFAULT_LATENCY)
    await asyncio.sleep(delay * random.uniform(0.8, 1.25))

    query = dict(httpx.QueryParams(query_string))
    answer = extra(name, api_path, query)
    if answer is not None:
        return await reply(send, 200, json.dumps(answer).encode())
    fw = firewall(name)
    request = httpx.Request(method, f"https://{name}:8443{path}" + (f"?{query_string}" if query_string else ""), content=body)
    try:
        response = fw.handle(request)
    except Exception as exc:  # noqa: BLE001
        return await reply(send, 500, json.dumps({"error": repr(exc)}).encode())
    fw.calls.clear()
    if response.status_code == 404:
        UNKNOWN[f"{method} {api_path}"] += 1
        return await reply(send, 200, b'{"rows": [], "total": 0, "status": "ok", "result": "saved"}')
    return await reply(send, response.status_code, response.content)


def make_certificate(directory: str) -> tuple[str, str]:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    cert_path, key_path = os.path.join(directory, "cert.pem"), os.path.join(directory, "key.pem")
    if not os.path.exists(cert_path):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)  # size of the OPNsense web certificate
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "OPNsense.localdomain")])
        now = datetime.now(timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
                .serial_number(x509.random_serial_number()).not_valid_before(now.replace(year=now.year - 1))
                .not_valid_after(now.replace(year=now.year + 1)).sign(key, hashes.SHA256()))
        with open(key_path, "wb") as fh:
            fh.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        with open(cert_path, "wb") as fh:
            fh.write(cert.public_bytes(serialization.Encoding.PEM))
    return cert_path, key_path


if __name__ == "__main__":
    cert, key = make_certificate("/certs")
    uvicorn.run(app, host="0.0.0.0", port=8443, ssl_certfile=cert, ssl_keyfile=key, log_level="warning", access_log=False)
