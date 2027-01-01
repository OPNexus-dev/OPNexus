#!/usr/bin/env python3
"""API response times against the running load-test stack (standard library only, run on the Docker host):
    LT_PORT=19730 LT_ADMIN_PASSWORD=... measure.py [api|bulk|all]
Prints JSON: per request p50/p95 in ms and the response size."""
import gzip
import http.cookiejar
import json
import os
import statistics
import sys
import time
import urllib.error
import urllib.request

BASE = f"http://127.0.0.1:{os.environ.get('LT_PORT', '19730')}"
jar = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))


def call(path, data=None, method=None, timeout=600):
    headers = {"Accept-Encoding": "gzip", "Origin": BASE}
    body = None
    if data is not None:
        body, headers["Content-Type"] = json.dumps(data).encode(), "application/json"
    request = urllib.request.Request(BASE + path, data=body, headers=headers, method=method)
    started = time.perf_counter()
    try:
        with opener.open(request, timeout=timeout) as response:
            raw, status, encoding = response.read(), response.status, response.headers.get("Content-Encoding")
    except urllib.error.HTTPError as exc:
        raw, status, encoding = exc.read(), exc.code, exc.headers.get("Content-Encoding")
    elapsed = (time.perf_counter() - started) * 1000
    plain = gzip.decompress(raw) if encoding == "gzip" else raw
    return status, elapsed, len(raw), len(plain), plain


def login():
    status, *_, body = call("/api/auth/login", {"username": "admin", "password": os.environ["LT_ADMIN_PASSWORD"]})
    if status != 200:
        raise SystemExit(f"login failed: {status} {body[:200]}")


def api():
    host = json.loads(call("/api/hosts")[4])[0]["id"]
    rule = json.loads(call("/api/rules")[4])[0]["id"]
    paths = [
        "/api/auth/me", "/api/hosts", "/api/dashboard", "/api/rules", "/api/rules/usage", "/api/aliases", "/api/groups",
        "/api/search?q=load", "/api/search?q=10.20", "/api/search?q=web", "/api/logs?limit=50", "/api/logs?limit=50&offset=5000",
        f"/api/logs?limit=50&host_id={host}", "/api/logs?limit=50&q=198.51.7", "/api/logs?limit=50&action=block",
        "/api/logs?limit=50&src=198.51.7.8", "/api/logs/stats", "/api/logs/filter-options", "/api/logs/settings",
        "/api/audit?limit=50", "/api/metrics", f"/api/hosts/{host}", f"/api/hosts/{host}/live-rules",
        f"/api/hosts/{host}/resource-samples?since_hours=24", f"/api/hosts/{host}/resource-samples?since_hours=24&raw=false", "/api/cluster/carp-events", f"/api/rules/{rule}/preview",
    ]
    report = {}
    for path in paths:
        times, status, wire, size = [], 0, 0, 0
        for i in range(int(os.environ.get("LT_REPEAT", "7"))):
            status, elapsed, wire, size, body = call(path)
            times.append(elapsed)
            if status != 200 or elapsed > 15000:
                break
        label = path.replace(host, "<host>").replace(rule, "<rule>")
        report[label] = {"status": status, "p50_ms": round(statistics.median(times)), "max_ms": round(max(times)),
                         "bytes": size, "gzip_bytes": wire}
        print(f"  {status} {label}: p50 {report[label]['p50_ms']} ms, max {report[label]['max_ms']} ms, {size} B", file=sys.stderr)

    # concurrency: 10 users opening the dashboard / rule list at the same time
    from concurrent.futures import ThreadPoolExecutor
    for path in ("/api/hosts", "/api/rules", "/api/dashboard", "/api/logs?limit=50"):
        with ThreadPoolExecutor(10) as pool:
            started = time.perf_counter()
            results = list(pool.map(lambda _: call(path), range(30)))
            wall = time.perf_counter() - started
        report[f"30x (10 parallel) {path}"] = {"p50_ms": round(statistics.median(r[1] for r in results)),
                                               "max_ms": round(max(r[1] for r in results)), "req_per_s": round(30 / wall, 1),
                                               "errors": sum(r[0] != 200 for r in results)}
        print(f"  30x {path}: {report[f'30x (10 parallel) {path}']}", file=sys.stderr)
    return report


def bulk():
    rules = json.loads(call("/api/rules")[4])
    rules.sort(key=lambda r: r["description"])
    report = {}
    for count, offset in ((1, 0), (10, 10), (50, 100)):
        chosen = rules[offset:offset + count]
        marker = str(int(time.time()))[-5:]
        items, preview_ms = [], []
        for rule in chosen:
            body = {k: rule[k] for k in ("description", "interface", "direction", "ipprotocol", "protocol", "action", "source_net",
                                         "source_port", "destination_net", "destination_port", "enabled", "log", "placement",
                                         "target_host_ids", "target_group_ids")}
            body["description"] = f"{rule['description'][:14]} r{marker}"
            body["expected_updated_at"] = rule["updated_at"]
            status, _, _, _, answer = call(f"/api/rules/{rule['id']}", body, "PUT")
            if status != 200:
                raise SystemExit(f"edit failed {status} {answer[:300]}")
            status, elapsed, _, _, answer = call(f"/api/rules/{rule['id']}/preview")
            preview_ms.append(elapsed)
            items.append({"rule_id": rule["id"], "preview_token": json.loads(answer)["token"], "acknowledge_management_risk": True})
        status, elapsed, _, _, answer = call("/api/rules/bulk/deploy", {"items": items})
        result = json.loads(answer)
        states = [r["status"] for r in result.get("results", [])]
        entry = {"deploy_status": status, "deploy_s": round(elapsed / 1000, 1), "preview_p50_ms": round(statistics.median(preview_ms)),
                 "results": {s: states.count(s) for s in set(states)}}
        status, elapsed, _, _, answer = call("/api/rules/bulk/confirm", {"rule_ids": [r["id"] for r in chosen]})
        entry["confirm_s"], entry["confirm_status"] = round(elapsed / 1000, 1), status
        report[f"bulk {count} rules"] = entry
        print(f"  bulk {count}: {entry}", file=sys.stderr)
    return report


if __name__ == "__main__":
    login()
    mode = sys.argv[1] if len(sys.argv) > 1 else "api"
    out = {}
    if mode in ("api", "all"):
        out["api"] = api()
    if mode in ("bulk", "all"):
        out["bulk"] = bulk()
    print(json.dumps(out, indent=1))
