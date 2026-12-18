"""Plugin inventory (A6a) and IDS status (A6b), 1.46 package P2: read only, per-part states, pair comparison, rights missing.

Mock answers are built from the OPNsense core source (FirmwareController::infoAction, IDS Api controllers), not captured live: the answer shapes are
marked UNCHECKED in the services and listed under "Live zu prüfen" in the report of the package.
"""
import json
from datetime import datetime, timedelta

import httpx
import pytest

from app.services import ids_status_service as ids, plugin_inventory_service as plugins
from app.services.plugin_inventory_service import Entry, Read

INFO = "/core/firmware/info"
SERVICE, GENERAL, RULESETS, POLICIES, RULES = (
    "/ids/service/status", "/ids/settings/get", "/ids/settings/listRulesets", "/ids/settings/searchPolicy", "/ids/settings/searchInstalledRules")
CRON = "/cron/settings/searchJobs"
FORBIDDEN = httpx.Response(403, json={"errorMessage": "Forbidden"})
MISSING = httpx.Response(404, json={"errorMessage": "Endpoint not found"})


@pytest.fixture(autouse=True)
def _fresh_caches():
    for module in (plugins, ids):
        module._cache.clear()
    plugins._fresh_claims.clear()
    yield
    for module in (plugins, ids):
        module._cache.clear()
    plugins._fresh_claims.clear()


@pytest.fixture(autouse=True)
def _vip(respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))


async def _host(client, name, base, cluster=None):
    body = {"name": name, "base_url": base, "api_key": "k", "api_secret": "s", "verify_tls": False}
    if cluster:
        body["cluster_name"] = cluster
    r = await client.post("/api/hosts", json=body)
    assert r.status_code == 201, r.text
    return r.json()["id"]


def _plugin(name, version="1.0", installed="1", configured="1", locked="0", comment="a plugin", repository="OPNsense", **over) -> dict:
    row = {"name": name, "version": version, "comment": comment, "flatsize": "1.2MiB", "locked": locked, "automatic": "0", "license": "BSD2CLAUSE",
           "repository": repository, "origin": f"opnsense/{name}", "provided": "1", "installed": installed, "configured": configured,
           "path": f"{repository}/opnsense/{name}", "tier": "2"}
    row.update(over)
    return row


def _info(*rows, with_plugin_list=True) -> dict:
    data = {"product_id": "opnsense", "product_version": "26.7.10", "package": [_plugin("os-x"), {"name": "opnsense", "installed": "1"}], "changelog": [], "product": {}}
    if with_plugin_list:
        data["plugin"] = list(rows)
    return data


def _serve(respx_mock, base, answers) -> dict:
    routes = {}
    for path, reply in answers.items():
        method = respx_mock.post if path == RULES else respx_mock.get
        routes[path] = method(f"{base}/api{path}").mock(return_value=reply if isinstance(reply, httpx.Response) else httpx.Response(200, json=reply))
    return routes


def _read(host_id, name, cluster, *entries, status="ok") -> Read:
    return Read(host_id=host_id, host_name=name, cluster_name=cluster, status=status, entries={e.name: e for e in entries})


def _e(name, version="1.0", installed=True, locked=False) -> Entry:
    return Entry(name=name, version=version if installed else "", installed=installed, configured=True, locked=locked)


# ── plugin parser ────────────────────────────────────────────────────────────────────────────────────────────────

def test_parse_keeps_installed_and_configured_and_drops_the_merely_available():
    info = _info(_plugin("os-haproxy", "4.6_1", locked="1"), _plugin("os-frr", installed="0", configured="0"),
                 _plugin("os-gone", "N/A", installed="0", configured="1", comment="N/A", repository="N/A"))
    got = plugins.parse_plugins(info)
    assert set(got) == {"os-haproxy", "os-gone"}
    assert (got["os-haproxy"].version, got["os-haproxy"].installed, got["os-haproxy"].locked, got["os-haproxy"].repository) == ("4.6_1", True, True, "OPNsense")
    assert (got["os-gone"].installed, got["os-gone"].configured, got["os-gone"].version, got["os-gone"].comment) == (False, True, "", "")


def test_parse_falls_back_to_the_package_list_without_a_plugin_list():
    info = _info(with_plugin_list=False)
    info["package"] = [_plugin("os-acme-client", "4.9"), _plugin("os-frr", installed="0", configured="0"), _plugin("opnsense-update", "1")]
    assert set(plugins.parse_plugins(info)) == {"os-acme-client"}


@pytest.mark.parametrize("answer", [None, [], "x", {}, {"plugin": "x"}, {"package": {"a": 1}}])
def test_parse_gives_none_for_an_unusable_answer(answer):
    assert plugins.parse_plugins(answer) is None


def test_parse_ignores_broken_rows_and_caps_the_list():
    info = {"plugin": [1, "a", {"name": ""}, {"name": "N/A", "installed": "1"}] + [_plugin(f"os-p{i}") for i in range(plugins.MAX_PLUGINS + 20)]}
    assert len(plugins.parse_plugins(info)) == plugins.MAX_PLUGINS


# ── plugin comparison ────────────────────────────────────────────────────────────────────────────────────────────

def _flags(rows):
    return {r.name: r.flags for r in rows}


def test_a_plugin_missing_on_the_partner_is_flagged_and_listed_as_a_pair_finding():
    a = _read("a", "fw-a", "pair", _e("os-isc-dhcp"), _e("os-acme"))
    b = _read("b", "fw-b", "pair", _e("os-acme"))
    rows, findings = plugins.compare([a, b])
    assert _flags(rows) == {"os-acme": [], "os-isc-dhcp": ["pair_missing"]}
    [f] = findings
    assert (f.cluster_name, f.kind, f.plugin) == ("pair", "missing", "os-isc-dhcp")
    assert {h.host_name: h.state for h in f.hosts} == {"fw-a": "installed", "fw-b": "absent"}
    assert rows[1].cells["b"].state == "absent"


def test_a_different_version_or_lock_inside_the_pair_is_flagged_and_equal_nodes_are_not():
    a = _read("a", "fw-a", "pair", _e("os-v", "2.0"), _e("os-l", locked=True), _e("os-same", "3"))
    b = _read("b", "fw-b", "pair", _e("os-v", "2.1"), _e("os-l"), _e("os-same", "3"))
    rows, findings = plugins.compare([a, b])
    assert _flags(rows) == {"os-l": ["pair_locked"], "os-same": [], "os-v": ["pair_version"]}
    assert sorted((f.kind, f.plugin) for f in findings) == [("locked", "os-l"), ("version", "os-v")]


def test_a_plugin_missing_on_a_firewall_outside_any_pair_is_no_deviation_but_a_fleet_version_spread_is():
    a, b, c = _read("a", "fw-a", None, _e("os-x", "1")), _read("b", "fw-b", None), _read("c", "fw-c", "solo", _e("os-x", "2"))
    rows, findings = plugins.compare([a, b, c])
    assert _flags(rows) == {"os-x": ["fleet_version"]} and findings == []      # a cluster of one node is no pair


def test_a_pair_version_difference_is_not_reported_twice_as_a_fleet_difference():
    rows, _ = plugins.compare([_read("a", "fw-a", "pair", _e("os-v", "1")), _read("b", "fw-b", "pair", _e("os-v", "2"))])
    assert _flags(rows) == {"os-v": ["pair_version"]}


def test_a_plugin_that_the_configuration_lists_but_is_not_installed_is_flagged():
    rows, _ = plugins.compare([_read("a", "fw-a", None, _e("os-gone", installed=False))])
    assert _flags(rows) == {"os-gone": ["configured_missing"]} and rows[0].cells["a"].state == "configured_missing"


def test_an_unreadable_node_makes_the_pair_not_comparable_and_gets_no_verdict():
    a = _read("a", "fw-a", "pair", _e("os-x"))
    b = _read("b", "fw-b", "pair", status="forbidden")
    rows, findings = plugins.compare([a, b])
    assert _flags(rows) == {"os-x": []}                         # one readable node: nothing to compare against, and no false "missing"
    assert rows[0].cells["b"].state == "unknown"
    [f] = findings
    assert (f.kind, f.plugin, [h.host_id for h in f.hosts]) == ("unreadable", "", ["b"])


def test_three_nodes_one_without_the_plugin_is_one_finding_listing_all_three():
    reads = [_read(i, f"fw-{i}", "trio", *([_e("os-x")] if i != "c" else [])) for i in "abc"]
    _, findings = plugins.compare(reads)
    assert [f.kind for f in findings] == ["missing"] and len(findings[0].hosts) == 3


# ── plugin routes ────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_the_fleet_route_shows_the_matrix_and_the_pair_deviation_and_only_reads(client, respx_mock):
    ids_a = await _host(client, "fw-pa", "https://198.51.100.201", "pair-x")
    ids_b = await _host(client, "fw-pb", "https://198.51.100.202", "pair-x")
    await _host(client, "fw-pc", "https://198.51.100.203")
    _serve(respx_mock, "https://198.51.100.201", {INFO: _info(_plugin("os-isc-dhcp", "1.0"), _plugin("os-acme-client", "4.9"))})
    _serve(respx_mock, "https://198.51.100.202", {INFO: _info(_plugin("os-acme-client", "4.9"))})
    _serve(respx_mock, "https://198.51.100.203", {INFO: _info(_plugin("os-acme-client", "4.9"))})
    before = len(respx_mock.calls)
    r = await client.get("/api/plugins/fleet")
    assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
    body = r.json()
    assert [h["host_name"] for h in body["hosts"]] == ["fw-pa", "fw-pb", "fw-pc"] and all(h["status"] == "ok" for h in body["hosts"])
    assert body["privilege"] == "page-system-firmware-manualupdate"
    rows = {p["name"]: p for p in body["plugins"]}
    assert rows["os-isc-dhcp"]["flags"] == ["pair_missing"] and rows["os-acme-client"]["flags"] == []
    assert rows["os-isc-dhcp"]["cells"][ids_b]["state"] == "absent" and rows["os-isc-dhcp"]["cells"][ids_a]["version"] == "1.0"
    [finding] = body["findings"]
    assert (finding["cluster_name"], finding["kind"], finding["plugin"]) == ("pair-x", "missing", "os-isc-dhcp")
    assert {c.request.method for c in respx_mock.calls[before:]} == {"GET"}
    assert [c.request.url.path for c in respx_mock.calls[before:]] == ["/api/core/firmware/info"] * 3


@pytest.mark.asyncio
async def test_a_missing_privilege_is_its_own_state_with_the_privilege_named_and_the_rest_still_shows(client, respx_mock):
    await _host(client, "fw-fa", "https://198.51.100.204", "pair-f")
    await _host(client, "fw-fb", "https://198.51.100.205", "pair-f")
    _serve(respx_mock, "https://198.51.100.204", {INFO: _info(_plugin("os-x"))})
    _serve(respx_mock, "https://198.51.100.205", {INFO: FORBIDDEN})
    body = (await client.get("/api/plugins/fleet")).json()
    states = {h["host_name"]: (h["status"], h["privilege"]) for h in body["hosts"]}
    assert states == {"fw-fa": ("ok", None), "fw-fb": ("forbidden", "page-system-firmware-manualupdate")}
    assert [f["kind"] for f in body["findings"]] == ["unreadable"] and body["findings"][0]["hosts"][0]["host_name"] == "fw-fb"
    assert [p["flags"] for p in body["plugins"]] == [[]]


@pytest.mark.asyncio
@pytest.mark.parametrize("reply", [MISSING, httpx.Response(500, text="boom"), httpx.Response(200, json={"hello": 1}), httpx.Response(200, json=[1])])
async def test_an_unknown_endpoint_an_error_or_a_broken_answer_is_unavailable_not_forbidden(client, respx_mock, reply):
    await _host(client, "fw-ua", "https://198.51.100.206")
    _serve(respx_mock, "https://198.51.100.206", {INFO: reply})
    [h] = (await client.get("/api/plugins/fleet")).json()["hosts"]
    assert (h["status"], h["privilege"]) == ("unavailable", None)


@pytest.mark.asyncio
@pytest.mark.parametrize("reply, reason", [
    (httpx.ReadTimeout("slow"), "timeout"),                    # reached, but `info` waits for the package mirror (live test B: no DNS on the firewall)
    (httpx.ConnectTimeout("no route"), "connect"),
    (httpx.ConnectError("refused"), "connect"),
    (httpx.Response(500, text="boom"), "http"),
    (MISSING, "http"),
    (httpx.Response(200, json={"hello": 1}), "unusable"),
])
async def test_an_unreadable_firewall_says_why(client, respx_mock, reply, reason):
    await _host(client, "fw-why", "https://198.51.100.230")
    route = respx_mock.get("https://198.51.100.230/api" + INFO)
    route.mock(side_effect=reply) if isinstance(reply, Exception) else route.mock(return_value=reply)
    [h] = (await client.get("/api/plugins/fleet")).json()["hosts"]
    assert (h["status"], h["reason"]) == ("unavailable", reason)


@pytest.mark.asyncio
async def test_a_readable_and_a_forbidden_firewall_carry_no_reason(client, respx_mock):
    await _host(client, "fw-r1", "https://198.51.100.231")
    await _host(client, "fw-r2", "https://198.51.100.232")
    _serve(respx_mock, "https://198.51.100.231", {INFO: _info(_plugin("os-x"))})
    _serve(respx_mock, "https://198.51.100.232", {INFO: FORBIDDEN})
    assert [(h["status"], h["reason"]) for h in (await client.get("/api/plugins/fleet")).json()["hosts"]] == [("ok", None), ("forbidden", None)]


@pytest.mark.asyncio
async def test_the_cluster_filter_the_switched_off_firewalls_and_the_cache(client, respx_mock):
    await _host(client, "fw-ca", "https://198.51.100.207", "pair-c")
    await _host(client, "fw-cb", "https://198.51.100.208", "other")
    off = await _host(client, "fw-cc", "https://198.51.100.209", "pair-c")
    assert (await client.patch(f"/api/hosts/{off}", json={"enabled": False})).status_code == 200
    routes = _serve(respx_mock, "https://198.51.100.207", {INFO: _info(_plugin("os-x"))})
    other = _serve(respx_mock, "https://198.51.100.208", {INFO: _info(_plugin("os-x"))})
    off_routes = _serve(respx_mock, "https://198.51.100.209", {INFO: _info(_plugin("os-x"))})
    body = (await client.get("/api/plugins/fleet", params={"cluster": "pair-c"})).json()
    assert [h["host_name"] for h in body["hosts"]] == ["fw-ca"]
    assert (routes[INFO].call_count, other[INFO].call_count, off_routes[INFO].call_count) == (1, 0, 0)
    await client.get("/api/plugins/fleet", params={"cluster": "pair-c"})
    assert routes[INFO].call_count == 1                                         # cached
    await client.get("/api/plugins/fleet", params={"cluster": "pair-c", "fresh": 1})
    assert routes[INFO].call_count == 2                                         # refresh reads again
    await client.get("/api/plugins/fleet", params={"cluster": "pair-c", "fresh": 1})
    assert routes[INFO].call_count == 2                                         # a second refresh within 30 s is answered from the cache, no error


@pytest.mark.asyncio
async def test_a_failed_read_is_retried_sooner_than_a_good_one(client, respx_mock, monkeypatch):
    await _host(client, "fw-ra", "https://198.51.100.210")
    routes = _serve(respx_mock, "https://198.51.100.210", {INFO: FORBIDDEN})
    clock = [1000.0]
    monkeypatch.setattr(plugins, "_now", lambda: clock[0])
    monkeypatch.setattr(plugins.time, "monotonic", lambda: clock[0])
    await client.get("/api/plugins/fleet")
    clock[0] += 30
    await client.get("/api/plugins/fleet")
    assert routes[INFO].call_count == 1
    clock[0] += 40                                                              # 70 s: past the 60 s a failure is kept
    await client.get("/api/plugins/fleet")
    assert routes[INFO].call_count == 2


@pytest.mark.asyncio
async def test_the_routes_need_hosts_read_and_nothing_else_than_a_session(anon_client):
    assert (await anon_client.get("/api/plugins/fleet")).status_code in (401, 403)
    assert (await anon_client.get("/api/ids/fleet")).status_code in (401, 403)


# ── IDS parsers ──────────────────────────────────────────────────────────────────────────────────────────────────

def _opt(selected: str | None, **choices) -> dict:
    return {k: {"value": v, "selected": 1 if k == selected else 0} for k, v in choices.items()}


def _general(enabled="1", mode="pcap", interfaces=("wan",), **over) -> dict:
    general = {"enabled": enabled, "mode": _opt(mode, pcap="PCAP live mode (IDS)", netmap="Netmap (IPS)", divert="Divert (IPS)"), "promisc": "0",
               "interfaces": {k: {"value": k.upper(), "selected": 1 if k in interfaces else 0} for k in ("wan", "lan", "opt1")},
               "MPMAlgo": _opt("hs", ac="Aho-Corasick", hs="Vectorscan"), "detect": {"Profile": _opt("medium", low="Low", medium="Medium", high="High")},
               "UpdateCron": {"": {"value": "", "selected": 0}, "7e1b": {"value": "IDS rule updates", "selected": 1}}, "homenet": "10.0.0.0/8"}
    general.update(over)
    return {"ids": {"general": general}}


def _ruleset(filename, enabled="1", modified="2026/12/15 3:07", description=None) -> dict:
    return {"description": description or filename, "filename": filename, "documentation_url": "https://example.test", "modified_local": modified, "enabled": enabled}


def _recent() -> str:
    return (datetime.now() - timedelta(hours=30)).strftime("%Y/%m/%d %H:%M").replace(" 0", " ")


def _policy(enabled="1", new_action="alert", **over) -> dict:
    return {"uuid": "u", "enabled": enabled, "prio": "0", "action": "alert,drop", "rulesets": "abuse", "new_action": new_action, "description": "p", **over}


def test_general_settings_are_read_by_name_and_the_mode_decides_ids_or_ips():
    got = ids.parse_general(_general())
    assert (got["enabled"], got["mode"], got["mode_name"], got["interfaces"], got["pattern_matcher"], got["detect_profile"], got["update_scheduled"], got["update_job"]) == (
        True, "ids", "pcap", ["WAN"], "Vectorscan", "Medium", None, "7e1b"), "a linked job is no schedule yet: the job's own switch decides (parse_update_job)"
    assert ids.parse_general(_general(mode="netmap"))["mode"] == "ips" and ids.parse_general(_general(mode="divert"))["mode"] == "ips"
    assert ids.parse_general(_general(enabled="0", mode=None))["mode"] == "unknown"
    assert ids.parse_general(_general(UpdateCron={"": {"value": "", "selected": 1}}))["update_scheduled"] is False
    assert ids.parse_general({"ids": {"general": {k: v for k, v in _general()["ids"]["general"].items() if k != "UpdateCron"}}})["update_scheduled"] is None
    for broken in (None, [], {"ids": 5}, {"ids": {"general": []}}):
        assert ids.parse_general(broken) is None


def test_rulesets_policies_and_totals_are_read_defensively():
    sets = ids.parse_rulesets({"rows": [_ruleset("abuse.rules", description="Abuse"), _ruleset("x.rules", enabled="0", modified=None), {"filename": ""}, 5]})
    assert [(r.name, r.filename, r.enabled, r.updated) for r in sets] == [("Abuse", "abuse.rules", True, "2026-12-15 03:07"), ("x.rules", "x.rules", False, None)]
    assert ids.parse_policies({"rows": [_policy(), _policy(new_action="drop"), _policy(enabled="0", new_action="drop")]}) == (3, 2, 1)
    assert ids.parse_policies({"rows": []}) == (0, 0, 0) and ids.parse_policies({"rows": "x"}) is None and ids.parse_policies(None) is None
    assert ids.parse_total({"total": 41233}) == 41233 and ids.parse_total({"total": "x"}) is None and ids.parse_total({"total": True}) is None
    assert ids.parse_service({"status": "running"}) == "running" and ids.parse_service({"status": "odd"}) == "unknown" and ids.parse_service({}) is None


# ── IDS route ────────────────────────────────────────────────────────────────────────────────────────────────────

def _ids_answers(**over) -> dict:
    answers = {SERVICE: {"status": "running", "widget": {}}, GENERAL: _general(),
               RULESETS: {"rows": [_ruleset("abuse.rules", modified=_recent()), _ruleset("emerging.rules", modified=_recent()), _ruleset("off.rules", enabled="0", modified=None)],
                          "rowCount": 3, "total": 3, "current": 1},
               POLICIES: {"rows": [_policy(), _policy(new_action="drop")], "rowCount": 2, "total": 2, "current": 1},
               RULES: {"rows": [{"sid": 1}], "rowCount": 1, "total": 41233, "current": 1},
               CRON: {"rows": [{"uuid": "other", "enabled": "1"}, {"uuid": "7e1b", "enabled": "1", "description": "IDS rule updates"}], "rowCount": 2, "total": 2, "current": 1}}
    answers.update(over)
    return answers


@pytest.mark.asyncio
async def test_the_ids_route_reads_every_part_and_asks_one_search_for_the_rule_count(client, respx_mock):
    base = "https://198.51.100.211"
    await _host(client, "fw-i1", base)
    routes = _serve(respx_mock, base, _ids_answers())
    r = await client.get("/api/ids/fleet")
    assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
    body = r.json()
    assert body["privilege"] == "page-services-ids" and body["stale_days"] == 7 and body["findings"] == []
    [h] = body["hosts"]
    assert h["status"] == "ok" and h["sections"] == {"service": "ok", "settings": "ok", "rulesets": "ok", "policies": "ok", "rules": "ok"}
    assert (h["service"], h["enabled"], h["mode"], h["mode_name"], h["interfaces"]) == ("running", True, "ids", "pcap", ["WAN"])
    assert (h["rulesets_total"], h["rulesets_enabled"], h["rulesets_not_downloaded"], h["rules_age_days"]) == (3, 2, 0, 1)
    assert (h["rules_enabled"], h["policies_total"], h["policies_enabled"], h["policies_drop"]) == (41233, 2, 2, 1)
    assert [x["filename"] for x in h["rulesets"]][:2] == ["abuse.rules", "emerging.rules"]       # enabled sets first
    # the only POST is the search with one row and the metadata filter; nothing else leaves the OPNexus server
    post = routes[RULES].calls.last.request
    assert json.loads(post.content) == {"current": 1, "rowCount": 1, "status": "enabled"}
    assert {c.request.method + " " + c.request.url.path for c in respx_mock.calls if "/ids/" in c.request.url.path} == {
        "GET /api/ids/service/status", "GET /api/ids/settings/get", "GET /api/ids/settings/listRulesets", "GET /api/ids/settings/searchPolicy",
        "POST /api/ids/settings/searchInstalledRules"}


def test_the_update_job_counts_only_when_it_is_switched_on():
    """F-C3 (live 1.46 C): the first reconfigure links the cron job and leaves it OFF, the page said "scheduled" for the link alone."""
    rows = lambda *r: {"rows": list(r)}      # noqa: E731
    assert ids.parse_update_job(rows({"uuid": "7e1b", "enabled": "1"}), "7e1b") is True
    assert ids.parse_update_job(rows({"uuid": "7e1b", "enabled": "0"}), "7e1b") is False
    assert ids.parse_update_job(rows({"uuid": "x", "enabled": "1"}), "7e1b") is None, "the job is not in the list: not known"
    for broken in (None, [], {}, {"rows": "x"}):
        assert ids.parse_update_job(broken, "7e1b") is None


@pytest.mark.asyncio
@pytest.mark.parametrize("n,cron,expected", [
    (0, {"rows": [{"uuid": "7e1b", "enabled": "1"}]}, True),
    (1, {"rows": [{"uuid": "7e1b", "enabled": "0"}]}, False),
    (2, {"rows": [{"uuid": "elsewhere", "enabled": "1"}]}, None),
    (3, FORBIDDEN, None),
    (4, MISSING, None),
    (5, httpx.Response(500, text="x"), None),
])
async def test_the_schedule_is_read_from_the_cron_job_not_from_the_link(client, respx_mock, n, cron, expected):
    base = f"https://198.51.100.{230 + n}"
    await _host(client, f"fw-cron{n}", base)
    _serve(respx_mock, base, _ids_answers(**{CRON: cron}))
    [h] = (await client.get("/api/ids/fleet")).json()["hosts"]
    assert h["update_scheduled"] is expected
    assert h["status"] == "ok" and h["sections"] == {"service": "ok", "settings": "ok", "rulesets": "ok", "policies": "ok", "rules": "ok"}, "the cron list is no section"
    assert h["privilege"] is None, "a cron list the user may not read is no missing IDS right"


@pytest.mark.asyncio
@pytest.mark.parametrize("n,reply,reason", [
    (0, httpx.ReadTimeout("rebuilding the rule cache"), "timeout"),
    (1, httpx.Response(500, text="boom"), "http"),
    (2, httpx.Response(200, json=[1, 2]), "unusable"),
])
async def test_a_part_that_did_not_answer_makes_the_answer_partial_with_its_reason(client, respx_mock, n, reply, reason):
    """F-C4 (live 1.46 C): `settings/get` rebuilds the rule cache after the rule files changed (18 s), the 10 s limit struck, the parts settings and rules were
    empty and the state stayed a plain "ok"."""
    base = f"https://198.51.100.{240 + n}"
    await _host(client, f"fw-part{n}", base)
    routes = _serve(respx_mock, base, _ids_answers(**{GENERAL: httpx.Response(200)}))
    route = respx_mock.get(f"{base}/api{GENERAL}")
    route.mock(side_effect=reply) if isinstance(reply, Exception) else route.mock(return_value=reply)
    [h] = (await client.get("/api/ids/fleet")).json()["hosts"]
    assert h["status"] == "ok" and h["partial"] is True
    assert h["sections"]["settings"] == "unavailable" and h["sections"]["rules"] == "skipped"
    assert h["reasons"] == {"settings": reason}
    assert (h["enabled"], h["mode"], h["rules_enabled"], h["update_scheduled"]) == (None, None, None, None)
    assert (h["rulesets_total"], h["policies_total"]) == (3, 2), "the parts that answered are shown"
    assert routes[RULES].call_count == 0 and routes[CRON].call_count == 0


@pytest.mark.asyncio
async def test_a_complete_answer_is_not_partial_and_a_refused_part_is_not_a_timeout(client, respx_mock):
    base = "https://198.51.100.246"
    await _host(client, "fw-part-ok", base)
    _serve(respx_mock, base, _ids_answers())
    [h] = (await client.get("/api/ids/fleet")).json()["hosts"]
    assert (h["partial"], h["reasons"]) == (False, {})
    base = "https://198.51.100.247"
    await _host(client, "fw-part-403", base)
    _serve(respx_mock, base, _ids_answers(**{POLICIES: FORBIDDEN}))
    h = [x for x in (await client.get("/api/ids/fleet")).json()["hosts"] if x["host_name"] == "fw-part-403"][0]
    assert (h["partial"], h["reasons"], h["sections"]["policies"]) == (False, {}, "forbidden"), "right missing has its own display"


@pytest.mark.asyncio
async def test_a_partial_answer_is_kept_for_a_minute_like_a_failure_not_for_five(client, respx_mock, monkeypatch):
    base = "https://198.51.100.248"
    await _host(client, "fw-part-ttl", base)
    routes = _serve(respx_mock, base, _ids_answers())
    respx_mock.get(f"{base}/api{GENERAL}").mock(side_effect=httpx.ReadTimeout("slow"))
    clock = [1000.0]
    from app.services import plugin_inventory_service as shared
    monkeypatch.setattr(shared, "_now", lambda: clock[0])
    await client.get("/api/ids/fleet")
    clock[0] += 30
    await client.get("/api/ids/fleet")
    assert routes[SERVICE].call_count == 1, "within 60 s the cache answers"
    clock[0] += 40
    await client.get("/api/ids/fleet")
    assert routes[SERVICE].call_count == 2, "after 60 s a partial answer is read again (a complete one would be kept for 300 s)"


@pytest.mark.asyncio
async def test_without_a_linked_job_the_schedule_is_none_and_the_cron_list_is_not_asked(client, respx_mock):
    base = "https://198.51.100.251"
    await _host(client, "fw-cron-none", base)
    routes = _serve(respx_mock, base, _ids_answers(**{GENERAL: _general(UpdateCron={"": {"value": "", "selected": 1}})}))
    [h] = (await client.get("/api/ids/fleet")).json()["hosts"]
    assert h["update_scheduled"] is False and routes[CRON].call_count == 0


@pytest.mark.asyncio
async def test_ids_off_skips_the_rule_count_and_asks_no_search(client, respx_mock):
    base = "https://198.51.100.212"
    await _host(client, "fw-i2", base)
    routes = _serve(respx_mock, base, _ids_answers(**{GENERAL: _general(enabled="0"), SERVICE: {"status": "disabled"}}))
    [h] = (await client.get("/api/ids/fleet")).json()["hosts"]
    assert (h["service"], h["enabled"], h["sections"]["rules"], h["rules_enabled"]) == ("disabled", False, "skipped", None)
    assert routes[RULES].call_count == 0


@pytest.mark.asyncio
async def test_a_missing_privilege_on_every_part_is_forbidden_and_names_the_privilege(client, respx_mock):
    base = "https://198.51.100.213"
    await _host(client, "fw-i3", base)
    _serve(respx_mock, base, {p: FORBIDDEN for p in (SERVICE, GENERAL, RULESETS, POLICIES)})
    [h] = (await client.get("/api/ids/fleet")).json()["hosts"]
    assert (h["status"], h["privilege"], h["enabled"], h["fetched_at"]) == ("forbidden", "page-services-ids", None, None)
    assert set(h["sections"].values()) == {"forbidden", "skipped"}


@pytest.mark.asyncio
async def test_a_refused_rule_count_leaves_the_other_parts_and_shows_right_missing_for_that_part(client, respx_mock):
    base = "https://198.51.100.214"
    await _host(client, "fw-i4", base)
    _serve(respx_mock, base, _ids_answers(**{RULES: FORBIDDEN, POLICIES: MISSING}))
    [h] = (await client.get("/api/ids/fleet")).json()["hosts"]
    assert h["status"] == "ok" and h["privilege"] == "page-services-ids"
    assert (h["sections"]["rules"], h["sections"]["policies"]) == ("forbidden", "unavailable")
    assert (h["rules_enabled"], h["policies_total"], h["rulesets_enabled"]) == (None, None, 2)


@pytest.mark.asyncio
async def test_a_firewall_without_any_answer_is_unavailable(client, respx_mock):
    base = "https://198.51.100.215"
    await _host(client, "fw-i5", base)
    _serve(respx_mock, base, {p: httpx.Response(500, text="x") for p in (SERVICE, GENERAL, RULESETS, POLICIES)})
    [h] = (await client.get("/api/ids/fleet")).json()["hosts"]
    assert (h["status"], h["privilege"]) == ("unavailable", None)


@pytest.mark.asyncio
async def test_a_pair_with_different_ids_state_is_a_finding_and_the_cluster_filter_works(client, respx_mock):
    a, b = "https://198.51.100.216", "https://198.51.100.217"
    await _host(client, "fw-ia", a, "ids-pair")
    await _host(client, "fw-ib", b, "ids-pair")
    await _host(client, "fw-ic", "https://198.51.100.218", "other-pair")
    _serve(respx_mock, a, _ids_answers())
    _serve(respx_mock, b, _ids_answers(**{GENERAL: _general(enabled="0"), SERVICE: {"status": "disabled"}}))
    body = (await client.get("/api/ids/fleet", params={"cluster": "ids-pair"})).json()
    assert [(f["kind"], f["cluster_name"], f["host_names"]) for f in body["findings"]] == [("enabled_differs", "ids-pair", ["fw-ia", "fw-ib"])]
    assert [h["host_name"] for h in body["hosts"]] == ["fw-ia", "fw-ib"]


# ── IDS findings (pure) ──────────────────────────────────────────────────────────────────────────────────────────

def _state(hid, cluster="p", enabled=True, mode="ids", sets=("a.rules",), service="running", age=1, status="ok", not_downloaded=0, sets_enabled=None) -> ids.IdsState:
    rulesets = [ids.IdsRuleset(name=s, filename=s, enabled=True, updated="2026-12-15 03:07") for s in sets]
    return ids.IdsState(host_id=hid, host_name=f"fw-{hid}", cluster_name=cluster, status=status, sections={"rulesets": "ok"}, service=service, enabled=enabled,
                        mode=mode, rulesets=rulesets, rulesets_enabled=len(rulesets) if sets_enabled is None else sets_enabled,
                        rulesets_not_downloaded=not_downloaded, rules_age_days=age)


def _kinds(states):
    return sorted((f.kind, tuple(f.host_ids)) for f in ids.findings(states))


def test_findings_for_a_pair_mode_rulesets_and_a_node_that_cannot_be_read():
    assert _kinds([_state("a"), _state("b")]) == []
    assert _kinds([_state("a"), _state("b", mode="ips")]) == [("mode_differs", ("a", "b"))]
    assert _kinds([_state("a"), _state("b", sets=("a.rules", "b.rules"))]) == [("rulesets_differ", ("a", "b"))]
    assert _kinds([_state("a"), _state("b", enabled=False, service="disabled")]) == [("enabled_differs", ("a", "b"))]
    assert _kinds([_state("a"), _state("b", status="forbidden", enabled=None)]) == [("not_comparable", ("b",))]
    assert _kinds([_state("a", enabled=False, service="disabled"), _state("b", enabled=False, service="disabled", mode="ips")]) == []     # both off: no verdict on the rest


def test_findings_for_stale_rules_missing_rules_and_a_service_that_does_not_run():
    assert _kinds([_state("a", cluster=None, age=ids.IDS_STALE_DAYS)]) == []
    assert _kinds([_state("a", cluster=None, age=ids.IDS_STALE_DAYS + 1)]) == [("rules_stale", ("a",))]
    assert _kinds([_state("a", cluster=None, sets=(), sets_enabled=0)]) == [("rules_missing", ("a",))]
    assert _kinds([_state("a", cluster=None, not_downloaded=1)]) == [("rules_missing", ("a",))]
    assert _kinds([_state("a", cluster=None, service="stopped")]) == [("not_running", ("a",))]
    assert _kinds([_state("a", cluster=None, enabled=False, service="stopped", age=99)]) == []


# ── P12 N5: one read per firewall at a time, and a throttle table nobody can fill ────────────────────────────────────

class _Host:
    def __init__(self, name="fw-sf"):
        import uuid
        self.id, self.name, self.cluster_name = uuid.uuid4(), name, None


@pytest.mark.asyncio
@pytest.mark.parametrize("module", [plugins, ids])
async def test_parallel_requests_for_an_expired_cache_share_one_read_of_the_firewall(module, monkeypatch):
    import asyncio
    host, calls = _Host(), []

    async def slow(h):
        calls.append(1)
        await asyncio.sleep(0.05)
        if module is plugins:
            return Read(host_id=str(h.id), host_name=h.name, cluster_name=None, status="ok", entries={})
        return ids.IdsState(host_id=str(h.id), host_name=h.name, cluster_name=None, status="ok")
    monkeypatch.setattr(module, "_read", slow)
    results = await asyncio.gather(*[module.read_host(host, fresh=bool(n % 2)) for n in range(8)])      # half of them ask for a fresh read
    assert len(calls) == 1, "8 parallel requests, one read of the firewall"
    assert len({id(r) for r in results}) == 1
    await module.read_host(host)
    assert len(calls) == 1                                                                              # the cache answers afterwards
    await module.read_host(host, fresh=True)
    assert len(calls) == 2                                                                              # an explicit refresh later reads again


@pytest.mark.asyncio
async def test_the_ids_read_with_its_post_happens_once_for_parallel_requests(client, respx_mock, monkeypatch):
    import asyncio
    host_id = await _host(client, "fw-sf2", "https://198.51.100.220")
    routes = _serve(respx_mock, "https://198.51.100.220", _ids_answers())
    original = ids._read

    async def slow(host):
        await asyncio.sleep(0.05)
        return await original(host)
    monkeypatch.setattr(ids, "_read", slow)
    answers = await asyncio.gather(*[client.get("/api/ids/fleet", params={"fresh": 1}) for _ in range(5)])
    assert all(a.status_code == 200 for a in answers), [a.text for a in answers]
    assert host_id and routes[RULES].call_count == 1, "the one POST (searchInstalledRules) is not repeated by every parallel request"
    assert routes[SERVICE].call_count == 1


@pytest.mark.asyncio
async def test_a_refresh_for_a_cluster_without_firewalls_keeps_no_claim(client):
    for n in range(40):
        for path in ("plugins", "ids"):
            assert (await client.get(f"/api/{path}/fleet", params={"cluster": f"nothing-{n}", "fresh": 1})).status_code == 200
    assert plugins._fresh_claims == {}, "the table holds known clusters only"


def test_the_claim_table_has_a_hard_limit_and_forgets_old_claims(monkeypatch):
    clock = [100.0]
    monkeypatch.setattr(plugins, "_now", lambda: clock[0])
    for n in range(plugins.MAX_FRESH_CLAIMS):
        assert plugins.claim_fresh(f"scope-{n}") is True
    assert len(plugins._fresh_claims) == plugins.MAX_FRESH_CLAIMS
    assert plugins.claim_fresh("one-too-many") is False and len(plugins._fresh_claims) == plugins.MAX_FRESH_CLAIMS      # full of recent claims: refused, not grown
    clock[0] += plugins.FRESH_THROTTLE_SECONDS + 1
    assert plugins.claim_fresh("one-too-many") is True and len(plugins._fresh_claims) == 1      # the old ones were dropped
