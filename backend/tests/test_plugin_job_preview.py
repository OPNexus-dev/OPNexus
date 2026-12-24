"""1.47 B-4: the preview of a plugin job: what each firewall would get, what blocks, what must be acknowledged, what only warns."""
import httpx
import pytest

from app.database import SessionLocal
from app.models.acme_account import AcmeAccount
from app.services import plugin_job_service as svc
from tests.plugin_job_support import FakeFirewall, draft, fresh_caches, job, make_host, run_until_idle, start, tick  # noqa: F401

A, B = "https://198.51.100.51", "https://198.51.100.52"


async def _preview(client, kind, plugin, hosts, **options):
    body = {"kind": kind, "plugin": plugin, "host_ids": hosts}
    if options:
        body["options"] = options
    response = await client.post("/api/plugin-jobs/preview", json=body)
    assert response.status_code == 200, response.text
    return response.json()


def _codes(items):
    return [i["code"] for i in items]


@pytest.mark.asyncio
async def test_each_firewall_shows_what_it_has_what_it_would_get_and_whether_anything_changes(client, respx_mock):
    FakeFirewall(respx_mock, A, available=["os-x"], version="1.2")
    FakeFirewall(respx_mock, B, installed=["os-x"], version="1.1")
    ha, hb = await make_host(client, "fw-a", A), await make_host(client, "fw-b", B)
    preview = await _preview(client, "plugin_install", "os-x", [ha, hb])
    rows = {r["host_name"]: r for r in preview["rows"]}
    assert (rows["fw-a"]["change"], rows["fw-a"]["installed"], rows["fw-a"]["version_new"], rows["fw-a"]["version_before"]) == (True, False, "1.2", None)
    assert (rows["fw-b"]["change"], rows["fw-b"]["installed"], rows["fw-b"]["version_before"]) == (False, True, "1.1")
    assert preview["can_execute"] is True and len(preview["token"]) == 64
    assert "plugin_version_differs" in _codes(preview["warnings"])


@pytest.mark.asyncio
async def test_a_job_where_nothing_changes_cannot_be_started(client, respx_mock):
    FakeFirewall(respx_mock, A, installed=["os-x"])
    created = await draft(client, "plugin_install", "os-x", [await make_host(client, "fw-a", A)])
    preview = (await client.get(f"/api/plugin-jobs/{created['id']}/preview")).json()
    assert preview["can_execute"] is False
    response = await start(client, created["id"])
    assert response.status_code == 409


@pytest.mark.asyncio
async def test_the_token_changes_when_the_state_of_a_firewall_changes(client, respx_mock):
    fw = FakeFirewall(respx_mock, A, available=["os-x"])
    host = await make_host(client, "fw-a", A)
    first = (await _preview(client, "plugin_install", "os-x", [host]))["token"]
    assert (await _preview(client, "plugin_install", "os-x", [host]))["token"] == first
    fw.rows["os-x"].update(installed="1", configured="1")
    from app.services import plugin_inventory_service as inventory
    inventory._cache.clear()
    assert (await _preview(client, "plugin_install", "os-x", [host]))["token"] != first
    created = await draft(client, "plugin_install", "os-x", [host])
    response = await client.post(f"/api/plugin-jobs/{created['id']}/start", json={"preview_token": first, "acknowledged_risks": []})
    assert response.status_code == 409


@pytest.mark.asyncio
async def test_the_plugin_is_not_in_the_catalogue_of_the_firewall(client, respx_mock):
    FakeFirewall(respx_mock, A, available=["os-other"])
    preview = await _preview(client, "plugin_install", "os-x", [await make_host(client, "fw-a", A)])
    assert _codes(preview["blocks"]) == ["plugin_not_in_catalogue"] and preview["can_execute"] is False


@pytest.mark.asyncio
async def test_an_empty_remote_catalogue_means_no_mirror_not_no_such_plugin(client, respx_mock):
    """Live test D2: right after a removal on a firewall without internet the plugin list answered quickly with nothing remote: that is the missing mirror, and says nothing
    about the plugin or the core."""
    FakeFirewall(respx_mock, A, available=[])
    preview = await _preview(client, "plugin_install", "os-x", [await make_host(client, "fw-a", A)])
    assert _codes(preview["blocks"]) == ["plugin_install_needs_mirror"] and preview["can_execute"] is False


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["plugin_lock", "plugin_unlock"])
async def test_lock_and_unlock_of_a_plugin_that_is_not_installed_are_blocked(client, respx_mock, kind):
    FakeFirewall(respx_mock, A, available=["os-x"])
    preview = await _preview(client, kind, "os-x", [await make_host(client, "fw-a", A)])
    assert _codes(preview["blocks"]) == ["plugin_not_installed"] and preview["can_execute"] is False


@pytest.mark.asyncio
async def test_a_core_that_is_behind_blocks_the_install_and_names_both_versions(client, respx_mock):
    FakeFirewall(respx_mock, A, available=["os-x"], product="26.7.10", latest="26.7.11")
    preview = await _preview(client, "plugin_install", "os-x", [await make_host(client, "fw-a", A)])
    block = next(b for b in preview["blocks"] if b["code"] == "plugin_core_outdated")
    assert block["params"]["version"] == "26.7.10" and block["params"]["latest"] == "26.7.11"


@pytest.mark.asyncio
async def test_removing_what_is_installed_is_not_blocked_by_an_outdated_core(client, respx_mock):
    FakeFirewall(respx_mock, A, installed=["os-x"], product="26.7.10", latest="26.7.11")
    preview = await _preview(client, "plugin_remove", "os-x", [await make_host(client, "fw-a", A)])
    assert preview["blocks"] == []


@pytest.mark.asyncio
async def test_the_acme_client_that_opnexus_manages_certificates_with_cannot_be_removed(client, respx_mock):
    FakeFirewall(respx_mock, A, installed=["os-acme-client"])
    host = await make_host(client, "fw-a", A)
    assert (await _preview(client, "plugin_remove", "os-acme-client", [host]))["blocks"] == []
    import uuid
    async with SessionLocal() as db:
        db.add(AcmeAccount(host_id=uuid.UUID(host), name="acct", email="a@example.test"))
        await db.commit()
    preview = await _preview(client, "plugin_remove", "os-acme-client", [host])
    assert _codes(preview["blocks"]) == ["plugin_used_by_opnexus"]


@pytest.mark.asyncio
async def test_a_protected_plugin_cannot_be_removed(client, respx_mock, monkeypatch):
    monkeypatch.setattr(svc, "PROTECTED_PLUGINS", frozenset({"os-x"}))
    FakeFirewall(respx_mock, A, installed=["os-x"])
    preview = await _preview(client, "plugin_remove", "os-x", [await make_host(client, "fw-a", A)])
    assert _codes(preview["blocks"]) == ["plugin_protected"]


@pytest.mark.asyncio
async def test_missing_rights_and_unreadable_firewalls_are_blocks_not_errors(client, respx_mock):
    FakeFirewall(respx_mock, A, available=["os-x"])
    FakeFirewall(respx_mock, B, available=["os-x"])
    ha, hb = await make_host(client, "fw-a", A), await make_host(client, "fw-b", B)
    respx_mock.get(f"{A}/api/core/firmware/info").mock(return_value=httpx.Response(403, json={"errorMessage": "Forbidden"}))
    respx_mock.get(f"{B}/api/core/firmware/info").mock(return_value=httpx.Response(500, text="x"))
    preview = await _preview(client, "plugin_install", "os-x", [ha, hb])
    got = {b["code"]: b for b in preview["blocks"]}
    assert set(got) == {"plugin_forbidden", "plugin_unreadable"} and got["plugin_unreadable"]["params"]["host"] == "fw-b"


@pytest.mark.asyncio
async def test_a_disabled_or_offline_firewall_blocks(client, respx_mock):
    fw = FakeFirewall(respx_mock, A, available=["os-x"])
    host = await make_host(client, "fw-a", A)
    fw.offline = True
    assert _codes((await _preview(client, "plugin_install", "os-x", [host]))["blocks"]) == ["plugin_host_offline"]


@pytest.mark.asyncio
async def test_removal_asks_for_an_acknowledgement_and_a_start_without_it_is_refused(client, respx_mock):
    FakeFirewall(respx_mock, A, installed=["os-x"])
    created = await draft(client, "plugin_remove", "os-x", [await make_host(client, "fw-a", A)])
    preview = (await client.get(f"/api/plugin-jobs/{created['id']}/preview")).json()
    assert preview["acknowledge"] == ["plugin_remove_stops_services"] and preview["requires_acknowledgement"] is True
    body = {"preview_token": preview["token"]}
    none = await client.post(f"/api/plugin-jobs/{created['id']}/start", json=body)
    assert none.status_code == 409 and none.json()["detail"]["code"] == "NETWORK_ACK_REQUIRED"
    wrong = await client.post(f"/api/plugin-jobs/{created['id']}/start", json={**body, "acknowledged_risks": ["something_else"]})
    assert wrong.status_code == 409 and wrong.json()["detail"]["code"] == "NETWORK_ACK_STALE"
    ok = await client.post(f"/api/plugin-jobs/{created['id']}/start", json={**body, "acknowledged_risks": ["plugin_remove_stops_services"]})
    assert ok.status_code == 200 and ok.json()["acknowledged_risks"] == ["plugin_remove_stops_services"]


@pytest.mark.asyncio
async def test_a_risk_that_is_new_when_the_step_runs_pauses_the_job_and_nothing_is_sent(client, respx_mock):
    fw = FakeFirewall(respx_mock, A, available=["os-x"])         # no role: no risk at the start
    created = await draft(client, "plugin_install", "os-x", [await make_host(client, "fw-a", A, "solo")])
    assert (await start(client, created["id"])).status_code == 200
    fw.role = "MASTER"                                             # became the MASTER of its pair in between
    await run_until_idle()
    view = await job(client, created["id"])
    assert view["status"] == "paused" and view["pause_reason"] == "ack_stale" and fw.writes == []
    assert view["pause_detail"]["risks"] == ["plugin_on_master"]


@pytest.mark.asyncio
async def test_warnings_community_tier_stale_check_busy_and_lock(client, respx_mock):
    fw = FakeFirewall(respx_mock, A, available=["os-x"], last_check="Mon Jan  5 10:00:00 UTC 2026", busy=True)
    fw.rows["os-x"]["tier"] = "3"
    host = await make_host(client, "fw-a", A)
    codes = _codes((await _preview(client, "plugin_install", "os-x", [host]))["warnings"])
    assert {"plugin_community_tier", "plugin_status_stale", "plugin_firmware_busy"} <= set(codes)
    fw.rows["os-x"].update(installed="1", configured="1")
    from app.services import plugin_inventory_service as inventory
    inventory._cache.clear()
    assert "plugin_lock_holds_updates" in _codes((await _preview(client, "plugin_lock", "os-x", [host]))["warnings"])


@pytest.mark.asyncio
async def test_the_preview_writes_nothing_to_a_firewall_and_to_no_table(client, respx_mock):
    fw = FakeFirewall(respx_mock, A, available=["os-x"])
    host = await make_host(client, "fw-a", A)
    await _preview(client, "plugin_install", "os-x", [host])
    assert fw.writes == []
    assert (await client.get("/api/plugin-jobs")).json() == {"jobs": []}


@pytest.mark.parametrize("body,field", [
    ({"kind": "plugin_install", "plugin": "base", "host_ids": ["{h}"]}, "plugin"),
    ({"kind": "plugin_install", "plugin": "os-A", "host_ids": ["{h}"]}, "plugin"),
    ({"kind": "plugin_install", "plugin": "os-x/../update", "host_ids": ["{h}"]}, "plugin"),
    ({"kind": "plugin_install", "plugin": "os-x", "host_ids": ["{h}"], "options": {"wave_size": 0}}, None),
    ({"kind": "plugin_reinstall", "plugin": "os-x", "host_ids": ["{h}"]}, None),
    ({"kind": "plugin_install", "plugin": "os-x", "host_ids": []}, None),
])
@pytest.mark.asyncio
async def test_a_spec_that_is_not_allowed_is_refused_with_422(client, respx_mock, body, field):
    FakeFirewall(respx_mock, A, available=["os-x"])
    host = await make_host(client, "fw-a", A)
    body = {**body, "host_ids": [host if h == "{h}" else h for h in body["host_ids"]]}
    for path in ("/api/plugin-jobs/preview", "/api/plugin-jobs"):
        response = await client.post(path, json=body)
        assert response.status_code == 422, (path, response.text)
    assert not any("/core/firmware" in str(call.request.url) for call in respx_mock.calls)


@pytest.mark.asyncio
async def test_a_canary_that_is_not_a_target_and_more_waves_than_allowed_are_refused(client, respx_mock):
    import uuid
    FakeFirewall(respx_mock, A, available=["os-x"])
    host = await make_host(client, "fw-a", A)
    response = await client.post("/api/plugin-jobs", json={"kind": "plugin_install", "plugin": "os-x", "host_ids": [host], "options": {"canary_host_id": str(uuid.uuid4())}})
    assert response.status_code == 422
    response = await client.post("/api/plugin-jobs", json={"kind": "plugin_install", "plugin": "os-x", "host_ids": [str(uuid.uuid4())]})
    assert response.status_code == 404


@pytest.mark.asyncio
async def test_the_catalogue_lists_what_the_chosen_firewalls_offer(client, respx_mock):
    FakeFirewall(respx_mock, A, available=["os-x", "os-y"], installed=["os-z"], version="2.0")
    FakeFirewall(respx_mock, B, installed=["os-x"], available=["os-z"])
    ha, hb = await make_host(client, "fw-a", A), await make_host(client, "fw-b", B)
    data = (await client.get("/api/plugins/catalogue", params={"host_ids": f"{ha},{hb}"})).json()
    plugins = {p["name"]: p for p in data["plugins"]}
    assert set(plugins) == {"os-x", "os-y", "os-z"}
    assert plugins["os-x"]["hosts"][ha]["installed"] is False and plugins["os-x"]["hosts"][hb]["installed"] is True
    assert (await client.get("/api/plugins/catalogue", params={"host_ids": "nope"})).status_code == 422


@pytest.mark.asyncio
async def test_a_start_without_the_preview_token_is_refused(client, respx_mock):
    """1.47 review L1: the token ties the start to the draft that was shown; without it the check used to be skipped."""
    FakeFirewall(respx_mock, A, installed=["os-x"])
    created = await draft(client, "plugin_remove", "os-x", [await make_host(client, "fw-a", A)])
    refused = await client.post(f"/api/plugin-jobs/{created['id']}/start", json={"acknowledged_risks": ["plugin_remove_stops_services"]})
    assert refused.status_code == 422
    assert (await client.get(f"/api/plugin-jobs/{created['id']}")).json()["status"] == "draft"


# ── a firewall that cannot reach the package mirror (live test D, finding 9) ────────────────────────────────────

def _expire_cache():
    from app.services import plugin_inventory_service as inventory
    inventory._cache.clear()


@pytest.mark.asyncio
async def test_a_slow_plugin_list_does_not_block_lock_unlock_and_remove_but_blocks_install(client, respx_mock):
    fw = FakeFirewall(respx_mock, A, installed=["os-x"], available=["os-y"])
    fw.info_slow = True
    host = await make_host(client, "fw-a", A)
    for kind in ("plugin_lock", "plugin_unlock", "plugin_remove"):
        preview = await _preview(client, kind, "os-x", [host])
        assert preview["blocks"] == [], kind
        assert preview["can_execute"] is True and preview["rows"][0]["change"] is None and preview["rows"][0]["inventory"] == "unknown"
        assert "plugin_inventory_unknown" in _codes(preview["warnings"])
    install = await _preview(client, "plugin_install", "os-y", [host])
    assert _codes(install["blocks"]) == ["plugin_install_needs_mirror"] and install["can_execute"] is False
    assert fw.writes == []


@pytest.mark.asyncio
async def test_the_last_known_list_serves_lock_and_remove_when_the_firewall_gets_slow(client, respx_mock):
    fw = FakeFirewall(respx_mock, A, installed=["os-x"], available=["os-y"])
    host = await make_host(client, "fw-a", A)
    assert (await _preview(client, "plugin_lock", "os-x", [host]))["rows"][0]["inventory"] == "live"       # read once: now it is known
    fw.info_slow = True
    _expire_cache()
    lock = await _preview(client, "plugin_lock", "os-x", [host])
    row = lock["rows"][0]
    assert lock["blocks"] == [] and row["inventory"] == "cached" and row["installed"] is True and row["change"] is True
    assert "plugin_inventory_cached" in _codes(lock["warnings"])
    # an install needs the mirror and is blocked even though the old list is known; the safety acknowledgement of a removal stays
    install = await _preview(client, "plugin_install", "os-y", [host])
    assert _codes(install["blocks"]) == ["plugin_install_needs_mirror"]
    assert _codes((await _preview(client, "plugin_remove", "os-x", [host]))["risks"]) == ["plugin_remove_stops_services"]       # the safety acknowledgement stays


@pytest.mark.asyncio
async def test_the_safety_checks_that_need_no_read_stay_with_a_slow_list(client, respx_mock, monkeypatch):
    monkeypatch.setattr(svc, "PROTECTED_PLUGINS", frozenset({"os-x"}))
    fw = FakeFirewall(respx_mock, A, installed=["os-x"])
    fw.info_slow = True
    host = await make_host(client, "fw-a", A)
    assert _codes((await _preview(client, "plugin_remove", "os-x", [host]))["blocks"]) == ["plugin_protected"]
    fw.offline = True
    _expire_cache()
    assert _codes((await _preview(client, "plugin_lock", "os-x", [host]))["blocks"]) == ["plugin_host_offline"]


@pytest.mark.asyncio
async def test_a_blocked_start_answers_with_the_plugin_job_code_not_the_network_one(client, respx_mock):
    fw = FakeFirewall(respx_mock, A, available=["os-x"])
    fw.info_slow = True
    created = await draft(client, "plugin_install", "os-x", [await make_host(client, "fw-a", A)])
    response = await client.post(f"/api/plugin-jobs/{created['id']}/start", json={"preview_token": (await client.get(f"/api/plugin-jobs/{created['id']}/preview")).json()["token"], "acknowledged_risks": []})
    assert response.status_code == 409
    body = response.json()["detail"]
    assert body["code"] == "PLUGIN_JOB_BLOCKED" and body["params"]["reasons"] == "plugin_install_needs_mirror"
    assert fw.writes == []


@pytest.mark.asyncio
async def test_a_lock_on_a_firewall_without_a_mirror_runs_through_with_the_patient_read(client, respx_mock):
    from tests.plugin_job_support import run_until_idle as run
    fw = FakeFirewall(respx_mock, A, installed=["os-x"])
    fw.info_slow = True
    created = await draft(client, "plugin_lock", "os-x", [await make_host(client, "fw-a", A)])
    assert (await start(client, created["id"])).status_code == 200
    await run()
    item = (await job(client, created["id"]))["items"][0]
    assert item["status"] == "done" and fw.writes == ["lock/os-x"] and fw.locked("os-x")
