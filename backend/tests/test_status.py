import httpx
import pytest


@pytest.mark.asyncio
async def test_status_mixed_online_offline(client, respx_mock):
    respx_mock.get("https://fw-up.test/api/diagnostics/interface/get_vip_status").mock(
        return_value=httpx.Response(200, json={"rows": [{"interface": "wan", "vhid": "1", "status": "BACKUP"}]})
    )
    respx_mock.get("https://fw-down.test/api/diagnostics/interface/get_vip_status").mock(
        side_effect=httpx.ConnectError("no route to host")
    )

    resp_up = await client.post(
        "/api/hosts",
        json={"name": "fw-up", "base_url": "https://fw-up.test", "api_key": "k", "api_secret": "s"},
    )
    assert resp_up.status_code == 201, resp_up.text

    resp_down = await client.post(
        "/api/hosts",
        json={"name": "fw-down", "base_url": "https://fw-down.test", "api_key": "k", "api_secret": "s"},
    )
    assert resp_down.status_code == 201, resp_down.text
    assert resp_down.json()["status"] == "offline"

    resp = await client.get("/api/hosts")
    assert resp.status_code == 200
    by_name = {h["name"]: h for h in resp.json()}
    assert by_name["fw-up"]["status"] == "online"
    assert by_name["fw-up"]["carp_status"] == "BACKUP"
    assert by_name["fw-down"]["status"] == "offline"
    assert by_name["fw-down"]["status_detail"]


def _vip(respx_mock, host, carp, status="MASTER"):
    respx_mock.get(f"https://{host}.test/api/diagnostics/interface/get_vip_status").mock(
        return_value=httpx.Response(200, json={"carp": carp, "rows": [{"interface": "lan", "vhid": "1", "status": status}]}))


@pytest.mark.asyncio
async def test_a_demotion_counter_on_a_unit_that_is_still_master_is_said_truthfully(client, respx_mock):
    """Live finding (prod): OPNsense's own text says 'has been demoted to BACKUP status' whenever the demotion counter is above 0, also on a MASTER."""
    firewall_text = "CARP has detected a problem and this unit has been demoted to BACKUP status.<br />Check link status on all interfaces with configured CARP VIPs."
    _vip(respx_mock, "fw-m", {"demotion": "240", "allow": "1", "maintenancemode": False, "status_msg": firewall_text}, "MASTER")
    _vip(respx_mock, "fw-b", {"demotion": "240", "allow": "1", "maintenancemode": False, "status_msg": firewall_text}, "BACKUP")
    _vip(respx_mock, "fw-ok", {"demotion": "0", "allow": "1", "maintenancemode": False, "status_msg": ""}, "MASTER")
    _vip(respx_mock, "fw-none", {"demotion": "0", "allow": "1", "maintenancemode": False, "status_msg": "Could not locate any defined CARP interfaces.<br />"}, "MASTER")
    for name in ("fw-m", "fw-b", "fw-ok", "fw-none"):
        assert (await client.post("/api/hosts", json={"name": name, "base_url": f"https://{name}.test", "api_key": "k", "api_secret": "s"})).status_code == 201
    by_name = {h["name"]: h for h in (await client.get("/api/hosts")).json()}
    assert by_name["fw-m"]["carp_status"] == "MASTER" and "weiterhin MASTER" in by_name["fw-m"]["status_detail"] and "240" in by_name["fw-m"]["status_detail"]
    assert "zurückgestuft" in by_name["fw-b"]["status_detail"]
    assert by_name["fw-ok"]["status_detail"] is None
    # a standalone firewall (no CARP VIP at all): OPNsense's English "Could not locate any defined CARP interfaces." is its normal state, so no note at all (U4 B4/U6)
    assert by_name["fw-none"]["status_detail"] is None
    for host in by_name.values():
        assert "<" not in (host["status_detail"] or "") and "has been demoted to BACKUP" not in (host["status_detail"] or "")


@pytest.mark.asyncio
@pytest.mark.parametrize("message", ["Could not locate any defined CARP interfaces.<br />", "could not locate any defined carp interfaces", " Could not locate any defined CARP interfaces. "])
async def test_no_carp_vip_message_of_a_standalone_firewall_is_no_note_at_all(client, respx_mock, message):
    _vip(respx_mock, "fw-solo", {"demotion": "0", "allow": "1", "maintenancemode": False, "status_msg": message}, "MASTER")
    assert (await client.post("/api/hosts", json={"name": "fw-solo", "base_url": "https://fw-solo.test", "api_key": "k", "api_secret": "s"})).status_code == 201
    host = next(h for h in (await client.get("/api/hosts")).json() if h["name"] == "fw-solo")
    assert host["status"] == "online" and host["status_detail"] is None


@pytest.mark.asyncio
async def test_other_firewall_messages_about_carp_are_kept(client, respx_mock):
    _vip(respx_mock, "fw-odd", {"demotion": "0", "allow": "1", "maintenancemode": False, "status_msg": "CARP is disabled by an administrator."}, "MASTER")
    assert (await client.post("/api/hosts", json={"name": "fw-odd", "base_url": "https://fw-odd.test", "api_key": "k", "api_secret": "s"})).status_code == 201
    host = next(h for h in (await client.get("/api/hosts")).json() if h["name"] == "fw-odd")
    assert host["status_detail"] == "CARP is disabled by an administrator."


@pytest.mark.asyncio
async def test_the_host_list_carries_the_carp_maintenance_flag_for_a_planned_handover(client, respx_mock):
    """R1-8 UX of the 1.47 re-test: during a planned handover (demotion 240, BACKUP, maintenance mode on) the list could only show a plain BACKUP badge."""
    _vip(respx_mock, "fw-h", {"demotion": "240", "allow": "1", "maintenancemode": True, "status_msg": ""}, "BACKUP")
    _vip(respx_mock, "fw-n", {"demotion": "0", "allow": "1", "maintenancemode": False, "status_msg": ""}, "MASTER")
    for name in ("fw-h", "fw-n"):
        assert (await client.post("/api/hosts", json={"name": name, "base_url": f"https://{name}.test", "api_key": "k", "api_secret": "s"})).status_code == 201
    by_name = {h["name"]: h for h in (await client.get("/api/hosts")).json()}
    assert by_name["fw-h"]["carp_status"] == "BACKUP" and by_name["fw-h"]["carp_maintenance_mode"] is True
    assert by_name["fw-h"]["status_detail"] is None          # the "demotion counter" warning stays away: this one is on purpose
    assert by_name["fw-n"]["carp_maintenance_mode"] is False
