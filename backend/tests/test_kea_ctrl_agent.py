"""1.46 K5: the Kea Control Agent as a settings object (kind `kea_ctrl_agent`) and the rule that keeps it on loopback.

The Control Agent is Kea's REST control interface. OPNsense writes no authentication for it, so an address that is not loopback is an open control API:
OPNexus refuses it (block `kea_ctrl_agent_not_loopback`) in a single change and in a batch, and never calls the agent itself. The rest is the generic flow of a
settings object (test_network_settings_kind.py); the answers are the live capture of `kea/ctrl_agent/get` (fixture kea_ctrl_agent_get).
"""
import json

import httpx
import pytest

from app.services import kea_ctrl_agent_guard as guard, network_change_service as svc, network_kinds_dhcp as kinds
from tests import opnsense_fixtures as fx
from tests.test_network_changes import MGMT, PAIR, _audit, _backup, _execute, _pair, _preview, _setup, _syncs, opnexus_seen  # noqa: F401
from tests.test_network_settings_kind import _no_other_dhcp_service  # noqa: F401  (autouse: no other DHCP service runs)

KIND = "kea_ctrl_agent"
PEERS = {"rows": [{"uuid": "u-a", "name": "fw-a", "role": "primary", "url": "http://192.0.2.2:8001/"},
                  {"uuid": "u-b", "name": "fw-b", "role": "standby", "url": "http://192.0.2.3:8000/"}], "rowCount": 2}


class Agent:
    """The Control Agent of a firewall: `get` answers what was stored, `set` stores the posted paths (like the real model), `reconfigure` is the apply."""

    def __init__(self, respx_mock, base=MGMT, *, extra=None, peers=PEERS):
        self.state = fx.load("kea_ctrl_agent_get")["ctrlagent"]
        self.state["general"].update(extra or {})
        self.posted: list[dict] = []

        def post(request):
            body = json.loads(request.content)
            self.posted.append(body)
            self.state["general"].update(body["ctrlagent"]["general"])
            return httpx.Response(200, json={"result": "saved"})

        self.get = respx_mock.get(f"{base}/api/kea/ctrl_agent/get").mock(side_effect=lambda r: httpx.Response(200, json={"ctrlagent": self.state}))
        self.set = respx_mock.post(f"{base}/api/kea/ctrl_agent/set").mock(side_effect=post)
        self.reconfigure = respx_mock.post(f"{base}/api/kea/service/reconfigure").mock(return_value=httpx.Response(200, json={"status": "ok"}))
        self.peers = respx_mock.get(f"{base}/api/kea/dhcpv4/searchPeer").mock(return_value=httpx.Response(200, json=peers))
        respx_mock.get(f"{base}/api/kea/dhcpv4/search_peer").mock(return_value=httpx.Response(200, json=peers))
        self.backup = _backup(respx_mock, base)


def _codes(items) -> list[str]:
    return [i["code"] for i in items]


async def _plan(client, host_id, **fields) -> dict:
    resp = await _preview(client, host_id, kind=KIND, action="set", fields=fields)
    assert resp.status_code == 200, resp.text
    return resp.json()


async def _agent_host(client, respx_mock, name, **extra):
    host_id = await _setup(client, respx_mock, name)
    return host_id, Agent(respx_mock, extra=extra)


# ── registration ──────────────────────────────────────────────────────────────────────────────────────────────────────────────

def test_the_control_agent_is_a_kea_settings_object_with_three_fields():
    assert svc.FIELDS[KIND] == {"general.enabled", "general.http_host", "general.http_port"}
    assert kinds.DHCP_KINDS[KIND] == "kea" and KIND not in svc.OBJECT_COLUMNS
    assert KIND in kinds.RUNNING_AFTER_APPLY
    assert svc.settings_kinds_without_a_service() == []


def test_the_client_knows_the_model_and_the_reconfigure_of_the_agent():
    from app.services import opnsense_client
    api = opnsense_client.NETWORK_ITEM_APIS[KIND]
    assert (api["singleton"], api["root"], api["get_path"], api["set_path"], api["reconfigure"]) == (True, "ctrlagent", "/kea/ctrl_agent/get", "/kea/ctrl_agent/set", "/kea/service/reconfigure")


# ── values ────────────────────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
@pytest.mark.parametrize("field,value", [("general.enabled", "2"), ("general.enabled", "on"), ("general.http_host", ""), ("general.http_host", "localhost"),
                                         ("general.http_host", "::1"), ("general.http_host", "127.0.0.1/8"), ("general.http_host", "300.1.1.1"), ("general.http_host", "127.0.0.1 x"),
                                         ("general.http_port", "0"), ("general.http_port", "65536"), ("general.http_port", "abc"), ("general.http_port", "-1"), ("general.http_port", ""),
                                         ("general.http_port", "٨٠")])
async def test_a_wrong_value_is_a_422_with_the_field_name_and_nothing_is_written(client, respx_mock, field, value):
    host_id, agent = await _agent_host(client, respx_mock, "fw-ca1")
    resp = await _preview(client, host_id, kind=KIND, action="set", fields={field: value})
    assert resp.status_code == 422 and resp.json()["detail"]["code"] == "NETWORK_FIELD_INVALID" and resp.json()["detail"]["params"]["field"] == field
    assert not agent.set.called and not agent.backup.called


@pytest.mark.asyncio
@pytest.mark.parametrize("field", ["general.manual_config", "general.http_auth", "general.http_user", "general", "authentication", "general.socket_name"])
async def test_every_other_path_is_refused(client, respx_mock, field):
    host_id, agent = await _agent_host(client, respx_mock, "fw-ca2")
    resp = await _preview(client, host_id, kind=KIND, action="set", fields={field: "1"})
    assert resp.status_code == 422 and resp.json()["detail"]["code"] == "NETWORK_FIELD_INVALID" and not agent.set.called


@pytest.mark.asyncio
async def test_only_a_set_is_possible_and_there_is_no_uuid(client, respx_mock):
    host_id, _ = await _agent_host(client, respx_mock, "fw-ca3")
    for action in ("add", "del"):
        resp = await _preview(client, host_id, kind=KIND, action=action, fields={})
        assert resp.status_code == 422 and resp.json()["detail"]["code"] == "NETWORK_ACTION_INVALID", action
    named = await _preview(client, host_id, kind=KIND, action="set", uuid="abc", fields={"general.http_port": "8001"})
    assert named.status_code == 422 and named.json()["detail"]["code"] == "NETWORK_ACTION_INVALID"


# ── the rule: no address but loopback ────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
@pytest.mark.parametrize("address", ["192.0.2.5", "0.0.0.0", "10.0.0.1", "128.0.0.1", "198.51.100.254"])
async def test_switching_the_agent_on_at_an_address_that_is_not_loopback_is_blocked(client, respx_mock, address):
    host_id, agent = await _agent_host(client, respx_mock, "fw-ca4")
    fields = {"general.enabled": "1", "general.http_host": address}
    plan = await _plan(client, host_id, **fields)
    assert plan["blocks"] == [{"code": "kea_ctrl_agent_not_loopback", "params": {"address": address}}] and plan["can_execute"] is False
    refused = await _execute(client, host_id, plan["token"], ack=True, kind=KIND, action="set", fields=fields)
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "NETWORK_CHANGE_BLOCKED"
    assert "kea_ctrl_agent_not_loopback" in refused.json()["detail"]["params"]["reasons"]
    assert not agent.set.called and not agent.reconfigure.called and not agent.backup.called and await _audit(host_id) == []


@pytest.mark.asyncio
async def test_an_address_that_is_not_loopback_is_blocked_even_while_the_agent_is_off(client, respx_mock):
    """It would be the address the next switch-on uses."""
    host_id, _ = await _agent_host(client, respx_mock, "fw-ca5")
    plan = await _plan(client, host_id, **{"general.http_host": "192.0.2.5"})
    assert _codes(plan["blocks"]) == ["kea_ctrl_agent_not_loopback"]
    plan = await _plan(client, host_id, **{"general.enabled": "1"})          # on at loopback is the default pair
    assert plan["blocks"] == [] and plan["can_execute"] is True


@pytest.mark.asyncio
@pytest.mark.parametrize("address", ["127.0.0.1", "127.0.0.2", "127.255.255.254"])
async def test_every_loopback_address_is_allowed(client, respx_mock, address):
    host_id, _ = await _agent_host(client, respx_mock, "fw-ca6")
    plan = await _plan(client, host_id, **{"general.enabled": "1", "general.http_host": address})
    assert plan["blocks"] == [] and plan["can_execute"] is True


@pytest.mark.asyncio
async def test_a_change_that_leaves_an_open_agent_open_is_blocked_but_closing_or_going_back_is_not(client, respx_mock):
    """A firewall whose agent already listens on a LAN address (set by hand): a port change keeps the interface open, so it is stopped; switching it off,
    or putting it back on loopback, is always allowed."""
    host_id, _ = await _agent_host(client, respx_mock, "fw-ca7", enabled="1", http_host="192.0.2.5")
    assert _codes((await _plan(client, host_id, **{"general.http_port": "8001"}))["blocks"]) == ["kea_ctrl_agent_not_loopback"]
    assert (await _plan(client, host_id, **{"general.enabled": "0"}))["blocks"] == []
    assert (await _plan(client, host_id, **{"general.http_host": "127.0.0.1"}))["blocks"] == []
    assert (await _plan(client, host_id, **{"general.enabled": "0", "general.http_host": "127.0.0.1"}))["blocks"] == []


@pytest.mark.asyncio
async def test_an_exposed_agent_that_is_off_may_have_its_port_changed(client, respx_mock):
    host_id, _ = await _agent_host(client, respx_mock, "fw-ca8", enabled="0", http_host="192.0.2.5")
    assert (await _plan(client, host_id, **{"general.http_port": "8001"}))["blocks"] == []


@pytest.mark.asyncio
async def test_the_block_is_the_same_in_a_batch_and_a_batch_writes_nothing(client, respx_mock):
    host_id, agent = await _agent_host(client, respx_mock, "fw-ca9")
    items = [{"kind": KIND, "action": "set", "fields": {"general.enabled": "1", "general.http_host": "192.0.2.5"}}]
    resp = await client.post(f"/api/hosts/{host_id}/network/batches/preview", json={"items": items})
    assert resp.status_code == 200, resp.text
    plan = resp.json()
    assert "kea_ctrl_agent_not_loopback" in _codes(plan["blocks"]) and plan["can_execute"] is False
    run = await client.post(f"/api/hosts/{host_id}/network/batches", json={"items": items, "preview_token": plan["token"], "acknowledge": True})
    assert run.status_code == 409 and "kea_ctrl_agent_not_loopback" in run.json()["detail"]["params"]["reasons"]
    assert not agent.set.called and not agent.reconfigure.called


# ── a peer on the port of the agent ──────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_port_that_a_peer_url_uses_is_a_risk_not_a_block(client, respx_mock):
    host_id, _ = await _agent_host(client, respx_mock, "fw-ca10")
    plan = await _plan(client, host_id, **{"general.enabled": "1", "general.http_port": "8001"})
    assert plan["blocks"] == [] and plan["can_execute"] is True and plan["requires_acknowledgement"] is True
    assert {"code": "kea_ha_peer_port_ctrl_agent", "params": {"port": 8001, "name": "fw-a"}} in plan["risks"]
    plain = await _plan(client, host_id, **{"general.enabled": "1", "general.http_port": "8002"})
    assert "kea_ha_peer_port_ctrl_agent" not in _codes(plain["risks"])
    off = await _plan(client, host_id, **{"general.http_port": "8001"})
    assert "kea_ha_peer_port_ctrl_agent" not in _codes(off["risks"]), "an agent that stays off clashes with nothing"


@pytest.mark.asyncio
async def test_peers_that_cannot_be_read_give_no_verdict(client, respx_mock):
    host_id, agent = await _agent_host(client, respx_mock, "fw-ca11")
    respx_mock.get(f"{MGMT}/api/kea/dhcpv4/searchPeer").mock(return_value=httpx.Response(403, json={"status": 403}))
    respx_mock.get(f"{MGMT}/api/kea/dhcpv4/search_peer").mock(return_value=httpx.Response(403, json={"status": 403}))
    plan = await _plan(client, host_id, **{"general.enabled": "1", "general.http_port": "8001"})
    assert "kea_ha_peer_port_ctrl_agent" not in _codes(plan["risks"]) and plan["can_execute"] is True


# ── live test A, F2: the port of the web interface or of another service of the firewall ───────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_the_port_of_the_web_interface_is_blocked_while_the_agent_is_on(client, respx_mock):
    """Live: with http_port 443 the agent bound 127.0.0.1:443 next to the web interface and `https://127.0.0.1/` failed. MGMT has no port in its URL: the web port is 443."""
    host_id, agent = await _agent_host(client, respx_mock, "fw-ca20")
    fields = {"general.enabled": "1", "general.http_port": "443"}
    plan = await _plan(client, host_id, **fields)
    assert plan["blocks"] == [{"code": "kea_ctrl_agent_port_gui", "params": {"port": 443}}] and plan["can_execute"] is False
    assert "kea_ctrl_agent_port_service" not in _codes(plan["risks"]), "said once: the web port is a block, not also a service risk"
    refused = await _execute(client, host_id, plan["token"], ack=True, kind=KIND, action="set", fields=fields)
    assert refused.status_code == 409 and "kea_ctrl_agent_port_gui" in refused.json()["detail"]["params"]["reasons"]
    assert not agent.set.called and not agent.reconfigure.called
    # the same port while the agent stays off, and an agent that is switched off, are not judged
    assert (await _plan(client, host_id, **{"general.http_port": "443"}))["blocks"] == []


@pytest.mark.asyncio
async def test_an_agent_that_is_on_at_the_web_port_can_be_switched_off_or_moved(client, respx_mock):
    host_id, _ = await _agent_host(client, respx_mock, "fw-ca21", enabled="1", http_port="443")
    assert (await _plan(client, host_id, **{"general.enabled": "0"}))["blocks"] == []
    assert (await _plan(client, host_id, **{"general.http_port": "8002"}))["blocks"] == []
    assert (await _plan(client, host_id, **{"general.http_host": "127.0.0.1"}))["blocks"] == [], "an edit that leaves the port alone does not repeat the verdict"


def test_the_web_port_is_the_port_of_the_address_opnexus_uses():
    """A firewall reached on https://host:8444 has its web interface on 8444 (443 is then only a service port: a risk, see below)."""
    port = lambda url: guard.gui_port(type("H", (), {"base_url": url})())      # noqa: E731
    assert port("https://10.20.30.57:8444") == 8444 and port("https://fw.example.test/") == 443 and port("http://fw.example.test") == 80
    assert port("https://[::1") is None and port("") is None and port("ftp://x") is None


@pytest.mark.asyncio
@pytest.mark.parametrize("port,service", [("22", "SSH"), ("53", "DNS (Unbound, dnsmasq)"), ("80", "web interface (HTTP redirect)"), ("953", "Unbound remote control")])
async def test_the_port_of_another_service_of_the_firewall_is_a_risk_with_a_confirmation(client, respx_mock, port, service):
    host_id, _ = await _agent_host(client, respx_mock, "fw-ca23")
    plan = await _plan(client, host_id, **{"general.enabled": "1", "general.http_port": port})
    assert plan["blocks"] == [] and plan["can_execute"] is True and plan["requires_acknowledgement"] is True
    assert {"code": "kea_ctrl_agent_port_service", "params": {"port": int(port), "service": service}} in plan["risks"]
    assert "kea_ctrl_agent_port_service" not in _codes((await _plan(client, host_id, **{"general.http_port": port}))["risks"]), "an agent that stays off clashes with nothing"
    assert "kea_ctrl_agent_port_service" not in _codes((await _plan(client, host_id, **{"general.enabled": "1", "general.http_port": "8002"}))["risks"])


@pytest.mark.asyncio
async def test_the_port_rules_hold_in_a_batch_and_for_a_switch_on_that_names_no_port(client, respx_mock):
    host_id, agent = await _agent_host(client, respx_mock, "fw-ca24", http_port="443")
    plan = await _plan(client, host_id, **{"general.enabled": "1"})
    assert _codes(plan["blocks"]) == ["kea_ctrl_agent_port_gui"], "switching on an agent whose stored port is the web port"
    items = [{"kind": KIND, "action": "set", "fields": {"general.enabled": "1"}}]
    resp = await client.post(f"/api/hosts/{host_id}/network/batches/preview", json={"items": items})
    assert resp.status_code == 200 and "kea_ctrl_agent_port_gui" in _codes(resp.json()["blocks"]) and resp.json()["can_execute"] is False
    assert not agent.set.called


def test_the_port_rules_are_pure_and_the_service_list_is_the_one_of_the_docstring():
    def run(after, ctx, before=None):
        risks, warnings, blocks = [], [], []
        guard.assess({"general.enabled": "0", "general.http_host": "127.0.0.1", "general.http_port": "8000", **(before or {})},
                     {"general.enabled": "1", "general.http_host": "127.0.0.1", "general.http_port": "8000", **after}, ctx, risks, warnings, blocks)
        return _codes(risks), _codes(blocks)
    assert guard.SERVICE_PORTS == {22: "SSH", 53: "DNS (Unbound, dnsmasq)", 80: "web interface (HTTP redirect)", 443: "web interface (HTTPS)", 953: "Unbound remote control"}
    assert 8443 not in guard.SERVICE_PORTS and 8000 not in guard.SERVICE_PORTS
    assert run({"general.http_port": "8443"}, {"gui_port": 8443}) == ([], ["kea_ctrl_agent_port_gui"]), "a web interface on 8443 is caught by the web port, not by the list"
    assert run({"general.http_port": "8443"}, {"gui_port": 443}) == ([], [])
    assert run({"general.http_port": "443"}, {"gui_port": 8444}) == (["kea_ctrl_agent_port_service"], [])
    assert run({"general.http_port": "443"}, {"gui_port": 443}) == ([], ["kea_ctrl_agent_port_gui"])
    assert run({"general.http_port": "443"}, {}) == (["kea_ctrl_agent_port_service"], []), "no web port known: only the list"
    assert run({"general.http_port": "443"}, {"gui_port": 443}, before={"general.enabled": "1", "general.http_port": "443"}) == ([], []), "nothing changes: no verdict"
    assert run({"general.http_port": "x443"}, {"gui_port": 443}) == ([], [])


def test_the_assessment_is_pure_and_names_each_case():
    def run(before, after, ctx=None):
        risks, warnings, blocks = [], [], []
        guard.assess({"general.enabled": "0", "general.http_host": "127.0.0.1", "general.http_port": "8000", **before},
                     {"general.enabled": "0", "general.http_host": "127.0.0.1", "general.http_port": "8000", **after}, ctx, risks, warnings, blocks)
        return _codes(risks), _codes(warnings), _codes(blocks)
    assert run({}, {"general.enabled": "1"}) == ([], [], [])
    assert run({}, {"general.enabled": "1", "general.http_host": "192.0.2.5"})[2] == ["kea_ctrl_agent_not_loopback"]
    assert run({"general.enabled": "1", "general.http_host": "192.0.2.5"}, {"general.enabled": "1", "general.http_host": "192.0.2.5"})[2] == ["kea_ctrl_agent_not_loopback"]
    assert run({"general.enabled": "1", "general.http_host": "192.0.2.5"}, {"general.enabled": "0", "general.http_host": "192.0.2.5"})[2] == []
    assert run({}, {"general.http_host": "not an address"})[2] == ["kea_ctrl_agent_not_loopback"], "what is not an address is never loopback"


# ── apply, history, sync ─────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_right_change_is_applied_with_the_ctrl_agent_calls_only_and_audited(client, respx_mock):
    host_id, agent = await _agent_host(client, respx_mock, "fw-ca12")
    change = {"kind": KIND, "action": "set", "fields": {"general.enabled": "1", "general.http_port": "8002"}}
    plan = (await _preview(client, host_id, **change)).json()
    assert [(c["field"], c["before"], c["after"]) for c in plan["changes"]] == [("general.enabled", "0", "1"), ("general.http_port", "8000", "8002")]
    done = await _execute(client, host_id, plan["token"], **change)
    assert done.status_code == 200, done.text
    assert agent.posted == [{"ctrlagent": {"general": {"enabled": "1", "http_port": "8002"}}}], "a partial set: only the sent paths"
    assert agent.backup.called and agent.reconfigure.called
    assert [e.action for e in await _audit(host_id)].count("kea_ctrl_agent.set") >= 1
    called = {str(c.request.url.path) for c in respx_mock.calls}
    assert not {p for p in called if "/ctrl_agent" not in p and p.startswith("/api/kea/") and "dhcpv4" not in p and "service" not in p and "leases" not in p}, \
        "OPNexus never speaks to the control API of Kea itself (only OPNsense's own endpoints)"


@pytest.mark.asyncio
async def test_a_receiver_of_the_kea_sync_is_blocked_like_for_the_other_kea_kinds(client, respx_mock):
    ids = await _pair(client, respx_mock, "ca13")
    _syncs(respx_mock, PAIR["a"], "kea")
    Agent(respx_mock, PAIR["a"])
    Agent(respx_mock, PAIR["b"])
    fields = {"general.http_port": "8002"}
    plan = (await _preview(client, ids["b"], kind=KIND, action="set", fields=fields)).json()
    assert [b["code"] for b in plan["blocks"]] == ["kea_ha_sync_target"] and plan["can_execute"] is False
    assert (await _preview(client, ids["a"], kind=KIND, action="set", fields=fields)).json()["blocks"] == []


def test_the_change_can_be_taken_back_like_every_settings_object():
    from app.services import network_undo_service
    assert KIND in network_undo_service.UNDO_KINDS
