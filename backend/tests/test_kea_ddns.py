"""1.46 V2a: Kea DDNS. The agent (kind `kea_ddns`, KeaDdns.xml) and the twelve `ddns_*` fields of a DHCPv4 subnet (kind `kea_subnet_ddns`, KeaDhcpv4.xml).

The TSIG secret `ddns_domain_key_secret` is the one value of the Kea objects that must never show up anywhere: the firewall answers it in the clear, the client turns it into the flag
`ddns_domain_key_secret_set`, and these tests search every place a value can end up (design 4.4: preview, response, history, log, token, approval store, undo plan, item route, error
messages, the inventory) for a sentinel. The rules (blocks, risks, warnings) are tested positive and negative; the mutations of tests/mutations_1_46_v2a.json break each of them once.
Answers are shaped like the live `kea/ddns/get`; the subnet and the resolver answers are derived from the models (UNCHECKED live: see CHANGELOG, "Not yet verified").
"""
import base64
import json
import logging

import httpx
import pytest
from sqlalchemy import select

from app.database import SessionLocal
from app.models.audit import AuditEvent
from app.services import kea_ddns_guard as guard, network_batch_service, network_change_service as svc, network_kinds_dhcp as kinds, opnsense_client
from tests.test_kea_settings import INFO, RESERVATIONS, SELECT, SUBNETS, _codes, _param
from tests.test_network_changes import MGMT, PAIR, _audit, _backup, _execute, _pair, _preview, _setup, _syncs, opnexus_seen  # noqa: F401
from tests.test_network_settings_kind import _no_other_dhcp_service  # noqa: F401  (autouse: no other DHCP service runs)

AGENT, KIND = "kea_ddns", "kea_subnet_ddns"
SECRET_NEW = base64.b64encode(b"sentinel-new-tsig-key-0001").decode()
SECRET_OLD = base64.b64encode(b"sentinel-old-tsig-key-0002").decode()
SECRET_OTHER = base64.b64encode(b"sentinel-other-subnet-0003").decode()
SENTINELS = (SECRET_NEW, SECRET_OLD, SECRET_OTHER)
CHOICE = lambda value, options: {k: {"value": k or "-", "selected": 1 if k == value else 0} for k in options}  # noqa: E731
KEY = {"ddns_domain_key_name": "rndc-key", "ddns_domain_key_secret": SECRET_NEW, "ddns_domain_key_algorithm": "hmac-sha256"}
ZONE = {"ddns_forward_zone": "lab.example.", "ddns_dns_server": "192.0.2.53"}


def _node(**over) -> dict:
    """`kea/dhcpv4/getSubnet/s1` of a subnet 192.168.77.0/24, with the DDNS fields the way the firewall answers them (the secret in the clear)."""
    node = {"subnet": "192.168.77.0/24", "pools": "192.168.77.100-192.168.77.150", "description": "dmz", "option_data_autocollect": "1",
            "ddns_forward_zone": "", "ddns_reverse_zone": "", "ddns_qualifying_suffix": "", "ddns_dns_server": "", "ddns_dns_port": "",
            "ddns_domain_key_name": "", "ddns_domain_key_secret": "", "ddns_domain_key_algorithm": CHOICE("", ("", *guard.ALGORITHMS)),
            "ddns_override_no_update": "0", "ddns_override_client_update": "0", "ddns_update_on_renew": "0",
            "ddns_conflict_resolution_mode": CHOICE("", guard.CONFLICT_MODES)}
    for key, value in over.items():
        node[key] = CHOICE(value, ("", *guard.ALGORITHMS)) if key == "ddns_domain_key_algorithm" else value
    return node


def _unbound(enabled="1", port="53", interfaces=(), regdhcpstatic="0") -> dict:
    return {"unbound": {"general": {"enabled": enabled, "port": port, "active_interface": SELECT(*interfaces), "regdhcpstatic": regdhcpstatic}}}


def _dnsmasq(enable="0", port="0", interfaces=(), regdhcpstatic="0") -> dict:
    return {"dnsmasq": {"enable": enable, "port": port, "interface": SELECT(*interfaces), "regdhcpstatic": regdhcpstatic}}


V6_ROWS = {"rows": [{"uuid": "v6a", "subnet": "2001:db8:1::/64", "ddns_domain_key_name": "rndc-key", "ddns_domain_key_secret": SECRET_OTHER}]}
V4_ROWS = {"rows": [{**row, "ddns_domain_key_name": "", "ddns_domain_key_secret": ""} for row in SUBNETS["rows"]]}


class Ddns:
    """The DDNS side of a firewall: the subnet s1 (`getSubnet` answers its node, `setSubnet` stores the posted fields), the agent, and the answers of the two resolvers."""

    def __init__(self, respx_mock, base=MGMT, *, node=None, agent=None, unbound=None, dnsmasq=None, v6=V6_ROWS, take_it=True, reply=None, v4_rows=None):
        self.node = node or _node()
        self.agent = {"enabled": "1", "manual_config": "0", "server_ip": "127.0.0.1", "server_port": "53001", **(agent or {})}
        self.posted: list[dict] = []
        self.agent_posted: list[dict] = []
        self.take_it = take_it

        def set_subnet(request):
            body = json.loads(request.content)
            self.posted.append(body)
            if reply is not None:
                return reply(request) if callable(reply) else reply
            if self.take_it:
                for key, value in body["subnet4"].items():
                    old = self.node.get(key)
                    if isinstance(old, dict):
                        for name, option in old.items():
                            option["selected"] = 1 if name == value else 0
                    else:
                        self.node[key] = value
            return httpx.Response(200, json={"result": "saved"})

        def set_agent(request):
            body = json.loads(request.content)
            self.agent_posted.append(body)
            self.agent.update(body["ddns"]["general"])
            return httpx.Response(200, json={"result": "saved"})

        def maybe(answer):
            return httpx.Response(200, json=answer) if isinstance(answer, dict) else httpx.Response(answer, json={})

        self.get = respx_mock.get(f"{base}/api/kea/dhcpv4/getSubnet/s1").mock(side_effect=lambda r: httpx.Response(200, json={"subnet4": self.node}))
        self.set = respx_mock.post(f"{base}/api/kea/dhcpv4/setSubnet/s1").mock(side_effect=set_subnet)
        self.delete = respx_mock.post(f"{base}/api/kea/dhcpv4/delSubnet/s1").mock(return_value=httpx.Response(200, json={"result": "deleted"}))
        self.agent_get = respx_mock.get(f"{base}/api/kea/ddns/get").mock(side_effect=lambda r: httpx.Response(200, json={"ddns": {"general": self.agent}}))
        self.agent_set = respx_mock.post(f"{base}/api/kea/ddns/set").mock(side_effect=set_agent)
        self.reconfigure = respx_mock.post(f"{base}/api/kea/service/reconfigure").mock(return_value=httpx.Response(200, json={"status": "ok"}))
        respx_mock.get(f"{base}/api/unbound/settings/get").mock(return_value=maybe(unbound if unbound is not None else _unbound()))
        respx_mock.get(f"{base}/api/dnsmasq/settings/get").mock(return_value=maybe(dnsmasq if dnsmasq is not None else _dnsmasq()))
        respx_mock.get(f"{base}/api/kea/dhcpv6/searchSubnet").mock(return_value=maybe(v6))
        self.backup = _backup(respx_mock, base)


async def _world(client, respx_mock, name, *, rows=V4_ROWS, reservations=RESERVATIONS, **ddns):
    host_id = await _setup(client, respx_mock, name, **{"/interfaces/overview/interfacesInfo": httpx.Response(200, json=INFO),
                                                        "/kea/dhcpv4/searchSubnet": httpx.Response(200, json=rows),
                                                        "/kea/dhcpv4/searchReservation": httpx.Response(200, json=reservations)})
    return host_id, Ddns(respx_mock, **ddns)


async def _plan(client, host_id, **fields) -> dict:
    resp = await _preview(client, host_id, kind=KIND, action="set", uuid="s1", fields=fields)
    assert resp.status_code == 200, resp.text
    return resp.json()


async def _refused(client, host_id, **fields) -> str:
    resp = await _preview(client, host_id, kind=KIND, action="set", uuid="s1", fields=fields)
    assert resp.status_code == 422 and resp.json()["detail"]["code"] == "NETWORK_FIELD_INVALID", resp.text
    return resp.json()["detail"]["params"]["field"]


async def _agent_plan(client, host_id, **fields) -> dict:
    resp = await _preview(client, host_id, kind=AGENT, action="set", fields=fields)
    assert resp.status_code == 200, resp.text
    return resp.json()


async def _apply(client, host_id, fields, *, ack=True, uuid="s1", kind=KIND):
    change = {"kind": kind, "action": "set", "fields": fields, **({"uuid": uuid} if kind == KIND else {})}
    plan = (await _preview(client, host_id, **change)).json()
    return plan, await _execute(client, host_id, plan["token"], ack=ack, **change)


async def _everywhere(host_id) -> str:
    """Every column of every history entry of the firewall, as text."""
    async with SessionLocal() as db:
        rows = (await db.scalars(select(AuditEvent).where(AuditEvent.host_id == host_id))).all()
    return json.dumps([{c.name: str(getattr(row, c.name)) for c in AuditEvent.__table__.columns} for row in rows])


def _assert_no_secret(text: str, *, which=SENTINELS):
    for secret in which:
        assert secret not in text, f"a TSIG secret stands in clear text: {text[:200]}"


# ── registration ──────────────────────────────────────────────────────────────────────────────────────────────────────────────

def test_the_agent_is_a_kea_settings_object_with_three_fields_and_the_subnet_kind_has_the_twelve_ddns_fields():
    assert svc.FIELDS[AGENT] == {"general.enabled", "general.server_ip", "general.server_port"}
    assert kinds.DHCP_KINDS[AGENT] == "kea" and kinds.DHCP_KINDS[KIND] == "kea" and AGENT in kinds.RUNNING_AFTER_APPLY and KIND in kinds.RUNNING_AFTER_APPLY
    assert len(svc.FIELDS[KIND]) == 12 and svc.FIELDS[KIND] == guard.SUBNET_FIELDS and "ddns_domain_key_secret_set" not in svc.FIELDS[KIND]
    assert svc.settings_kinds_without_a_service() == []


def test_the_secret_is_declared_as_a_secret_and_the_kind_is_an_edit_only_kind_outside_every_batch():
    assert svc.SECRET_FIELDS[KIND] == {"ddns_domain_key_secret"} and svc.vault_fields(KIND) == {"ddns_domain_key_secret"}
    assert kinds.ALLOWED_ACTIONS[KIND] == {"set"} and KIND in kinds.CLEARABLE_SECRETS
    assert KIND not in network_batch_service.BATCH_KINDS and AGENT not in network_batch_service.BATCH_KINDS
    assert not set(network_batch_service.BATCH_KINDS) & {k for k, v in svc.SECRET_FIELDS.items() if v}, "no batch kind has a secret field"


def test_kea_subnet_itself_still_cannot_write_a_ddns_field():
    assert not {f for f in svc.FIELDS["kea_subnet"] if "ddns" in f}


def test_the_client_knows_both_models_and_masks_the_secret_of_the_subnet():
    api = opnsense_client.NETWORK_ITEM_APIS[AGENT]
    assert (api["singleton"], api["root"], api["get_path"], api["set_path"], api["reconfigure"]) == (True, "ddns", "/kea/ddns/get", "/kea/ddns/set", "/kea/service/reconfigure")
    sub = opnsense_client.NETWORK_ITEM_APIS[KIND]
    assert (sub["body_key"], sub["set"], sub["get"], sub["base"], sub["reconfigure"]) == ("subnet4", "setSubnet", "getSubnet", "/kea/dhcpv4", "/kea/service/reconfigure")
    masked = opnsense_client._mask_secrets(KIND, {"ddns_domain_key_secret": SECRET_OLD, "subnet": "x"})
    assert masked["ddns_domain_key_secret"] == "" and masked["ddns_domain_key_secret_set"] == "1"
    assert opnsense_client._mask_secrets(KIND, {"ddns_domain_key_secret": ""})["ddns_domain_key_secret_set"] == "0"
    assert opnsense_client._mask_secrets(KIND, {}) == {}, "an empty answer (not found) stays empty"


def test_a_secret_is_replaced_in_the_three_spellings_a_message_can_have():
    from app.services.network_kinds_core import redact_secrets
    secret = "ab/cd+ef=="
    text = f'plain {secret}, php {secret.replace("/", chr(92) + "/")}, json {json.dumps(secret)[1:-1]}'
    assert "ab/cd" not in redact_secrets(text, [secret]) and "ab\\/cd" not in redact_secrets(text, [secret])
    assert redact_secrets("nothing here", [secret]) == "nothing here" and redact_secrets("x", []) == "x" and redact_secrets("x", [""]) == "x"


# ── the form: wrong values are a 422 with the field name ──────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
@pytest.mark.parametrize("fields,named", [
    ({"ddns_forward_zone": "lab.example"}, "ddns_dns_server"), ({"ddns_dns_server": "192.0.2.53"}, "ddns_forward_zone"),
    ({**ZONE, "ddns_forward_zone": "a/b"}, "ddns_forward_zone"), ({**ZONE, "ddns_forward_zone": "bad zone"}, "ddns_forward_zone"),
    ({**ZONE, "ddns_forward_zone": "*.example"}, "ddns_forward_zone"), ({**ZONE, "ddns_forward_zone": ".example"}, "ddns_forward_zone"),
    ({**ZONE, "ddns_forward_zone": "a..example"}, "ddns_forward_zone"), ({**ZONE, "ddns_forward_zone": "192.0.2.1"}, "ddns_forward_zone"),
    ({**ZONE, "ddns_reverse_zone": "192.0.2.1"}, "ddns_reverse_zone"),
    ({**ZONE, "ddns_dns_server": "dns.example"}, "ddns_dns_server"), ({**ZONE, "ddns_dns_server": "192.0.2.53/24"}, "ddns_dns_server"),
    ({**ZONE, "ddns_dns_port": "0"}, "ddns_dns_port"), ({**ZONE, "ddns_dns_port": "70000"}, "ddns_dns_port"), ({**ZONE, "ddns_dns_port": "abc"}, "ddns_dns_port"),
    ({**KEY, "ddns_domain_key_algorithm": "hmac-foo"}, "ddns_domain_key_algorithm"),
    ({"ddns_override_no_update": "2"}, "ddns_override_no_update"), ({"ddns_update_on_renew": "yes"}, "ddns_update_on_renew"),
    ({"ddns_conflict_resolution_mode": "always"}, "ddns_conflict_resolution_mode"),
    ({"ddns_domain_key_name": "rndc-key"}, "ddns_domain_key_secret"),                                            # a name without a secret
    ({"ddns_domain_key_secret": SECRET_NEW, "ddns_domain_key_algorithm": "hmac-sha256"}, "ddns_domain_key_name"),    # a secret without a name
    ({**KEY, "ddns_domain_key_secret": "not base64!"}, "ddns_domain_key_secret"), ({**KEY, "ddns_domain_key_secret": "QQ"}, "ddns_domain_key_secret"),
    ({**KEY, "ddns_domain_key_algorithm": ""}, "ddns_domain_key_algorithm"),                                     # a secret needs an algorithm
    ({"ddns_domain_key_secret_set": "1"}, "ddns_domain_key_secret_set"), ({"subnet": "10.0.0.0/8"}, "subnet"), ({"pools": "x"}, "pools"),   # read only / not this kind's
])
async def test_a_wrong_or_incomplete_value_is_a_422_with_the_field_name_and_nothing_is_written(client, respx_mock, fields, named):
    host_id, fw = await _world(client, respx_mock, "fw-d1")
    assert await _refused(client, host_id, **fields) == named
    assert not fw.set.called and not fw.backup.called and await _audit(host_id) == []


@pytest.mark.asyncio
async def test_a_refusal_does_not_repeat_the_secret_it_refused(client, respx_mock):
    host_id, _ = await _world(client, respx_mock, "fw-d2")
    resp = await _preview(client, host_id, kind=KIND, action="set", uuid="s1", fields={**KEY, "ddns_domain_key_secret": SECRET_NEW + "!"})
    assert resp.status_code == 422
    _assert_no_secret(resp.text)


@pytest.mark.asyncio
async def test_only_a_set_on_an_existing_subnet_is_possible(client, respx_mock):
    host_id, fw = await _world(client, respx_mock, "fw-d3")
    for action in ("add", "del"):
        resp = await _preview(client, host_id, kind=KIND, action=action, uuid="s1" if action == "del" else None, fields={})
        assert resp.status_code == 422 and resp.json()["detail"]["code"] == "NETWORK_ACTION_INVALID", action
    missing = await _preview(client, host_id, kind=KIND, action="set", fields=ZONE)
    assert missing.status_code == 404
    assert not fw.set.called and not fw.delete.called and not fw.backup.called


@pytest.mark.asyncio
@pytest.mark.parametrize("fields", [ZONE, {**ZONE, "ddns_reverse_zone": "77.168.192.in-addr.arpa.", "ddns_qualifying_suffix": "lab.example", "ddns_dns_port": "53530"},
                                    KEY, {"ddns_override_no_update": "1", "ddns_override_client_update": "0", "ddns_update_on_renew": "1"},
                                    {"ddns_conflict_resolution_mode": "check-exists-with-dhcid"}, {"ddns_dns_server": "2001:db8::53", "ddns_forward_zone": "lab.example"},
                                    {"ddns_forward_zone": "", "ddns_dns_server": ""}, {"ddns_qualifying_suffix": "192.0.2.1"}])
async def test_a_right_value_is_accepted(client, respx_mock, fields):
    host_id, _ = await _world(client, respx_mock, "fw-d4")
    resp = await _preview(client, host_id, kind=KIND, action="set", uuid="s1", fields=fields)
    assert resp.status_code == 200, resp.text


@pytest.mark.asyncio
async def test_an_unrelated_edit_of_a_subnet_that_is_already_odd_is_not_refused(client, respx_mock):
    """The firewall holds a zone without a server (an older configuration): a switch change must not be stopped for it."""
    host_id, _ = await _world(client, respx_mock, "fw-d5", node=_node(ddns_forward_zone="old.example"))
    plan = await _plan(client, host_id, ddns_update_on_renew="1")
    assert plan["can_execute"] is True


# ── apply: a partial body, the preview, the history ───────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_the_write_carries_only_the_sent_ddns_fields_and_is_read_back(client, respx_mock):
    host_id, fw = await _world(client, respx_mock, "fw-d6")
    plan, done = await _apply(client, host_id, ZONE)
    assert done.status_code == 200 and done.json()["verified"] is True, done.text
    assert fw.posted == [{"subnet4": ZONE}], "a partial set: nothing but the sent fields (no subnet, no pools, no secret)"
    assert fw.backup.called and fw.reconfigure.called
    assert [(c["field"], c["before"], c["after"]) for c in plan["changes"]] == [("ddns_dns_server", "", "192.0.2.53"), ("ddns_forward_zone", "", "lab.example.")]
    assert "kea_subnet_ddns.set" in [e.action for e in await _audit(host_id)]
    assert "ddns_domain_key_secret" not in json.dumps(fw.posted)


@pytest.mark.asyncio
async def test_a_value_the_firewall_did_not_keep_is_reported_as_not_verified(client, respx_mock):
    host_id, _ = await _world(client, respx_mock, "fw-d7", take_it=False)
    _, done = await _apply(client, host_id, {"ddns_update_on_renew": "1"})
    assert done.status_code == 200 and done.json()["verified"] is False and done.json()["mismatches"] == ["ddns_update_on_renew"]


@pytest.mark.asyncio
async def test_a_secret_the_firewall_did_not_keep_is_reported_through_the_flag_only(client, respx_mock):
    host_id, _ = await _world(client, respx_mock, "fw-d8", take_it=False)
    _, done = await _apply(client, host_id, KEY)
    body = done.json()
    assert body["verified"] is False and "ddns_domain_key_secret_set" in body["mismatches"], body
    _assert_no_secret(done.text)


# ── the secret never shows ────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_setting_a_key_shows_the_secret_nowhere(client, respx_mock, caplog):
    caplog.set_level(logging.DEBUG)
    host_id, fw = await _world(client, respx_mock, "fw-l1", rows={"rows": [{**V4_ROWS["rows"][0], "ddns_domain_key_secret": SECRET_OLD}, *V4_ROWS["rows"][1:]]},
                               node=_node(ddns_domain_key_name="old-key", ddns_domain_key_secret=SECRET_OLD, ddns_domain_key_algorithm="hmac-sha512"))
    change = {"kind": KIND, "action": "set", "uuid": "s1", "fields": KEY}
    plan_resp = await _preview(client, host_id, **change)
    plan = plan_resp.json()
    _assert_no_secret(plan_resp.text)
    assert {"field": "ddns_domain_key_secret", "before": "(gesetzt)", "after": "(gesetzt)"} in plan["changes"], "a replaced secret says that there was one and is one"
    done = await _execute(client, host_id, plan["token"], ack=True, **change)
    assert done.status_code == 200 and done.json()["verified"] is True, done.text
    assert fw.posted[0]["subnet4"]["ddns_domain_key_secret"] == SECRET_NEW, "the firewall gets it: that is the point"
    _assert_no_secret(done.text)
    _assert_no_secret(await _everywhere(host_id))
    _assert_no_secret(caplog.text)
    entry = (await _audit(host_id))[-1]
    assert entry.details["after"]["ddns_domain_key_secret"] == "(gesetzt)" and "ddns_domain_key_secret" not in (entry.details["before"] or {})
    # the places a form reads from
    item = await client.get(f"/api/hosts/{host_id}/network/item/{KIND}/s1")
    assert item.status_code == 200 and item.json()["ddns_domain_key_secret_set"] == "1" and "ddns_domain_key_secret" not in item.json()
    _assert_no_secret(item.text)
    inventory = await client.get(f"/api/hosts/{host_id}/network")
    _assert_no_secret(inventory.text)


@pytest.mark.asyncio
async def test_a_secret_that_stays_is_not_sent_and_not_shown(client, respx_mock):
    host_id, fw = await _world(client, respx_mock, "fw-l2", node=_node(ddns_domain_key_name="old-key", ddns_domain_key_secret=SECRET_OLD, ddns_domain_key_algorithm="hmac-sha256"))
    plan, done = await _apply(client, host_id, {"ddns_domain_key_name": "renamed-key"})
    assert done.status_code == 200 and done.json()["verified"] is True
    assert fw.posted == [{"subnet4": {"ddns_domain_key_name": "renamed-key"}}], "the secret the firewall holds is not touched"
    assert [c["field"] for c in plan["changes"]] == ["ddns_domain_key_name"]
    _assert_no_secret(json.dumps(plan) + done.text + await _everywhere(host_id))


@pytest.mark.asyncio
async def test_the_token_covers_the_secret_but_does_not_contain_it(client, respx_mock):
    host_id, _ = await _world(client, respx_mock, "fw-l3")
    first = (await _plan(client, host_id, **KEY))["token"]
    other = (await _plan(client, host_id, **{**KEY, "ddns_domain_key_secret": SECRET_OTHER}))["token"]
    same = (await _plan(client, host_id, **KEY))["token"]
    assert first == same and first != other, "another secret is another change"
    assert len(first) == 64
    _assert_no_secret(first + other)
    stale = await _execute(client, host_id, first, ack=True, kind=KIND, action="set", uuid="s1", fields={**KEY, "ddns_domain_key_secret": SECRET_OTHER})
    assert stale.status_code in (409, 422), "a token made for one secret does not execute another"


@pytest.mark.asyncio
@pytest.mark.parametrize("answer", [
    lambda: httpx.Response(200, json={"result": "failed", "validations": {"subnet4.ddns_domain_key_algorithm": f"invalid, key {SECRET_NEW} refused"}}),
    lambda: httpx.Response(200, json={"result": "failed", "validations": {"subnet4.ddns_domain_key_name": f"bad {SECRET_NEW.replace('/', chr(92) + '/')}"}}),
    lambda: httpx.Response(500, text=f"PHP fatal while saving {SECRET_NEW}"),
])
async def test_an_error_text_of_the_firewall_that_echoes_the_secret_is_cleaned(client, respx_mock, answer):
    host_id, _ = await _world(client, respx_mock, "fw-l4", reply=lambda request: answer())
    plan, done = await _apply(client, host_id, KEY)
    assert done.status_code in (502, 500) or done.status_code >= 400, done.text
    _assert_no_secret(done.text)
    _assert_no_secret(await _everywhere(host_id))


@pytest.mark.asyncio
async def test_a_read_that_fails_after_the_write_does_not_leak_either(client, respx_mock):
    host_id, fw = await _world(client, respx_mock, "fw-l5")
    seen = {"n": 0}

    def get(request):
        seen["n"] += 1
        if fw.posted:
            return httpx.Response(500, text=f"read back failed, key {SECRET_NEW}")
        return httpx.Response(200, json={"subnet4": fw.node})
    fw.get.mock(side_effect=get)
    plan = (await _preview(client, host_id, kind=KIND, action="set", uuid="s1", fields=KEY)).json()
    done = await _execute(client, host_id, plan["token"], ack=True, kind=KIND, action="set", uuid="s1", fields=KEY)
    _assert_no_secret(done.text)
    _assert_no_secret(await _everywhere(host_id))


def test_an_approval_request_keeps_the_secret_in_the_vault_and_out_of_the_database():
    from types import SimpleNamespace

    from app.services import approval_service
    body = {"kind": KIND, "action": "set", "uuid": "s1", "fields": {**KEY, "ddns_forward_zone": "lab.example."}}
    stored, vault = approval_service._split_secrets(SimpleNamespace(kind="network"), body)
    assert vault == {"fields": {"ddns_domain_key_secret": SECRET_NEW}}
    assert "ddns_domain_key_secret" not in stored["fields"] and stored["fields"]["ddns_domain_key_name"] == "rndc-key"
    _assert_no_secret(json.dumps(stored))


@pytest.mark.asyncio
async def test_the_item_route_never_holds_the_secret_even_when_the_firewall_sends_it(client, respx_mock):
    host_id, _ = await _world(client, respx_mock, "fw-l6", node=_node(ddns_domain_key_name="old-key", ddns_domain_key_secret=SECRET_OLD, ddns_domain_key_algorithm="hmac-sha256"))
    item = await client.get(f"/api/hosts/{host_id}/network/item/{KIND}/s1")
    assert item.json()["ddns_domain_key_name"] == "old-key" and item.json()["ddns_domain_key_algorithm"] == "hmac-sha256"
    assert item.json()["ddns_domain_key_secret_set"] == "1" and item.json()["subnet"] == "192.168.77.0/24"
    _assert_no_secret(item.text)
    assert "ddns_domain_key_secret" not in item.json()


@pytest.mark.asyncio
async def test_the_item_route_says_not_set_for_a_subnet_without_a_secret(client, respx_mock):
    host_id, _ = await _world(client, respx_mock, "fw-l7")
    assert (await client.get(f"/api/hosts/{host_id}/network/item/{KIND}/s1")).json()["ddns_domain_key_secret_set"] == "0"


# ── removing the key ──────────────────────────────────────────────────────────────────────────────────────────────────────────

REMOVE = {"ddns_domain_key_name": "", "ddns_domain_key_secret": "", "ddns_domain_key_algorithm": ""}


@pytest.mark.asyncio
async def test_removing_the_key_sends_three_empty_fields_and_the_history_says_removed(client, respx_mock):
    host_id, fw = await _world(client, respx_mock, "fw-r1", node=_node(ddns_domain_key_name="old-key", ddns_domain_key_secret=SECRET_OLD, ddns_domain_key_algorithm="hmac-sha256"))
    plan, done = await _apply(client, host_id, REMOVE)
    assert done.status_code == 200 and done.json()["verified"] is True, done.text
    assert fw.posted == [{"subnet4": REMOVE}] and fw.node["ddns_domain_key_secret"] == ""
    assert {"field": "ddns_domain_key_secret", "before": "(gesetzt)", "after": None} in plan["changes"]
    entry = (await _audit(host_id))[-1]
    assert entry.details["after"]["ddns_domain_key_secret"] == "" and entry.details["after"]["ddns_domain_key_name"] == ""
    _assert_no_secret(json.dumps(plan) + done.text + await _everywhere(host_id))


@pytest.mark.asyncio
async def test_a_name_removed_while_the_secret_stays_is_refused(client, respx_mock):
    host_id, _ = await _world(client, respx_mock, "fw-r2", node=_node(ddns_domain_key_name="old-key", ddns_domain_key_secret=SECRET_OLD, ddns_domain_key_algorithm="hmac-sha256"))
    assert await _refused(client, host_id, ddns_domain_key_name="") == "ddns_domain_key_name"
    assert await _refused(client, host_id, ddns_domain_key_algorithm="") == "ddns_domain_key_algorithm"


@pytest.mark.asyncio
async def test_a_set_that_holds_a_secret_cannot_be_taken_back_from_the_history(client, respx_mock):
    host_id, _ = await _world(client, respx_mock, "fw-r3")
    _, done = await _apply(client, host_id, KEY)
    assert done.status_code == 200
    entry = [e for e in await _audit(host_id) if e.action == "kea_subnet_ddns.set"][-1]
    refused = await client.get(f"/api/hosts/{host_id}/network/undo/{entry.id}")
    assert refused.status_code == 409 and refused.json()["detail"]["params"]["reason"] == "secret", refused.text
    _assert_no_secret(refused.text)


@pytest.mark.asyncio
async def test_a_change_without_a_secret_can_be_taken_back_with_the_old_values_of_the_changed_fields_only(client, respx_mock):
    host_id, _ = await _world(client, respx_mock, "fw-r5", node=_node(ddns_domain_key_name="old-key", ddns_domain_key_secret=SECRET_OLD, ddns_domain_key_algorithm="hmac-sha256"))
    await _apply(client, host_id, {"ddns_update_on_renew": "1"})
    entry = [e for e in await _audit(host_id) if e.action == "kea_subnet_ddns.set"][-1]
    plan = await client.get(f"/api/hosts/{host_id}/network/undo/{entry.id}")
    assert plan.status_code == 200, plan.text
    item = plan.json()["items"][0]
    assert (item["kind"], item["action"], item["uuid"], item["fields"]) == (KIND, "set", "s1", {"ddns_update_on_renew": "0"})
    _assert_no_secret(plan.text)


@pytest.mark.asyncio
async def test_a_removed_key_cannot_be_taken_back_either(client, respx_mock):
    host_id, _ = await _world(client, respx_mock, "fw-r4", node=_node(ddns_domain_key_name="old-key", ddns_domain_key_secret=SECRET_OLD, ddns_domain_key_algorithm="hmac-sha256"))
    await _apply(client, host_id, REMOVE)
    entry = [e for e in await _audit(host_id) if e.action == "kea_subnet_ddns.set"][-1]
    refused = await client.get(f"/api/hosts/{host_id}/network/undo/{entry.id}")
    assert refused.status_code == 409 and refused.json()["detail"]["params"]["reason"] == "secret", refused.text


# ── the rules of the subnet ───────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
@pytest.mark.parametrize("unbound,dnsmasq,server,port,blocked", [
    (_unbound(), _dnsmasq(), "192.168.77.1", "", ("192.168.77.1", 53, "Unbound")),                    # the firewall's own address, Unbound on 53
    (_unbound(), _dnsmasq(), "127.0.0.1", "", ("127.0.0.1", 53, "Unbound")),
    (_unbound(port="5353"), _dnsmasq(), "127.0.0.1", "5353", ("127.0.0.1", 5353, "Unbound")),
    (_unbound(enabled="0"), _dnsmasq(enable="1", port="53053"), "127.0.0.1", "53053", ("127.0.0.1", 53053, "dnsmasq")),
    (_unbound(interfaces=("opt1",)), _dnsmasq(), "192.168.77.1", "", ("192.168.77.1", 53, "Unbound")),     # Unbound listens on the interface of that address
    (_unbound(), _dnsmasq(), "192.0.2.53", "", None),                                                     # another machine: BIND somewhere else
    (_unbound(), _dnsmasq(), "192.168.77.1", "53530", None),                                              # this firewall, but BIND's port
    (_unbound(enabled="0"), _dnsmasq(), "127.0.0.1", "", None),                                           # no resolver runs
    (_unbound(interfaces=("lan",)), _dnsmasq(), "192.168.77.1", "", None),                                # Unbound does not listen on that interface
    (_unbound(), _dnsmasq(enable="1", port="0"), "192.0.2.53", "", None),                                 # dnsmasq with port 0 answers nobody
])
async def test_a_dns_server_that_is_the_resolver_of_the_firewall_is_blocked(client, respx_mock, unbound, dnsmasq, server, port, blocked):
    host_id, fw = await _world(client, respx_mock, "fw-v1", unbound=unbound, dnsmasq=dnsmasq)
    fields = {"ddns_forward_zone": "lab.example.", "ddns_dns_server": server, **({"ddns_dns_port": port} if port else {})}
    plan = await _plan(client, host_id, **fields)
    if blocked is None:
        assert "kea_ddns_target_is_resolver" not in _codes(plan["blocks"])
        return
    assert plan["blocks"] == [{"code": "kea_ddns_target_is_resolver", "params": {"address": blocked[0], "port": blocked[1], "service": blocked[2]}}] and plan["can_execute"] is False
    refused = await _execute(client, host_id, plan["token"], ack=True, kind=KIND, action="set", uuid="s1", fields=fields)
    assert refused.status_code == 409 and "kea_ddns_target_is_resolver" in refused.json()["detail"]["params"]["reasons"]
    assert not fw.set.called and not fw.backup.called


@pytest.mark.asyncio
async def test_the_block_is_not_given_for_an_edit_that_leaves_the_server_alone(client, respx_mock):
    host_id, _ = await _world(client, respx_mock, "fw-v2", node=_node(ddns_forward_zone="lab.example.", ddns_dns_server="127.0.0.1"))
    plan = await _plan(client, host_id, ddns_update_on_renew="1")
    assert plan["blocks"] == [], "an older configuration is not blocked for a change that does not touch the server"


@pytest.mark.asyncio
async def test_the_local_names_are_a_risk_that_needs_the_confirmation(client, respx_mock):
    host_id, fw = await _world(client, respx_mock, "fw-v3", unbound=_unbound(regdhcpstatic="1"))
    plan = await _plan(client, host_id, **ZONE)
    assert _param(plan, "risks", "kea_ddns_static_names_dropped") == {"count": 1} and plan["requires_acknowledgement"] is True
    refused = await _execute(client, host_id, plan["token"], ack=False, kind=KIND, action="set", uuid="s1", fields=ZONE)
    assert refused.status_code == 409 and not fw.set.called
    done = await _execute(client, host_id, plan["token"], ack=True, kind=KIND, action="set", uuid="s1", fields=ZONE)
    assert done.status_code == 200 and "kea_ddns_static_names_dropped" in (await _audit(host_id))[-1].details["risks"]


@pytest.mark.asyncio
@pytest.mark.parametrize("unbound,dnsmasq,expected", [
    (_unbound(regdhcpstatic="1"), _dnsmasq(), True), (_unbound(), _dnsmasq(enable="1", port="53053", regdhcpstatic="1"), True),
    (_unbound(), _dnsmasq(), False),                                          # nobody registers the names: nothing is lost
    (_unbound(enabled="0", regdhcpstatic="1"), _dnsmasq(), False),            # a resolver that is off registers nothing
    (403, _dnsmasq(), True),                                                  # Unbound unreadable: the strict side
])
async def test_the_loss_of_names_depends_on_who_registers_them(client, respx_mock, unbound, dnsmasq, expected):
    host_id, _ = await _world(client, respx_mock, "fw-v4", unbound=unbound, dnsmasq=dnsmasq)
    plan = await _plan(client, host_id, **ZONE)
    assert ("kea_ddns_static_names_dropped" in _codes(plan["risks"])) is expected


@pytest.mark.asyncio
async def test_no_reservation_with_a_name_no_risk_and_a_server_that_is_only_edited_no_risk(client, respx_mock):
    nameless = {"rows": [{**RESERVATIONS["rows"][0], "hostname": ""}]}
    host_id, _ = await _world(client, respx_mock, "fw-v5", unbound=_unbound(regdhcpstatic="1"), reservations=nameless)
    assert "kea_ddns_static_names_dropped" not in _codes((await _plan(client, host_id, **ZONE))["risks"])


@pytest.mark.asyncio
async def test_a_server_that_was_set_before_and_an_edit_of_something_else_are_no_risk(client, respx_mock):
    host_id, _ = await _world(client, respx_mock, "fw-v5b", unbound=_unbound(regdhcpstatic="1"), node=_node(ddns_forward_zone="a.example.", ddns_dns_server="192.0.2.53"))
    assert "kea_ddns_static_names_dropped" not in _codes((await _plan(client, host_id, ddns_dns_server="192.0.2.54"))["risks"]), "the server was set before"
    assert "kea_ddns_static_names_dropped" not in _codes((await _plan(client, host_id, ddns_update_on_renew="1"))["risks"])


@pytest.mark.asyncio
async def test_taking_the_server_away_says_that_the_names_come_back(client, respx_mock):
    host_id, _ = await _world(client, respx_mock, "fw-v6", unbound=_unbound(regdhcpstatic="1"), node=_node(ddns_forward_zone="a.example.", ddns_dns_server="192.0.2.53"))
    plan = await _plan(client, host_id, ddns_forward_zone="", ddns_dns_server="")
    assert _param(plan, "warnings", "kea_ddns_static_names_return") == {"count": 1} and "kea_ddns_static_names_dropped" not in _codes(plan["risks"])


@pytest.mark.asyncio
async def test_a_key_name_that_other_subnets_use_is_a_risk_and_their_secrets_are_not_looked_at(client, respx_mock):
    rows = {"rows": [{**V4_ROWS["rows"][0]}, {**V4_ROWS["rows"][1], "ddns_domain_key_name": "rndc-key", "ddns_domain_key_secret": SECRET_OTHER}, *V4_ROWS["rows"][2:]]}
    host_id, _ = await _world(client, respx_mock, "fw-v7", rows=rows)
    resp = await _preview(client, host_id, kind=KIND, action="set", uuid="s1", fields=KEY)
    plan = resp.json()
    assert _param(plan, "risks", "kea_ddns_key_name_shared") == {"count": 2, "subnets": "192.168.88.0/24, 2001:db8:1::/64"} and plan["requires_acknowledgement"] is True
    _assert_no_secret(resp.text)
    other = await _plan(client, host_id, **{**KEY, "ddns_domain_key_name": "other-key"})
    assert "kea_ddns_key_name_shared" not in _codes(other["risks"])


@pytest.mark.asyncio
async def test_the_subnet_itself_does_not_count_as_a_user_of_its_key_name(client, respx_mock):
    mine = {"rows": [{**V4_ROWS["rows"][0], "ddns_domain_key_name": "rndc-key"}, *V4_ROWS["rows"][1:]]}
    host_id, _ = await _world(client, respx_mock, "fw-v7b", rows=mine, v6={"rows": []})
    assert "kea_ddns_key_name_shared" not in _codes((await _plan(client, host_id, **KEY))["risks"])


@pytest.mark.asyncio
async def test_a_dhcpv6_list_that_cannot_be_read_gives_no_verdict_for_it_but_the_v4_ones_stay(client, respx_mock):
    rows = {"rows": [{**V4_ROWS["rows"][0]}, {**V4_ROWS["rows"][1], "ddns_domain_key_name": "rndc-key"}, *V4_ROWS["rows"][2:]]}
    host_id, _ = await _world(client, respx_mock, "fw-v8", rows=rows, v6=404)
    assert _param(await _plan(client, host_id, **KEY), "risks", "kea_ddns_key_name_shared")["count"] == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("enabled,expected", [("0", True), ("1", False)])
async def test_a_dns_server_while_the_agent_is_off_is_a_warning(client, respx_mock, enabled, expected):
    host_id, _ = await _world(client, respx_mock, "fw-v9", agent={"enabled": enabled})
    plan = await _plan(client, host_id, **ZONE)
    assert ("kea_ddns_agent_off" in _codes(plan["warnings"])) is expected
    assert "kea_ddns_agent_off" not in _codes((await _plan(client, host_id, ddns_update_on_renew="1"))["warnings"])


@pytest.mark.asyncio
@pytest.mark.parametrize("fields,unbound,zones", [
    ({"ddns_forward_zone": "lab.example.", "ddns_dns_server": "192.0.2.53"}, _unbound(), "lab.example."),
    ({"ddns_forward_zone": "internal.", "ddns_dns_server": "192.0.2.53"}, _unbound(), None),        # the forward of the fixture, with a trailing dot
    ({"ddns_forward_zone": "INTERNAL", "ddns_dns_server": "192.0.2.53"}, _unbound(), None),
    ({"ddns_forward_zone": "internal", "ddns_dns_server": "192.0.2.53", "ddns_reverse_zone": "77.168.192.in-addr.arpa."}, _unbound(), "77.168.192.in-addr.arpa."),
    ({"ddns_forward_zone": "lab.example.", "ddns_dns_server": "192.0.2.53"}, _unbound(enabled="0"), None),     # no Unbound, no forward to miss
])
async def test_a_zone_that_unbound_does_not_forward_is_a_warning(client, respx_mock, fields, unbound, zones):
    host_id, _ = await _world(client, respx_mock, "fw-v10", unbound=unbound)
    plan = await _plan(client, host_id, **fields)
    if zones is None:
        assert "kea_ddns_zone_not_forwarded" not in _codes(plan["warnings"])
    else:
        assert _param(plan, "warnings", "kea_ddns_zone_not_forwarded") == {"zones": zones}


@pytest.mark.asyncio
async def test_a_manual_kea_configuration_blocks_the_subnet_fields_too(client, respx_mock, opnexus_seen):
    host_id, fw = await _world(client, respx_mock, "fw-v11")
    opnexus_seen["kea_manual"] = True
    plan = await _plan(client, host_id, **ZONE)
    assert "kea_manual_config" in _codes(plan["blocks"]) and plan["can_execute"] is False and not fw.set.called


@pytest.mark.asyncio
async def test_a_receiver_of_the_kea_sync_is_blocked_for_both_kinds(client, respx_mock):
    ids = await _pair(client, respx_mock, "dd")
    _syncs(respx_mock, PAIR["a"], "kea")
    Ddns(respx_mock, PAIR["a"])
    Ddns(respx_mock, PAIR["b"])
    sub = {"kind": KIND, "action": "set", "uuid": "s1", "fields": {"ddns_update_on_renew": "1"}}
    agent = {"kind": AGENT, "action": "set", "fields": {"general.server_port": "53002"}}
    for change in (sub, agent):
        plan = (await _preview(client, ids["b"], **change)).json()
        assert [b["code"] for b in plan["blocks"]] == ["kea_ha_sync_target"] and plan["can_execute"] is False, change["kind"]
        assert (await _preview(client, ids["a"], **change)).json()["blocks"] == [], change["kind"]


# ── F-5: deleting a subnet that holds DDNS fields ─────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_deleting_a_subnet_with_ddns_fields_is_a_risk_that_counts_them_and_shows_no_secret(client, respx_mock):
    node = _node(ddns_forward_zone="lab.example.", ddns_dns_server="192.0.2.53", ddns_domain_key_name="rndc-key", ddns_domain_key_secret=SECRET_OLD, ddns_domain_key_algorithm="hmac-sha256")
    host_id, fw = await _world(client, respx_mock, "fw-f1", node=node, reservations={"rows": []})
    resp = await _preview(client, host_id, kind="kea_subnet", action="del", uuid="s1", fields={})
    assert resp.status_code == 200, resp.text
    plan = resp.json()
    assert _param(plan, "risks", "kea_subnet_del_ddns_lost") == {"count": 5} and plan["requires_acknowledgement"] is True
    _assert_no_secret(resp.text)


@pytest.mark.asyncio
async def test_deleting_a_subnet_without_ddns_fields_has_no_such_risk(client, respx_mock):
    host_id, _ = await _world(client, respx_mock, "fw-f2", node=_node(ddns_override_no_update="0"), reservations={"rows": []})
    plan = (await _preview(client, host_id, kind="kea_subnet", action="del", uuid="s1", fields={})).json()
    assert "kea_subnet_del_ddns_lost" not in _codes(plan["risks"])


# ── the agent ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
@pytest.mark.parametrize("field,value", [("general.enabled", "2"), ("general.enabled", ""), ("general.server_ip", ""), ("general.server_ip", "localhost"), ("general.server_ip", "::1"),
                                         ("general.server_ip", "127.0.0.1/8"), ("general.server_ip", "300.1.1.1"), ("general.server_port", "0"),
                                         ("general.server_port", "65536"), ("general.server_port", "abc"), ("general.server_port", "")])
async def test_a_wrong_agent_value_is_a_422_with_the_field_name(client, respx_mock, field, value):
    host_id, fw = await _world(client, respx_mock, "fw-a1")
    resp = await _preview(client, host_id, kind=AGENT, action="set", fields={field: value})
    assert resp.status_code == 422 and resp.json()["detail"]["code"] == "NETWORK_FIELD_INVALID" and resp.json()["detail"]["params"]["field"] == field
    assert not fw.agent_set.called and not fw.backup.called


@pytest.mark.asyncio
@pytest.mark.parametrize("field", ["general.manual_config", "general", "general.server_secret", "general.tsig", "ddns"])
async def test_every_other_agent_path_is_refused(client, respx_mock, field):
    host_id, fw = await _world(client, respx_mock, "fw-a2")
    resp = await _preview(client, host_id, kind=AGENT, action="set", fields={field: "1"})
    assert resp.status_code == 422 and resp.json()["detail"]["code"] == "NETWORK_FIELD_INVALID" and not fw.agent_set.called


@pytest.mark.asyncio
async def test_only_a_set_without_a_uuid_is_possible_for_the_agent(client, respx_mock):
    host_id, _ = await _world(client, respx_mock, "fw-a3")
    for action in ("add", "del"):
        resp = await _preview(client, host_id, kind=AGENT, action=action, fields={})
        assert resp.status_code == 422 and resp.json()["detail"]["code"] == "NETWORK_ACTION_INVALID", action


@pytest.mark.asyncio
async def test_an_agent_on_a_hand_written_configuration_is_blocked(client, respx_mock):
    host_id, fw = await _world(client, respx_mock, "fw-a4", agent={"manual_config": "1"})
    plan = await _agent_plan(client, host_id, **{"general.server_port": "53002"})
    assert plan["blocks"] == [{"code": "kea_ddns_manual_config", "params": {}}] and plan["can_execute"] is False
    refused = await _execute(client, host_id, plan["token"], ack=True, kind=AGENT, action="set", fields={"general.server_port": "53002"})
    assert refused.status_code == 409 and not fw.agent_set.called


@pytest.mark.asyncio
@pytest.mark.parametrize("address", ["192.0.2.5", "0.0.0.0", "10.0.0.1"])
async def test_an_agent_that_would_listen_beyond_loopback_is_blocked(client, respx_mock, address):
    host_id, fw = await _world(client, respx_mock, "fw-a5")
    fields = {"general.enabled": "1", "general.server_ip": address}
    plan = await _agent_plan(client, host_id, **fields)
    assert plan["blocks"] == [{"code": "kea_ddns_not_loopback", "params": {"address": address}}] and plan["can_execute"] is False
    refused = await _execute(client, host_id, plan["token"], ack=True, kind=AGENT, action="set", fields=fields)
    assert refused.status_code == 409 and "kea_ddns_not_loopback" in refused.json()["detail"]["params"]["reasons"]
    assert not fw.agent_set.called and not fw.reconfigure.called and not fw.backup.called


@pytest.mark.asyncio
@pytest.mark.parametrize("address", ["127.0.0.1", "127.0.0.2", "127.255.255.254"])
async def test_every_loopback_address_is_allowed_for_the_agent(client, respx_mock, address):
    host_id, _ = await _world(client, respx_mock, "fw-a6", agent={"enabled": "0"})
    plan = await _agent_plan(client, host_id, **{"general.enabled": "1", "general.server_ip": address})
    assert plan["blocks"] == [] and plan["can_execute"] is True


@pytest.mark.asyncio
async def test_an_agent_already_open_stays_blocked_but_closing_or_going_back_is_not(client, respx_mock):
    host_id, _ = await _world(client, respx_mock, "fw-a7", agent={"enabled": "1", "server_ip": "192.0.2.5"})
    assert _codes((await _agent_plan(client, host_id, **{"general.server_port": "53002"}))["blocks"]) == ["kea_ddns_not_loopback"]     # a port change keeps it open
    assert (await _agent_plan(client, host_id, **{"general.server_ip": "127.0.0.1"}))["blocks"] == []
    assert (await _agent_plan(client, host_id, **{"general.enabled": "0"}))["blocks"] == []
    assert (await _agent_plan(client, host_id, **{"general.enabled": "0", "general.server_ip": "127.0.0.1"}))["blocks"] == []


@pytest.mark.asyncio
@pytest.mark.parametrize("unbound,dnsmasq,port,service", [
    (_unbound(), _dnsmasq(), "53", "Unbound"), (_unbound(enabled="0"), _dnsmasq(enable="1", port="53053"), "53053", "dnsmasq"),
    (_unbound(), _dnsmasq(), "53001", None), (_unbound(enabled="0"), _dnsmasq(), "53", None), (_unbound(), _dnsmasq(enable="1", port="0"), "53001", None),
])
async def test_a_port_of_a_running_resolver_is_a_risk_not_a_block(client, respx_mock, unbound, dnsmasq, port, service):
    host_id, _ = await _world(client, respx_mock, "fw-a8", unbound=unbound, dnsmasq=dnsmasq)
    plan = await _agent_plan(client, host_id, **{"general.enabled": "1", "general.server_port": port})
    assert plan["blocks"] == []
    if service is None:
        assert "kea_ddns_port_clash" not in _codes(plan["risks"])
    else:
        assert _param(plan, "risks", "kea_ddns_port_clash") == {"port": port, "service": service} and plan["requires_acknowledgement"] is True and plan["can_execute"] is True


@pytest.mark.asyncio
async def test_an_agent_that_stays_off_clashes_with_nothing(client, respx_mock):
    host_id, _ = await _world(client, respx_mock, "fw-a9", agent={"enabled": "0"})
    assert "kea_ddns_port_clash" not in _codes((await _agent_plan(client, host_id, **{"general.server_port": "53"}))["risks"])


@pytest.mark.asyncio
async def test_a_right_agent_change_is_applied_with_the_ddns_calls_only_and_audited(client, respx_mock):
    host_id, fw = await _world(client, respx_mock, "fw-a10", agent={"enabled": "0"})
    fields = {"general.enabled": "1", "general.server_port": "53002"}
    plan, done = await _apply(client, host_id, fields, kind=AGENT)
    assert [(c["field"], c["before"], c["after"]) for c in plan["changes"]] == [("general.enabled", "0", "1"), ("general.server_port", "53001", "53002")]
    assert done.status_code == 200 and done.json()["verified"] is True, done.text
    assert fw.agent_posted == [{"ddns": {"general": {"enabled": "1", "server_port": "53002"}}}], "a partial set: only the sent paths"
    assert fw.backup.called and fw.reconfigure.called and "kea_ddns.set" in [e.action for e in await _audit(host_id)]


def test_the_change_of_the_agent_can_be_taken_back_like_every_settings_object():
    from app.services import network_undo_service
    assert AGENT in network_undo_service.UNDO_KINDS and KIND in network_undo_service.OBJECT_ONLY_KINDS


def test_the_pure_assessments_name_each_case():
    def agent(before, after, ctx=None):
        risks, warnings, blocks = [], [], []
        base = {"general.enabled": "0", "general.server_ip": "127.0.0.1", "general.server_port": "53001"}
        guard.assess_agent({**base, **before}, {**base, **after}, ctx, risks, warnings, blocks)
        return _codes(risks), _codes(warnings), _codes(blocks)
    assert agent({}, {"general.enabled": "1"}) == ([], [], [])
    assert agent({}, {"general.enabled": "1", "general.server_ip": "192.0.2.5"})[2] == ["kea_ddns_not_loopback"]
    assert agent({}, {"general.server_ip": "192.0.2.5"})[2] == ["kea_ddns_not_loopback"], "the address the next switch-on uses"
    assert agent({"general.enabled": "1", "general.server_ip": "192.0.2.5"}, {"general.enabled": "0", "general.server_ip": "192.0.2.5"})[2] == []
    assert agent({}, {}, {"manual": True})[2] == ["kea_ddns_manual_config"] and agent({}, {}, {"manual": None})[2] == []
    assert agent({}, {"general.server_ip": "x"})[2] == ["kea_ddns_not_loopback"], "what is not an address is never loopback"
    assert guard.base64_ok(SECRET_NEW) and not guard.base64_ok("QQ") and not guard.base64_ok("a b")
    assert guard.base64_ok("QQ==") and not guard.base64_ok("QR=="), "the padding bits must be the canonical ones, as base64_encode(base64_decode()) gives them back"
