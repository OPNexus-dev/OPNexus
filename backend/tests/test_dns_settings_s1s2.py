"""1.46 S1 and S2: the rest of the Unbound and dnsmasq settings (40 + 22 fields) and the new fields of the dnsmasq objects.

What is proven here:
  * the lists are LITERAL (a field added or dropped by accident turns a test red) and the nine core switches are in none of them;
  * every field type is validated (good and bad values) before the firewall is asked anything;
  * the core switches cannot be written: not directly, not nested, not mixed with a valid field, not through a batch, not with the token of another change;
  * the rules (risks, warnings, blocks) one by one, and through the API for the main ones;
  * a write end to end (preview, confirm, apply, read back, audit) for both settings kinds, with the list-shaped selects of Unbound (``logverbosity``);
  * the HA behaviour (Unbound on the sync receiver is blocked, dnsmasq on the receiver warns, the ``nosync`` notes);
  * the new fields of the dnsmasq objects (host, domain override, range).
The firewalls are respx mocks; every address and name is an example (192.0.2.x, 198.51.100.x)."""
import json
from types import SimpleNamespace

import httpx
import pytest

from app.services import network_change_service as svc
from app.services import network_kinds_dns as dns
from app.services import network_kinds_dns_settings as ds
from tests import opnsense_fixtures as fx
from tests.test_dns_write import MGMT, Unbound, _dnsmasq_get, codes, setup
from tests.test_network_changes import (  # noqa: F401
    DHCP_CHANGES, PAIR, _audit, _backup, _execute, _item, _pair, _preview, _syncs, _url, opnexus_seen,
)
from tests.test_network_undo import no_throttle  # noqa: F401 - autouse: no pause between two batch previews

# ── the lists, literal ──────────────────────────────────────────────────────────────────────────────────────────────────────────

UNBOUND_GENERAL_NEW = {"stats", "dns64", "dns64prefix", "noarecords", "noreglladdr6", "noregrecords", "txtsupport", "cacheflush", "safesearch", "local_zone_type",
                       "enable_wpad"}
UNBOUND_ADVANCED_NEW = {"belownxdomain", "aggressivensec", "serveexpired", "serveexpiredreplyttl", "serveexpiredttl", "serveexpiredttlreset",
                        "serveexpiredclienttimeout", "qnameminstrict", "extendedstatistics", "logtagqueryreply", "logservfail", "loglocalactions", "logverbosity",
                        "valloglevel", "msgcachesize", "rrsetcachesize", "outgoingnumtcp", "incomingnumtcp", "numqueriesperthread", "outgoingrange", "jostletimeout",
                        "discardtimeout", "cachemaxttl", "cachemaxnegativettl", "cacheminttl", "infrahostttl", "infrakeepprobing", "infracachenumhosts",
                        "unwantedreplythreshold"}
UNBOUND_NEW = {f"general.{n}" for n in UNBOUND_GENERAL_NEW} | {f"advanced.{n}" for n in UNBOUND_ADVANCED_NEW}
UNBOUND_BEFORE = {"general.dnssec", "general.regdhcp", "general.regdhcpstatic", "general.regdhcpdomain", "advanced.hideidentity", "advanced.hideversion",
                  "advanced.prefetch", "advanced.prefetchkey", "advanced.dnssecstripped", "advanced.privateaddress", "advanced.privatedomain",
                  "advanced.insecuredomain", "advanced.logqueries", "advanced.logreplies", "acls.default_action", "forwarding.enabled"}
UNBOUND_CORE = ["general.enabled", "general.port", "general.active_interface", "general.outgoing_interface"]

DNSMASQ_NEW = {"dhcpfirst", "no_resolv", "log_queries", "no_hosts", "expand_hosts", "strictbind", "dns_forward_max", "cache_size", "local_ttl", "add_mac",
               "add_subnet", "strip_subnet", "no_ident", "dhcp.local", "dhcp.lease_max", "dhcp.default_fw_rules", "dhcp.reply_delay", "dhcp.enable_ra",
               "dhcp.host_ping", "dhcp.nosync", "dhcp.log_dhcp", "dhcp.log_quiet"}
DNSMASQ_BEFORE = {"regdhcp", "regdhcpstatic", "regdhcpdomain", "strict_order", "domain_needed", "no_private_reverse", "dnssec", "dhcp.fqdn", "dhcp.domain",
                  "dhcp.authoritative"}
DNSMASQ_CORE = ["enable", "port", "dns_port", "interface", "dhcp.no_interface"]


def test_the_unbound_list_is_the_40_new_fields_on_top_of_the_16_of_1_44():
    assert len(UNBOUND_GENERAL_NEW) == 11 and len(UNBOUND_ADVANCED_NEW) == 29 and len(UNBOUND_NEW) == 40
    assert svc.FIELDS["unbound_settings"] == UNBOUND_BEFORE | UNBOUND_NEW and len(svc.FIELDS["unbound_settings"]) == 56
    assert ds.UNBOUND_FIELDS == UNBOUND_NEW and set(ds.UNBOUND_SPEC) == UNBOUND_NEW


def test_the_dnsmasq_list_is_the_22_new_fields_on_top_of_the_10_of_1_44():
    assert len(DNSMASQ_NEW) == 22
    assert svc.FIELDS["dnsmasq_settings"] == DNSMASQ_BEFORE | DNSMASQ_NEW and len(svc.FIELDS["dnsmasq_settings"]) == 32
    assert ds.DNSMASQ_FIELDS == DNSMASQ_NEW and set(ds.DNSMASQ_SPEC) == DNSMASQ_NEW


def test_the_core_switches_are_in_no_list_and_every_new_field_is_a_leaf_of_the_firewalls_answer():
    assert not set(UNBOUND_CORE) & svc.FIELDS["unbound_settings"] and not set(DNSMASQ_CORE) & svc.FIELDS["dnsmasq_settings"]
    from app.services.network_kinds_core import explode_deep, is_select
    for kind, fixture, root, new in (("unbound_settings", "unbound_settings_get", "unbound", UNBOUND_NEW), ("dnsmasq_settings", "dnsmasq_settings_get", "dnsmasq", DNSMASQ_NEW)):
        flat = explode_deep(fx.load(fixture)[root])
        for path in new:
            assert path in flat, f"{kind}: {path}"
            assert not isinstance(flat[path], dict) or is_select(flat[path]), f"{kind}: {path} is a section"


def test_a_select_that_php_sends_as_a_list_is_read_by_its_position():
    from app.services.network_kinds_core import explode_deep
    flat = explode_deep(fx.load("unbound_settings_get")["unbound"])
    assert set(flat["advanced.logverbosity"]) == {"0", "1", "2", "3", "4", "5"} and flat["advanced.logverbosity"]["1"]["selected"] == 1
    assert set(flat["advanced.valloglevel"]) == {"0", "1", "2"} and flat["advanced.valloglevel"]["0"]["selected"] == 1


def test_the_new_object_fields_are_in_the_whitelists_and_the_labels_know_the_references():
    assert {"cnames", "aliases", "set_tag", "comments"} <= svc.FIELDS["dhcp_host"]
    assert {"set_tag", "nosync"} <= svc.FIELDS["dhcp_range"] and "ipset" in svc.FIELDS["dnsmasq_domain"]
    assert ("dhcp_host", "cnames") in svc.LIST_FIELDS and ("dhcp_host", "aliases") in svc.LIST_FIELDS


# ── validation, per field type ───────────────────────────────────────────────────────────────────────────────────────────────

INT_FIELDS = ["advanced.serveexpiredreplyttl", "advanced.serveexpiredttl", "advanced.serveexpiredclienttimeout", "advanced.jostletimeout",
              "advanced.discardtimeout", "advanced.cachemaxnegativettl", "advanced.cacheminttl", "advanced.infrahostttl", "advanced.unwantedreplythreshold"]
BAD_INT = ["-1", "1.5", "abc", "01", "2147483648", "1e3", "0x10", "٣"]          # the last one: an Arabic-Indic digit is a digit to str.isdecimal()
BOOL_UNBOUND = sorted(p for p, s in ds.UNBOUND_SPEC.items() if s.kind == "bool")
BOOL_DNSMASQ = sorted(p for p, s in ds.DNSMASQ_SPEC.items() if s.kind == "bool")

GOOD = [("unbound_settings", p, v) for p in INT_FIELDS for v in ("", "0", "1", "86400", "2147483647")] + [
    ("unbound_settings", p, v) for p in BOOL_UNBOUND for v in ("0", "1")] + [
    ("unbound_settings", "general.dns64prefix", v) for v in ("", "64:ff9b::/96", "2001:db8::/32", "2001:db8:1::/48", "2001:db8:1:2::/64", "2001:db8:1:200::/56")] + [
    ("unbound_settings", "general.local_zone_type", v) for v in ds.LOCAL_ZONE_TYPES] + [
    ("unbound_settings", "advanced.logverbosity", v) for v in "012345"] + [
    ("unbound_settings", "advanced.valloglevel", v) for v in "012"] + [
    ("unbound_settings", p, v) for p in ("advanced.msgcachesize", "advanced.rrsetcachesize") for v in ("", "4m", "50M", "1024", "2g", "512k", "64g")] + [
    ("unbound_settings", p, v) for p in ("advanced.outgoingnumtcp", "advanced.incomingnumtcp") for v in ("", "0", "10", "65535")] + [
    ("unbound_settings", "advanced.numqueriesperthread", v) for v in ("", "1", "512", "1000000")] + [
    ("unbound_settings", "advanced.outgoingrange", v) for v in ("", "1", "4096", "65535")] + [
    ("unbound_settings", "advanced.cachemaxttl", v) for v in ("", "1", "86400")] + [
    ("unbound_settings", "advanced.infracachenumhosts", v) for v in ("", "1", "10000", "10000000")] + [
    ("dnsmasq_settings", p, v) for p in BOOL_DNSMASQ for v in ("0", "1")] + [
    ("dnsmasq_settings", "dns_forward_max", v) for v in ("", "1", "150")] + [
    ("dnsmasq_settings", "cache_size", v) for v in ("", "0", "150", "10000000")] + [
    ("dnsmasq_settings", "local_ttl", v) for v in ("", "0", "60")] + [
    ("dnsmasq_settings", "add_mac", v) for v in ("", "standard", "base64", "text")] + [
    ("dnsmasq_settings", "dhcp.lease_max", v) for v in ("", "1", "1000")] + [
    ("dnsmasq_settings", "dhcp.reply_delay", v) for v in ("", "0", "5", "60")] + [
    ("dhcp_host", "cnames", v) for v in ("", "www", "www,ftp.example.test", "a-1, b_2", "x" * 63)] + [
    ("dhcp_host", "aliases", v) for v in ("", "nas", "nas,files")] + [
    ("dhcp_host", "set_tag", v) for v in ("", "00000000-0000-4000-8000-000000000611")] + [
    ("dhcp_range", "set_tag", v) for v in ("", "00000000-0000-4000-8000-000000000611")] + [
    ("dhcp_range", "nosync", v) for v in ("0", "1")] + [
    ("dnsmasq_domain", "ipset", v) for v in ("", "00000000-0000-4000-8000-000000000612")]

BAD = [("unbound_settings", p, v) for p in INT_FIELDS for v in BAD_INT] + [
    ("unbound_settings", p, v) for p in BOOL_UNBOUND for v in ("2", "", "true", "on", "-1")] + [
    ("unbound_settings", "general.dns64prefix", v) for v in ("64:ff9b::", "64:ff9b::/95", "192.0.2.0/24", "2001:db8::1/96", "64:ff9b::/128", "x", "64:ff9b::/96,2001:db8::/32")] + [
    ("unbound_settings", "general.local_zone_type", v) for v in ("", "nxdomain", "TRANSPARENT", "transparent,deny")] + [
    ("unbound_settings", "advanced.logverbosity", v) for v in ("", "6", "-1", "Level 1")] + [
    ("unbound_settings", "advanced.valloglevel", v) for v in ("", "3", "-1")] + [
    ("unbound_settings", p, v) for p in ("advanced.msgcachesize", "advanced.rrsetcachesize") for v in ("0", "4 m", "m", "-1", "4mb", "65g", "1.5m", "04m", "99999999999", "4m,8m")] + [
    ("unbound_settings", p, v) for p in ("advanced.outgoingnumtcp", "advanced.incomingnumtcp") for v in ("65536", "-1")] + [
    ("unbound_settings", "advanced.numqueriesperthread", v) for v in ("0", "1000001")] + [
    ("unbound_settings", "advanced.outgoingrange", v) for v in ("0", "65536")] + [
    ("unbound_settings", "advanced.cachemaxttl", v) for v in ("0",)] + [
    ("unbound_settings", "advanced.infracachenumhosts", v) for v in ("0", "10000001")] + [
    ("dnsmasq_settings", p, v) for p in BOOL_DNSMASQ for v in ("2", "", "true", "on")] + [
    ("dnsmasq_settings", "dns_forward_max", v) for v in ("0", "-1", "1.5")] + [
    ("dnsmasq_settings", "cache_size", v) for v in ("-1", "10000001", "1e3")] + [
    ("dnsmasq_settings", "local_ttl", v) for v in ("-1", "x")] + [
    ("dnsmasq_settings", "add_mac", v) for v in ("mac", "Standard", "standard,text")] + [
    ("dnsmasq_settings", "dhcp.lease_max", v) for v in ("0", "-1")] + [
    ("dnsmasq_settings", "dhcp.reply_delay", v) for v in ("61", "-1", "x")] + [
    ("dhcp_host", "cnames", v) for v in ("*", "*.example.test", "-lead", "a..b", "www,www", "WWW,www", "x" * 64, "trail.", ",".join(f"n{i}" for i in range(101)))] + [
    ("dhcp_host", "aliases", v) for v in ("a/b", "*", "x,x")] + [
    ("dhcp_host", "set_tag", v) for v in ("a b", "x" * 65, "../x")] + [
    ("dhcp_range", "set_tag", v) for v in ("a b", "../x")] + [
    ("dhcp_range", "nosync", v) for v in ("2", "yes", "")] + [
    ("dnsmasq_domain", "ipset", v) for v in ("a b", "../x", "x" * 65)]


@pytest.mark.parametrize("kind,path,value", GOOD)
def test_a_good_value_passes(kind, path, value):
    dns.validate_dns(kind, {path: value})


@pytest.mark.parametrize("kind,path,value", BAD)
def test_a_bad_value_is_a_422_naming_the_field(kind, path, value):
    with pytest.raises(Exception) as caught:
        svc.validate_fields(kind, {path: value})
        dns.validate_dns(kind, {path: value})
    assert caught.value.status_code == 422 and caught.value.detail["code"] == "NETWORK_FIELD_INVALID" and caught.value.detail["params"]["field"] == path[:40], (path, value)


def test_every_new_field_has_a_good_and_a_bad_case():
    """The tables above must not forget a field: a new path in the specs without a case turns this red."""
    for kind, new in (("unbound_settings", UNBOUND_NEW), ("dnsmasq_settings", DNSMASQ_NEW)):
        assert {p for k, p, _ in GOOD if k == kind} == new, kind
        assert {p for k, p, _ in BAD if k == kind} == new, kind


def test_memory_sizes_are_counted_in_powers_of_1024():
    assert ds.memory_bytes("4m") == 4 * 1024 ** 2 and ds.memory_bytes("1G") == 1024 ** 3 and ds.memory_bytes("512") == 512 and ds.memory_bytes("x") is None


# ── the core switches cannot be written ───────────────────────────────────────────────────────────────────────────────────────

def _settings_change(kind, **fields):
    return {"kind": kind, "action": "set", "fields": fields}


@pytest.mark.asyncio
@pytest.mark.parametrize("path", UNBOUND_CORE)
async def test_an_unbound_core_switch_is_refused_before_the_firewall_is_touched(client, respx_mock, path):
    host_id = await setup(client, respx_mock, "c1")
    fw = Unbound(respx_mock)
    for fields in ({path: "0"}, {path: "1", "advanced.cachemaxttl": "3600"}, {"advanced.cachemaxttl": "3600", path: "lan"}):
        resp = await _preview(client, host_id, **_settings_change("unbound_settings", **fields))
        assert resp.status_code == 422 and resp.json()["detail"]["code"] == "NETWORK_FIELD_INVALID" and resp.json()["detail"]["params"]["field"] == path
    assert not fw.set.called and not fw.backup.called and not fw.reconfigure.called and await _audit(host_id) == []


@pytest.mark.asyncio
@pytest.mark.parametrize("path", DNSMASQ_CORE)
async def test_a_dnsmasq_core_switch_is_refused_before_the_firewall_is_touched(client, respx_mock, path):
    host_id = await setup(client, respx_mock, "c2")
    writes = respx_mock.post(url__regex=r".*/dnsmasq/(settings|service)/.*").mock(return_value=httpx.Response(200, json={"result": "saved"}))
    backup = _backup(respx_mock)
    for fields in ({path: "0"}, {path: "1", "cache_size": "500"}, {"cache_size": "500", path: "lan"}):
        resp = await _preview(client, host_id, **_settings_change("dnsmasq_settings", **fields))
        assert resp.status_code == 422 and resp.json()["detail"]["code"] == "NETWORK_FIELD_INVALID" and resp.json()["detail"]["params"]["field"] == path
    assert not writes.called and not backup.called and await _audit(host_id) == []


@pytest.mark.asyncio
@pytest.mark.parametrize("kind,nested", [
    ("unbound_settings", {"general": {"enabled": "0"}}), ("unbound_settings", {"general": {"port": "5353"}}), ("unbound_settings", {"general": "x"}),
    ("unbound_settings", {"advanced": {"cachemaxttl": "3600"}}), ("unbound_settings", {"general.enabled ": "0"}), ("unbound_settings", {"GENERAL.ENABLED": "0"}),
    ("unbound_settings", {"general.enabled\n": "0"}), ("unbound_settings", {"general.port.x": "1"}),
    ("dnsmasq_settings", {"dhcp": {"no_interface": "lan"}}), ("dnsmasq_settings", {"dhcp": "x"}), ("dnsmasq_settings", {"dhcp.no_interface ": "lan"}),
    ("dnsmasq_settings", {"Enable": "0"}), ("dnsmasq_settings", {"port": ["0"]}), ("dnsmasq_settings", {"dhcp.no_interface.x": "lan"}),
])
async def test_a_core_switch_cannot_be_smuggled_in_as_a_section_a_spelling_or_a_list(client, respx_mock, kind, nested):
    host_id = await setup(client, respx_mock, "c3")
    writes = respx_mock.post(url__regex=r".*/(unbound|dnsmasq)/(settings|service)/.*").mock(return_value=httpx.Response(200, json={"result": "saved"}))
    resp = await _preview(client, host_id, kind=kind, action="set", fields=nested)
    assert resp.status_code == 422 and resp.json()["detail"]["code"] == "NETWORK_FIELD_INVALID", resp.text
    assert not writes.called


@pytest.mark.asyncio
async def test_a_valid_preview_token_does_not_carry_a_core_switch_into_the_apply(client, respx_mock):
    """The token binds the change that was reviewed; the apply validates the fields again, so another change cannot ride on it."""
    host_id = await setup(client, respx_mock, "c4")
    fw = Unbound(respx_mock)
    good = _settings_change("unbound_settings", **{"advanced.cachemaxttl": "3600"})
    plan = (await _preview(client, host_id, **good)).json()
    for fields in ({"general.enabled": "0"}, {"advanced.cachemaxttl": "3600", "general.port": "5353"}):
        done = await _execute(client, host_id, plan["token"], ack=True, **_settings_change("unbound_settings", **fields))
        assert done.status_code in (409, 422), done.text
    assert not fw.set.called and not fw.reconfigure.called and not fw.backup.called


@pytest.mark.asyncio
@pytest.mark.parametrize("kind,path", [("unbound_settings", p) for p in UNBOUND_CORE] + [("dnsmasq_settings", p) for p in DNSMASQ_CORE])
async def test_a_core_switch_cannot_ride_in_a_batch(client, respx_mock, kind, path):
    """A batch row of a settings kind is judged by the same whitelist: the row is an error, the batch has no token and cannot be run."""
    host_id = await setup(client, respx_mock, "c5")
    fw = Unbound(respx_mock)
    writes = respx_mock.post(url__regex=r".*/dnsmasq/(settings|service)/.*").mock(return_value=httpx.Response(200, json={"result": "saved"}))
    resp = await client.post(f"/api/hosts/{host_id}/network/batches/preview", json={"items": [{"kind": kind, "action": "set", "uuid": None, "fields": {path: "0"}}]})
    assert resp.status_code == 200, resp.text
    plan = resp.json()
    assert plan["can_execute"] is False and plan["token"] is None
    assert plan["rows"][0]["verdict"] == "error" and plan["rows"][0]["error"] == {"code": "NETWORK_FIELD_INVALID", "params": {"field": path}}
    assert not fw.set.called and not fw.backup.called and not writes.called


@pytest.mark.asyncio
async def test_new_fields_can_be_part_of_a_batch(client, respx_mock):
    host_id = await setup(client, respx_mock, "c6")
    fw = unbound_with_lists(respx_mock)
    items = [{"kind": "unbound_settings", "action": "set", "uuid": None, "fields": {"advanced.cachemaxttl": "3600", "advanced.logverbosity": "2"}}]
    plan = (await client.post(f"/api/hosts/{host_id}/network/batches/preview", json={"items": items})).json()
    assert plan["can_execute"] is True and plan["rows"][0]["verdict"] == "change" and plan["blocks"] == []
    done = await client.post(f"/api/hosts/{host_id}/network/batches", json={"items": items, "preview_token": plan["token"], "acknowledge": True, "acknowledged_risks": [r["code"] for r in plan["risks"]]})
    assert done.status_code == 200 and done.json()["status"] == "applied", done.text
    assert fw.posted == [{"unbound": {"advanced": {"cachemaxttl": "3600", "logverbosity": "2"}}}] and fw.reconfigure.called


# ── the rules ──────────────────────────────────────────────────────────────────────────────────────────────────────────────────

def _unbound_rules(before, after):
    risks, warnings, blocks = [], [], []
    ds.assess_unbound(before, after, risks, warnings, blocks)
    return codes(risks), codes(warnings), codes(blocks)


UNBOUND_RULES = [
    # (before, after, risks, warnings, blocks)
    ({"general.local_zone_type": "transparent"}, {"general.local_zone_type": "deny"}, ["dns_local_zone_restrictive"], [], []),
    ({"general.local_zone_type": "transparent"}, {"general.local_zone_type": "static"}, ["dns_local_zone_restrictive"], [], []),
    ({"general.local_zone_type": "transparent"}, {"general.local_zone_type": "refuse"}, ["dns_local_zone_restrictive"], [], []),
    ({"general.local_zone_type": "transparent"}, {"general.local_zone_type": "inform"}, [], ["dns_query_logging_privacy"], []),
    ({"general.local_zone_type": "transparent"}, {"general.local_zone_type": "inform_deny"}, ["dns_local_zone_restrictive"], ["dns_query_logging_privacy"], []),
    ({"general.local_zone_type": "transparent"}, {"general.local_zone_type": "always_transparent"}, [], [], []),
    ({"general.local_zone_type": "deny"}, {"general.local_zone_type": "deny"}, [], [], []),
    ({"general.dns64": "0"}, {"general.dns64": "1"}, ["dns_dns64_on"], [], []),
    ({"general.dns64": "1", "general.dns64prefix": ""}, {"general.dns64": "1", "general.dns64prefix": "64:ff9b::/96"}, ["dns_dns64_on"], [], []),
    ({"general.dns64": "0", "general.dns64prefix": ""}, {"general.dns64": "0", "general.dns64prefix": "64:ff9b::/96"}, [], [], []),
    ({"general.dns64": "1", "general.noarecords": "0"}, {"general.dns64": "1", "general.noarecords": "1"}, ["dns_noarecords_on"], [], []),
    ({"general.dns64": "0", "general.noarecords": "0"}, {"general.dns64": "0", "general.noarecords": "1"}, [], ["dns_noarecords_without_dns64"], []),
    ({"general.enable_wpad": "0"}, {"general.enable_wpad": "1"}, ["dns_wpad_on"], [], []),
    ({"general.enable_wpad": "1"}, {"general.enable_wpad": "1"}, [], [], []),
    ({"general.noregrecords": "0"}, {"general.noregrecords": "1"}, ["dns_own_records_off"], [], []),
    ({"general.noreglladdr6": "0"}, {"general.noreglladdr6": "1"}, ["dns_own_records_off"], [], []),
    ({"advanced.qnameminstrict": "0"}, {"advanced.qnameminstrict": "1"}, ["dns_qname_strict"], [], []),
    ({"advanced.incomingnumtcp": ""}, {"advanced.incomingnumtcp": "0"}, ["dns_tcp_disabled"], [], []),
    ({"advanced.outgoingnumtcp": "10"}, {"advanced.outgoingnumtcp": "0"}, ["dns_tcp_disabled"], [], []),
    ({"advanced.outgoingnumtcp": "0"}, {"advanced.outgoingnumtcp": "0"}, [], [], []),
    ({"advanced.incomingnumtcp": ""}, {"advanced.incomingnumtcp": "10"}, [], [], []),
    ({"advanced.numqueriesperthread": ""}, {"advanced.numqueriesperthread": "10"}, ["dns_capacity_low"], [], []),
    ({"advanced.outgoingrange": ""}, {"advanced.outgoingrange": "16"}, ["dns_capacity_low"], [], []),
    ({"advanced.infracachenumhosts": ""}, {"advanced.infracachenumhosts": "50"}, ["dns_capacity_low"], [], []),
    ({"advanced.numqueriesperthread": ""}, {"advanced.numqueriesperthread": "512"}, [], [], []),
    ({"advanced.msgcachesize": ""}, {"advanced.msgcachesize": "1g"}, ["dns_cache_memory_large"], [], []),
    ({"advanced.rrsetcachesize": ""}, {"advanced.rrsetcachesize": "2048m"}, ["dns_cache_memory_large"], [], []),
    ({"advanced.msgcachesize": ""}, {"advanced.msgcachesize": "512m"}, [], [], []),
    ({"advanced.cacheminttl": "", "advanced.cachemaxttl": ""}, {"advanced.cacheminttl": "100", "advanced.cachemaxttl": "50"}, [], [], ["dns_cache_ttl_inverted"]),
    ({"advanced.cacheminttl": "", "advanced.cachemaxttl": ""}, {"advanced.cacheminttl": "90000", "advanced.cachemaxttl": ""}, [], [], ["dns_cache_ttl_inverted"]),
    ({"advanced.cacheminttl": "100", "advanced.cachemaxttl": "200"}, {"advanced.cacheminttl": "100", "advanced.cachemaxttl": "60"}, [], [], ["dns_cache_ttl_inverted"]),
    ({"advanced.cacheminttl": "", "advanced.cachemaxttl": ""}, {"advanced.cacheminttl": "7200", "advanced.cachemaxttl": ""}, ["dns_cache_min_ttl_high"], [], []),
    ({"advanced.cacheminttl": "", "advanced.cachemaxttl": ""}, {"advanced.cacheminttl": "3600", "advanced.cachemaxttl": ""}, [], [], []),
    ({"advanced.serveexpired": "0"}, {"advanced.serveexpired": "1"}, [], ["dns_serve_expired_on"], []),
    ({"general.cacheflush": "0"}, {"general.cacheflush": "1"}, [], ["dns_cacheflush_on"], []),
    ({"general.safesearch": "0"}, {"general.safesearch": "1"}, [], ["dns_safesearch_on"], []),
    ({"general.txtsupport": "0"}, {"general.txtsupport": "1"}, [], ["dns_txtsupport_on"], []),
    ({"advanced.belownxdomain": "1", "advanced.aggressivensec": "1"}, {"advanced.belownxdomain": "0", "advanced.aggressivensec": "1"}, [], ["dns_hardening_off"], []),
    ({"advanced.belownxdomain": "0", "advanced.aggressivensec": "1"}, {"advanced.belownxdomain": "0", "advanced.aggressivensec": "0"}, [], ["dns_hardening_off"], []),
    ({"advanced.belownxdomain": "0"}, {"advanced.belownxdomain": "1"}, [], [], []),
    ({"advanced.unwantedreplythreshold": ""}, {"advanced.unwantedreplythreshold": "5000"}, [], ["dns_unwanted_threshold_low"], []),
    ({"advanced.unwantedreplythreshold": ""}, {"advanced.unwantedreplythreshold": "10000000"}, [], [], []),
    ({"advanced.unwantedreplythreshold": "5000"}, {"advanced.unwantedreplythreshold": "0"}, [], [], []),
    ({"advanced.logverbosity": "1"}, {"advanced.logverbosity": "3"}, [], ["dns_query_logging_privacy"], []),
    ({"advanced.logverbosity": "1"}, {"advanced.logverbosity": "4"}, [], ["dns_query_logging_privacy", "dns_verbosity_high"], []),
    ({"advanced.logverbosity": "4"}, {"advanced.logverbosity": "5"}, [], [], []),
    ({"advanced.logverbosity": "3"}, {"advanced.logverbosity": "1"}, [], [], []),
    ({"advanced.valloglevel": "0"}, {"advanced.valloglevel": "1"}, [], ["dns_query_logging_privacy"], []),
    ({"advanced.logservfail": "0"}, {"advanced.logservfail": "1"}, [], ["dns_query_logging_privacy"], []),
    ({"advanced.loglocalactions": "0"}, {"advanced.loglocalactions": "1"}, [], ["dns_query_logging_privacy"], []),
    ({"advanced.logtagqueryreply": "0"}, {"advanced.logtagqueryreply": "1"}, [], ["dns_query_logging_privacy"], []),
    # settings that carry no rule
    ({"general.stats": "0", "advanced.extendedstatistics": "0", "advanced.infrakeepprobing": "0", "advanced.serveexpiredttlreset": "0"},
     {"general.stats": "1", "advanced.extendedstatistics": "1", "advanced.infrakeepprobing": "1", "advanced.serveexpiredttlreset": "1"}, [], [], []),
    ({"advanced.jostletimeout": ""}, {"advanced.jostletimeout": "200"}, [], [], []),
]


@pytest.mark.parametrize("before,after,risks,warnings,blocks", UNBOUND_RULES)
def test_the_unbound_rules(before, after, risks, warnings, blocks):
    assert _unbound_rules(before, {**before, **after}) == (risks, warnings, blocks)


def test_the_query_log_note_appears_once_however_many_settings_ask_for_it():
    """P12 N6: a zone type that logs and a log setting in one change used to put the same sentence into the preview twice."""
    risks, warnings, blocks = [], [], []
    ds.assess_unbound({"general.local_zone_type": "transparent"}, {"general.local_zone_type": "inform", "advanced.logservfail": "1", "advanced.logverbosity": "3"},
                      risks, warnings, blocks)
    assert codes(warnings).count("dns_query_logging_privacy") == 1
    # a note that the caller added before (the older Unbound rules) is not repeated either
    warnings = [{"code": "dns_query_logging_privacy", "params": {}}]
    ds.assess_unbound({"advanced.logservfail": "0"}, {"advanced.logservfail": "1"}, [], warnings, [])
    assert codes(warnings).count("dns_query_logging_privacy") == 1


def test_the_unbound_rules_name_the_settings_that_caused_them():
    risks, warnings, blocks = [], [], []
    ds.assess_unbound({}, {"general.noregrecords": "1", "general.noreglladdr6": "1", "advanced.incomingnumtcp": "0", "advanced.outgoingnumtcp": "0",
                           "advanced.msgcachesize": "2g", "advanced.rrsetcachesize": "4g"}, risks, warnings, blocks)
    by = {r["code"]: r["params"] for r in risks + warnings}
    assert by["dns_own_records_off"] == {"settings": "noregrecords, noreglladdr6"} and by["dns_tcp_disabled"] == {"settings": "incomingnumtcp, outgoingnumtcp"}
    assert by["dns_cache_memory_large"] == {"settings": "msgcachesize, rrsetcachesize"}


def test_a_change_that_names_nothing_new_raises_no_new_rule():
    state = {"general.local_zone_type": "deny", "general.dns64": "1", "general.enable_wpad": "1", "advanced.qnameminstrict": "1", "advanced.incomingnumtcp": "0",
             "advanced.msgcachesize": "2g", "advanced.cacheminttl": "7200", "advanced.logverbosity": "5", "advanced.serveexpired": "1"}
    assert _unbound_rules(state, dict(state)) == ([], [], [])


def _dnsmasq_rules(before, after, sync=None):
    risks, warnings, blocks = [], [], []
    ds.assess_dnsmasq(before, {**before, **after}, {"ha_sync": sync}, risks, warnings, blocks)
    return codes(risks), codes(warnings), codes(blocks)


def _role(role):
    return SimpleNamespace(role=role, source_host="fw-src", unreadable=[], reason=None)


DNSMASQ_RULES = [
    ({"no_resolv": "0"}, {"no_resolv": "1"}, ["dnsmasq_no_resolv"], [], []),
    ({"strictbind": "0"}, {"strictbind": "1"}, ["dnsmasq_strictbind"], [], []),
    ({"dhcp.default_fw_rules": "1"}, {"dhcp.default_fw_rules": "0"}, ["dnsmasq_default_fw_rules_off"], [], []),
    ({"dhcp.default_fw_rules": "0"}, {"dhcp.default_fw_rules": "1"}, [], [], []),
    ({"dhcp.enable_ra": "0"}, {"dhcp.enable_ra": "1"}, ["dnsmasq_enable_ra"], [], []),
    ({"add_mac": ""}, {"add_mac": "standard"}, ["dnsmasq_client_info_forwarded"], [], []),
    ({"add_mac": "standard"}, {"add_mac": "standard"}, [], [], []),
    ({"add_subnet": "0"}, {"add_subnet": "1"}, ["dnsmasq_client_info_forwarded"], [], []),
    ({"dhcp.reply_delay": ""}, {"dhcp.reply_delay": "5"}, [], ["dnsmasq_reply_delay"], []),
    ({"dhcp.reply_delay": ""}, {"dhcp.reply_delay": "10"}, ["dnsmasq_reply_delay_high"], [], []),
    ({"dhcp.reply_delay": "5"}, {"dhcp.reply_delay": ""}, [], [], []),
    ({"dhcp.lease_max": ""}, {"dhcp.lease_max": "10"}, ["dnsmasq_lease_max_low"], [], []),
    ({"dhcp.lease_max": ""}, {"dhcp.lease_max": "100"}, [], ["dnsmasq_lease_max"], []),
    ({"dhcp.log_dhcp": "0", "dhcp.log_quiet": "0"}, {"dhcp.log_dhcp": "1", "dhcp.log_quiet": "1"}, [], ["dnsmasq_dhcp_logging_privacy"], ["dnsmasq_log_exclusive"]),
    ({"dhcp.log_dhcp": "1", "dhcp.log_quiet": "0"}, {"dhcp.log_quiet": "1"}, [], [], ["dnsmasq_log_exclusive"]),
    ({"dhcp.log_dhcp": "0"}, {"dhcp.log_dhcp": "1"}, [], ["dnsmasq_dhcp_logging_privacy"], []),
    ({"dhcp.log_quiet": "0"}, {"dhcp.log_quiet": "1"}, [], [], []),
    ({"dhcp.host_ping": "1"}, {"dhcp.host_ping": "0"}, [], ["dnsmasq_host_ping_off"], []),
    ({"log_queries": "0"}, {"log_queries": "1"}, [], ["dns_query_logging_privacy"], []),
    ({"cache_size": ""}, {"cache_size": "0"}, [], ["dnsmasq_cache_off"], []),
    ({"cache_size": ""}, {"cache_size": "500"}, [], [], []),
    ({"dhcp.local": "1"}, {"dhcp.local": "0"}, [], ["dnsmasq_dhcp_local_off"], []),
    ({"dhcp.nosync": "0"}, {"dhcp.nosync": "1"}, [], [], []),            # a node without a sync role has nothing to note (the roles: test below)
    ({"dhcpfirst": "0", "no_hosts": "0", "expand_hosts": "0", "strip_subnet": "0", "no_ident": "0", "local_ttl": "", "dns_forward_max": ""},
     {"dhcpfirst": "1", "no_hosts": "1", "expand_hosts": "1", "strip_subnet": "1", "no_ident": "1", "local_ttl": "60", "dns_forward_max": "300"}, [], [], []),
]


@pytest.mark.parametrize("before,after,risks,warnings,blocks", DNSMASQ_RULES)
def test_the_dnsmasq_rules(before, after, risks, warnings, blocks):
    assert _dnsmasq_rules(before, after) == (risks, warnings, blocks)


@pytest.mark.parametrize("role,expected", [("source", ["dnsmasq_nosync_dhcp"]), ("receiver", ["dnsmasq_nosync_dhcp"]), ("none", []), ("unknown", []), (None, [])])
def test_the_nosync_note_of_the_dhcp_section_only_where_the_sync_runs(role, expected):
    assert _dnsmasq_rules({"dhcp.nosync": "0"}, {"dhcp.nosync": "1"}, _role(role) if role else None)[1] == expected


def test_a_switch_that_was_already_on_does_not_warn_again():
    state = {"no_resolv": "1", "strictbind": "1", "dhcp.enable_ra": "1", "add_mac": "text", "dhcp.reply_delay": "20", "dhcp.lease_max": "5", "log_queries": "1", "dhcp.log_dhcp": "1"}
    assert _dnsmasq_rules(state, {}) == ([], [], [])


def _objects(kind, action, before, after, **context):
    risks, warnings, blocks = [], [], []
    ds.assess_object(kind, action, before, after, context, risks, warnings, blocks)
    return codes(risks), codes(warnings), codes(blocks)


OTHER = SimpleNamespace(dhcp_hosts=[SimpleNamespace(uuid="h-other", host="printer", domain="lan.example")])


def test_a_cname_that_is_the_name_of_a_host_is_blocked_and_one_that_is_not_passes():
    after = {"host": "web", "domain": "lan.example", "ip": "192.0.2.5", "cnames": "printer.lan.example,www.lan.example"}
    assert _objects("dhcp_host", "add", {}, after, net=OTHER, uuid=None, sent=after) == ([], [], ["dnsmasq_cname_is_host"])
    assert _objects("dhcp_host", "add", {}, {**after, "cnames": "www.lan.example"}, net=OTHER, uuid=None, sent=after) == ([], [], [])
    own = {**after, "cnames": "web.lan.example"}
    assert _objects("dhcp_host", "add", {}, own, net=OTHER, uuid=None, sent=own)[2] == ["dnsmasq_cname_is_host"], "a host's own name is no cname either"
    mine = SimpleNamespace(dhcp_hosts=[SimpleNamespace(uuid="h1", host="web", domain="lan.example")])
    keep = {**after, "cnames": "www"}
    assert _objects("dhcp_host", "set", {}, keep, net=mine, uuid="h1", sent={"comments": "x"}) == ([], [], []), "an edit that does not touch the names is not judged by them"


def test_aliases_without_an_address_warn_only_when_they_were_sent():
    after = {"host": "web", "domain": "lan.example", "ip": "", "aliases": "nas"}
    assert _objects("dhcp_host", "add", {}, after, net=OTHER, uuid=None, sent=after) == ([], ["dnsmasq_aliases_need_ip"], [])
    assert _objects("dhcp_host", "add", {}, {**after, "ip": "192.0.2.5"}, net=OTHER, uuid=None, sent=after) == ([], [], [])
    assert _objects("dhcp_host", "set", {}, after, net=OTHER, uuid="h1", sent={"comments": "x"}) == ([], [], [])


def test_the_ipset_of_a_domain_override():
    assert _objects("dnsmasq_domain", "add", {}, {"domain": "cdn.example.test", "ipset": "al1"}) == ([], ["dnsmasq_ipset_effect"], [])
    assert _objects("dnsmasq_domain", "add", {}, {"domain": "*", "ipset": "al1"}) == ([], [], ["dnsmasq_ipset_wildcard"])
    assert _objects("dnsmasq_domain", "set", {"ipset": "al1"}, {"domain": "cdn.example.test", "ipset": "al1"}) == ([], [], []), "unchanged: no new effect"
    assert _objects("dnsmasq_domain", "add", {}, {"domain": "cdn.example.test", "ipset": ""}) == ([], [], [])
    assert _objects("dnsmasq_domain", "del", {"ipset": "al1"}, {}) == ([], [], [])


def test_an_ipset_alias_the_firewall_does_not_offer_is_blocked_when_the_list_could_be_read():
    """Live test A, F5: an alias that is none of type External (or is gone) passed the preview and was refused when applied."""
    after = {"domain": "cdn.example.test", "ipset": "al1"}
    assert _objects("dnsmasq_domain", "add", {}, after, ipset_aliases={"al2": "other"}) == ([], [], ["dnsmasq_ipset_unknown_alias"])
    assert _objects("dnsmasq_domain", "add", {}, after, ipset_aliases={}) == ([], [], ["dnsmasq_ipset_unknown_alias"]), "readable and empty: no alias is offered at all"
    assert _objects("dnsmasq_domain", "add", {}, after, ipset_aliases={"al1": "cdn_ips"}) == ([], ["dnsmasq_ipset_effect"], [])
    assert _objects("dnsmasq_domain", "add", {}, after, ipset_aliases=None) == ([], ["dnsmasq_ipset_effect"], []), "not readable: no verdict"
    assert _objects("dnsmasq_domain", "add", {}, after) == ([], ["dnsmasq_ipset_effect"], []), "not read at all"
    assert _objects("dnsmasq_domain", "set", {"ipset": "al1"}, after, ipset_aliases={"al2": "other"}) == ([], [], []), "an old alias that did not change is not judged"
    assert _objects("dnsmasq_domain", "set", {"ipset": "al0"}, after, ipset_aliases={"al2": "other"}) == ([], [], ["dnsmasq_ipset_unknown_alias"])
    assert _objects("dnsmasq_domain", "add", {}, {"domain": "cdn.example.test", "ipset": ""}, ipset_aliases={}) == ([], [], [])


@pytest.mark.parametrize("role,expected", [("source", ["dnsmasq_nosync_range"]), ("receiver", ["dnsmasq_nosync_range"]), ("none", []), ("unknown", [])])
def test_the_nosync_note_of_a_range(role, expected):
    assert _objects("dhcp_range", "set", {"nosync": "0"}, {"nosync": "1"}, dhcp_ha_sync=_role(role))[1] == expected
    assert _objects("dhcp_range", "set", {"nosync": "1"}, {"nosync": "1"}, dhcp_ha_sync=_role(role))[1] == []


# ── Unbound end to end ─────────────────────────────────────────────────────────────────────────────────────────────────────────

def unbound_with_lists(respx_mock, base=MGMT, **kw):
    """The Unbound mock of test_dns_write.py, whose settings write also keeps the selects that PHP sends as lists (`logverbosity`, `valloglevel`: the
    option key is the position)."""
    fw = Unbound(respx_mock, base, **kw)

    def post(request):
        body = json.loads(request.content)
        fw.posted.append(body)
        for section, values in body["unbound"].items():
            for key, value in values.items():
                node = fw.state["unbound"][section][key]
                if isinstance(node, list):
                    for index, option in enumerate(node):
                        option["selected"] = 1 if str(index) == str(value) else 0
                elif isinstance(node, dict) and node and all(isinstance(o, dict) and "selected" in o for o in node.values()):
                    wanted = {p for p in str(value).split(",") if p}
                    for name, option in node.items():
                        option["selected"] = 1 if name in wanted else 0
                else:
                    fw.state["unbound"][section][key] = value
        return httpx.Response(200, json={"result": "saved"})

    fw.set.mock(side_effect=post)
    return fw


@pytest.mark.asyncio
async def test_new_unbound_fields_are_previewed_confirmed_applied_read_back_and_audited(client, respx_mock):
    host_id = await setup(client, respx_mock, "e1")
    fw = unbound_with_lists(respx_mock)
    fields = {"general.dns64": "1", "general.dns64prefix": "64:ff9b::/96", "general.local_zone_type": "static", "advanced.logverbosity": "3",
              "advanced.msgcachesize": "8m", "advanced.cachemaxttl": "3600", "advanced.serveexpired": "1"}
    change = _settings_change("unbound_settings", **fields)
    plan = (await _preview(client, host_id, **change)).json()
    assert {c["field"] for c in plan["changes"]} == set(fields) and plan["can_execute"] is True and plan["blocks"] == []
    assert {c["field"]: (c["before"], c["after"]) for c in plan["changes"]}["advanced.logverbosity"] == ("1", "3"), "the list-shaped select is read by its position"
    assert set(codes(plan["risks"])) == {"dns_local_zone_restrictive", "dns_dns64_on"} and plan["requires_acknowledgement"] is True
    assert {"dns_query_logging_privacy", "dns_serve_expired_on"} <= set(codes(plan["warnings"]))
    refused = await _execute(client, host_id, plan["token"], ack=False, **change)
    assert refused.status_code == 409 and not fw.set.called, "the risks need the confirmation"
    done = await _execute(client, host_id, plan["token"], ack=True, risks=codes(plan["risks"]), **change)
    assert done.status_code == 200 and done.json()["verified"] is True and done.json()["mismatches"] == [], done.text
    assert fw.posted == [{"unbound": {"general": {"dns64": "1", "dns64prefix": "64:ff9b::/96", "local_zone_type": "static"},
                                      "advanced": {"logverbosity": "3", "msgcachesize": "8m", "cachemaxttl": "3600", "serveexpired": "1"}}}]
    assert fw.reconfigure.called and fw.backup.called
    events = await _audit(host_id)
    assert [e.status for e in events] == ["started", "applied"]
    assert events[0].details["after"] == fields and events[0].details["before"]["advanced.logverbosity"] == "1"


@pytest.mark.asyncio
async def test_a_value_the_firewall_did_not_keep_is_reported_for_a_new_field(client, respx_mock):
    host_id = await setup(client, respx_mock, "e2")
    fw = Unbound(respx_mock)
    fw.set.mock(return_value=httpx.Response(200, json={"result": "saved"}))      # says saved, keeps nothing
    change = _settings_change("unbound_settings", **{"advanced.outgoingrange": "4096"})
    plan = (await _preview(client, host_id, **change)).json()
    done = await _execute(client, host_id, plan["token"], **change)
    assert done.status_code == 200 and done.json()["verified"] is False and done.json()["mismatches"] == ["advanced.outgoingrange"]
    assert [e.status for e in await _audit(host_id)] == ["started", "unverified"]


@pytest.mark.asyncio
async def test_an_inverted_cache_ttl_is_a_block_and_nothing_is_written(client, respx_mock):
    host_id = await setup(client, respx_mock, "e3")
    fw = Unbound(respx_mock, extra={"advanced.cachemaxttl": "3600"})
    change = _settings_change("unbound_settings", **{"advanced.cacheminttl": "7200"})
    plan = (await _preview(client, host_id, **change)).json()
    assert codes(plan["blocks"]) == ["dns_cache_ttl_inverted"] and plan["can_execute"] is False
    assert plan["blocks"][0]["params"] == {"minimum": 7200, "maximum": 3600}
    done = await _execute(client, host_id, plan["token"], ack=True, **change)
    assert done.status_code == 409 and not fw.set.called and not fw.backup.called


@pytest.mark.asyncio
async def test_a_partial_change_posts_nothing_but_the_named_new_fields(client, respx_mock):
    host_id = await setup(client, respx_mock, "e4")
    fw = unbound_with_lists(respx_mock)
    change = _settings_change("unbound_settings", **{"advanced.valloglevel": "1"})
    plan = (await _preview(client, host_id, **change)).json()
    done = await _execute(client, host_id, plan["token"], ack=True, risks=codes(plan["risks"]), **change)
    assert done.status_code == 200 and done.json()["verified"] is True, done.text
    assert fw.posted == [{"unbound": {"advanced": {"valloglevel": "1"}}}]


# ── Unbound and HA ──────────────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
@pytest.mark.parametrize("fields", [{"advanced.cachemaxttl": "3600"}, {"general.dns64": "1"}, {"advanced.logverbosity": "2"}, {"general.local_zone_type": "static"}])
async def test_a_new_unbound_field_on_the_sync_receiver_is_blocked_like_every_other(client, respx_mock, fields):
    ids = await _pair(client, respx_mock, "s1")
    _syncs(respx_mock, PAIR["a"], "dnsresolver")
    fw = unbound_with_lists(respx_mock, PAIR["b"])
    change = _settings_change("unbound_settings", **fields)
    plan = (await _preview(client, ids["b"], **change)).json()
    assert codes(plan["blocks"]) == ["dns_ha_sync_target"] and plan["can_execute"] is False and plan["ha_sync"]["role"] == "receiver"
    assert plan["blocks"][0]["params"] == {"source": "fw-s11"}
    done = await _execute(client, ids["b"], plan["token"], ack=True, risks=codes(plan["risks"]), **change)
    assert done.status_code == 409 and "dns_ha_sync_target" in done.json()["detail"]["params"]["reasons"]
    assert not fw.set.called and not fw.backup.called and not fw.reconfigure.called


@pytest.mark.asyncio
async def test_a_new_unbound_field_on_the_sync_source_is_not_blocked(client, respx_mock):
    ids = await _pair(client, respx_mock, "s2")
    _syncs(respx_mock, PAIR["a"], "dnsresolver")
    unbound_with_lists(respx_mock, PAIR["a"])
    plan = (await _preview(client, ids["a"], **_settings_change("unbound_settings", **{"advanced.cachemaxttl": "3600"}))).json()
    assert plan["blocks"] == [] and plan["ha_sync"]["role"] == "source"


# ── dnsmasq settings end to end and HA ───────────────────────────────────────────────────────────────────────────────────────────

class Dnsmasq:
    """The settings of one mocked dnsmasq: the answer follows what is posted (a select keeps its option list, the dhcp section is merged)."""

    def __init__(self, respx_mock, base=MGMT, **kw):
        self.state = _dnsmasq_get(**kw)
        self.posted: list[dict] = []
        self.reconfigure = respx_mock.post(f"{base}/api/dnsmasq/service/reconfigure").mock(return_value=httpx.Response(200, json={"status": "ok"}))
        self.backup = _backup(respx_mock, base)
        self.get = respx_mock.get(f"{base}/api/dnsmasq/settings/get").mock(side_effect=lambda request: httpx.Response(200, json=self.state))
        self.set = respx_mock.post(f"{base}/api/dnsmasq/settings/set").mock(side_effect=self._post)

    def _store(self, node, key, value):
        old = node.get(key)
        if isinstance(old, dict) and old and all(isinstance(o, dict) and "selected" in o for o in old.values()):
            for name, option in old.items():
                option["selected"] = 1 if name == value else 0
            if value not in old:
                old[value] = {"value": value, "selected": 1}
        else:
            node[key] = value

    def _post(self, request):
        body = json.loads(request.content)
        self.posted.append(body)
        for key, value in body["dnsmasq"].items():
            if isinstance(value, dict):
                for inner, text in value.items():
                    self._store(self.state["dnsmasq"][key], inner, text)
            else:
                self._store(self.state["dnsmasq"], key, value)
        return httpx.Response(200, json={"result": "saved"})


@pytest.mark.asyncio
async def test_new_dnsmasq_fields_are_previewed_confirmed_applied_read_back_and_audited(client, respx_mock):
    host_id = await setup(client, respx_mock, "d1")
    fw = Dnsmasq(respx_mock)
    fields = {"no_resolv": "1", "cache_size": "500", "add_mac": "standard", "dhcp.reply_delay": "5", "dhcp.log_dhcp": "1", "dhcp.local": "1", "no_hosts": "1"}
    change = _settings_change("dnsmasq_settings", **fields)
    plan = (await _preview(client, host_id, **change)).json()
    assert {c["field"] for c in plan["changes"]} == {"no_resolv", "cache_size", "add_mac", "dhcp.reply_delay", "dhcp.log_dhcp", "no_hosts"}, "dhcp.local is already 1: no change"
    assert set(codes(plan["risks"])) == {"dnsmasq_no_resolv", "dnsmasq_client_info_forwarded"} and plan["can_execute"] is True
    assert {"dnsmasq_reply_delay", "dnsmasq_dhcp_logging_privacy"} <= set(codes(plan["warnings"]))
    done = await _execute(client, host_id, plan["token"], ack=True, risks=codes(plan["risks"]), **change)
    assert done.status_code == 200 and done.json()["verified"] is True and done.json()["mismatches"] == [], done.text
    assert fw.posted == [{"dnsmasq": {"no_resolv": "1", "cache_size": "500", "add_mac": "standard", "no_hosts": "1", "dhcp": {"reply_delay": "5", "log_dhcp": "1", "local": "1"}}}], \
        "a field the person named is sent as it was named, changed or not"
    assert fw.reconfigure.called and fw.backup.called
    events = await _audit(host_id)
    assert [e.status for e in events] == ["started", "applied"] and events[0].details["after"]["dhcp.reply_delay"] == "5"


@pytest.mark.asyncio
async def test_log_dhcp_and_log_quiet_together_are_blocked_and_nothing_is_written(client, respx_mock):
    host_id = await setup(client, respx_mock, "d2")
    fw = Dnsmasq(respx_mock)
    change = _settings_change("dnsmasq_settings", **{"dhcp.log_dhcp": "1", "dhcp.log_quiet": "1"})
    plan = (await _preview(client, host_id, **change)).json()
    assert codes(plan["blocks"]) == ["dnsmasq_log_exclusive"] and plan["can_execute"] is False
    done = await _execute(client, host_id, plan["token"], ack=True, **change)
    assert done.status_code == 409 and not fw.set.called and not fw.backup.called


@pytest.mark.asyncio
async def test_a_dnsmasq_value_the_firewall_did_not_keep_is_reported(client, respx_mock):
    host_id = await setup(client, respx_mock, "d3")
    fw = Dnsmasq(respx_mock)
    fw.set.mock(return_value=httpx.Response(200, json={"result": "saved"}))
    change = _settings_change("dnsmasq_settings", **{"dhcp.lease_max": "500"})
    plan = (await _preview(client, host_id, **change)).json()
    done = await _execute(client, host_id, plan["token"], ack=True, risks=codes(plan["risks"]), **change)
    assert done.status_code == 200 and done.json()["verified"] is False and done.json()["mismatches"] == ["dhcp.lease_max"]


@pytest.mark.asyncio
async def test_a_dnsmasq_setting_on_the_sync_receiver_warns_and_is_still_written(client, respx_mock):
    ids = await _pair(client, respx_mock, "s3")
    _syncs(respx_mock, PAIR["a"], "dnsforwarder")
    fw = Dnsmasq(respx_mock, PAIR["b"])
    change = _settings_change("dnsmasq_settings", **{"cache_size": "500", "dhcp.nosync": "1"})
    plan = (await _preview(client, ids["b"], **change)).json()
    assert {"code": "dhcp_ha_sync_target", "params": {"service": "dnsmasq", "source": "fw-s31"}} in plan["warnings"]
    assert {"code": "dnsmasq_nosync_dhcp", "params": {}} in plan["warnings"] and plan["blocks"] == [] and plan["can_execute"] is True
    done = await _execute(client, ids["b"], plan["token"], ack=True, risks=codes(plan["risks"]), **change)
    assert done.status_code == 200 and done.json()["verified"] is True, done.text
    assert fw.posted == [{"dnsmasq": {"cache_size": "500", "dhcp": {"nosync": "1"}}}]


@pytest.mark.asyncio
async def test_the_nosync_note_is_absent_on_a_firewall_without_sync(client, respx_mock):
    host_id = await setup(client, respx_mock, "d4")
    Dnsmasq(respx_mock)
    plan = (await _preview(client, host_id, **_settings_change("dnsmasq_settings", **{"dhcp.nosync": "1"}))).json()
    assert "dnsmasq_nosync_dhcp" not in codes(plan["warnings"]) and plan["blocks"] == []


# ── the new fields of the dnsmasq objects ────────────────────────────────────────────────────────────────────────────────────────

TAG = "00000000-0000-4000-8000-000000000611"
ALIAS_UUID = "00000000-0000-4000-8000-000000000612"
HOST = {"host": "web", "domain": "example.test", "ip": "192.0.2.50", "hwaddr": "00:00:5e:00:53:01"}


BLANK_TAG = {"set_tag": {"": {"value": "None", "selected": 1}, TAG: {"value": "pxe", "selected": 0}}}


@pytest.mark.asyncio
async def test_a_host_with_cnames_aliases_a_tag_and_a_comment_is_added_and_read_back(client, respx_mock):
    host_id = await setup(client, respx_mock, "o1")
    _backup(respx_mock)
    _item(respx_mock, "/dnsmasq/settings/getHost", "host", BLANK_TAG)
    respx_mock.post(_url("/dnsmasq/settings/addHost")).mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": "dh1"}))
    respx_mock.post(_url("/dnsmasq/service/reconfigure")).mock(return_value=httpx.Response(200, json={"status": "ok"}))
    sent = {**HOST, "cnames": "www.example.test, ftp.example.test", "aliases": "shop", "set_tag": TAG, "comments": "front end"}
    _item(respx_mock, "/dnsmasq/settings/getHost/dh1", "host", {
        **HOST, "cnames": {"ftp.example.test": {"value": "ftp.example.test", "selected": 1}, "www.example.test": {"value": "www.example.test", "selected": 1}},
        "aliases": {"shop": {"value": "shop", "selected": 1}}, "set_tag": {"": {"value": "None", "selected": 0}, TAG: {"value": "pxe", "selected": 1}}, "comments": "front end"})
    change = {"kind": "dhcp_host", "action": "add", "fields": sent}
    plan = (await _preview(client, host_id, **change)).json()
    assert plan["blocks"] == [] and plan["can_execute"] is True
    assert {c["field"]: c["after"] for c in plan["changes"]}["cnames"] == "www.example.test,ftp.example.test", "a list is normalised"
    assert plan["labels"]["set_tag"] == {TAG: "pxe"}
    done = await _execute(client, host_id, plan["token"], **change)
    assert done.status_code == 200 and done.json()["verified"] is True and done.json()["mismatches"] == [], done.text
    add = [c for c in respx_mock.calls if str(c.request.url).endswith("/dnsmasq/settings/addHost")][0]
    assert json.loads(add.request.content)["host"]["cnames"] == "www.example.test,ftp.example.test" and json.loads(add.request.content)["host"]["set_tag"] == TAG


@pytest.mark.asyncio
async def test_a_cname_that_is_another_hosts_name_is_blocked_before_the_firewall_refuses_it(client, respx_mock):
    host_id = await setup(client, respx_mock, "o2")
    writes = respx_mock.post(url__regex=r".*/dnsmasq/settings/.*").mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": "x"}))
    _backup(respx_mock)
    plan = (await _preview(client, host_id, kind="dhcp_host", action="add", fields={**HOST, "cnames": "printer.lan.example"})).json()
    assert codes(plan["blocks"]) == ["dnsmasq_cname_is_host"] and plan["can_execute"] is False     # the inventory of the mock holds the host "printer" in "lan.example"
    done = await _execute(client, host_id, plan["token"], **{"kind": "dhcp_host", "action": "add", "fields": {**HOST, "cnames": "printer.lan.example"}})
    assert done.status_code == 409 and not writes.called


@pytest.mark.asyncio
async def test_aliases_on_a_host_without_an_address_warn(client, respx_mock):
    host_id = await setup(client, respx_mock, "o3")
    plan = (await _preview(client, host_id, kind="dhcp_host", action="add", fields={"host": "web", "domain": "example.test", "hwaddr": "00:00:5e:00:53:01", "aliases": "shop"})).json()
    assert "dnsmasq_aliases_need_ip" in codes(plan["warnings"]) and plan["blocks"] == []


@pytest.mark.asyncio
async def test_a_domain_override_names_the_firewall_alias_and_warns_and_a_wildcard_is_blocked(client, respx_mock):
    host_id = await setup(client, respx_mock, "o4")
    _item(respx_mock, "/dnsmasq/settings/getDomain", "domainoverride", {"ipset": {"": {"value": "None", "selected": 1}, ALIAS_UUID: {"value": "cdn_ips", "selected": 0}}})
    _backup(respx_mock)
    respx_mock.post(_url("/dnsmasq/settings/addDomain")).mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": "dom1"}))
    respx_mock.post(_url("/dnsmasq/service/reconfigure")).mock(return_value=httpx.Response(200, json={"status": "ok"}))
    fields = {"domain": "cdn.example.test", "ip": "198.51.100.53", "ipset": ALIAS_UUID}
    _item(respx_mock, "/dnsmasq/settings/getDomain/dom1", "domainoverride", {**fields, "port": "", "srcip": "", "descr": "",
                                                                             "ipset": {"": {"value": "None", "selected": 0}, ALIAS_UUID: {"value": "cdn_ips", "selected": 1}}})
    change = {"kind": "dnsmasq_domain", "action": "add", "fields": fields}
    plan = (await _preview(client, host_id, **change)).json()
    assert "dnsmasq_ipset_effect" in codes(plan["warnings"]) and plan["blocks"] == [] and plan["labels"] == {"ipset": {ALIAS_UUID: "cdn_ips"}}
    done = await _execute(client, host_id, plan["token"], **change)
    assert done.status_code == 200 and done.json()["verified"] is True, done.text
    wild = (await _preview(client, host_id, kind="dnsmasq_domain", action="add", fields={**fields, "domain": "*"})).json()
    assert codes(wild["blocks"]) == ["dnsmasq_ipset_wildcard"] and wild["can_execute"] is False


@pytest.mark.asyncio
async def test_an_alias_that_the_domain_form_does_not_offer_is_blocked_in_the_preview_and_an_empty_list_reads_as_none_offered(client, respx_mock):
    host_id = await setup(client, respx_mock, "o4b")
    form = respx_mock.get(_url("/dnsmasq/settings/getDomain")).mock(return_value=httpx.Response(200, json={"domainoverride": {
        "ipset": {"": {"value": "None", "selected": 1}, ALIAS_UUID: {"value": "cdn_ips", "selected": 0}}}}))
    ghost = "00000000-0000-4000-8000-0000000000aa"
    plan = (await _preview(client, host_id, kind="dnsmasq_domain", action="add", fields={"domain": "cdn.example.test", "ip": "198.51.100.53", "ipset": ghost})).json()
    assert codes(plan["blocks"]) == ["dnsmasq_ipset_unknown_alias"] and plan["can_execute"] is False
    assert codes((await _preview(client, host_id, kind="dnsmasq_domain", action="add", fields={"domain": "cdn.example.test", "ip": "198.51.100.53", "ipset": ALIAS_UUID})).json()["blocks"]) == []
    form.mock(return_value=httpx.Response(200, json={"domainoverride": {"ipset": []}}))
    assert codes((await _preview(client, host_id, kind="dnsmasq_domain", action="add", fields={"domain": "cdn.example.test", "ip": "198.51.100.53", "ipset": ALIAS_UUID})).json()["blocks"]) == ["dnsmasq_ipset_unknown_alias"]
    form.mock(return_value=httpx.Response(403, json={}))
    assert codes((await _preview(client, host_id, kind="dnsmasq_domain", action="add", fields={"domain": "cdn.example.test", "ip": "198.51.100.53", "ipset": ghost})).json()["blocks"]) == []


@pytest.mark.asyncio
async def test_a_range_with_a_tag_and_nosync_is_added_and_the_nosync_note_follows_the_sync_role(client, respx_mock):
    ids = await _pair(client, respx_mock, "o5")
    _syncs(respx_mock, PAIR["a"], "dnsforwarder")
    fields = {"interface": "lan", "start_addr": "192.0.2.100", "end_addr": "192.0.2.150", "nosync": "1", "set_tag": TAG}
    _item(respx_mock, "/dnsmasq/settings/getRange", "range", BLANK_TAG, base=PAIR["b"])
    respx_mock.get(_url("/dnsmasq/settings/get", PAIR["b"])).mock(return_value=httpx.Response(200, json=fx.load("dnsmasq_settings_get")))      # the interface list (1.46 live fix F3)
    _backup(respx_mock, PAIR["b"])
    respx_mock.post(_url("/dnsmasq/settings/addRange", PAIR["b"])).mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": "dr1"}))
    respx_mock.post(_url("/dnsmasq/service/reconfigure", PAIR["b"])).mock(return_value=httpx.Response(200, json={"status": "ok"}))
    _item(respx_mock, "/dnsmasq/settings/getRange/dr1", "range", {**fields, "interface": {"lan": {"value": "LAN", "selected": 1}},
                                                                  "set_tag": {"": {"value": "None", "selected": 0}, TAG: {"value": "pxe", "selected": 1}}}, base=PAIR["b"])
    change = {"kind": "dhcp_range", "action": "add", "fields": fields}
    plan = (await _preview(client, ids["b"], **change)).json()
    assert {"code": "dnsmasq_nosync_range", "params": {}} in plan["warnings"] and "dhcp_ha_sync_target" in codes(plan["warnings"])
    assert plan["blocks"] == [] and plan["labels"]["set_tag"] == {TAG: "pxe"}
    done = await _execute(client, ids["b"], plan["token"], **change)
    assert done.status_code == 200 and done.json()["verified"] is True, done.text
    other = (await _preview(client, ids["b"], kind="dhcp_range", action="add", fields={k: v for k, v in fields.items() if k != "nosync"})).json()
    assert "dnsmasq_nosync_range" not in codes(other["warnings"])


@pytest.mark.asyncio
async def test_the_dhcp_changes_of_1_44_still_carry_no_new_rule(client, respx_mock):
    host_id = await setup(client, respx_mock, "o6")
    respx_mock.get(_url("/dnsmasq/settings/get")).mock(return_value=httpx.Response(200, json=fx.load("dnsmasq_settings_get")))      # the interface list (1.46 live fix F3)
    for kind, service, fields in DHCP_CHANGES:
        if service == "dnsmasq" and kind in ("dhcp_host", "dhcp_range"):
            plan = (await _preview(client, host_id, kind=kind, action="add", fields=fields)).json()
            assert not [c for c in codes(plan["warnings"]) + codes(plan["blocks"]) if c.startswith("dnsmasq_")], kind


@pytest.mark.asyncio
async def test_the_audit_never_holds_more_than_the_named_fields(client, respx_mock):
    host_id = await setup(client, respx_mock, "o7")
    unbound_with_lists(respx_mock)
    change = _settings_change("unbound_settings", **{"advanced.numqueriesperthread": "1024"})
    plan = (await _preview(client, host_id, **change)).json()
    assert (await _execute(client, host_id, plan["token"], **change)).status_code == 200
    started = (await _audit(host_id))[0]
    assert set(started.details["after"]) == {"advanced.numqueriesperthread"}
    assert set(started.details["before"]) <= svc.FIELDS["unbound_settings"] and not set(UNBOUND_CORE) & set(started.details["before"])
