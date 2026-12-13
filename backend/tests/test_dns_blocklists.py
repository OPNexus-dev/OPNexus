"""1.44 Phase 2, P2-18: DNS blocklist policies can be written (kind `dns_dnsbl`, body key "blocklist", applied with `unbound/service/dnsbl`).

Pure tables first (validation, what is shown instead of the URLs, which known names a policy blocks), then the change flow against a mocked firewall:
the apply call and its long time limit, `applied_loading` instead of "verified", the audit log and the preview without a single URL, the approval vault,
the live check (the blocklist test), the HA rules. Addresses 192.0.2.x / 198.51.100.x / 203.0.113.x / 198.18.x.x only (plus loopback and 10.1.2.3 in the guard cases); the "token" in the URLs is made up.
The cases that must show a private or link-local list host use 198.18.0.0/15 (benchmark range, private for Python) and a link-local address that is put
together from parts, so that the literal is not in the source."""
import asyncio
import ipaddress
import json
import time
import uuid as uuid_mod
from types import SimpleNamespace

import httpx
import pytest

from app.services import dns_e8_service as e8
from app.services import network_change_service as svc
from app.services import network_kinds_dns as dns
from app.services import opnsense_client as client_module
from tests.test_dns_write import ACL_ADD, MGMT, NAMED, Unbound, _acl_add_mocks, _overrides, _status, codes, setup
from tests.test_network_changes import (  # noqa: F401  (opnexus_seen is an autouse fixture of that module: the own address of OPNexus)
    PAIR, _audit, _backup, _execute, _item, _pair, _preview, _syncs, _unbound_status, _url, opnexus_seen,
)

TOKEN = "s3cr3t-T0KEN-4711"
URL_A = f"https://lists.example.test/p/{TOKEN}/ads.txt"
URL_B = "https://cdn.example.test:8443/malware.txt"
POLICY = {"enabled": "1", "description": "ads for guests", "type": "ag", "lists": f"{URL_A},{URL_B}", "blocklists": "ads.example.test,metrics.example.test",
          "wildcards": "tracker.example.test", "allowlists": "", "source_nets": "", "cache_ttl": "72000", "nxdomain": "0", "address": ""}
ADD = {"kind": "dns_dnsbl", "action": "add", "fields": POLICY}


def _node(**over):
    """The policy as `get_dnsbl` answers: the predefined lists as a select, the entries of the CSV fields as the firewall's tokenizer shows them (REVERSED, so
    that the read-back must not depend on the order)."""
    values = {**POLICY, **over}
    node = {k: v for k, v in values.items()}
    node["type"] = {"ag": {"value": "AdGuard", "selected": 1 if "ag" in values["type"].split(",") else 0}, "yy": {"value": "Yoyo", "selected": 0}}
    for key in ("lists", "blocklists", "wildcards", "allowlists", "source_nets"):
        entries = [e for e in str(values[key]).split(",") if e]
        node[key] = {e: {"value": e, "selected": 1} for e in reversed(entries)}
    return node


class Firewall:
    """The calls a policy change makes on one mocked firewall."""

    def __init__(self, respx_mock, base=MGMT, *, node=None, uuid="bl-new", apply=None, status="running"):
        self.base = base
        self.backup = _backup(respx_mock, base)
        self.add = respx_mock.post(f"{base}/api/unbound/settings/add_dnsbl").mock(return_value=httpx.Response(200, json={"result": "saved", "uuid": uuid}))
        self.set = respx_mock.post(f"{base}/api/unbound/settings/set_dnsbl/{uuid}").mock(return_value=httpx.Response(200, json={"result": "saved"}))
        self.delete = respx_mock.post(f"{base}/api/unbound/settings/del_dnsbl/{uuid}").mock(return_value=httpx.Response(200, json={"result": "deleted"}))
        self.get = respx_mock.get(f"{base}/api/unbound/settings/get_dnsbl/{uuid}").mock(return_value=httpx.Response(200, json={"blocklist": node or _node()}))
        self.search = respx_mock.get(f"{base}/api/unbound/settings/search_dnsbl").mock(return_value=httpx.Response(200, json={"rows": [
            {"uuid": uuid, "enabled": "1", "description": "ads for guests", "type": "ag", "source_nets": "", "lists": URL_A}]}))
        self.apply = respx_mock.post(f"{base}/api/unbound/service/dnsbl").mock(return_value=apply or httpx.Response(200, json={"status": "OK"}))
        self.reconfigure = respx_mock.post(f"{base}/api/unbound/service/reconfigure").mock(return_value=httpx.Response(200, json={"status": "ok"}))
        self.test = respx_mock.post(f"{base}/api/unbound/diagnostics/test_blocklist").mock(return_value=httpx.Response(200, json={
            "status": "OK", "action": "Block", "policy": {"policy": "ads for guests"}}))
        _status(respx_mock, status, base)


def _dump(rows) -> str:
    return json.dumps([[r.details, r.message, r.entity_name, r.action] for r in rows], default=str)


# ── registration ─────────────────────────────────────────────────────────────────────────────────────────────────

def test_the_kind_is_registered_where_the_plan_says():
    assert svc.FIELDS["dns_dnsbl"] == {"enabled", "type", "lists", "allowlists", "blocklists", "wildcards", "source_nets", "address", "nxdomain", "cache_ttl", "description"}
    assert "dns_dnsbl" in svc.DNS_KINDS and "dns_dnsbl" in dns.UNBOUND_KINDS and "dns_dnsbl" not in dns.DNSMASQ_DNS_KINDS
    assert "dns_dnsbl" in svc.RUNNING_CHECK_KINDS, "a bad list can keep Unbound from starting: it is asked afterwards"
    assert "dns_dnsbl" in svc.LOADING_KINDS and svc.LOADING_KINDS == {"dns_dnsbl"}
    api = client_module.NETWORK_ITEM_APIS["dns_dnsbl"]
    assert api["body_key"] == "blocklist" and api["base"] == "/unbound/settings"
    assert (api["add"], api["set"], api["del"], api["get"], api["search"]) == ("add_dnsbl", "set_dnsbl", "del_dnsbl", "get_dnsbl", "search_dnsbl")
    assert api["reconfigure"] == "/unbound/service/dnsbl", "the apply of a policy is the download, not `reconfigure`"
    assert api["reconfigure_timeout"] >= 120 and client_module.DNSBL_APPLY_TIMEOUT == api["reconfigure_timeout"]
    assert "acl_names" not in api, "no narrow privilege exists for it: snake_case only (plan B10)"
    assert svc.SENSITIVE_FIELDS == {"dns_dnsbl": {"lists"}} and svc.vault_fields("dns_dnsbl") == {"lists"}
    assert svc.vault_fields("vip") == {"password"} and svc.vault_fields("dns_acl") == set()


def test_the_columns_of_the_list_never_hold_a_list():
    columns = svc.OBJECT_COLUMNS["dns_dnsbl"]
    assert columns == ["enabled", "description", "type", "source_nets"] and not {"lists", "allowlists", "blocklists", "wildcards"} & set(columns)


# ── validation ───────────────────────────────────────────────────────────────────────────────────────────────────

def _bad(kind, sent, field):
    with pytest.raises(Exception) as caught:
        dns.validate_dns(kind, sent)
    assert caught.value.status_code == 422 and caught.value.detail["code"] == "NETWORK_FIELD_INVALID" and caught.value.detail["params"]["field"] == field


@pytest.mark.parametrize("url", [
    "ftp://lists.example.test/a.txt", "file:///etc/passwd", "javascript:alert(1)", "//lists.example.test/a.txt", "lists.example.test/a.txt",
    "https://", "http:///a.txt", "https:///lists.example.test", "https://lists.example.test:99999/a.txt", "https://lists.example.test:0/a.txt",
    "https://lists.example.test:abc/a.txt", "https://-bad.example.test/a.txt", "https://bad-.example.test/a.txt", "https://a..example.test/a.txt",
    "https://exa mple.test/a.txt", "https://example.test/a b.txt", "https://example.test\\a.txt", "https://999.1.1.1/a.txt", "https://1.2.3/a.txt",
    "https://[::1/a.txt", "https://example.test/" + "a" * 2000, "https://example.test/ä.txt", "http:/example.test/a.txt", "https:example.test/a.txt",
    "https://" + "a" * 64 + ".test/x", "https://under_score.test/\x7f", "https://example.test/a\\b.txt",
    "https://" + ".".join(["a" * 60] * 5) + "/x",            # every label fits, the name as a whole does not (305 characters)
])
def test_a_list_url_must_be_a_real_http_url(url):
    assert dns.blocklist_url(url) is False
    _bad("dns_dnsbl", {"lists": url}, "lists")


@pytest.mark.parametrize("url", [
    "https://lists.example.test/ads.txt", "http://lists.example.test/ads.txt", "https://lists.example.test", "HTTPS://Lists.Example.Test/Ads.txt?token=abc&x=1",
    "https://user:pass@lists.example.test/list.txt", "https://lists.example.test:8443/a.txt", "http://192.0.2.9/list", "https://[2001:db8::1]/list.txt",
    "https://under_score.example.test/a", "https://" + "a" * 63 + ".test/x",
])
def test_ordinary_list_urls_pass(url):
    assert dns.blocklist_url(url) is True
    dns.validate_dns("dns_dnsbl", {"lists": url})


@pytest.mark.parametrize("sent,field", [
    ({"blocklists": "ads.example.test,bad/domain"}, "blocklists"), ({"blocklists": "a..b"}, "blocklists"), ({"blocklists": "-a.test"}, "blocklists"),
    ({"allowlists": "ok.test,https://x.test"}, "allowlists"), ({"wildcards": "a*b.test"}, "wildcards"), ({"wildcards": "*"}, "wildcards"),
    ({"blocklists": "a" * 64 + ".test"}, "blocklists"), ({"type": "bad id!"}, "type"), ({"type": "x" * 41}, "type"),
    ({"source_nets": "192.0.2.0/24,bogus"}, "source_nets"), ({"address": "192.0.2.1/24"}, "address"), ({"address": "host.example.test"}, "address"),
    ({"enabled": "yes"}, "enabled"), ({"nxdomain": "2"}, "nxdomain"), ({"cache_ttl": "1" * 10}, "cache_ttl"),
])
def test_what_is_sent_is_checked_for_every_field(sent, field):
    _bad("dns_dnsbl", sent, field)


@pytest.mark.parametrize("field,entry", [("lists", "https://lists.example.test/{i}.txt"), ("blocklists", "ads{i}.example.test"), ("allowlists", "ok{i}.example.test"),
                                         ("wildcards", "wild{i}.example.test"), ("type", "t{i}"), ("source_nets", "10.{i}.0.0/16")])
def test_at_most_200_entries_per_field(field, entry):
    entries = [entry.format(i=i) for i in range(201)]
    dns.validate_dns("dns_dnsbl", {field: ",".join(entries[:200])})
    _bad("dns_dnsbl", {field: ",".join(entries)}, field)


@pytest.mark.parametrize("field,text", [("lists", "https://a.example.test/x,https://a.example.test/x"), ("blocklists", "a.test,A.TEST"), ("wildcards", "a.test, a.test"),
                                        ("type", "ag,ag"), ("source_nets", "192.0.2.0/24,192.0.2.0/24")])
def test_the_same_entry_twice_is_refused(field, text):
    _bad("dns_dnsbl", {field: text}, field)


def test_two_urls_that_differ_in_case_are_two_urls_two_names_that_differ_in_case_are_one():
    dns.validate_dns("dns_dnsbl", {"lists": "https://a.example.test/List.txt,https://a.example.test/list.txt"})


def test_valid_policy_values_pass():
    dns.validate_dns("dns_dnsbl", {**POLICY, "address": "192.0.2.53", "nxdomain": "1", "source_nets": "192.0.2.0/24, 2001:db8::/32", "wildcards": "*.tracker.example.test"})
    dns.validate_dns("dns_dnsbl", {"address": "2001:db8::53", "cache_ttl": "0", "allowlists": ""})


def test_a_description_is_required_after_the_change():
    dns.require_fields("dns_dnsbl", "add", {"description": "x"})
    for action, after in (("add", {}), ("add", {"description": "  "}), ("set", {"description": ""}), ("set", {"enabled": "1"})):
        with pytest.raises(Exception) as caught:
            dns.require_fields("dns_dnsbl", action, after)
        assert caught.value.detail["params"]["field"] == "description", (action, after)
    dns.require_fields("dns_dnsbl", "del", {})
    dns.require_fields("dns_acl", "add", {})


def test_the_flow_joins_the_entries_with_one_comma_and_refuses_line_breaks():
    clean = svc.validate_fields("dns_dnsbl", {"blocklists": "a.example.test,   b.example.test  c.example.test", "description": "x"})
    assert clean["blocklists"] == "a.example.test,b.example.test,c.example.test"
    for bad in ("a.example.test\nb.example.test", "a.example.test\r\nb.example.test", "a.example.test\tb.example.test"):
        for field in ("blocklists", "lists", "allowlists", "wildcards", "type", "source_nets"):
            with pytest.raises(Exception) as caught:
                svc.validate_fields("dns_dnsbl", {field: bad})
            assert caught.value.status_code == 422 and caught.value.detail["params"]["field"] == field
    assert svc.validate_fields("dns_acl", {"networks": "192.0.2.0/24, 198.51.100.0/24"})["networks"] == "192.0.2.0/24, 198.51.100.0/24", "other kinds are not touched"


def test_the_character_limits_fit_200_entries_and_not_more():
    many = ",".join(f"https://lists.example.test/{i:04}/" + "a" * 120 for i in range(200))
    assert 4000 < len(many) <= 52000
    assert svc.validate_fields("dns_dnsbl", {"lists": many})["lists"] == many
    with pytest.raises(Exception):
        svc.validate_fields("dns_dnsbl", {"lists": "x" * 52001})
    with pytest.raises(Exception):
        svc.validate_fields("dns_dnsbl", {"source_nets": "10.0.0.0/8," * 500})
    with pytest.raises(Exception):
        svc.validate_fields("dns_dnsbl", {"description": "x" * 256})


def test_a_list_is_verified_by_its_entries_not_their_order():
    assert svc._same_value("dns_dnsbl", "lists", "https://a.test/x,https://b.test/y", "https://b.test/y, https://a.test/x") is True
    assert svc._same_value("dns_dnsbl", "blocklists", "a.test,b.test", "a.test") is False
    assert svc._same_value("dns_dnsbl", "type", "ag,yy", "yy,ag") is True
    assert svc._same_value("dns_dnsbl", "description", "a,b", "b,a") is False


# ── what is shown instead of the lists ───────────────────────────────────────────────────────────────────────────

def test_a_summary_has_a_count_and_for_urls_only_hosts():
    assert dns.summary("lists", f"{URL_A},{URL_B},https://lists.example.test/other.txt") == "3: cdn.example.test, lists.example.test"
    assert dns.summary("blocklists", "a.example.test,b.example.test") == "2"
    assert dns.summary("lists", "") is None and dns.summary("lists", None) is None
    many = ",".join(f"https://h{i}.example.test/x" for i in range(9))
    assert dns.summary("lists", many).endswith("h4.example.test, ...") and dns.summary("lists", many).startswith("9: h0.example.test")
    assert TOKEN not in dns.summary("lists", URL_A) and "ads.txt" not in dns.summary("lists", URL_A) and "?" not in dns.summary("lists", URL_A)
    assert dns.summary("lists", "https://user:pw@private.example.test/l.txt") == "1: private.example.test"


def test_a_change_row_names_the_numbers_and_what_was_added_or_removed_never_a_url():
    before, after = dns.change_texts("lists", URL_B, f"{URL_A},https://other.example.test/x.txt")
    assert before == "1: cdn.example.test" and after == "2 (+2 -1: +lists.example.test, +other.example.test, -cdn.example.test)"
    assert TOKEN not in after
    assert dns.change_texts("blocklists", "a.test", "a.test,b.test") == ("1", "2 (+1 -0: +b.test)")
    assert dns.change_texts("blocklists", "a.test", None) == ("1", None)
    assert dns.change_texts("lists", URL_A, None) == ("1: lists.example.test", None)
    assert dns.change_texts("blocklists", None, "a.test") == (None, "1 (+1 -0: +a.test)")
    assert dns.change_texts("blocklists", "a.test,b.test", "b.test,a.test") == ("2", "2"), "a different order is no change worth naming"
    long_after = ",".join(f"d{i}.test" for i in range(8))
    assert dns.change_texts("blocklists", None, long_after)[1] == "8 (+8 -0: +d0.test, +d1.test, +d2.test, +d3.test, +d4.test, ...)"


def test_present_summarises_the_summary_fields_and_leaves_the_rest():
    assert dns.present("dns_dnsbl", "lists", None, URL_A)[1].startswith("1 (+1 -0: +lists.example.test")
    assert dns.present("dns_dnsbl", "description", "a", "b") == ("a", "b")
    assert dns.present("dns_dnsbl", "type", "ag", "ag,yy") == ("ag", "ag,yy")
    assert dns.present("dns_acl", "networks", "a", "b") == ("a", "b")


def test_the_audit_view_holds_counts_and_hosts_instead_of_the_lists():
    view = dns.audit_view("dns_dnsbl", {**POLICY, "allowlists": ""})
    assert view["lists"] == "2: cdn.example.test, lists.example.test" and view["blocklists"] == "2" and view["wildcards"] == "1" and view["allowlists"] == ""
    assert view["description"] == "ads for guests" and view["type"] == "ag" and view["enabled"] == "1"
    assert TOKEN not in json.dumps(view)
    assert dns.audit_view("dns_dnsbl", None) is None
    same = {"networks": "192.0.2.0/24"}
    assert dns.audit_view("dns_acl", same) is same


@pytest.mark.parametrize("text,expected", [
    (f"400 /unbound/settings/add_dnsbl: {{\"validations\": {{\"blocklist.lists\": \"Invalid URL {URL_A}\"}}}}", "https://lists.example.test/..."),
    ("see https://user:pw@private.example.test/a.txt?key=zzz, and http://x.example.test:8080/p;q", "https://private.example.test/..."),
    ("see https://user:pw@private.example.test/a.txt?key=zzz, and http://x.example.test:8080/p;q", "http://x.example.test/..."),
    (f"echo ('{URL_A}')", "https://lists.example.test/..."),
])
def test_urls_in_a_message_are_cut_down_to_the_host(text, expected):
    out = dns.redact_message("dns_dnsbl", text)
    assert expected in out and TOKEN not in out and "zzz" not in out and "pw@" not in out and "ads.txt" not in out
    assert ";q" not in out and "p;q" not in out, "a `;` is a character of a URL, not its end"
    assert dns.redact_message("dns_acl", text) == text, "only kinds with a sensitive field"


# ── which known names a policy blocks ────────────────────────────────────────────────────────────────────────────

NAS = "nas.lan.example"
OWN_NAME = "fw-write.lab.test"
KNOWN = [dns._Known(OWN_NAME, True), dns._Known(NAS, False), dns._Known("files.lan.example", False), dns._Known("*.wild.example", False)]


def _hits(state, own=None, known=KNOWN):
    return dns.dnsbl_hits(state, known, own)


@pytest.mark.parametrize("state,names", [
    ({"blocklists": NAS}, [NAS]),
    ({"wildcards": NAS}, [NAS]),
    ({"wildcards": "lan.example"}, [NAS, "files.lan.example"]),                       # a zone: every name below it
    ({"blocklists": "example"}, [NAS, "files.lan.example", "*.wild.example"]),
    ({"blocklists": "*.lan.example"}, [NAS, "files.lan.example"]),
    ({"blocklists": "LAN.Example."}, [NAS, "files.lan.example"]),                     # case and a trailing dot do not matter
    ({"wildcards": "x.wild.example"}, ["*.wild.example"]),                            # a wildcard override holds names below its zone
    ({"wildcards": "wild.example"}, ["*.wild.example"]),
    ({"blocklists": "other.example.test"}, []),
    ({"blocklists": "an.example"}, []),                                              # a label boundary, not a suffix of text
    ({"blocklists": "lan.example", "allowlists": NAS}, ["files.lan.example"]),        # the allowlist rescues exactly that name
    ({"blocklists": NAS, "allowlists": "lan.example"}, [NAS]),                        # ... and not a name below it (the strict side)
    ({"blocklists": NAS, "enabled": "0"}, []),                                       # switched off blocks nothing
    ({"blocklists": NAS, "enabled": "1"}, [NAS]),
    ({"blocklists": NAS}, [NAS]),                                                    # no `enabled` yet (a new policy): the firewall's default is on
    ({}, []), ({"lists": URL_A}, []),                                                # downloaded lists are not known: no name
])
def test_which_known_names_a_policy_blocks(state, names):
    assert sorted(_hits(state)) == sorted(names)


def test_the_firewalls_own_name_counts_when_the_policy_reaches_opnexus():
    own = ipaddress.ip_address("203.0.113.200")
    assert OWN_NAME in _hits({"blocklists": "lab.test"}, own)
    assert OWN_NAME in _hits({"blocklists": "lab.test", "source_nets": "203.0.113.0/24"}, own)
    assert OWN_NAME not in _hits({"blocklists": "lab.test", "source_nets": "198.51.100.0/24"}, own), "a policy for other networks never answers OPNexus"
    assert OWN_NAME not in _hits({"blocklists": "lab.test", "source_nets": "2001:db8::/32"}, own), "the other family says nothing"
    assert OWN_NAME in _hits({"blocklists": "lab.test", "source_nets": "198.51.100.0/24"}, None), "OPNexus's address not known: the strict side"
    assert _hits({"blocklists": "lab.test", "source_nets": "198.51.100.0/24"}, own) == {}, "and the other names are about the clients: none of them is in lab.test"
    assert _hits({"blocklists": NAS, "source_nets": "198.51.100.0/24"}, own) == {NAS: (ipaddress.ip_network("198.51.100.0/24"),)}, "an override name keeps the scope"
    assert _hits({"blocklists": NAS}, own) == {NAS: None}


@pytest.mark.parametrize("before,after,fresh", [
    ({}, {"blocklists": NAS}, [NAS]),                                                  # a new policy
    ({"blocklists": NAS, "enabled": "0"}, {"blocklists": NAS, "enabled": "1"}, [NAS]),    # switched on
    ({"blocklists": "other.test"}, {"blocklists": "other.test," + NAS}, [NAS]),
    ({"blocklists": NAS}, {"blocklists": NAS, "description": "x"}, []),               # nothing changed for the names
    ({"blocklists": NAS}, {"blocklists": NAS + ",other.test"}, []),                   # already blocked, nothing new
    ({"blocklists": NAS, "source_nets": "198.51.100.0/24"}, {"blocklists": NAS}, [NAS]),   # already blocked for ONE network: for everybody is new
    ({"blocklists": NAS, "source_nets": "198.51.100.0/24"}, {"blocklists": NAS, "source_nets": "198.51.100.0/24,203.0.113.0/24"}, [NAS]),
    ({"blocklists": NAS, "source_nets": "198.51.100.0/24"}, {"blocklists": NAS, "source_nets": "198.51.100.0/25"}, []),   # narrower
    ({"blocklists": NAS, "source_nets": "198.51.100.0/25"}, {"blocklists": NAS, "source_nets": "198.51.100.0/24"}, [NAS]),   # wider
    ({"blocklists": NAS}, {"blocklists": NAS, "source_nets": "198.51.100.0/24"}, []),                                  # narrower than everybody
    ({"blocklists": NAS}, {"blocklists": NAS, "enabled": "0"}, []),
    ({"blocklists": NAS}, {"blocklists": NAS, "allowlists": NAS}, []),
    ({"blocklists": NAS, "allowlists": NAS}, {"blocklists": NAS}, [NAS]),              # the rescue is taken away
])
def test_only_a_new_cut_is_a_risk_not_one_that_was_there(before, after, fresh):
    risks: list = []
    dns.assess_dns("dns_dnsbl", "set" if before else "add", before, after, {"dnsbl_names": KNOWN, "own_address": None}, risks, [], [])
    assert [r["params"].get("names") for r in risks if r["code"] == "dns_dnsbl_hits_known_name"] == ([", ".join(fresh)] if fresh else [])


def test_a_new_name_and_a_wider_scope_are_two_different_things_to_say():
    risks: list = []
    dns.assess_dns("dns_dnsbl", "set", {"blocklists": NAS, "source_nets": "198.51.100.0/24"}, {"blocklists": NAS + ",files.lan.example", "source_nets": ""},
                   {"dnsbl_names": KNOWN}, risks, [], [])
    assert risks == [{"code": "dns_dnsbl_hits_known_name", "params": {"names": "files.lan.example, nas.lan.example", "count": 2}}]


def test_names_that_cannot_be_read_are_a_risk_when_the_policy_has_own_domains():
    def run(after, context, action="add", before=None):
        risks: list = []
        dns.assess_dns("dns_dnsbl", action, before or {}, after, context, risks, [], [])
        return codes(risks)
    assert run({"blocklists": "a.test"}, {"dnsbl_names": None}) == ["dns_dnsbl_names_unknown"]
    assert run({"wildcards": "a.test"}, {"dnsbl_names": None}) == ["dns_dnsbl_names_unknown"]
    assert run({"lists": URL_A, "blocklists": ""}, {"dnsbl_names": None}) == [], "downloaded lists are not judged: nothing to say about names"
    assert run({"blocklists": "a.test", "enabled": "0"}, {"dnsbl_names": None}) == [], "switched off"
    assert run({}, {"dnsbl_names": None}, action="del", before={"blocklists": "a.test"}) == [], "a delete takes nothing away from the names"
    assert run({"blocklists": "a.test"}, {}) == [], "names that were not asked for (a change that cannot touch them) do not count as unreadable"


def test_the_download_warning_names_hosts_never_urls_and_the_all_clients_hint_is_given_once_it_matters():
    def run(action, before, after):
        warnings: list = []
        dns.assess_dns("dns_dnsbl", action, before, after, {}, [], warnings, [])
        return warnings
    warnings = run("add", {}, {"lists": f"{URL_A},{URL_B}", "description": "x"})
    assert warnings[0] == {"code": "dns_dnsbl_download", "params": {"count": 2, "hosts": "cdn.example.test, lists.example.test"}}
    assert TOKEN not in json.dumps(warnings) and {"code": "dns_dnsbl_all_clients", "params": {}} in warnings
    assert [w["code"] for w in run("set", {"enabled": "1", "lists": URL_A}, {"enabled": "1", "lists": URL_A, "description": "x"})] == ["dns_dnsbl_download"], "a description edit: no hint about the scope"
    assert "dns_dnsbl_all_clients" in codes(run("set", {"enabled": "0"}, {"enabled": "1"})), "switching on"
    assert "dns_dnsbl_all_clients" in codes(run("set", {"source_nets": "192.0.2.0/24"}, {"source_nets": ""})), "scope widened to everybody"
    assert "dns_dnsbl_all_clients" not in codes(run("add", {}, {"source_nets": "192.0.2.0/24"}))
    assert "dns_dnsbl_all_clients" not in codes(run("add", {}, {"enabled": "0"}))
    # LBC-10: "0 address(es)" is no warning: neither a delete nor a policy without list addresses downloads anything of its own
    assert run("del", {"lists": URL_A}, {}) == []
    assert run("add", {}, {"blocklists": "a.example.test", "source_nets": "192.0.2.0/24"}) == []
    assert run("set", {"lists": URL_A}, {"lists": "", "source_nets": "192.0.2.0/24"}) == []
    many = ",".join(f"https://h{i}.example.test/x" for i in range(7))
    assert run("add", {}, {"lists": many, "source_nets": "192.0.2.0/24"})[0]["params"]["hosts"].endswith("h4.example.test, ...")


# ── the flow: add, apply, result ─────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_add_applies_with_the_download_call_and_says_applied_loading(client, respx_mock):
    host_id = await setup(client, respx_mock, "bl1")
    fw = Firewall(respx_mock)
    plan = (await _preview(client, host_id, **ADD)).json()
    assert plan["can_execute"] is True and plan["risks"] == [] and plan["requires_acknowledgement"] is False
    assert {"code": "dns_dnsbl_download", "params": {"count": 2, "hosts": "cdn.example.test, lists.example.test"}} in plan["warnings"]
    done = await _execute(client, host_id, plan["token"], **ADD)
    assert done.status_code == 200, done.text
    body = done.json()
    assert body["status"] == "applied_loading" and body["verified"] is True and body["mismatches"] == [] and body["uuid"] == "bl-new"
    sent = json.loads(fw.add.calls.last.request.content)
    assert sent == {"blocklist": POLICY} and fw.apply.called and not fw.reconfigure.called
    assert fw.apply.calls.last.request.extensions["timeout"]["read"] == client_module.DNSBL_APPLY_TIMEOUT >= 120
    assert [e.status for e in await _audit(host_id)] == ["started", "applied"]
    assert (await _audit(host_id))[-1].message == "applied_loading"


@pytest.mark.asyncio
async def test_the_other_calls_keep_their_normal_time_limit(client, respx_mock):
    host_id = await setup(client, respx_mock, "bl2")
    fw = Unbound(respx_mock, default="allow", rows=[])
    _acl_add_mocks(respx_mock)
    plan = (await _preview(client, host_id, **ACL_ADD)).json()
    done = await _execute(client, host_id, plan["token"], **ACL_ADD)
    assert done.status_code == 200, done.text
    assert fw.reconfigure.calls.last.request.extensions["timeout"]["read"] < client_module.DNSBL_APPLY_TIMEOUT


@pytest.mark.asyncio
async def test_the_read_back_is_the_configuration_only_and_order_blind(client, respx_mock):
    """The firewall shows the entries in ITS order (reversed here) and as a select: the same entries are the same. Nothing but the configuration is read back."""
    host_id = await setup(client, respx_mock, "bl3")
    fw = Firewall(respx_mock)
    plan = (await _preview(client, host_id, **ADD)).json()
    done = await _execute(client, host_id, plan["token"], **ADD)
    assert done.json()["verified"] is True and fw.get.called
    # the blocklist test is no part of the verdict: a "Pass" does not unverify the change
    fw.test.mock(return_value=httpx.Response(200, json={"status": "OK", "action": "Pass", "policy": {}}))
    again = (await _preview(client, host_id, **ADD)).json()
    done = await _execute(client, host_id, again["token"], **ADD)
    assert done.json()["verified"] is True and done.json()["live_check"]["match"] is False


@pytest.mark.asyncio
async def test_a_different_configuration_read_back_is_unverified_and_not_loading(client, respx_mock):
    host_id = await setup(client, respx_mock, "bl4")
    Firewall(respx_mock, node=_node(blocklists="ads.example.test"))      # kept only one of the two
    plan = (await _preview(client, host_id, **ADD)).json()
    done = await _execute(client, host_id, plan["token"], **ADD)
    body = done.json()
    assert done.status_code == 200 and body["verified"] is False and body["mismatches"] == ["blocklists"] and body["status"] == "applied"
    assert [e.status for e in await _audit(host_id)] == ["started", "unverified"]


@pytest.mark.asyncio
async def test_a_url_that_the_firewall_did_not_keep_is_a_mismatch_too(client, respx_mock):
    host_id = await setup(client, respx_mock, "bl5")
    Firewall(respx_mock, node=_node(lists=URL_B))
    plan = (await _preview(client, host_id, **ADD)).json()
    done = await _execute(client, host_id, plan["token"], **ADD)
    assert done.json()["verified"] is False and done.json()["mismatches"] == ["lists"], "the lists are read back and compared like the rest (only the audit shows them as a summary)"


@pytest.mark.asyncio
async def test_a_read_back_that_fails_is_unverified(client, respx_mock):
    host_id = await setup(client, respx_mock, "bl6")
    fw = Firewall(respx_mock)
    fw.get.mock(return_value=httpx.Response(500, json={}))
    plan = (await _preview(client, host_id, **ADD)).json()
    done = await _execute(client, host_id, plan["token"], **ADD)
    assert done.json()["verified"] is False and done.json()["mismatches"] == ["unreadable"] and done.json()["status"] == "applied"


@pytest.mark.asyncio
@pytest.mark.parametrize("apply,audit", [
    (httpx.Response(200, json={"status": "failed"}), ["started", "apply_uncertain"]),
    (httpx.Response(200, json={}), ["started", "apply_uncertain"]),
    (httpx.Response(200, json=["x"]), ["started", "apply_uncertain"]),
    (httpx.Response(500, json={"status": "error"}), ["started", "apply_uncertain"]),
    (httpx.ReadTimeout("took too long"), ["started", "apply_uncertain"]),
    (httpx.Response(200, json={"status": "failed", "detail": f"cannot load {URL_A}"}), ["started", "apply_uncertain"]),     # the firewall echoes a list address
])
async def test_an_apply_that_fails_or_times_out_is_never_reported_as_success(client, respx_mock, apply, audit):
    host_id = await setup(client, respx_mock, "bl7")
    fw = Firewall(respx_mock)
    fw.apply.mock(side_effect=apply) if isinstance(apply, Exception) else fw.apply.mock(return_value=apply)
    plan = (await _preview(client, host_id, **ADD)).json()
    done = await _execute(client, host_id, plan["token"], **ADD)
    assert done.status_code == 502 and done.json()["detail"]["code"] == "NETWORK_APPLY_UNCERTAIN" and done.json()["detail"]["params"]["backup_id"]
    rows = await _audit(host_id)
    assert [e.status for e in rows] == audit and TOKEN not in _dump(rows) and TOKEN not in done.text


@pytest.mark.asyncio
async def test_a_refusal_with_a_url_in_it_reaches_neither_the_error_nor_the_audit_log(client, respx_mock):
    host_id = await setup(client, respx_mock, "bl8")
    fw = Firewall(respx_mock)
    fw.add.mock(return_value=httpx.Response(200, json={"result": "failed", "validations": {"blocklist.lists": f"Invalid list {URL_A}"}}))
    plan = (await _preview(client, host_id, **ADD)).json()
    done = await _execute(client, host_id, plan["token"], **ADD)
    assert done.status_code == 502 and done.json()["detail"]["code"] == "UPSTREAM_REJECTED"
    assert TOKEN not in done.text and "lists.example.test" in done.text
    rows = await _audit(host_id)
    assert [e.status for e in rows] == ["started", "rejected"] and TOKEN not in _dump(rows)
    assert not fw.apply.called


@pytest.mark.asyncio
async def test_the_preview_the_audit_and_the_result_never_hold_a_url(client, respx_mock, caplog):
    host_id = await setup(client, respx_mock, "bl9")
    Firewall(respx_mock)
    with caplog.at_level("DEBUG"):
        preview = await _preview(client, host_id, **ADD)
        plan = preview.json()
        done = await _execute(client, host_id, plan["token"], **ADD)
    assert TOKEN not in preview.text and "ads.txt" not in preview.text and "malware.txt" not in preview.text
    row = next(c for c in plan["changes"] if c["field"] == "lists")
    assert row == {"field": "lists", "before": None, "after": "2 (+2 -0: +cdn.example.test, +lists.example.test)"}
    assert {c["field"]: c["after"] for c in plan["changes"]}["blocklists"] == "2 (+2 -0: +ads.example.test, +metrics.example.test)"
    assert TOKEN not in done.text
    rows = await _audit(host_id)
    started = rows[0].details
    assert started["after"]["lists"] == "2: cdn.example.test, lists.example.test" and started["after"]["blocklists"] == "2" and started["after"]["description"] == "ads for guests"
    assert TOKEN not in _dump(rows) and "malware.txt" not in _dump(rows)
    assert TOKEN not in caplog.text


@pytest.mark.asyncio
async def test_the_edit_changes_only_what_it_names_and_the_audit_keeps_the_summaries(client, respx_mock):
    host_id = await setup(client, respx_mock, "bl10")
    node = _node()
    fw = Firewall(respx_mock, node=node)
    change = {"kind": "dns_dnsbl", "action": "set", "uuid": "bl-new", "fields": {"wildcards": "tracker.example.test,new.example.test"}}
    fw.get.mock(side_effect=[httpx.Response(200, json={"blocklist": node}), httpx.Response(200, json={"blocklist": node}),
                             httpx.Response(200, json={"blocklist": _node(wildcards="tracker.example.test,new.example.test")})])
    plan = (await _preview(client, host_id, **change)).json()
    assert [c["field"] for c in plan["changes"]] == ["wildcards"] and plan["changes"][0]["before"] == "1" and plan["changes"][0]["after"] == "2 (+1 -0: +new.example.test)"
    done = await _execute(client, host_id, plan["token"], **change)
    assert done.status_code == 200 and done.json()["verified"] is True and done.json()["status"] == "applied_loading", done.text
    assert json.loads(fw.set.calls.last.request.content) == {"blocklist": {"wildcards": "tracker.example.test,new.example.test"}}
    audit = (await _audit(host_id))[0].details
    assert audit["before"]["lists"] == "2: cdn.example.test, lists.example.test" and audit["before"]["wildcards"] == "1" and audit["after"] == {"wildcards": "2"}
    assert TOKEN not in _dump(await _audit(host_id))


@pytest.mark.asyncio
async def test_a_delete_is_applied_with_the_download_call_too(client, respx_mock):
    host_id = await setup(client, respx_mock, "bl11")
    fw = Firewall(respx_mock)
    change = {"kind": "dns_dnsbl", "action": "del", "uuid": "bl-new", "fields": {}}
    plan = (await _preview(client, host_id, **change)).json()
    assert plan["risks"] == [] and "dns_dnsbl_download" not in codes(plan["warnings"])      # LBC-10: no "0 address(es)" warning on a delete
    before = {c["field"]: c["before"] for c in plan["changes"]}
    assert before["lists"] == "2: cdn.example.test, lists.example.test" and before["blocklists"] == "2" and TOKEN not in json.dumps(plan)
    fw.search.mock(return_value=httpx.Response(200, json={"rows": []}))        # gone afterwards
    done = await _execute(client, host_id, plan["token"], **change)
    assert done.status_code == 200 and done.json()["verified"] is True and done.json()["status"] == "applied_loading", done.text
    assert fw.delete.called and fw.apply.called and not fw.reconfigure.called


@pytest.mark.asyncio
async def test_a_description_is_required_before_anything_is_read_or_written(client, respx_mock):
    host_id = await setup(client, respx_mock, "bl12")
    fw = Firewall(respx_mock)
    missing = {"kind": "dns_dnsbl", "action": "add", "fields": {k: v for k, v in POLICY.items() if k != "description"}}
    resp = await _preview(client, host_id, **missing)
    assert resp.status_code == 422 and resp.json()["detail"]["params"]["field"] == "description"
    empty = {"kind": "dns_dnsbl", "action": "set", "uuid": "bl-new", "fields": {"description": ""}}
    assert (await _preview(client, host_id, **empty)).status_code == 422
    assert not fw.backup.called and not fw.add.called


@pytest.mark.asyncio
async def test_unknown_fields_and_bad_values_are_refused_before_the_firewall(client, respx_mock):
    host_id = await setup(client, respx_mock, "bl13")
    fw = Firewall(respx_mock)
    for fields, field in (({**POLICY, "cache_ttl": "12a"}, "cache_ttl"), ({**POLICY, "wildcard": "x"}, "wildcard"), ({**POLICY, "lists": "ftp://x.example.test/a"}, "lists"), ({**POLICY, "blocklists": "a" * 300}, "blocklists")):
        resp = await _preview(client, host_id, kind="dns_dnsbl", action="add", fields=fields)
        assert resp.status_code == 422 and resp.json()["detail"]["params"]["field"] == field
    assert not fw.add.called and not fw.backup.called


@pytest.mark.asyncio
async def test_entries_with_blanks_are_sent_with_commas_only(client, respx_mock):
    host_id = await setup(client, respx_mock, "bl14")
    fw = Firewall(respx_mock, node=_node(blocklists="a.example.test,b.example.test", lists=URL_B, wildcards="", allowlists=""))
    fields = {**POLICY, "blocklists": "a.example.test,  b.example.test", "lists": URL_B, "wildcards": "", "allowlists": ""}
    plan = (await _preview(client, host_id, kind="dns_dnsbl", action="add", fields=fields)).json()
    done = await _execute(client, host_id, plan["token"], kind="dns_dnsbl", action="add", fields=fields)
    assert json.loads(fw.add.calls.last.request.content)["blocklist"]["blocklists"] == "a.example.test,b.example.test", done.text


# ── the rules in the flow ────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_wildcard_over_a_host_override_is_a_risk_that_must_be_confirmed(client, respx_mock):
    host_id = await setup(client, respx_mock, "bl15")
    fw = Firewall(respx_mock, node=_node(wildcards="lan.example"))
    fields = {**POLICY, "wildcards": "lan.example"}
    change = {"kind": "dns_dnsbl", "action": "add", "fields": fields}
    plan = (await _preview(client, host_id, **change)).json()
    assert [(r["code"], r["params"]) for r in plan["risks"]] == [("dns_dnsbl_hits_known_name", {"names": NAS, "count": 1})]
    assert plan["requires_acknowledgement"] is True
    refused = await _execute(client, host_id, plan["token"], **change)
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "NETWORK_ACK_REQUIRED" and not fw.add.called
    done = await _execute(client, host_id, plan["token"], ack=True, risks=["dns_dnsbl_hits_known_name"], **change)
    assert done.status_code == 200 and fw.add.called


@pytest.mark.asyncio
async def test_an_alias_name_counts_like_an_override(client, respx_mock):
    host_id = await setup(client, respx_mock, "bl16")
    Firewall(respx_mock)
    _overrides(respx_mock, [{"uuid": "ov1", "enabled": "1", "hostname": "gw", "domain": "lab.test", "rr": "A", "server": "192.0.2.1", "isAlias": False,
                             "_children": [{"uuid": "al1", "enabled": "1", "hostname": "vpn", "domain": "corp.example", "isAlias": True},
                                           {"uuid": "al2", "enabled": "0", "hostname": "old", "domain": "off.example", "isAlias": True}]}], base=MGMT)
    hits = await _preview(client, host_id, kind="dns_dnsbl", action="add", fields={**POLICY, "blocklists": "vpn.corp.example"})
    assert [r["params"]["names"] for r in hits.json()["risks"]] == ["vpn.corp.example"]
    off = await _preview(client, host_id, kind="dns_dnsbl", action="add", fields={**POLICY, "blocklists": "old.off.example"})
    assert off.json()["risks"] == [], "a switched-off alias answers nothing"
    parent = await _preview(client, host_id, kind="dns_dnsbl", action="add", fields={**POLICY, "wildcards": "lab.test"})
    assert [r["params"]["names"] for r in parent.json()["risks"]] == ["gw.lab.test"]


@pytest.mark.asyncio
async def test_a_disabled_override_and_an_unrelated_policy_are_no_risk(client, respx_mock):
    host_id = await setup(client, respx_mock, "bl17")
    Firewall(respx_mock)
    _overrides(respx_mock, [{"uuid": "ov1", "enabled": "0", "hostname": "gw", "domain": "lab.test", "rr": "A", "server": "192.0.2.1", "isAlias": False}], base=MGMT)
    plan = (await _preview(client, host_id, kind="dns_dnsbl", action="add", fields={**POLICY, "blocklists": "gw.lab.test"})).json()
    assert plan["risks"] == []


@pytest.mark.asyncio
async def test_the_name_in_base_url_is_judged_against_the_address_opnexus_comes_from(client, respx_mock, opnexus_seen):
    host_id = await setup(client, respx_mock, "bl18", base=NAMED)
    Firewall(respx_mock, base=NAMED)
    fields = {**POLICY, "blocklists": "lab.test"}

    async def risks(**over):
        plan = (await _preview(client, host_id, kind="dns_dnsbl", action="add", fields={**fields, **over})).json()
        return [(r["code"], r["params"].get("names")) for r in plan["risks"]]
    assert await risks() == [("dns_dnsbl_hits_known_name", OWN_NAME)]
    assert await risks(source_nets="203.0.113.0/24") == [("dns_dnsbl_hits_known_name", OWN_NAME)], "the address OPNexus comes from (203.0.113.200) is in it"
    assert await risks(source_nets="198.51.100.0/24") == []
    opnexus_seen["address"] = None
    assert await risks(source_nets="198.51.100.0/24") == [("dns_dnsbl_hits_known_name", OWN_NAME)], "not known: the strict side"
    assert await risks(blocklists="other.example.test") == []


@pytest.mark.asyncio
async def test_the_name_is_not_a_question_for_a_firewall_entered_by_address(client, respx_mock):
    host_id = await setup(client, respx_mock, "bl19")
    Firewall(respx_mock)
    plan = (await _preview(client, host_id, kind="dns_dnsbl", action="add", fields={**POLICY, "blocklists": "lab.test"})).json()
    assert plan["risks"] == [], "OPNexus reaches this firewall by address; no override of it lies in lab.test"


@pytest.mark.asyncio
async def test_a_list_of_overrides_that_cannot_be_read_is_judged_on_the_strict_side(client, respx_mock):
    host_id = await setup(client, respx_mock, "bl20")
    Firewall(respx_mock)
    respx_mock.get(f"{MGMT}/api/unbound/settings/search_host_override/").mock(return_value=httpx.Response(500, json={}))
    respx_mock.get(f"{MGMT}/api/unbound/settings/searchHostOverride").mock(return_value=httpx.Response(500, json={}))
    plan = (await _preview(client, host_id, kind="dns_dnsbl", action="add", fields=POLICY)).json()
    assert codes(plan["risks"]) == ["dns_dnsbl_names_unknown"] and plan["requires_acknowledgement"] is True
    only_lists = (await _preview(client, host_id, kind="dns_dnsbl", action="add", fields={**POLICY, "blocklists": "", "wildcards": ""})).json()
    assert only_lists["risks"] == []
    respx_mock.get(f"{MGMT}/api/unbound/settings/search_host_override/").mock(return_value=httpx.Response(200, json={}))
    assert codes((await _preview(client, host_id, kind="dns_dnsbl", action="add", fields=POLICY)).json()["risks"]) == ["dns_dnsbl_names_unknown"], "an answer without rows"


@pytest.mark.asyncio
async def test_an_edit_that_cannot_change_the_names_does_not_read_them(client, respx_mock, monkeypatch):
    host_id = await setup(client, respx_mock, "bl21")
    Firewall(respx_mock)
    reads = []

    async def names(host, net):
        reads.append(1)
        return {}

    monkeypatch.setattr(dns, "_dnsbl_known_names", names)
    plan = (await _preview(client, host_id, kind="dns_dnsbl", action="set", uuid="bl-new", fields={"description": "new text", "cache_ttl": "100"})).json()
    assert plan["risks"] == [] and reads == []
    await _preview(client, host_id, kind="dns_dnsbl", action="set", uuid="bl-new", fields={"blocklists": "x.example.test"})
    assert reads == [1]


# ── HA, privileges, apply right ─────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_the_receiver_of_an_unbound_sync_is_blocked(client, respx_mock):
    ids = await _pair(client, respx_mock, "blr")
    _syncs(respx_mock, PAIR["a"], "dnsresolver")
    respx_mock.get(url__regex=r".*/api/unbound/settings/search_dnsbl.*").mock(return_value=httpx.Response(200, json={"rows": []}))      # the other policies' list hosts
    plan = (await _preview(client, ids["b"], **ADD)).json()
    assert codes(plan["blocks"]) == ["dns_ha_sync_target"] and plan["can_execute"] is False and plan["ha_sync"]["role"] == "receiver"


@pytest.mark.asyncio
async def test_without_the_right_to_apply_unbound_nothing_is_written(client, respx_mock):
    host_id = await setup(client, respx_mock, "bl22")
    fw = Firewall(respx_mock)
    _unbound_status(respx_mock, MGMT, status=403)
    plan = (await _preview(client, host_id, **ADD)).json()
    assert codes(plan["blocks"]) == ["dns_apply_right_missing"] and plan["can_execute"] is False
    done = await _execute(client, host_id, plan["token"], **ADD)
    assert done.status_code == 409 and not fw.add.called


@pytest.mark.asyncio
async def test_a_dns_change_refreshes_the_inventory_afterwards(client, respx_mock, monkeypatch):
    seen: list = []

    async def refreshed(host_id):
        seen.append(host_id)
    monkeypatch.setattr("app.routers.network.dns_inventory.refresh_after_change", refreshed)
    host_id = await setup(client, respx_mock, "bl23")
    Firewall(respx_mock)
    plan = (await _preview(client, host_id, **ADD)).json()
    assert (await _execute(client, host_id, plan["token"], **ADD)).status_code == 200
    assert [str(h) for h in seen] == [host_id]


# ── Unbound must run afterwards ─────────────────────────────────────────────────────────────────────────────────

def _status_sequence(respx_mock, answers, base=MGMT):
    calls = iter(answers)
    last = [answers[-1]]

    def reply(request):
        try:
            last[0] = next(calls)
        except StopIteration:
            pass
        return httpx.Response(200, json=last[0] if isinstance(last[0], dict) else {"status": last[0]})
    respx_mock.get(f"{base}/api/unbound/service/status").mock(side_effect=reply)


@pytest.mark.asyncio
@pytest.mark.parametrize("answers,verified,mismatches", [
    (["running"], True, []),
    (["stopped", "stopped", "stopped", "stopped", "stopped"], False, ["unbound_not_running"]),
    (["running", "stopped", "stopped", "stopped", "stopped", "stopped"], False, ["unbound_not_running"]),    # the preview reads it once, then the apply
    ([{}], True, []),
])
async def test_after_a_policy_change_unbound_must_run_and_gets_time_to_come_back(client, respx_mock, monkeypatch, answers, verified, mismatches):
    waits: list = []

    async def no_wait(seconds):
        waits.append(seconds)
    monkeypatch.setattr(dns, "_pause", no_wait)
    host_id = await setup(client, respx_mock, "bl24")
    Firewall(respx_mock)
    plan = (await _preview(client, host_id, **ADD)).json()
    _status_sequence(respx_mock, answers)
    done = await _execute(client, host_id, plan["token"], **ADD)
    assert done.status_code == 200 and done.json()["verified"] is verified and done.json()["mismatches"] == mismatches, done.text
    assert done.json()["status"] == ("applied_loading" if verified else "applied")
    assert [e.status for e in await _audit(host_id)] == ["started", "applied" if verified else "unverified"]
    assert all(w == dns.RUNNING_RETRY["dns_dnsbl"][1] for w in waits)


@pytest.mark.asyncio
async def test_unbound_that_was_stopped_for_a_moment_is_not_called_stopped(client, respx_mock, monkeypatch):
    async def no_wait(_seconds):
        return None
    monkeypatch.setattr(dns, "_pause", no_wait)
    host_id = await setup(client, respx_mock, "bl25")
    Firewall(respx_mock)
    plan = (await _preview(client, host_id, **ADD)).json()
    _status_sequence(respx_mock, ["stopped", "stopped", "stopped", "running"])
    done = await _execute(client, host_id, plan["token"], **ADD)
    assert done.json()["verified"] is True and done.json()["status"] == "applied_loading"


@pytest.mark.asyncio
async def test_other_kinds_do_not_wait_for_unbound(client, respx_mock, monkeypatch):
    slept: list = []

    async def record(seconds):
        slept.append(seconds)
    monkeypatch.setattr(dns, "_pause", record)
    await dns.wait_until_running(SimpleNamespace(base_url=MGMT), "dns_acl")
    await dns.wait_until_running(SimpleNamespace(base_url=MGMT), "unbound_settings")
    assert slept == []
    assert set(dns.RUNNING_RETRY) == {"dns_dnsbl"}


@pytest.mark.asyncio
async def test_wait_until_running_stops_at_the_first_answer_that_is_not_stopped(monkeypatch):
    answers = iter([False, None])
    asked: list = []

    async def running(_host):
        asked.append(1)
        return next(answers)

    async def no_wait(_seconds):
        return None
    monkeypatch.setattr(dns, "unbound_running", running)
    monkeypatch.setattr(dns, "_pause", no_wait)
    await dns.wait_until_running(SimpleNamespace(base_url=MGMT), "dns_dnsbl")
    assert len(asked) == 2, "unreadable ends the waiting: nothing is claimed"
    answers = iter([False] * 10)
    asked.clear()
    await dns.wait_until_running(SimpleNamespace(base_url=MGMT), "dns_dnsbl")
    assert len(asked) == dns.RUNNING_RETRY["dns_dnsbl"][0], "and it never waits forever"


# ── the blocklist test after the apply (live check) ──────────────────────────────────────────────────────────────

def test_the_policy_registers_its_live_check_in_the_table():
    assert e8.LIVE_CHECK_KINDS["dns_dnsbl"] is e8._dnsbl_target and "dns_dnsbl" not in e8.PARENT_KINDS


@pytest.mark.parametrize("expected,target", [
    ({"blocklists": "ads.example.test,metrics.example.test"}, ("ads.example.test", "BLOCKLIST", "Block")),
    ({"blocklists": "", "wildcards": "tracker.example.test"}, ("tracker.example.test", "BLOCKLIST", "Block")),
    ({"wildcards": "*.tracker.example.test"}, ("tracker.example.test", "BLOCKLIST", "Block")),
    ({"blocklists": "Ads.Example.Test."}, ("ads.example.test", "BLOCKLIST", "Block")),
    ({"blocklists": "ads.example.test,metrics.example.test", "allowlists": "ads.example.test"}, ("metrics.example.test", "BLOCKLIST", "Block")),
    ({"blocklists": "ads.example.test", "allowlists": "ads.example.test", "wildcards": "w.example.test"}, ("w.example.test", "BLOCKLIST", "Block")),
    ({"blocklists": "ads.example.test", "enabled": "0"}, None),                           # switched off: nothing must be blocked
    ({"blocklists": "ads.example.test", "source_nets": "192.0.2.0/24"}, None),            # the test asks as 127.0.0.1, which that policy does not cover
    ({"lists": URL_A, "type": "ag"}, None),                                              # downloaded lists: no name of ours to ask for
    ({"blocklists": "ads.example.test", "allowlists": "ads.example.test"}, None),
    ({"blocklists": "ads.example.test", "wildcards": "w.example.test"}, ("ads.example.test", "BLOCKLIST", "Block")),      # its own domains come first
    ({"wildcards": "*.*.w.example.test"}, None),                                         # no name to ask for: a wildcard inside the name
    ({}, None),
])
def test_the_name_the_blocklist_test_asks_for(expected, target):
    assert e8.live_check_target("dns_dnsbl", "add", expected) == target
    assert e8.live_check_target("dns_dnsbl", "set", expected) == target
    assert e8.live_check_target("dns_dnsbl", "del", expected) is None


@pytest.mark.asyncio
@pytest.mark.parametrize("answer,answered,match", [
    ({"status": "OK", "action": "Block", "policy": {"policy": "x"}}, ["Block"], True),
    ({"status": "OK", "action": "Pass", "policy": {}}, ["Pass"], False),
])
async def test_the_blocklist_test_after_the_apply_is_shown_and_never_changes_verified(client, respx_mock, answer, answered, match):
    host_id = await setup(client, respx_mock, "bl26")
    fw = Firewall(respx_mock)
    fw.test.mock(return_value=httpx.Response(200, json=answer))
    change = {**ADD, "fields": {**POLICY, "source_nets": ""}}
    plan = (await _preview(client, host_id, **change)).json()
    done = await _execute(client, host_id, plan["token"], **change)
    assert done.status_code == 200, done.text
    body = done.json()
    assert body["verified"] is True and body["status"] == "applied_loading"
    assert body["live_check"] == {"name": "ads.example.test", "record_type": "BLOCKLIST", "expected": "Block", "answered": answered, "match": match, "check": "blocklist"}
    assert json.loads(fw.test.calls.last.request.content) == {"domain": "ads.example.test"}


@pytest.mark.asyncio
@pytest.mark.parametrize("reply", [httpx.Response(404, json={}), httpx.Response(200, json={"status": "error"}), httpx.Response(200, json={}), httpx.Response(500, json={})])
async def test_a_blocklist_test_that_does_not_work_is_not_checked_and_the_change_stays_verified(client, respx_mock, reply):
    host_id = await setup(client, respx_mock, "bl27")
    fw = Firewall(respx_mock)
    fw.test.mock(return_value=reply)
    fields = {**POLICY, "source_nets": ""}
    plan = (await _preview(client, host_id, kind="dns_dnsbl", action="add", fields=fields)).json()
    done = await _execute(client, host_id, plan["token"], kind="dns_dnsbl", action="add", fields=fields)
    body = done.json()
    assert body["verified"] is True and body["status"] == "applied_loading"
    assert body["live_check"]["match"] is None and body["live_check"]["answered"] == [] and body["live_check"]["check"] == "blocklist"


@pytest.mark.asyncio
async def test_the_blocklist_test_never_takes_longer_than_the_live_check_allows(monkeypatch):
    asked: list = []

    async def slow(_host, _domain):
        asked.append(1)
        await asyncio.sleep(5)
    monkeypatch.setattr(e8.opnsense_client, "unbound_test_blocklist", slow)
    monkeypatch.setattr(e8, "LIVE_CHECK_SECONDS", 0.05)
    started = time.monotonic()
    check = await e8.live_check(SimpleNamespace(), "dns_dnsbl", "add", {"blocklists": "ads.example.test"})
    assert check is not None and check.match is None and check.check == "blocklist" and time.monotonic() - started < 2
    assert asked == [1]
    asked.clear()
    monkeypatch.setattr(e8, "LIVE_CHECK_SECONDS", 0)
    assert (await e8.live_check(SimpleNamespace(), "dns_dnsbl", "add", {"blocklists": "ads.example.test"})).match is None
    assert asked == [], "no time left: the firewall is not asked at all"


@pytest.mark.asyncio
async def test_a_policy_without_a_name_of_its_own_has_no_live_check(client, respx_mock):
    host_id = await setup(client, respx_mock, "bl28")
    fw = Firewall(respx_mock)
    fields = {**POLICY, "blocklists": "", "wildcards": ""}
    plan = (await _preview(client, host_id, kind="dns_dnsbl", action="add", fields=fields)).json()
    done = await _execute(client, host_id, plan["token"], kind="dns_dnsbl", action="add", fields=fields)
    assert done.json()["live_check"] is None and not fw.test.called


# ── reading: lists, items, the inventory ─────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_the_list_of_policies_shows_no_list(client, respx_mock):
    host_id = await setup(client, respx_mock, "bl29")
    Firewall(respx_mock)
    listed = (await client.get(f"/api/hosts/{host_id}/network/objects/dns_dnsbl")).json()
    assert listed["available"] is True and listed["columns"] == ["enabled", "description", "type", "source_nets"]
    assert listed["rows"] == [{"uuid": "bl-new", "enabled": "1", "description": "ads for guests", "type": "ag", "source_nets": ""}]
    assert TOKEN not in json.dumps(listed) and "lists" not in listed["rows"][0]


@pytest.mark.asyncio
async def test_the_item_has_everything_for_the_person_who_edits_and_the_template_is_blank(client, respx_mock):
    host_id = await setup(client, respx_mock, "bl30")
    Firewall(respx_mock)
    item = (await client.get(f"/api/hosts/{host_id}/network/item/dns_dnsbl/bl-new")).json()
    assert item["lists"] == ",".join(reversed([URL_A, URL_B])) and item["type"] == "ag" and item["description"] == "ads for guests"
    assert set(item) <= svc.FIELDS["dns_dnsbl"]
    respx_mock.get(f"{MGMT}/api/unbound/settings/get_dnsbl").mock(return_value=httpx.Response(200, json={"blocklist": {
        "enabled": "1", "type": {"ag": {"value": "AdGuard", "selected": 0}}, "lists": "", "cache_ttl": "72000", "description": ""}}))
    template = (await client.get(f"/api/hosts/{host_id}/network/template/dns_dnsbl")).json()
    assert template["cache_ttl"]["value"] == "72000" and template["lists"]["value"] == "" and template["type"]["options"][0]["value"] == "ag"


@pytest.mark.asyncio
async def test_the_item_with_the_urls_needs_the_right_to_prepare_changes(client, respx_mock):
    from tests.test_address_index import _viewer
    host_id = await setup(client, respx_mock, "bl31")
    Firewall(respx_mock)
    reader = await _viewer(client, ["hosts.read"], "Blreader")
    editor = await _viewer(client, ["hosts.read", "hosts.prepare"], "Bleditor")
    try:
        denied = await reader.get(f"/api/hosts/{host_id}/network/item/dns_dnsbl/bl-new")
        assert denied.status_code == 403 and denied.json()["detail"]["code"] == "PERMISSION_MISSING" and denied.json()["detail"]["params"]["permission"] == "hosts.prepare"
        assert TOKEN not in denied.text
        assert (await editor.get(f"/api/hosts/{host_id}/network/item/dns_dnsbl/bl-new")).status_code == 200
        assert (await reader.get(f"/api/hosts/{host_id}/network/objects/dns_dnsbl")).status_code == 200, "the list holds no URL: reading is enough"
        respx_mock.get(f"{MGMT}/api/unbound/settings/get_host_override/hx").mock(return_value=httpx.Response(200, json={"host": {"hostname": "x", "domain": "example.test", "rr": "A", "server": "192.0.2.1"}}))
        assert (await reader.get(f"/api/hosts/{host_id}/network/item/dns_host/hx")).status_code == 200, "every other kind: reading is enough"
    finally:
        await reader.aclose()
        await editor.aclose()


def test_the_assistant_cannot_read_the_item_of_a_policy():
    from app.routers.mcp import _PERSONAL_PATTERNS
    assert any(p.match("/api/hosts/abc/network/item/dns_dnsbl/bl-new") for p in _PERSONAL_PATTERNS)
    assert not any(p.match("/api/hosts/abc/network/item/dns_acl/bl-new") for p in _PERSONAL_PATTERNS)
    assert not any(p.match("/api/hosts/abc/network/objects/dns_dnsbl") for p in _PERSONAL_PATTERNS)


def test_the_inventory_still_holds_counts_only():
    from app.services import dns_inventory
    node = _node()
    node["lists"] = f"{URL_A},{URL_B}"
    data = dns_inventory.parse_settings({"unbound": {"general": {}, "advanced": {}, "acls": {}, "forwarding": {}, "dnsbl": {"blocklist": {"bl-new": node}}}})
    row = data.blocklists[0]
    assert row.custom_lists == 2 and row.blocklist_count == 2 and row.wildcard_count == 1
    assert TOKEN not in row.model_dump_json() and "ads.txt" not in row.model_dump_json()


# ── an approval keeps the URLs out of the database ───────────────────────────────────────────────────────────────

def test_a_stored_approval_keeps_the_list_urls_in_the_vault():
    from app.services import approval_service
    body = {"kind": "dns_dnsbl", "action": "add", "fields": dict(POLICY), "preview_token": "0" * 64}
    stored, vault = approval_service._split_secrets(SimpleNamespace(kind="network"), body)
    assert TOKEN not in json.dumps(stored) and "lists" not in stored["fields"] and stored["fields"]["blocklists"] == POLICY["blocklists"]
    assert vault == {"fields": {"lists": POLICY["lists"]}}
    other, none = approval_service._split_secrets(SimpleNamespace(kind="network"), {"kind": "dns_acl", "fields": {"networks": "192.0.2.0/24"}})
    assert other["fields"] == {"networks": "192.0.2.0/24"} and none == {"fields": {}}
    carp, secret = approval_service._split_secrets(SimpleNamespace(kind="network"), {"kind": "vip", "fields": {"password": "pw", "descr": "x"}})
    assert carp["fields"] == {"descr": "x"} and secret == {"fields": {"password": "pw"}}


# ── the plan's tables ───────────────────────────────────────────────────────────────────────────────────────────

def test_the_known_names_the_rule_reads_are_the_overrides_and_their_aliases(monkeypatch):
    async def rows(_host):
        return {"rows": [{"uuid": "o1", "enabled": "1", "hostname": "gw", "domain": "lab.test", "rr": "A", "isAlias": False,
                          "_children": [{"uuid": "a1", "enabled": "1", "hostname": "vpn", "domain": "lab.test"}, {"uuid": "a2", "enabled": "0", "hostname": "x", "domain": "lab.test"}]},
                         {"uuid": "o2", "enabled": "0", "hostname": "off", "domain": "lab.test", "rr": "A", "isAlias": False,
                          "_children": [{"uuid": "a3", "enabled": "1", "hostname": "child", "domain": "lab.test"}]}]}
    monkeypatch.setattr(dns, "_host_override_rows", rows)
    net = SimpleNamespace(unavailable=[], dns_forwards=[])

    async def no_other_lists(_host):
        return []
    monkeypatch.setattr(dns, "_other_list_hosts", no_other_lists)
    known = asyncio.run(dns._dnsbl_known_names(SimpleNamespace(base_url=NAMED), net))
    assert sorted(known) == sorted([dns._Known("fw-write.lab.test", True), dns._Known("gw.lab.test", False), dns._Known("vpn.lab.test", False)])
    by_address = asyncio.run(dns._dnsbl_known_names(SimpleNamespace(base_url=MGMT), net))
    assert dns._Known("fw-write.lab.test", True) not in by_address and len(by_address) == 2


# ══ Review fixes (Opus review of P2-18: H1, H2, M1-M3, L1, L3, L5, L6) ══════════════════════════════════════════════

# ── H1: the stored configuration and its diff never show the list addresses ─────────────────────────────────────

def _config(lists_new=f"{URL_A}", flat=False, other="https://other.example.test/x"):
    body = (f"<lists>{lists_new}</lists><description>ads</description>")
    inner = body if flat else f'<blocklist uuid="bl-1">{body}</blocklist>'
    return (f"<opnsense><OPNsense><unboundplus><dnsbl>{inner}</dnsbl></unboundplus></OPNsense>"
            f"<other><lists>{other}</lists></other></opnsense>").encode()


@pytest.mark.parametrize("flat", [False, True])
def test_the_backup_diff_hides_the_list_addresses_by_their_place(flat):
    from app.services import backup_diff_service
    out = backup_diff_service.diff(_config(flat=flat), _config(lists_new=f"{URL_B}?key=NEWTOKEN", flat=flat))
    text = "\n".join(out["lines"])
    assert TOKEN not in text and "NEWTOKEN" not in text and "cdn.example.test" not in text and "lists.example.test" not in text
    assert "‹" in text and not out["identical"], "a changed list is still visible as a change"


def test_only_the_lists_below_a_blocklist_element_are_hidden_not_every_element_called_lists():
    from app.services import backup_diff_service
    lines = backup_diff_service.normalise(_config(), b"s" * 16)
    text = "\n".join(lines)
    assert TOKEN not in text and "<lists>https://other.example.test/x</lists>" in text, "an element of that name elsewhere stays readable"
    assert "<description>ads</description>" in text, "the rest of the policy stays readable"


@pytest.mark.asyncio
async def test_a_role_that_may_read_backups_never_sees_the_list_addresses(client):
    from app.services import backup_store
    from tests.test_address_index import _viewer
    from tests.test_rules import _create_host
    host = await _create_host(client, "fw-diff", "https://fw-diff.test")
    backup_store.save_snapshot(host["id"], _config())
    backup_store.save_snapshot(host["id"], _config(lists_new=f"{URL_A},{URL_B}"))
    reader = await _viewer(client, ["backups.read"], "Bkreader")
    try:
        got = await reader.get(f"/api/hosts/{host['id']}/backup-diff")
        assert got.status_code == 200 and TOKEN not in got.text and "cdn.example.test" not in got.text
        assert (await reader.get(f"/api/hosts/{host['id']}/backups/" + backup_store.list_snapshots(host["id"])[0]["id"])).status_code == 403, "the raw copy needs backups.download"
    finally:
        await reader.aclose()


def test_the_assistant_cannot_read_a_stored_configuration_or_a_diff_of_two():
    from app.routers.mcp import refused
    assert refused("/api/hosts/abc/backup-diff") and refused("/api/hosts/abc/backup-diff?a=1") is True
    assert refused("/api/hosts/abc/backups/20261201T000000.xml")
    assert not refused("/api/hosts/abc/backups"), "the listing holds no content"
    assert refused("/api/hosts/abc/%62ackup-diff"), "a percent-encoded letter does not get around it"


# ── H2: the download is applied outside the policy lock ─────────────────────────────────────────────────────────

async def _policy_lock_is_free() -> bool:
    from sqlalchemy import text as sql
    from app.database import SessionLocal
    async with SessionLocal() as db:
        return bool(await db.scalar(sql("SELECT pg_try_advisory_xact_lock(728194031)")))


OTHER_FW = "https://198.51.100.91"


async def _slow_apply(fw):
    entered, gate = asyncio.Event(), asyncio.Event()
    # Safety net: a request waits for its apply even when cancelled (the route is shielded), so a test whose second change wrongly gets to the apply would
    # wait for ever (and a mutation run with it). The gate opens by itself after 25 s; the assertions then fail instead of hanging.
    asyncio.get_running_loop().call_later(25, gate.set)

    async def slow(_request):
        entered.set()
        await gate.wait()
        return httpx.Response(200, json={"status": "OK"})
    fw.apply.mock(side_effect=slow)
    return entered, gate


@pytest.mark.asyncio
async def test_a_slow_blocklist_apply_does_not_hold_the_policy_lock_and_other_firewalls_go_on(client, respx_mock, monkeypatch):
    async def no_wait(_s):
        return None
    monkeypatch.setattr(dns, "_pause", no_wait)
    host_a = await setup(client, respx_mock, "bl50")
    host_b = await setup(client, respx_mock, "bl51", base=OTHER_FW)
    fw_a, fw_b = Firewall(respx_mock), Firewall(respx_mock, OTHER_FW)
    plan_a = (await _preview(client, host_a, **ADD)).json()
    plan_b = (await _preview(client, host_b, **ADD)).json()
    entered, gate = await _slow_apply(fw_a)
    first = asyncio.create_task(_execute(client, host_a, plan_a["token"], **ADD))
    try:
        await asyncio.wait_for(entered.wait(), 20)
        assert await _policy_lock_is_free(), "every change and rollback of every firewall waits for this lock"
        other = await asyncio.wait_for(_execute(client, host_b, plan_b["token"], **ADD), 30)
        assert other.status_code == 200 and other.json()["status"] == "applied_loading", other.text
        assert not first.done(), "the first apply is still running while the other firewall was changed"
        # the audit trail of the running change: written and started, the outcome is not there yet
        assert [e.status for e in await _audit(host_a)] == ["started"]
    finally:
        gate.set()
    done = await asyncio.wait_for(first, 30)
    assert done.status_code == 200 and done.json()["status"] == "applied_loading" and done.json()["verified"] is True
    assert [e.status for e in await _audit(host_a)] == ["started", "applied"]


@pytest.mark.asyncio
async def test_a_second_change_of_the_same_firewall_is_refused_while_its_apply_runs(client, respx_mock, monkeypatch):
    async def no_wait(_s):
        return None
    monkeypatch.setattr(dns, "_pause", no_wait)
    host_id = await setup(client, respx_mock, "bl52")
    fw = Firewall(respx_mock)
    plan = (await _preview(client, host_id, **ADD)).json()
    second_change = {**ADD, "fields": {**POLICY, "description": "second"}}
    second_plan = (await _preview(client, host_id, **second_change)).json()
    entered, gate = await _slow_apply(fw)
    first = asyncio.create_task(_execute(client, host_id, plan["token"], **ADD))
    try:
        await asyncio.wait_for(entered.wait(), 20)
        refused = await asyncio.wait_for(_execute(client, host_id, second_plan["token"], **second_change), 20)       # without the lease it would wait for its own apply
        assert refused.status_code == 409 and refused.json()["detail"]["code"] == "NETWORK_CHANGE_RUNNING", refused.text
        assert fw.add.call_count == 1, "nothing was written for the refused change"
        # (a batch that is valid in shape and token is refused by the lease too: test_a_batch_of_a_firewall_with_a_running_apply_is_refused_by_the_lease)
    finally:
        gate.set()
    assert (await asyncio.wait_for(first, 30)).status_code == 200
    again = await _execute(client, host_id, (await _preview(client, host_id, **second_change)).json()["token"], **second_change)
    assert again.status_code == 200, "the lease is given back at the end"


@pytest.mark.asyncio
async def test_a_closed_browser_does_not_give_the_lease_back_while_the_firewall_still_downloads(client, respx_mock, monkeypatch):
    """P2-18 review M-B: the single route is shielded like the batch. The request is cancelled during the apply: the lease stays held until the apply
    task has ended, a second change of the firewall is refused meanwhile, and the outcome is still written to the audit log."""
    async def no_wait(_s):
        return None
    monkeypatch.setattr(dns, "_pause", no_wait)
    host_id = await setup(client, respx_mock, "bl59")
    fw = Firewall(respx_mock)
    plan = (await _preview(client, host_id, **ADD)).json()
    second_change = {**ADD, "fields": {**POLICY, "description": "second"}}
    second_plan = (await _preview(client, host_id, **second_change)).json()
    entered, gate = await _slow_apply(fw)
    first = asyncio.create_task(_execute(client, host_id, plan["token"], **ADD))
    try:
        await asyncio.wait_for(entered.wait(), 20)
        first.cancel()                                     # the browser is gone
        await asyncio.sleep(0.3)
        assert not first.done(), "the request waits for the apply instead of dropping it"
        refused = await asyncio.wait_for(_execute(client, host_id, second_plan["token"], **second_change), 20)
        assert refused.status_code == 409 and refused.json()["detail"]["code"] == "NETWORK_CHANGE_RUNNING", refused.text
        assert fw.add.call_count == 1
    finally:
        gate.set()
    finished, _ = await asyncio.wait({first}, timeout=30)
    assert first in finished
    assert [e.status for e in await _audit(host_id)] == ["started", "applied"], "the outcome is recorded although nobody waited for it"
    again = await _execute(client, host_id, (await _preview(client, host_id, **second_change)).json()["token"], **second_change)
    assert again.status_code == 200, "the lease is given back when the apply task has ended"


@pytest.mark.asyncio
async def test_a_stopped_service_is_never_called_applied_with_lists_loading(client, respx_mock, monkeypatch):
    """P2-18 review L-1: ``loading`` is decided after the check of the service."""
    from app.services import network_kinds_dhcp

    async def no_wait(_s):
        return None

    async def down(_host, _kind):
        return "unbound"
    monkeypatch.setattr(dns, "_pause", no_wait)
    monkeypatch.setattr(network_kinds_dhcp, "service_down", down)
    host_id = await setup(client, respx_mock, "bl60")
    Firewall(respx_mock)
    plan = (await _preview(client, host_id, **ADD)).json()
    done = await _execute(client, host_id, plan["token"], **ADD)
    assert done.status_code == 200, done.text
    assert done.json()["status"] == "applied" and done.json()["verified"] is False and "unbound_not_running" in done.json()["mismatches"]
    rows = await _audit(host_id)
    assert [e.status for e in rows] == ["started", "unverified"] and rows[-1].message == "unbound_not_running"


@pytest.mark.asyncio
async def test_the_lease_of_a_firewall_is_per_firewall_and_never_waits():
    from app.services.network_change_service import network_lease
    one, other = SimpleNamespace(id=uuid_mod.uuid4()), SimpleNamespace(id=uuid_mod.uuid4())
    async with network_lease(one):
        async with network_lease(other):
            pass
        with pytest.raises(Exception) as caught:
            async with network_lease(one):
                pass
        assert caught.value.status_code == 409 and caught.value.detail["code"] == "NETWORK_CHANGE_RUNNING"
    async with network_lease(one):
        pass


@pytest.mark.asyncio
async def test_other_kinds_still_hold_the_policy_lock_for_the_whole_change(client, respx_mock, monkeypatch):
    host_id = await setup(client, respx_mock, "bl53")
    Unbound(respx_mock, default="allow", rows=[])
    _acl_add_mocks(respx_mock)
    plan = (await _preview(client, host_id, **ACL_ADD)).json()
    seen: list = []
    original = client_module.reconfigure_network

    async def watch(host, kind):
        seen.append((kind, await _policy_lock_is_free()))
        return await original(host, kind)
    monkeypatch.setattr(client_module, "reconfigure_network", watch)
    done = await _execute(client, host_id, plan["token"], **ACL_ADD)
    assert done.status_code == 200, done.text
    assert seen == [("dns_acl", False)], "an ordinary change keeps the lock until it is finished"


# ── M1: a message of the firewall never carries a list address ──────────────────────────────────────────────────

SPECIAL = "https://lists.example.test/p/TOK3N;a)b]c|d\"e'f<g>h/ads.txt?k=SEC;R3T"


@pytest.mark.parametrize("text,gone,kept", [
    ("answer: https:\\/\\/lists.example.test\\/p\\/" + TOKEN + "\\/ads.txt failed", [TOKEN, "ads.txt"], ["failed"]),                  # PHP escapes the slashes
    ("answer: {\"url\": \"https:\\\\/\\\\/lists.example.test\\\\/p\\\\/" + TOKEN + "\\\\/a.txt\"}", [TOKEN, "a.txt"], []),   # escaped once more
    (f"bad address ({URL_A}); retry", [TOKEN, "ads.txt"], ["retry"]),
    (f"[{URL_A}]", [TOKEN, "ads.txt"], []),
    ("answer: HTTP://lists.example.test/p/" + TOKEN + "/ads.txt?x=1;y=2),z", [TOKEN, "ads.txt", "y=2", "x=1"], ["answer:"]),
    ("see https://lists.example.test/p/a;SECA and https://lists.example.test/q/b)SECB and https://lists.example.test/r/c]SECC.", ["SECA", "SECB", "SECC"], ["and"]),
    ("see https://lists.example.test/p/a,SECH", ["SECH"], ["see"]),
    ("{\"url\":\"https://lists.example.test/p/SECD\",\"next\":\"keepme\"}", ["SECD"], ["keepme", "next"]),                     # a quotation mark ends it
    ("'https://lists.example.test/p/SECE','keepme'", ["SECE"], ["keepme"]),                                                       # so does an apostrophe
    ("<https://lists.example.test/p/SECF>keepme", ["SECF"], ["keepme"]),                                                          # and an angle bracket
    ("https://lists.example.test/p/SECG keepme", ["SECG"], ["keepme"]),                                                           # and a blank
])
def test_an_escaped_or_odd_url_in_a_message_is_cut_down_too(text, gone, kept):
    out = dns.redact_message("dns_dnsbl", text)
    assert not any(g in out for g in gone) and all(k in out for k in kept) and "lists.example.test" in out, out


def test_known_values_are_removed_in_every_spelling_even_when_the_pattern_would_miss_them():
    value = SPECIAL
    spellings = [value, value.replace("/", "\\/"), json.dumps(value)[1:-1], json.dumps(value)[1:-1].replace("/", "\\/")]
    for form in spellings:
        out = dns.redact_message("dns_dnsbl", f"firewall says: <{form}> is not reachable", [value])
        assert "TOK3N" not in out and "SEC;R3T" not in out and "ads.txt" not in out and "lists.example.test" in out, form


def test_the_known_values_are_the_entries_that_were_sent_and_the_ones_held_before():
    assert dns.sensitive_values("dns_dnsbl", {"lists": f"{URL_A}, {URL_B}"}, {"lists": SPECIAL}, None) == [URL_A, URL_B, SPECIAL]
    assert dns.sensitive_values("dns_acl", {"networks": "192.0.2.0/24"}) == [] and dns.sensitive_values("dns_dnsbl", {}) == []


@pytest.mark.asyncio
async def test_an_echoed_address_with_odd_characters_stays_out_of_the_error_and_the_audit_log(client, respx_mock):
    host_id = await setup(client, respx_mock, "bl54")
    fw = Firewall(respx_mock)
    fields = {**POLICY, "lists": SPECIAL}
    fw.add.mock(return_value=httpx.Response(200, json={"result": "failed", "validations": {"blocklist.lists": f"not reachable: {SPECIAL}"}}))
    plan = (await _preview(client, host_id, kind="dns_dnsbl", action="add", fields=fields)).json()
    done = await _execute(client, host_id, plan["token"], kind="dns_dnsbl", action="add", fields=fields)
    rows = await _audit(host_id)
    assert done.status_code == 502 and "TOK3N" not in done.text and "SEC;R3T" not in done.text
    assert "TOK3N" not in _dump(rows) and "SEC;R3T" not in _dump(rows)


@pytest.mark.asyncio
async def test_an_odd_address_echoed_by_a_failed_apply_stays_out_of_the_error_and_the_audit_log(client, respx_mock):
    host_id = await setup(client, respx_mock, "bl54b")
    fw = Firewall(respx_mock)
    fields = {**POLICY, "lists": SPECIAL}
    fw.apply.mock(return_value=httpx.Response(200, json={"status": "failed", "detail": f"cannot load {SPECIAL}"}))
    plan = (await _preview(client, host_id, kind="dns_dnsbl", action="add", fields=fields)).json()
    done = await _execute(client, host_id, plan["token"], kind="dns_dnsbl", action="add", fields=fields)
    rows = await _audit(host_id)
    assert done.status_code == 502 and done.json()["detail"]["code"] == "NETWORK_APPLY_UNCERTAIN"
    assert [e.status for e in rows] == ["started", "apply_uncertain"]
    for text in (done.text, _dump(rows)):
        assert "TOK3N" not in text and "SEC;R3T" not in text and "ads.txt" not in text


# ── M2: more names the firewall relies on ───────────────────────────────────────────────────────────────────────

LOOP = ipaddress.ip_address("127.0.0.1")


def _forward(domain, enabled=True, kind="forward"):
    return SimpleNamespace(domain=domain, enabled=enabled, kind=kind)


def _net(forwards=(), unavailable=()):
    return SimpleNamespace(dns_forwards=list(forwards), unavailable=list(unavailable))


def _names(monkeypatch, net, rows=None, other=(), host=None):
    async def overrides(_host):
        return {"rows": rows if rows is not None else []}

    async def others(_host):
        return list(other)
    monkeypatch.setattr(dns, "_host_override_rows", overrides)
    monkeypatch.setattr(dns, "_other_list_hosts", others)
    return asyncio.run(dns._dnsbl_known_names(host or SimpleNamespace(base_url=MGMT), net))


def test_the_domains_of_forwards_and_dot_rows_are_known_names(monkeypatch):
    known = _names(monkeypatch, _net([_forward("corp.example.test"), _forward("dot.example.test", kind="dot"), _forward("off.example.test", enabled=False), _forward("")]))
    assert sorted(k.name for k in known) == ["corp.example.test", "dot.example.test"]
    assert dns.dnsbl_hits({"blocklists": "corp.example.test"}, known, None) == {"corp.example.test": None}
    assert dns.dnsbl_hits({"wildcards": "example.test"}, known, None).keys() == {"corp.example.test", "dot.example.test"}


def test_forwards_that_cannot_be_read_make_the_names_unknown(monkeypatch):
    assert _names(monkeypatch, _net(unavailable=["dns_forwards"])) is None
    assert _names(monkeypatch, None) is None, "no inventory at all: nothing is claimed"


def test_the_own_name_and_domain_of_the_firewall_come_from_its_newest_stored_configuration(monkeypatch):
    from app.services import backup_store
    host = SimpleNamespace(base_url=MGMT, id=uuid_mod.uuid4())
    backup_store.save_snapshot(host.id, b"<opnsense><system><hostname>old</hostname><domain>old.test</domain></system></opnsense>")
    time.sleep(0.02)
    backup_store.save_snapshot(host.id, b"<opnsense><system><hostname>gw1</hostname><domain>corp.example.test</domain></system></opnsense>")
    known = _names(monkeypatch, _net(), host=host)
    assert sorted((k.name, k.local) for k in known) == [("corp.example.test", True), ("gw1.corp.example.test", True)]
    assert dns.dnsbl_hits({"blocklists": "gw1.corp.example.test"}, known, None) == {"gw1.corp.example.test": None}
    assert dns.dnsbl_hits({"blocklists": "other.test"}, known, None) == {}
    # a domain of one label is no name of its own, the host name under it is
    time.sleep(0.02)
    backup_store.save_snapshot(host.id, b"<opnsense><system><hostname>gw2</hostname><domain>lan</domain></system></opnsense>")
    assert [(k.name, k.local) for k in _names(monkeypatch, _net(), host=host)] == [("gw2.lan", True)]
    # no copy, or one that cannot be read: nothing to add, and no failure
    assert _names(monkeypatch, _net(), host=SimpleNamespace(base_url=MGMT, id=uuid_mod.uuid4())) == []
    time.sleep(0.02)
    backup_store.save_snapshot(host.id, b"not xml at all")
    assert [k for k in _names(monkeypatch, _net(), host=host) if k.local] == []


def test_the_hosts_the_firewall_downloads_lists_from_are_known_names_of_its_own_lookups(monkeypatch):
    own = dns._list_hosts({"lists": f"{URL_A},{URL_B},https://192.0.2.7/x"}, {"lists": "https://old.example.test/y"})
    assert sorted((k.name, k.local) for k in own) == [("cdn.example.test", True), ("lists.example.test", True), ("old.example.test", True)], "addresses are no names"
    risks: list = []
    dns.assess_dns("dns_dnsbl", "add", {}, {"lists": URL_A, "blocklists": "example.test", "description": "x"}, {"dnsbl_names": [], "own_address": None}, risks, [], [])
    assert [r["code"] for r in risks] == ["dns_dnsbl_hits_known_name"] and risks[0]["params"]["names"] == "lists.example.test", "a policy that blocks its own list host breaks its next download"
    seen = _names(monkeypatch, _net(), other=dns._list_hosts({"lists": URL_B}))
    assert [k.name for k in seen] == ["cdn.example.test"]


def test_a_policy_limited_to_client_networks_does_not_block_the_lookups_of_the_firewall_itself():
    known = [dns._Known("gw1.lan.example", False, True), dns._Known(NAS, False)]
    state = {"blocklists": "lan.example"}
    assert dns.dnsbl_hits({**state, "source_nets": "192.0.2.0/24"}, known, None) == {NAS: (ipaddress.ip_network("192.0.2.0/24"),)}
    assert dns.dnsbl_hits({**state, "source_nets": "127.0.0.0/8"}, known, None).keys() == {"gw1.lan.example", NAS}
    assert dns.dnsbl_hits({**state, "source_nets": "::/0"}, known, None).keys() == {NAS}, "another family does not contain 127.0.0.1"
    assert dns.dnsbl_hits(state, known, None).keys() == {"gw1.lan.example", NAS}, "no client network = every client, 127.0.0.1 too"


def test_a_network_that_cannot_be_read_counts_as_every_client_not_as_nothing():
    assert dns._scope({"source_nets": "192.0.2.0/24,not-a-network"}) is None
    assert dns._scope({"source_nets": "192.0.2.0/24"}) == (ipaddress.ip_network("192.0.2.0/24"),)
    assert dns._scope({}) is None


@pytest.mark.asyncio
async def test_a_policy_that_blocks_the_forward_domain_of_the_firewall_is_a_risk_in_the_flow(client, respx_mock):
    host_id = await setup(client, respx_mock, "bl55")
    Firewall(respx_mock)
    respx_mock.get(f"{MGMT}/api/unbound/settings/search_forward").mock(return_value=httpx.Response(200, json={"rows": [
        {"uuid": "f1", "enabled": "1", "type": "forward", "domain": "corp.example.test", "server": "192.0.2.53", "port": "", "verify": "", "description": "corp"}]}))
    plan = (await _preview(client, host_id, kind="dns_dnsbl", action="add", fields={**POLICY, "blocklists": "corp.example.test"})).json()
    assert [r["code"] for r in plan["risks"]] == ["dns_dnsbl_hits_known_name"] and "corp.example.test" in plan["risks"][0]["params"]["names"]


# ── M3: a single label is no blocklist entry ────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("field,text", [("blocklists", "com"), ("blocklists", "arpa"), ("wildcards", "lan"), ("wildcards", "*.com"), ("allowlists", "lan"),
                                        ("blocklists", "ads.example.test,com")])
def test_a_single_label_is_refused_in_every_domain_field(field, text):
    _bad("dns_dnsbl", {field: text}, field)


@pytest.mark.parametrize("field,text", [("blocklists", "a.co"), ("wildcards", "*.example.test"), ("allowlists", "x.test")])
def test_two_labels_are_enough(field, text):
    dns.validate_dns("dns_dnsbl", {field: text})


# ── L1, L3, L5 ──────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_only_the_read_of_the_apply_waits_long_connecting_and_sending_keep_the_normal_limit(client, respx_mock, monkeypatch):
    host_id = await setup(client, respx_mock, "bl56")
    fw = Firewall(respx_mock)
    plan = (await _preview(client, host_id, **ADD)).json()
    assert (await _execute(client, host_id, plan["token"], **ADD)).status_code == 200
    timeouts = fw.apply.calls.last.request.extensions["timeout"]
    normal = fw.reconfigure.calls.last.request.extensions["timeout"] if fw.reconfigure.called else fw.add.calls.last.request.extensions["timeout"]
    assert timeouts["read"] == client_module.DNSBL_APPLY_TIMEOUT
    assert timeouts["connect"] == normal["connect"] < client_module.DNSBL_APPLY_TIMEOUT and timeouts["write"] == normal["write"] < client_module.DNSBL_APPLY_TIMEOUT


LINK_LOCAL = "169.254." + "1.1"        # a link-local address is the point of the case; built from parts so that the literal is not in the source


@pytest.mark.parametrize("lists,plain,local", [
    ("http://lists.example.test/a.txt", ["lists.example.test"], []),
    ("https://lists.example.test/a.txt", [], []),
    ("https://127.0.0.1/a.txt,https://10.1.2.3:8443/b,https://198.18.0.9/c", [], ["10.1.2.3", "127.0.0.1", "198.18.0.9"]),
    (f"https://localhost/a,https://[::1]/b,http://{LINK_LOCAL}/x", [LINK_LOCAL], [LINK_LOCAL, "::1", "localhost"]),
    ("HTTP://Lists.Example.Test/a.txt", ["lists.example.test"], []),
    ("https://lists.example.test/a,https://cdn.example.test:8443/b", [], []),
    ("https://203.0.113.5/a", [], ["203.0.113.5"]),          # a documentation range counts as private for Python's ipaddress: the warning is about where the list comes from
])
def test_http_and_local_list_hosts_are_a_warning_and_not_a_block(lists, plain, local):
    risks: list = []
    warnings: list = []
    dns.assess_dns("dns_dnsbl", "add", {}, {"lists": lists, "description": "x", "source_nets": "192.0.2.0/24"}, {}, risks, warnings, [])
    by_code = {w["code"]: w["params"] for w in warnings}
    assert (by_code.get("dns_dnsbl_plain_http", {}).get("hosts", "").split(", ") if plain else ["x"]) == (sorted(plain) if plain else ["x"])
    assert (sorted(by_code.get("dns_dnsbl_private_list_host", {}).get("hosts", "").split(", ")) if local else ["x"]) == (sorted(local) if local else ["x"])
    assert ("dns_dnsbl_plain_http" in by_code) is bool(plain) and ("dns_dnsbl_private_list_host" in by_code) is bool(local) and risks == []


@pytest.mark.asyncio
@pytest.mark.parametrize("action,fields,expected", [
    ("add", POLICY, "ads for guests"),
    ("set", {"cache_ttl": "100"}, "ads for guests"),
    ("set", {"description": "renamed"}, "renamed"),
    ("del", {}, "ads for guests"),
])
async def test_the_audit_entry_is_named_after_the_policy(client, respx_mock, action, fields, expected):
    host_id = await setup(client, respx_mock, f"bl57{action}{len(fields)}")
    Firewall(respx_mock)
    change = {"kind": "dns_dnsbl", "action": action, "fields": fields, **({"uuid": "bl-new"} if action != "add" else {})}
    plan = (await _preview(client, host_id, **change)).json()
    assert (await _execute(client, host_id, plan["token"], **change)).status_code == 200
    assert {e.entity_name for e in await _audit(host_id)} == {expected}


@pytest.mark.asyncio
async def test_a_policy_that_blocks_the_list_host_of_another_policy_is_a_risk_in_the_flow(client, respx_mock):
    host_id = await setup(client, respx_mock, "bl58")
    Firewall(respx_mock)          # its policy list holds one policy that downloads from lists.example.test
    plan = (await _preview(client, host_id, kind="dns_dnsbl", action="add", fields={**POLICY, "lists": URL_B, "blocklists": "lists.example.test"})).json()
    assert [r["code"] for r in plan["risks"]] == ["dns_dnsbl_hits_known_name"] and plan["risks"][0]["params"]["names"] == "lists.example.test"


@pytest.mark.asyncio
async def test_a_batch_is_not_run_while_the_lease_of_the_firewall_is_held():
    from app.services import network_batch_service
    from app.services.network_change_service import network_lease
    host = SimpleNamespace(id=uuid_mod.uuid4())
    async with network_lease(host):
        with pytest.raises(Exception) as caught:
            await network_batch_service.execute_leased(None, host, None)
        assert caught.value.status_code == 409 and caught.value.detail["code"] == "NETWORK_CHANGE_RUNNING"


def test_an_override_list_that_cannot_be_read_makes_the_names_unknown(monkeypatch):
    async def broken(_host):
        raise dns.OpnsenseAPIError("down")

    async def none(_host):
        return []
    monkeypatch.setattr(dns, "_host_override_rows", broken)
    monkeypatch.setattr(dns, "_other_list_hosts", none)
    assert asyncio.run(dns._dnsbl_known_names(SimpleNamespace(base_url=MGMT), _net())) is None


def test_the_list_hosts_of_the_other_policies_count_only_when_they_are_switched_on_and_are_best_effort(monkeypatch):
    rows = [{"enabled": "1", "lists": URL_A}, {"enabled": "0", "lists": "https://off.example.test/x"}, {"lists": URL_B}, "junk"]

    async def search(_host, kind):
        assert kind == "dns_dnsbl"
        return rows
    monkeypatch.setattr(dns.opnsense_client, "search_network_objects", search)
    assert sorted(k.name for k in asyncio.run(dns._other_list_hosts(None))) == ["cdn.example.test", "lists.example.test"]

    async def broken(_host, kind):
        raise dns.OpnsenseAPIError("down")
    monkeypatch.setattr(dns.opnsense_client, "search_network_objects", broken)
    assert asyncio.run(dns._other_list_hosts(None)) == [], "a list that cannot be read adds nothing and breaks nothing"
