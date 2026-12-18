"""1.44 Phase 2, P2-17: DNS write II, the Unbound settings (kind `unbound_settings`, one object per firewall, only `set`).

The firewall is the `Unbound` mock of test_dns_write.py: its settings answer follows what is posted (only the posted paths change, as live L-B1 showed).
The ACL guard of `acls.default_action` is tested with the access lists in test_dns_write.py; here the other rules, the whitelist and the wire form."""
import httpx
import pytest

from app.services import network_change_service as svc
from app.services import network_kinds_dns as dns
from tests.test_dns_write import MGMT, NAMED, Unbound, codes, setup
from tests.test_network_changes import (  # noqa: F401
    PAIR, _audit, _execute, _pair, _preview, _syncs, _url, opnexus_seen,
)

WHITELIST = {
    "general.dnssec", "general.regdhcp", "general.regdhcpstatic", "general.regdhcpdomain",
    "advanced.hideidentity", "advanced.hideversion", "advanced.prefetch", "advanced.prefetchkey", "advanced.dnssecstripped",
    "advanced.privateaddress", "advanced.privatedomain", "advanced.insecuredomain", "advanced.logqueries", "advanced.logreplies",
    "acls.default_action", "forwarding.enabled",
}


def change(**fields):
    return {"kind": "unbound_settings", "action": "set", "fields": fields}


def test_the_whitelist_is_exactly_the_one_of_the_plan():
    """The 16 fields of 1.44 are still in; 1.46 S1 added 40 (tests/test_dns_settings_s1s2.py holds the literal list)."""
    assert WHITELIST < svc.FIELDS["unbound_settings"] and len(svc.FIELDS["unbound_settings"]) == 56


@pytest.mark.asyncio
@pytest.mark.parametrize("path", ["general.enabled", "general.port", "general.active_interface", "general.outgoing_interface",
                                  "acls.acl", "dnsbl.blocklist", "dots.dot", "hosts.host", "aliases.alias", "general", "forwarding"])
async def test_core_switches_are_not_writable(client, respx_mock, path):
    host_id = await setup(client, respx_mock, "us0")
    fw = Unbound(respx_mock)
    resp = await _preview(client, host_id, **change(**{path: "1"}))
    assert resp.status_code == 422 and resp.json()["detail"]["code"] == "NETWORK_FIELD_INVALID" and resp.json()["detail"]["params"]["field"] == path[:40]
    assert not fw.set.called and not fw.backup.called


@pytest.mark.asyncio
async def test_a_change_posts_only_the_named_paths_nested_and_applies_with_reconfigure(client, respx_mock):
    host_id = await setup(client, respx_mock, "us1")
    fw = Unbound(respx_mock, extra={"advanced.insecuredomain": ""})
    fields = {"general.dnssec": "1", "advanced.hideidentity": "1", "advanced.hideversion": "1", "advanced.insecuredomain": "a.example.test,b.example.test",
              "general.regdhcpdomain": "lab.example.test"}
    plan = (await _preview(client, host_id, **change(**fields))).json()
    assert {c["field"] for c in plan["changes"]} == set(fields) and plan["can_execute"] is True
    assert codes(plan["risks"]) == ["dns_dnssec_exempt_domains"], "G4 fix: DNSSEC is no longer checked for the two domains"
    done = await _execute(client, host_id, plan["token"], ack=True, risks=codes(plan["risks"]), **change(**fields))
    assert done.status_code == 200 and done.json()["verified"] is True and done.json()["mismatches"] == [], done.text
    assert fw.posted == [{"unbound": {"general": {"dnssec": "1", "regdhcpdomain": "lab.example.test"},
                                      "advanced": {"hideidentity": "1", "hideversion": "1", "insecuredomain": "a.example.test,b.example.test"}}}]
    assert fw.reconfigure.called, "the settings take effect with the apply call only (live L-B1)"
    assert not [c for c in respx_mock.calls if "reconfigure_general" in str(c.request.url)], "reconfigure_general also restarts DHCP: not used (UNCHECKED P4)"
    assert [e.status for e in await _audit(host_id)] == ["started", "applied"]


@pytest.mark.asyncio
async def test_before_and_the_audit_hold_only_whitelisted_paths(client, respx_mock):
    host_id = await setup(client, respx_mock, "us2")
    Unbound(respx_mock)
    plan = (await _preview(client, host_id, **change(**{"advanced.hideidentity": "1"}))).json()
    assert [c["field"] for c in plan["changes"]] == ["advanced.hideidentity"]
    done = await _execute(client, host_id, plan["token"], **change(**{"advanced.hideidentity": "1"}))
    assert done.status_code == 200
    started = (await _audit(host_id))[0]
    assert set(started.details["before"]) <= set(svc.FIELDS["unbound_settings"]) and started.details["before"]["advanced.hideidentity"] == "0"
    assert set(started.details["after"]) == {"advanced.hideidentity"}


@pytest.mark.asyncio
async def test_a_change_the_firewall_did_not_keep_is_unverified(client, respx_mock):
    host_id = await setup(client, respx_mock, "us3")
    fw = Unbound(respx_mock)
    fw.set.mock(return_value=httpx.Response(200, json={"result": "saved"}))        # says saved, keeps nothing
    plan = (await _preview(client, host_id, **change(**{"general.dnssec": "1"}))).json()
    done = await _execute(client, host_id, plan["token"], **change(**{"general.dnssec": "1"}))
    assert done.status_code == 200 and done.json()["verified"] is False and done.json()["mismatches"] == ["general.dnssec"]
    assert [e.status for e in await _audit(host_id)] == ["started", "unverified"]


@pytest.mark.asyncio
async def test_only_set_without_a_uuid(client, respx_mock):
    host_id = await setup(client, respx_mock, "us4")
    Unbound(respx_mock)
    for action in ("add", "del"):
        resp = await _preview(client, host_id, kind="unbound_settings", action=action, fields={})
        assert resp.status_code == 422 and resp.json()["detail"]["code"] == "NETWORK_ACTION_INVALID"
    resp = await _preview(client, host_id, **change(**{"general.dnssec": "1"}), uuid="abc")
    assert resp.status_code == 422


# ── the rules ────────────────────────────────────────────────────────────────────────────────────────────────────

PRIVATE = "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"


@pytest.mark.asyncio
async def test_an_empty_list_of_private_ranges_is_refused_before_the_firewall_is_asked(client, respx_mock):
    # live LBC-5: OPNsense 26.7.10 answers "A value is required." to an empty privateaddress, so the preview says so (422) instead of letting it fail at execute
    host_id = await setup(client, respx_mock, "us5")
    fw = Unbound(respx_mock, extra={"advanced.privateaddress": PRIVATE})
    for empty in ("", "  ", " , "):
        resp = await _preview(client, host_id, **change(**{"advanced.privateaddress": empty}))
        assert resp.status_code == 422 and resp.json()["detail"]["code"] == "NETWORK_FIELD_INVALID", empty
        assert resp.json()["detail"]["params"]["field"] == "advanced.privateaddress"
    assert not fw.set.called
    other = (await _preview(client, host_id, **change(**{"advanced.hideidentity": "1"}))).json()
    assert other["risks"] == [], "a change that does not name the field cannot clear it"


@pytest.mark.asyncio
async def test_a_list_that_covers_no_private_range_any_more_is_a_risk(client, respx_mock):
    # live LBC-5: 16 default entries -> "0.0.0.0/8" was accepted by the firewall and flagged by nothing
    host_id = await setup(client, respx_mock, "us5b")
    Unbound(respx_mock, extra={"advanced.privateaddress": PRIVATE + ",0.0.0.0/8"})      # the firewall's own default list holds 0.0.0.0/8, so it is not an added range
    plan = (await _preview(client, host_id, **change(**{"advanced.privateaddress": "0.0.0.0/8"}))).json()
    assert codes(plan["risks"]) == ["dns_rebind_off"] and plan["requires_acknowledgement"] is True


@pytest.mark.asyncio
async def test_taking_a_usual_private_range_out_is_a_risk_that_names_it(client, respx_mock):
    host_id = await setup(client, respx_mock, "us5c")
    Unbound(respx_mock, extra={"advanced.privateaddress": PRIVATE + ",192.0.2.0/24"})
    plan = (await _preview(client, host_id, **change(**{"advanced.privateaddress": "10.0.0.0/8"}))).json()
    assert codes(plan["risks"]) == ["dns_rebind_weakened"] and plan["requires_acknowledgement"] is True
    assert plan["risks"][0]["params"] == {"ranges": "172.16.0.0/12, 192.168.0.0/16", "count": 2}
    same = (await _preview(client, host_id, **change(**{"advanced.privateaddress": "192.168.0.0/16,172.16.0.0/12,10.0.0.0/8,192.0.2.0/24"}))).json()
    assert same["risks"] == [], "a longer list, in another order, loses nothing"
    wider = (await _preview(client, host_id, **change(**{"advanced.privateaddress": "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fc00::/7"}))).json()
    assert wider["risks"] == []


@pytest.mark.asyncio
async def test_a_wider_entry_still_covers_the_range_it_replaces(client, respx_mock):
    host_id = await setup(client, respx_mock, "us5d")
    Unbound(respx_mock, extra={"advanced.privateaddress": PRIVATE + ",fc00::/8,fd00::/8"})
    plan = (await _preview(client, host_id, **change(**{"advanced.privateaddress": PRIVATE + ",fc00::/7"}))).json()
    assert plan["risks"] == [], "fc00::/7 covers fc00::/8 and fd00::/8"


@pytest.mark.asyncio
async def test_a_list_that_was_already_weak_raises_no_risk(client, respx_mock):
    host_id = await setup(client, respx_mock, "us6")
    Unbound(respx_mock, extra={"advanced.privateaddress": "0.0.0.0/8"})
    plan = (await _preview(client, host_id, **change(**{"advanced.privateaddress": "192.0.2.0/24", "advanced.hideidentity": "1"}))).json()
    assert not {"dns_rebind_off", "dns_rebind_weakened"} & set(codes(plan["risks"]))


@pytest.mark.asyncio
async def test_private_ranges_can_be_restored_and_are_verified_in_any_order(client, respx_mock):
    host_id = await setup(client, respx_mock, "us7")
    fw = Unbound(respx_mock, extra={"advanced.privateaddress": ""})
    sent = "192.168.0.0/16,10.0.0.0/8,172.16.0.0/12"
    plan = (await _preview(client, host_id, **change(**{"advanced.privateaddress": sent}))).json()
    assert plan["risks"] == [] and plan["changes"] == [{"field": "advanced.privateaddress", "before": "", "after": sent}]
    done = await _execute(client, host_id, plan["token"], **change(**{"advanced.privateaddress": sent}))
    assert done.status_code == 200 and done.json()["verified"] is True, done.text       # the firewall reads it back in ITS order
    assert fw.posted == [{"unbound": {"advanced": {"privateaddress": sent}}}]


@pytest.mark.asyncio
async def test_dnssec_on_warns_about_the_upstream_and_names_the_system_forwarding(client, respx_mock):
    host_id = await setup(client, respx_mock, "us8")
    Unbound(respx_mock)
    on = (await _preview(client, host_id, **change(**{"general.dnssec": "1"}))).json()
    assert {"code": "dns_dnssec_upstream", "params": {}} in on["warnings"] and "dns_dnssec_forwarding" not in codes(on["warnings"])
    both = (await _preview(client, host_id, **change(**{"general.dnssec": "1", "forwarding.enabled": "1"}))).json()
    assert "dns_dnssec_forwarding" in codes(both["risks"]) and "dns_dnssec_upstream" not in codes(both["warnings"]) and both["requires_acknowledgement"] is True
    assert "dns_forwarding_switch" in codes(both["risks"])
    assert "dns_rebind_off" not in codes(on["risks"]), "a change that does not name the private ranges does not clear them"
    off = (await _preview(client, host_id, **change(**{"general.dnssec": "0", "advanced.hideidentity": "1"}))).json()
    assert not {"dns_dnssec_upstream", "dns_dnssec_forwarding"} & set(codes(off["warnings"]) + codes(off["risks"])), "nothing to warn about when it is already off / stays off"


@pytest.mark.asyncio
async def test_dnssec_that_is_already_on_does_not_warn_again(client, respx_mock):
    host_id = await setup(client, respx_mock, "us9")
    Unbound(respx_mock, extra={"general.dnssec": "1"})
    plan = (await _preview(client, host_id, **change(**{"general.dnssec": "1", "advanced.hideidentity": "1"}))).json()
    assert not {"dns_dnssec_upstream", "dns_dnssec_forwarding"} & set(codes(plan["warnings"]) + codes(plan["risks"]))


@pytest.mark.asyncio
async def test_query_logging_on_names_the_privacy_and_off_does_not(client, respx_mock):
    host_id = await setup(client, respx_mock, "us10")
    Unbound(respx_mock, extra={"advanced.logreplies": "1"})
    for field in ("advanced.logqueries", "advanced.logreplies"):
        plan = (await _preview(client, host_id, **change(**{field: "1", "advanced.hideidentity": "1"}))).json()
        assert ("dns_query_logging_privacy" in codes(plan["warnings"])) is (field == "advanced.logqueries"), "logreplies was already on: nothing newly switched on"
    off = (await _preview(client, host_id, **change(**{"advanced.logreplies": "0"}))).json()
    assert "dns_query_logging_privacy" not in codes(off["warnings"])
    both = (await _preview(client, host_id, **change(**{"advanced.logqueries": "1"}))).json()
    assert codes(both["warnings"]).count("dns_query_logging_privacy") == 1 and both["requires_acknowledgement"] is False, "a warning, never a gate"


@pytest.mark.asyncio
async def test_reply_logging_on_names_the_privacy_too(client, respx_mock):
    host_id = await setup(client, respx_mock, "us10b")
    Unbound(respx_mock)
    plan = (await _preview(client, host_id, **change(**{"advanced.logreplies": "1"}))).json()
    assert codes(plan["warnings"]).count("dns_query_logging_privacy") == 1 and plan["requires_acknowledgement"] is False


@pytest.mark.asyncio
async def test_system_forwarding_is_an_unclear_change(client, respx_mock):
    host_id = await setup(client, respx_mock, "us11")
    Unbound(respx_mock)
    plan = (await _preview(client, host_id, **change(**{"forwarding.enabled": "1"}))).json()
    assert codes(plan["risks"]) == ["dns_forwarding_switch"] and plan["requires_acknowledgement"] is True
    same = (await _preview(client, host_id, **change(**{"forwarding.enabled": "0", "advanced.hideidentity": "1"}))).json()
    assert "dns_forwarding_switch" not in codes(same["risks"])


@pytest.mark.asyncio
async def test_regdhcpstatic_says_that_new_reservations_resolve_after_the_apply(client, respx_mock):
    host_id = await setup(client, respx_mock, "us12")
    Unbound(respx_mock)
    plan = (await _preview(client, host_id, **change(**{"general.regdhcpstatic": "1"}))).json()
    assert "dns_regdhcpstatic_applied" in codes(plan["warnings"])
    quiet = (await _preview(client, host_id, **change(**{"general.regdhcpstatic": "0", "advanced.hideidentity": "1"}))).json()
    assert "dns_regdhcpstatic_applied" not in codes(quiet["warnings"])


@pytest.mark.asyncio
async def test_every_change_says_that_unbound_restarts(client, respx_mock):
    host_id = await setup(client, respx_mock, "us13")
    Unbound(respx_mock)
    plan = (await _preview(client, host_id, **change(**{"advanced.prefetch": "1"}))).json()
    assert codes(plan["warnings"]) == ["dns_unbound_settings_restart"] and plan["risks"] == [] and plan["can_execute"] is True


@pytest.mark.asyncio
async def test_a_change_to_a_default_action_runs_the_acl_guard_and_the_others_do_not(client, respx_mock):
    host_id = await setup(client, respx_mock, "us14")
    fw = Unbound(respx_mock, default="allow", rows=[])
    plain = (await _preview(client, host_id, **change(**{"advanced.hideidentity": "1"}))).json()
    assert "dns_acl_cuts_networks" not in codes(plain["risks"])
    cut = (await _preview(client, host_id, **change(**{"acls.default_action": "refuse"}))).json()
    assert codes(cut["risks"]) == ["dns_acl_cuts_networks"]
    same = (await _preview(client, host_id, **change(**{"acls.default_action": "allow", "advanced.hideidentity": "1"}))).json()
    assert "dns_acl_cuts_networks" not in codes(same["risks"])
    del fw


@pytest.mark.asyncio
async def test_a_change_that_leaves_the_default_action_alone_does_not_read_the_access_lists(client, respx_mock):
    host_id = await setup(client, respx_mock, "us14b")
    Unbound(respx_mock, rows_status=500)             # the access lists cannot be read: a change that looks at them would be called strict
    plain = (await _preview(client, host_id, **change(**{"advanced.hideidentity": "1"}))).json()
    assert "dns_acl_state_unknown" not in codes(plain["risks"]) and plain["can_execute"] is True
    asked = (await _preview(client, host_id, **change(**{"acls.default_action": "deny"}))).json()
    assert "dns_acl_state_unknown" in codes(asked["risks"])


# ── firewall, sync, rights ───────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_on_a_firewall_entered_by_name_every_settings_change_needs_the_confirmation(client, respx_mock):
    host_id = await setup(client, respx_mock, "us15", base=NAMED)
    Unbound(respx_mock, base=NAMED)
    plan = (await _preview(client, host_id, **change(**{"advanced.hideidentity": "1"}))).json()
    assert codes(plan["risks"]) == ["hostname_dns_unclear"] and plan["requires_acknowledgement"] is True
    refused = await _execute(client, host_id, plan["token"], **change(**{"advanced.hideidentity": "1"}))
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "NETWORK_ACK_REQUIRED"


@pytest.mark.asyncio
async def test_unbound_settings_on_the_sync_receiver_are_blocked_and_nothing_is_written(client, respx_mock):
    ids = await _pair(client, respx_mock, "usr")
    _syncs(respx_mock, PAIR["a"], "dnsresolver")
    fw = Unbound(respx_mock, base=PAIR["b"])
    plan = (await _preview(client, ids["b"], **change(**{"general.dnssec": "1"}))).json()
    assert codes(plan["blocks"]) == ["dns_ha_sync_target"] and plan["can_execute"] is False and plan["ha_sync"]["role"] == "receiver"
    refused = await _execute(client, ids["b"], plan["token"], ack=True, **change(**{"general.dnssec": "1"}))
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "NETWORK_CHANGE_BLOCKED" and not fw.set.called and not fw.backup.called


@pytest.mark.asyncio
async def test_the_source_of_the_sync_may_change_its_settings(client, respx_mock):
    ids = await _pair(client, respx_mock, "uss")
    _syncs(respx_mock, PAIR["a"], "dnsresolver")
    Unbound(respx_mock, base=PAIR["a"])
    plan = (await _preview(client, ids["a"], **change(**{"general.dnssec": "1"}))).json()
    assert plan["blocks"] == [] and plan["ha_sync"]["role"] == "source"


@pytest.mark.asyncio
async def test_without_the_right_to_apply_unbound_nothing_is_written(client, respx_mock):
    host_id = await setup(client, respx_mock, "us16")
    fw = Unbound(respx_mock)
    respx_mock.get(_url("/unbound/service/status")).mock(return_value=httpx.Response(403, json={}))
    plan = (await _preview(client, host_id, **change(**{"general.dnssec": "1"}))).json()
    assert codes(plan["blocks"]) == ["dns_apply_right_missing"] and plan["can_execute"] is False
    refused = await _execute(client, host_id, plan["token"], **change(**{"general.dnssec": "1"}))
    assert refused.status_code == 409 and not fw.set.called and not fw.backup.called


@pytest.mark.asyncio
async def test_the_firewall_refusing_the_save_ends_as_rejected_and_is_not_applied(client, respx_mock):
    host_id = await setup(client, respx_mock, "us17")
    fw = Unbound(respx_mock)
    fw.set.mock(return_value=httpx.Response(200, json={"result": "failed", "validations": {"unbound.general.dnssec": "invalid"}}))
    plan = (await _preview(client, host_id, **change(**{"general.dnssec": "1"}))).json()
    done = await _execute(client, host_id, plan["token"], **change(**{"general.dnssec": "1"}))
    assert done.status_code == 502 and done.json()["detail"]["code"] == "UPSTREAM_REJECTED"
    assert [e.status for e in await _audit(host_id)] == ["started", "rejected"] and not fw.reconfigure.called


# ══ Opus review of P2-17: M2 (public ranges), M5 (DNSSEC with a forward-everything upstream) ═════════════════════════

@pytest.mark.parametrize("before,after,expected", [
    ("", "10.0.0.0/8", []),
    ("", "10.0.0.0/8,192.168.0.0/16,172.16.0.0/12,fc00::/7,fe80::/10,100.64.0.0/10,169.254.0.0/16,127.0.0.0/8,::1/128", []),
    ("", "0.0.0.0/0", ["0.0.0.0/0"]),
    ("", "::/0", ["::/0"]),
    ("", "10.0.0.0/7", ["10.0.0.0/7"]),                      # wider than /8 and around a private block
    ("", "192.0.2.0/24", ["192.0.2.0/24"]),                  # a range that is not private at all
    ("", "10.1.0.0/16,198.51.100.0/24", ["198.51.100.0/24"]),
    ("192.0.2.0/24", "192.0.2.0/24", []),                    # already in the list: not added now
    ("0.0.0.0/0", "0.0.0.0/0,10.0.0.0/8", []),
    ("", "2001:db8::/32", ["2001:db8::/32"]),
])
def test_public_ranges_added_to_the_rebind_protection(before, after, expected):
    assert dns._public_ranges({"advanced.privateaddress": before}, {"advanced.privateaddress": after}) == expected


@pytest.mark.asyncio
async def test_a_range_that_is_not_private_is_a_risk_that_needs_the_confirmation(client, respx_mock):
    host_id = await setup(client, respx_mock, "us20")
    Unbound(respx_mock, extra={"advanced.privateaddress": PRIVATE})
    wide = (await _preview(client, host_id, **change(**{"advanced.privateaddress": PRIVATE + ",0.0.0.0/0"}))).json()
    assert codes(wide["risks"]) == ["dns_private_range_public"] and wide["requires_acknowledgement"] is True
    assert wide["risks"][0]["params"] == {"ranges": "0.0.0.0/0", "count": 1}
    refused = await _execute(client, host_id, wide["token"], **change(**{"advanced.privateaddress": PRIVATE + ",0.0.0.0/0"}))
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "NETWORK_ACK_REQUIRED"
    fine = (await _preview(client, host_id, **change(**{"advanced.privateaddress": PRIVATE + ",100.64.0.0/10"}))).json()
    assert fine["risks"] == []
    unchanged = (await _preview(client, host_id, **change(**{"advanced.hideidentity": "1"}))).json()
    assert unchanged["risks"] == []


@pytest.mark.asyncio
async def test_a_long_list_of_private_ranges_can_be_sent_and_read_back(client, respx_mock):
    host_id = await setup(client, respx_mock, "us21")
    default = "10.0.0.0/8,127.0.0.0/8,169.254.0.0/16,172.16.0.0/12,192.168.0.0/16,::1/128,fc00::/7,fd00::/8,fe80::/10,100.64.0.0/10,10.1.0.0/16,10.2.0.0/16"
    sent = default + "," + ",".join(f"10.{i}.0.0/16" for i in range(10, 30))
    assert len(sent) > 255
    fw = Unbound(respx_mock, extra={"advanced.privateaddress": default})
    plan = (await _preview(client, host_id, **change(**{"advanced.privateaddress": sent}))).json()
    assert plan["can_execute"] is True and plan["risks"] == []
    done = await _execute(client, host_id, plan["token"], **change(**{"advanced.privateaddress": sent}))
    assert done.status_code == 200 and done.json()["verified"] is True, done.text
    assert fw.posted == [{"unbound": {"advanced": {"privateaddress": sent}}}]


def _forward_row(domain, enabled="1"):
    return {"uuid": "f1", "enabled": enabled, "domain": domain, "server": "192.0.2.53", "port": "53"}


@pytest.mark.asyncio
@pytest.mark.parametrize("forwards,dots,forwarding,risk", [
    ([], [], "0", False),                                           # nothing takes every name
    ([_forward_row("corp.example.test")], [], "0", False),          # a forward for one domain
    ([_forward_row("")], [], "0", True),                            # a forward without a domain takes every name
    ([], [_forward_row("")], "0", True),                            # ... also a DoT row
    ([_forward_row("", enabled="0")], [], "0", False),              # switched off
    ([], [], "1", True),                                            # the system forwarding
])
async def test_dnssec_with_an_upstream_that_takes_every_name_is_a_risk(client, respx_mock, forwards, dots, forwarding, risk):
    host_id = await setup(client, respx_mock, f"us22{len(forwards)}{len(dots)}{forwarding}{int(risk)}")
    Unbound(respx_mock, forwards=forwards, dots=dots, extra={"forwarding.enabled": forwarding})
    plan = (await _preview(client, host_id, **change(**{"general.dnssec": "1"}))).json()
    assert ("dns_dnssec_forwarding" in codes(plan["risks"])) is risk
    assert ("dns_dnssec_upstream" in codes(plan["warnings"])) is not risk
    assert plan["requires_acknowledgement"] is risk


@pytest.mark.asyncio
async def test_dnssec_with_forwards_that_cannot_be_read_is_judged_on_the_strict_side(client, respx_mock):
    host_id = await setup(client, respx_mock, "us23")
    Unbound(respx_mock)
    respx_mock.get(f"{MGMT}/api/unbound/settings/search_forward").mock(return_value=httpx.Response(500, json={}))
    plan = (await _preview(client, host_id, **change(**{"general.dnssec": "1"}))).json()
    assert "dns_dnssec_forwarding" in codes(plan["risks"])


def test_the_forwards_come_from_the_inventory_of_the_change_and_an_unreadable_part_counts_as_unknown():
    from app.schemas.network import HostNetwork, NetDnsForward

    def inventory(forwards, unavailable=()):
        return HostNetwork(host_id="h", host_name="n", interfaces=[], vlans=[], vips=[], gateways=[], routes=[], dns_forwards=forwards,
                           management_device=None, can_configure_interfaces=True, unavailable=list(unavailable))

    def fwd(domain, enabled=True, kind="forward"):
        return NetDnsForward(uuid="f", kind=kind, enabled=enabled, domain=domain, server="192.0.2.53", port="53", verify="", description="")
    assert dns._forward_all(inventory([])) is False
    assert dns._forward_all(inventory([fwd("corp.example.test")])) is False
    assert dns._forward_all(inventory([fwd("")])) is True and dns._forward_all(inventory([fwd(" ", kind="dot")])) is True
    assert dns._forward_all(inventory([fwd("", enabled=False)])) is False
    assert dns._forward_all(inventory([], ["dns_forwards"])) is None and dns._forward_all(None) is None


@pytest.mark.asyncio
@pytest.mark.parametrize("status,verified,mismatches", [("running", True, []), ("stopped", False, ["unbound_not_running"])])
async def test_after_a_settings_change_unbound_must_still_run(client, respx_mock, status, verified, mismatches):
    host_id = await setup(client, respx_mock, f"us25{status}")
    Unbound(respx_mock)
    plan = (await _preview(client, host_id, **change(**{"advanced.hideidentity": "1"}))).json()
    respx_mock.get(f"{MGMT}/api/unbound/service/status").mock(return_value=httpx.Response(200, json={"status": status}))
    done = await _execute(client, host_id, plan["token"], ack=True, **change(**{"advanced.hideidentity": "1"}))
    assert done.status_code == 200 and done.json()["verified"] is verified and done.json()["mismatches"] == mismatches, done.text
    assert [e.status for e in await _audit(host_id)] == (["started", "applied"] if verified else ["started", "unverified"])


@pytest.mark.asyncio
async def test_a_preview_with_nothing_to_change_does_not_announce_a_restart(client, respx_mock):
    """Live 1.44 (LD-5): an unchanged `privateaddress` list gave `changes: 0`, `can_execute: false` and still "Unbound restarts"."""
    host_id = await setup(client, respx_mock, "us-ld5")
    Unbound(respx_mock, extra={"advanced.privateaddress": PRIVATE})
    quiet = (await _preview(client, host_id, **change(**{"advanced.privateaddress": PRIVATE}))).json()
    assert quiet["changes"] == [] and quiet["can_execute"] is False and quiet["warnings"] == []
    mixed = (await _preview(client, host_id, **change(**{"advanced.privateaddress": PRIVATE, "advanced.prefetch": "1"}))).json()
    assert codes(mixed["warnings"]) == ["dns_unbound_settings_restart"] and [c["field"] for c in mixed["changes"]] == ["advanced.prefetch"]


# ══ G4 fix (A L-4): the weakening of the rebind and DNSSEC protection is named, in every direction ═══════════════════════════

@pytest.mark.asyncio
async def test_domains_added_to_the_rebind_exemption_or_the_dnssec_exemption_are_a_risk(client, respx_mock):
    host_id = await setup(client, respx_mock, "g4l4a")
    fw = Unbound(respx_mock)
    for field, name in (("privatedomain", "corp.example.test"), ("insecuredomain", "lab.example.test")):          # tokenizer fields: the entries the firewall already holds
        fw.state["unbound"]["advanced"][field] = {name: {"value": name, "selected": 1}}
    plan = (await _preview(client, host_id, **change(**{"advanced.privatedomain": "corp.example.test, COM,other.example.test"}))).json()
    assert codes(plan["risks"]) == ["dns_rebind_exempt_domains"] and plan["requires_acknowledgement"] is True
    assert plan["risks"][0]["params"] == {"domains": "com, other.example.test", "count": 2}, "only the new ones, without case"
    plan = (await _preview(client, host_id, **change(**{"advanced.insecuredomain": "lab.example.test,test"}))).json()
    assert codes(plan["risks"]) == ["dns_dnssec_exempt_domains"] and plan["risks"][0]["params"] == {"domains": "test", "count": 1}
    same = (await _preview(client, host_id, **change(**{"advanced.privatedomain": "corp.example.test", "advanced.insecuredomain": "LAB.example.test"}))).json()
    assert same["risks"] == [], "the same lists, spelled differently"
    fewer = (await _preview(client, host_id, **change(**{"advanced.privatedomain": "", "advanced.insecuredomain": ""}))).json()
    assert fewer["risks"] == [], "a shorter list only protects more"
    other = (await _preview(client, host_id, **change(**{"advanced.hideidentity": "1"}))).json()
    assert other["risks"] == [], "a change that does not name the lists cannot add to them"


@pytest.mark.asyncio
async def test_switching_dnssec_or_its_hardening_off_is_a_risk_and_on_is_not(client, respx_mock):
    host_id = await setup(client, respx_mock, "g4l4b")
    Unbound(respx_mock, extra={"general.dnssec": "1", "advanced.dnssecstripped": "1"})
    one = (await _preview(client, host_id, **change(**{"general.dnssec": "0"}))).json()
    assert codes(one["risks"]) == ["dns_dnssec_weakened"] and one["risks"][0]["params"] == {"settings": "general.dnssec"} and one["requires_acknowledgement"] is True
    both = (await _preview(client, host_id, **change(**{"general.dnssec": "0", "advanced.dnssecstripped": "0"}))).json()
    assert both["risks"][0]["params"] == {"settings": "general.dnssec, advanced.dnssecstripped"}
    hardening = (await _preview(client, host_id, **change(**{"advanced.dnssecstripped": "0"}))).json()
    assert codes(hardening["risks"]) == ["dns_dnssec_weakened"] and hardening["risks"][0]["params"] == {"settings": "advanced.dnssecstripped"}
    kept = (await _preview(client, host_id, **change(**{"general.dnssec": "1", "advanced.hideidentity": "1"}))).json()
    assert "dns_dnssec_weakened" not in codes(kept["risks"])
    off = await setup(client, respx_mock, "g4l4c", base=NAMED)
    Unbound(respx_mock, base=NAMED, extra={"general.dnssec": "0", "advanced.dnssecstripped": "0"})
    assert "dns_dnssec_weakened" not in codes((await _preview(client, off, **change(**{"general.dnssec": "0"}))).json()["risks"]), "already off: nothing is lowered"
