"""R20 WP2: the management check of the finished set-up (G-BP, ``rule_management_guard_service.check_bundle``).

An alias and a rule that lock the way in only TOGETHER are found; a harmless pair is not; what cannot be decided stays a hint ("unknown").
The chain is also pinned against the single checks it is built from: a plan of one kind must answer what the single check answers."""
import copy
import uuid

import httpx
import pytest

from app.database import SessionLocal
from app.models.host import OpnsenseHost
from app.models.rule import FirewallRule
from app.services import management_guard, opnsense_client, rule_management_guard_service as guard
from app.services.rule_analysis import context as ctx_mod
from tests.test_blueprint_preview import _alias_row, _fw, _rule_row, ADMIN_PC, NEW
from tests.test_rule_analysis import FIXTURE
from tests.test_rules import _create_host

Plan = guard.BundlePlan
LAN_ALLOW = "fccf1b9d-2461-43d6-938f-2c3c39b3ddee"        # "Default allow LAN to any rule": what lets the admin PC in


@pytest.fixture(autouse=True)
def _fresh(monkeypatch):
    ctx_mod.clear_cache()
    opnsense_client._last_write.clear()

    async def seen_from(host):
        return ADMIN_PC
    monkeypatch.setattr(opnsense_client, "own_source_address", seen_from)
    yield
    ctx_mod.clear_cache()


def _alias(name, content, type_="network"):
    return {"enabled": "1", "name": name, "type": type_, "content": content, "description": ""}


def _rule(source, *, action="block", placement="top", interface="lan", destination="any", description="bundle rule"):
    return {"enabled": "1", "action": action, "quick": "1", "interface": interface, "direction": "in", "ipprotocol": "inet", "protocol": "any",
            "source_net": source, "source_port": "", "destination_net": destination, "destination_port": "", "description": description, "log": "0",
            "placement": placement}


async def _host(client, respx_mock, **fw):
    _fw(respx_mock, **fw)
    created = await _create_host(client, "fresh", NEW)
    async with SessionLocal() as db:
        return await db.get(OpnsenseHost, uuid.UUID(created["id"]))


async def _risk(host, plan, *, fresh=False):
    async with SessionLocal() as db:
        return (await guard.check_bundle(db, host, plan, fresh=fresh))["risk"]


@pytest.mark.asyncio
async def test_an_alias_and_a_rule_that_block_only_together_are_found(client, respx_mock):
    host = await _host(client, respx_mock)
    admins = _alias("ADMINS", ADMIN_PC, "host")
    block = _rule("ADMINS")                       # in front of "Default allow LAN to any": the admin PC would be blocked
    assert await _risk(host, Plan(aliases=[admins])) == "none"                       # an alias nobody uses can not lock anything
    assert await _risk(host, Plan(rules=[block])) != "blocks"                        # the rule alone names an alias nobody has made yet: not decidable
    async with SessionLocal() as db:
        result = await guard.check_bundle(db, host, Plan(aliases=[admins], rules=[block]))
    assert result["risk"] == "blocks"
    finding = result["hosts"][0]["findings"][0]
    assert finding["sure"] is True and finding["verdict"] == "block" and finding["who"] == "opnexus"


@pytest.mark.asyncio
async def test_a_harmless_pair_is_none(client, respx_mock):
    host = await _host(client, respx_mock)
    other = _alias("PARTNERS", "203.0.113.0/28")
    assert await _risk(host, Plan(aliases=[other], rules=[_rule("PARTNERS")])) == "none"                    # blocks somebody else
    assert await _risk(host, Plan(aliases=[other], rules=[_rule("PARTNERS", action="pass")])) == "none"     # only adds permission
    assert await _risk(host, Plan(rules=[_rule("203.0.113.5", placement="end")])) == "none"                 # behind the allow rule: harmless to the way in
    assert await _risk(host, Plan()) == "none"                                                              # nothing to do, nothing to lose


@pytest.mark.asyncio
async def test_what_cannot_be_decided_stays_a_hint(client, respx_mock, monkeypatch):
    host = await _host(client, respx_mock)
    plan = Plan(aliases=[_alias("ADMINS", ADMIN_PC, "host")], rules=[_rule("ADMINS", action="pass")])
    assert await _risk(host, plan) == "none"

    async def unknown_address(_host):
        return None
    monkeypatch.setattr(opnsense_client, "own_source_address", unknown_address)       # no source to test: no "none", never a "blocks"
    ctx_mod.clear_cache()
    async with SessionLocal() as db:
        result = await guard.check_bundle(db, host, plan)
    assert result["risk"] == "unknown" and result["hosts"][0]["findings"][0]["reason"] == "no_source"


@pytest.mark.asyncio
async def test_the_order_of_the_rules_in_the_plan_is_the_order_on_the_firewall(client, respx_mock):
    host = await _host(client, respx_mock)
    allow_admin = _rule(ADMIN_PC, action="pass", placement="top", description="allow admin")
    block_all = _rule("any", placement="top", description="block all")
    # each "top" rule goes in front of the group: what is pushed last is first
    assert await _risk(host, Plan(rules=[block_all, allow_admin])) == "none"            # allow admin ends up in front of the block
    assert await _risk(host, Plan(rules=[allow_admin, block_all])) == "blocks"          # block all ends up in front of the allow
    end_block = {**block_all, "placement": "end"}
    assert await _risk(host, Plan(rules=[end_block])) == "none"                          # behind "Default allow LAN" it never matches the admin


@pytest.mark.asyncio
async def test_destination_nat_that_redirects_the_management_port_blocks_together_with_the_rest(client, respx_mock):
    host = await _host(client, respx_mock)
    redirect = {"disabled": "0", "interface": "lan", "ipprotocol": "inet", "protocol": "tcp", "source": {"network": "any", "port": "", "not": "0"},
                "destination": {"network": "any", "port": "443", "not": "0"}, "target": "10.20.30.99", "local-port": "443"}
    harmless = {**redirect, "destination": {"network": "any", "port": "8443", "not": "0"}}
    assert await _risk(host, Plan(port_forwards=[redirect])) == "blocks"
    assert await _risk(host, Plan(port_forwards=[harmless])) == "none"
    # the filter rules count behind the NAT: a pass that is lost to a block rule is lost whatever the NAT does
    assert await _risk(host, Plan(port_forwards=[harmless], rules=[_rule("any")])) == "blocks"
    binat = {"enabled": "1", "type": "binat", "interface": "lan", "external": "198.51.100.200", "destination_net": "any", "destination_not": "0"}
    assert await _risk(host, Plan(one_to_ones=[binat])) == "blocks"


@pytest.mark.asyncio
async def test_a_destination_nat_entry_that_cannot_be_decided_makes_no_sure_finding(client, respx_mock):
    unclear = {"uuid": "11111111-2222-3333-4444-555555555555", "disabled": "0", "interface": "lan", "ipprotocol": "inet", "protocol": "tcp",
               "source.network": "", "source.port": "", "destination.network": "some_alias_nobody_made", "destination.port": "", "target": "10.20.30.99",
               "local-port": "443", "nordr": "0"}
    host = await _host(client, respx_mock, forwards=[unclear])
    harmless = {"disabled": "0", "interface": "lan", "ipprotocol": "inet", "protocol": "tcp", "source": {"network": "any", "port": "", "not": "0"},
                "destination": {"network": "any", "port": "8443", "not": "0"}, "target": "10.20.30.99", "local-port": "443"}
    # whether the admin PC gets through today is not known (an entry that may redirect it): so a block rule cannot be PROVEN to cost the path
    assert await _risk(host, Plan(port_forwards=[harmless], rules=[_rule("any")])) != "blocks"


@pytest.mark.asyncio
async def test_unreadable_nat_lists_make_a_nat_plan_unknown_not_none(client, respx_mock):
    host = await _host(client, respx_mock)
    respx_mock.get(f"{NEW}/api/firewall/d_nat/searchRule").mock(side_effect=httpx.ConnectError("no"))
    ctx_mod.clear_cache()
    plan = Plan(port_forwards=[{"disabled": "0", "interface": "lan", "ipprotocol": "inet", "protocol": "tcp", "source": {"network": "any"},
                                "destination": {"network": "lanip", "port": "8443"}, "target": "10.20.30.99", "local-port": "443"}])
    assert await _risk(host, plan) == "unknown"


# ── the chain is the single checks, put together ──────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_plan_of_one_kind_answers_what_the_single_check_answers(client, respx_mock):
    host = await _host(client, respx_mock)
    async with SessionLocal() as db:
        cases = []
        # rules: the same as check_rules for a rule that is built from a payload (its steps)
        steps = [(_rule("any", description="r1"), None), (_rule(ADMIN_PC, action="pass", description="r2"), None)]
        cases.append((await guard.check_bundle(db, host, Plan(rules=[s[0] for s in steps])),
                      management_guard.combine([await management_guard.assess(db, host, lambda ctx: guard._scenario(steps, ctx))])))
        # an alias: the same as check_alias
        alias = _alias("NET_ONE", ADMIN_PC, "host")
        cases.append((await guard.check_bundle(db, host, Plan(aliases=[alias])),
                      management_guard.combine([await management_guard.assess(db, host, lambda ctx: guard._alias_scenario(alias, ctx))])))
    for bundle, single in cases:
        assert bundle == single


@pytest.mark.asyncio
async def test_the_plan_does_not_change_the_loaded_picture(client, respx_mock):
    host = await _host(client, respx_mock)
    ctx = await ctx_mod.load_context(host)
    rows_before, aliases_before = copy.deepcopy(ctx.rows), copy.deepcopy(ctx.aliases)
    await _risk(host, Plan(aliases=[_alias("ADMINS", ADMIN_PC, "host")], rules=[_rule("ADMINS")]))
    cached = await ctx_mod.load_context(host)
    assert cached.rows == rows_before and cached.aliases == aliases_before                      # the cached copy of the firewall is untouched


# ── what carries the way in, and what is made pointless ───────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_the_rule_that_carries_the_way_in_is_named(client, respx_mock):
    host = await _host(client, respx_mock)
    async with SessionLocal() as db:
        carrying = await management_guard.carrying_rules(db, host)
    by_uuid = {c["uuid"]: c for c in carrying}
    assert LAN_ALLOW in by_uuid and by_uuid[LAN_ALLOW]["description"] == "Default allow LAN to any rule"
    assert by_uuid[LAN_ALLOW]["automatic"] is False and "opnexus" in by_uuid[LAN_ALLOW]["who"] and "lan" in by_uuid[LAN_ALLOW]["interfaces"]


@pytest.mark.asyncio
async def test_carrying_rules_of_an_unreadable_firewall_is_empty(client, respx_mock):
    host = await _host(client, respx_mock)
    respx_mock.routes.clear()                                       # the routes made so far answer first: start over, nothing answers
    respx_mock.route(url__startswith=NEW).mock(side_effect=httpx.ConnectError("down"))
    ctx_mod.clear_cache()
    async with SessionLocal() as db:
        assert await management_guard.carrying_rules(db, host, fresh=True) == []
        assert (await guard.check_bundle(db, host, Plan(rules=[_rule("any")]), fresh=True))["hosts"][0]["status"] == "unavailable"
        assert await guard.bundle_overlaps(db, host, Plan(rules=[_rule("any")]), fresh=True) == []


@pytest.mark.asyncio
async def test_a_rule_behind_the_default_allow_rule_is_reported_as_covered(client, respx_mock):
    host = await _host(client, respx_mock)
    plan = Plan(rules=[_rule("lan", placement="end", description="block lan"), _rule("10.9.9.9", placement="top", description="block one host first"),
                       _rule("203.0.113.9", placement="end", interface="wan", description="on the wan"),
                       _rule("10.9.9.9", placement="end", description="same host, behind its own block")])
    async with SessionLocal() as db:
        found = await guard.bundle_overlaps(db, host, plan)
    # 0: behind "Default allow LAN"; 1 is in front of it, so nothing covers it; 2: behind the fixture's "Allow ALL" on the WAN
    assert [f["index"] for f in found] == [0, 2] and found[1]["by"]["description"] == "Allow ALL"
    # 3 is covered by rule 1 of the plan itself: that is the plan's own business, not something that is already on the firewall
    assert found[0]["kind"] == "shadowed" and found[0]["confidence"] == "probable" and found[0]["by"]["uuid"] == LAN_ALLOW
    assert found[0]["by"]["automatic"] is False
