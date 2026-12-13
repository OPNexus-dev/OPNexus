"""Security posture: check logic on config.xml shapes taken from real OPNsense 26.7 installs,
the stored-result API, and the metrics that follow from it."""
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from sqlalchemy import select

from app.services import compliance_service as cs
from tests.test_api_tokens import _bearer, _make
from tests.test_rules import _create_host


def _mvc_rule(*, interface="lan", action="pass", src="any", dst="any", protocol="any", descr="r", seq=1,
              enabled="1", dport="", direction="in", ipprotocol="inet", quick="1", src_not="0", extra=""):
    return (f"<rule><enabled>{enabled}</enabled><action>{action}</action><quick>{quick}</quick><interface>{interface}</interface>"
            f"<direction>{direction}</direction><ipprotocol>{ipprotocol}</ipprotocol><protocol>{protocol}</protocol>"
            f"<source_net>{src}</source_net><source_not>{src_not}</source_not><destination_net>{dst}</destination_net>"
            f"<destination_not>0</destination_not><destination_port>{dport}</destination_port>"
            f"<description>{descr}</description><sequence>{seq}</sequence>{extra}</rule>")


def _config(*, rules="", legacy="", protocol="https", ssh="", snmpd="", timeservers="0.pool.ntp.org", syslog="",
            interfaces='<wan><if>vtnet0</if></wan><lan><if>vtnet1</if></lan>', ids="0"):
    return (f"<opnsense><system><webgui><protocol>{protocol}</protocol></webgui>"
            f"<timeservers>{timeservers}</timeservers>{ssh}</system><interfaces>{interfaces}</interfaces>"
            f"<filter>{legacy}</filter>{snmpd}<OPNsense><Firewall><Filter><rules>{rules}</rules></Filter></Firewall>"
            f"<IDS><general><enabled>{ids}</enabled></general></IDS><Syslog><destinations>{syslog}</destinations></Syslog>"
            f"</OPNsense></opnsense>").encode()


def _run(xml, firmware="none", backup_age=3600.0):
    return {f["id"]: f for f in cs.evaluate(xml, firmware_status=firmware, newest_backup_age_s=backup_age)}


def test_clean_config_passes_everything_and_scores_100():
    findings = cs.evaluate(
        _config(rules=_mvc_rule(descr="lan out", src="lan"), syslog="<destination><enabled>1</enabled></destination>", ids="1"),
        firmware_status="none", newest_backup_age_s=3600,
    )
    assert [f["id"] for f in findings if f["passed"] is False] == []
    assert cs.score(findings) == 100 and cs.grade(100) == "good"


def test_wan_any_any_is_critical_and_names_the_rule():
    # What the OPNexus test firewalls have: a pass-everything rule on the WAN.
    by_id = _run(_config(rules=_mvc_rule(interface="wan", descr="Allow ALL")))
    assert by_id["wan_any_any"]["passed"] is False and by_id["wan_any_any"]["severity"] == "critical"
    assert by_id["wan_any_any"]["params"] == {"count": 1, "examples": ["Allow ALL"]}
    assert cs.score(list(by_id.values())) <= 70


def test_default_lan_rule_is_not_a_finding_but_a_lan_any_source_is():
    assert _run(_config(rules=_mvc_rule(src="lan", descr="Default allow LAN to any rule")))["internal_any_any"]["passed"] is True
    assert _run(_config(rules=_mvc_rule(src="any", descr="open")))["internal_any_any"]["passed"] is False


def test_a_wan_rule_with_a_port_or_protocol_is_not_any_any():
    for extra in ({"dport": "443"}, {"protocol": "TCP"}):
        assert _run(_config(rules=_mvc_rule(interface="wan", **extra)))["wan_any_any"]["passed"] is True


def test_disabled_rules_do_not_count():
    assert _run(_config(rules=_mvc_rule(interface="wan", enabled="0")))["wan_any_any"]["passed"] is True


def test_legacy_rule_format_is_understood():
    legacy = ("<rule><type>pass</type><interface>wan</interface><ipprotocol>inet</ipprotocol><descr>ALLOW ANY</descr>"
              "<source><any>1</any></source><destination><any/></destination></rule>")
    by_id = _run(_config(legacy=legacy))
    assert by_id["wan_any_any"]["passed"] is False and by_id["wan_any_any"]["params"]["examples"] == ["ALLOW ANY"]


def test_interface_with_a_gateway_counts_as_wan():
    interfaces = "<opt1><if>vtnet2</if><gateway>GW1</gateway></opt1><lan><if>vtnet1</if></lan>"
    assert _run(_config(interfaces=interfaces, rules=_mvc_rule(interface="opt1")))["wan_any_any"]["passed"] is False


def test_shadowed_and_duplicate_rules():
    rules = (
        _mvc_rule(interface="lan", src="any", dst="any", action="block", descr="block all", seq=1)
        + _mvc_rule(interface="lan", src="10.0.0.0/8", dst="any", action="pass", descr="never reached", seq=2)
        + _mvc_rule(interface="dmz", src="dmz", dst="any", descr="a", seq=3)
        + _mvc_rule(interface="dmz", src="dmz", dst="any", descr="a again", seq=4)
    )
    by_id = _run(_config(rules=rules))
    assert by_id["rules_shadowed"]["passed"] is False and by_id["rules_shadowed"]["params"]["examples"] == ["never reached"]
    assert by_id["rules_duplicate"]["passed"] is False and by_id["rules_duplicate"]["params"]["examples"] == ["a again"]


def test_coverage_is_never_claimed_without_proof():
    rules = (
        _mvc_rule(interface="lan", src="lan", dst="any", dport="443", seq=1, descr="https only")
        + _mvc_rule(interface="lan", src="lan", dst="any", dport="80", seq=2, descr="http")
        + _mvc_rule(interface="lan", src="lan", dst="any", seq=3, descr="everything")
        + _mvc_rule(interface="lan", src="lan", dst="any", ipprotocol="inet6", seq=4, descr="v6")
        + _mvc_rule(interface="lan", src="lan", dst="any", src_not="1", seq=5, descr="negated")
    )
    by_id = _run(_config(rules=rules))
    assert by_id["rules_shadowed"]["passed"] is True and by_id["rules_duplicate"]["passed"] is True


def test_rules_are_ordered_by_sequence_not_file_order():
    rules = _mvc_rule(src="10.0.0.0/8", descr="narrow", seq=9) + _mvc_rule(src="any", descr="broad", seq=1, action="block")
    assert _run(_config(rules=rules))["rules_shadowed"]["params"]["examples"] == ["narrow"]


def test_coverage_uses_networks_and_the_floating_section_like_the_firewall_does():
    """1.30: a CIDR inside a CIDR is shadowed, a floating quick rule is evaluated before every interface rule,
    and an interface rule never shadows a floating one that comes first."""
    shadow = _run(_config(rules=(
        _mvc_rule(src="10.0.0.0/8", action="block", descr="wide", seq=1)
        + _mvc_rule(src="10.1.0.0/16", descr="inside", seq=2))))
    assert shadow["rules_shadowed"]["params"]["examples"] == ["inside"]
    floating = _run(_config(rules=(
        _mvc_rule(interface="lan", src="10.1.0.0/16", descr="interface rule", seq=1)
        + _mvc_rule(interface="lan,wan", src="10.0.0.0/8", action="block", descr="floating block", seq=9))))
    assert floating["rules_shadowed"]["params"]["examples"] == ["interface rule"]
    reverse = _run(_config(rules=(
        _mvc_rule(interface="lan", src="10.0.0.0/8", action="block", descr="interface rule", seq=1)
        + _mvc_rule(interface="lan,wan", src="10.1.0.0/16", descr="floating narrow", seq=9))))
    assert reverse["rules_shadowed"]["passed"] is True


def test_a_legacy_floating_rule_is_only_quick_when_it_says_so():
    """mutation: defaulting legacy rules to quick makes a plain floating rule 'cover' everything after it."""
    def legacy_rule(descr, *, floating, quick=None, src="any"):
        return (f"<rule><type>block</type><interface>lan,wan</interface><ipprotocol>inet</ipprotocol>"
                f"{'<floating>yes</floating>' if floating else ''}{f'<quick>{quick}</quick>' if quick else ''}"
                f"<descr>{descr}</descr><source><any>1</any></source><destination><any>1</any></destination></rule>"
                if src == "any" else
                f"<rule><type>pass</type><interface>lan</interface><ipprotocol>inet</ipprotocol><descr>{descr}</descr>"
                f"<source><address>{src}</address></source><destination><any/></destination></rule>")
    later = legacy_rule("later", floating=False, src="10.0.0.0/8")
    assert _run(_config(legacy=legacy_rule("not quick", floating=True) + later))["rules_shadowed"]["passed"] is True
    quick = _run(_config(legacy=legacy_rule("quick", floating=True, quick="yes") + later))
    assert quick["rules_shadowed"]["params"]["examples"] == ["later"]
    # a non-floating legacy rule is always quick, whatever <quick> says
    plain = _run(_config(legacy=legacy_rule("interface rule", floating=False) .replace("lan,wan", "lan") + later))
    assert plain["rules_shadowed"]["params"]["examples"] == ["later"]


def test_rules_at_the_same_position_in_the_config_are_not_compared():
    rules = _mvc_rule(src="any", action="block", descr="first", seq=5) + _mvc_rule(src="10.0.0.0/8", descr="second", seq=5)
    assert _run(_config(rules=rules))["rules_shadowed"]["passed"] is True


def test_a_scheduled_or_tagged_rule_does_not_shadow_anything():
    for extra in ("<sched>office</sched>", "<tagged>mark</tagged>", "<received-on>wan</received-on>"):
        rules = _mvc_rule(src="any", action="block", descr="timed", seq=1, extra=extra) + _mvc_rule(src="10.0.0.0/8", descr="later", seq=2)
        assert _run(_config(rules=rules))["rules_shadowed"]["passed"] is True, extra


def test_ssh_levels():
    on = "<ssh><enabled>enabled</enabled><permitrootlogin>{}</permitrootlogin><passwordauth>{}</passwordauth></ssh>"
    worst = _run(_config(ssh=on.format(1, 1)))["ssh_hardened"]
    assert (worst["passed"], worst["severity"]) == (False, "high")
    mid = _run(_config(ssh=on.format(0, 1)))["ssh_hardened"]
    assert (mid["passed"], mid["severity"]) == (False, "medium")
    assert _run(_config(ssh=on.format(0, 0)))["ssh_hardened"]["passed"] is True
    assert _run(_config(ssh="<ssh><permitrootlogin>1</permitrootlogin><passwordauth>1</passwordauth></ssh>"))["ssh_hardened"]["passed"] is True
    assert _run(_config())["ssh_hardened"]["passed"] is True


def test_webgui_snmp_ntp_logging_ids():
    assert _run(_config(protocol="http"))["webgui_https"]["passed"] is False
    assert "snmp_community" not in _run(_config())
    assert _run(_config(snmpd="<snmpd><rocommunity>public</rocommunity></snmpd>"))["snmp_community"]["passed"] is False
    assert _run(_config(snmpd="<snmpd><rocommunity>s3cret-ro</rocommunity></snmpd>"))["snmp_community"]["passed"] is True
    assert _run(_config(timeservers=""))["ntp_configured"]["passed"] is False
    assert _run(_config())["remote_logging"]["passed"] is False
    assert _run(_config(ids="0"))["ids_enabled"]["severity"] == "info"


def test_firmware_and_backup_inputs():
    assert _run(_config(), firmware="update")["firmware_current"]["passed"] is False
    assert _run(_config(), firmware=None)["firmware_current"]["passed"] is None
    assert _run(_config(), backup_age=None)["backup_recent"]["passed"] is False
    assert _run(_config(), backup_age=8 * 86400)["backup_recent"]["passed"] is False
    assert _run(_config(), backup_age=2 * 86400)["backup_recent"]["passed"] is True


def test_unknown_results_do_not_cost_points_and_info_is_free():
    findings = cs.evaluate(_config(), firmware_status=None, newest_backup_age_s=0)
    failed = [f["id"] for f in findings if f["passed"] is False]
    assert cs.score(findings) == 100 - sum(cs.PENALTY[f["severity"]] for f in findings if f["passed"] is False)
    assert "firmware_current" not in failed and "ids_enabled" in failed and cs.PENALTY["info"] == 0


@pytest.mark.parametrize("bad", [b"", b"   ", b"<html/>", b"<opnsense>", b'<!DOCTYPE x [<!ENTITY a "b">]><opnsense>&a;</opnsense>'])
def test_invalid_or_hostile_input_is_rejected(bad):
    with pytest.raises(Exception):
        cs.evaluate(bad, firmware_status=None, newest_backup_age_s=None)


def test_findings_carry_no_config_secrets():
    xml = _config(rules=_mvc_rule(interface="wan", descr="Allow ALL")).replace(
        b"<opnsense>", b"<opnsense><system2><user><password>$2y$hash</password><apikey>KEY123</apikey></user></system2>")
    assert b"KEY123" not in repr(cs.evaluate(xml, firmware_status=None, newest_backup_age_s=None)).encode()


# ── API ──────────────────────────────────────────────────────────────────

def _mock_host(respx_mock, xml, firmware_status="none"):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    respx_mock.get(url__regex=r".*/core/backup/download/this").mock(return_value=httpx.Response(200, content=xml))
    respx_mock.get(url__regex=r".*/core/firmware/status").mock(return_value=httpx.Response(200, json={"status": firmware_status}))
    # An older release without ruleStats: the usage sampling falls back to the pf ruleset text.
    respx_mock.get(url__regex=r".*/firewall/filter_util/rule_stats").mock(return_value=httpx.Response(404, json={"message": "not found"}))
    respx_mock.get(url__regex=r".*/diagnostics/firewall/pf_statistics/rules").mock(return_value=httpx.Response(200, json={"rules": {"filter rules": {}}}))
    respx_mock.get(url__regex=r".*/firewall/filter/searchRule").mock(return_value=httpx.Response(200, json={"rows": []}))


@pytest.mark.asyncio
async def test_check_stores_and_lists_the_result(client, respx_mock):
    _mock_host(respx_mock, _config(rules=_mvc_rule(interface="wan", descr="Allow ALL")))
    host = await _create_host(client, "fw1", "https://fw1.test")
    assert (await client.get(f"/api/hosts/{host['id']}/compliance")).json()["checked_at"] is None
    result = (await client.post(f"/api/hosts/{host['id']}/compliance/check")).json()
    assert result["error"] is None and result["score"] < 100 and result["grade"] in ("fair", "poor")
    assert result["counts"]["critical"] == 1
    assert next(f for f in result["findings"] if f["id"] == "wan_any_any")["passed"] is False
    stored = (await client.get(f"/api/hosts/{host['id']}/compliance")).json()
    assert stored["score"] == result["score"] and stored["findings"] == result["findings"]
    fleet = (await client.get("/api/compliance")).json()
    assert [(h["host_name"], h["score"]) for h in fleet] == [("fw1", result["score"])] and "findings" not in fleet[0]
    # Second check replaces the row instead of adding one.
    await client.post(f"/api/hosts/{host['id']}/compliance/check")
    assert len((await client.get("/api/compliance")).json()) == 1


@pytest.mark.asyncio
async def test_unreachable_host_is_reported_not_scored(client, respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    host = await _create_host(client, "fw1", "https://fw1.test")
    respx_mock.get(url__regex=r".*/core/backup/download/this").mock(return_value=httpx.Response(500))
    result = (await client.post(f"/api/hosts/{host['id']}/compliance/check")).json()
    assert result["error"] == "unreachable" and result["score"] is None and result["grade"] is None


@pytest.mark.asyncio
async def test_garbage_config_is_reported_as_invalid(client, respx_mock):
    _mock_host(respx_mock, b"<html>not a config</html>")
    host = await _create_host(client, "fw1", "https://fw1.test")
    assert (await client.post(f"/api/hosts/{host['id']}/compliance/check")).json()["error"] == "invalid_config"


@pytest.mark.asyncio
async def test_unknown_host_is_404_and_checks_need_write_rights(client):
    import uuid
    assert (await client.get(f"/api/hosts/{uuid.uuid4()}/compliance")).status_code == 404
    token = await _make(client, "read")
    async with _bearer(token["token"]) as api:
        assert (await api.get("/api/compliance")).status_code == 200  # reading is fine
        assert (await api.post("/api/compliance/check")).status_code == 403  # running a check is not


@pytest.mark.asyncio
async def test_metrics_expose_the_score(client, respx_mock):
    _mock_host(respx_mock, _config(rules=_mvc_rule(interface="wan", descr="Allow ALL")))
    host = await _create_host(client, "fw1", "https://fw1.test")
    result = (await client.post(f"/api/hosts/{host['id']}/compliance/check")).json()
    text = (await client.get("/api/metrics")).text
    assert f'opnexus_host_compliance_score{{host="fw1",cluster=""}} {result["score"]}' in text
    assert 'opnexus_host_compliance_findings{severity="critical",host="fw1",cluster=""} 1' in text


# ── rule usage (pf counters) ─────────────────────────────────────────────

from app.database import SessionLocal  # noqa: E402
from app.models.host import OpnsenseHost  # noqa: E402
from app.models.rule_hit import RuleHit  # noqa: E402
from app.services import rule_hit_service as rh  # noqa: E402

U1, U2, U3 = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222", "33333333-3333-4333-8333-333333333333"


def _pf(**packets):
    """pf_statistics/rules shaped like the real answer: one entry per pf line, label = rule uuid."""
    lines = {f'@{i} pass in quick on vtnet0 inet all flags S/SA keep state label "{u}"': {"evaluations": 10, "packets": p, "bytes": p * 100}
             for i, (u, p) in enumerate(packets.items())}
    lines['@99 pass out log quick on vtnet0 inet6 proto udp from fe80::/10 to any keep state label "2f2c37025cd02b5cd29fd330f8e48954"'] = {"evaluations": 5, "packets": 9, "bytes": 9}
    return {"rules": {"filter rules": lines}}


def _search(*uuids, disabled=()):
    rows = [{"uuid": u, "description": f"rule {u[0]}", "enabled": "0" if u in disabled else "1"} for u in uuids]
    rows.append({"uuid": "autoautoauto", "description": "Default deny", "enabled": "1", "is_automatic": True})
    return {"rows": rows}


def test_pf_counters_are_tied_to_rule_uuids_and_summed_over_expanded_lines():
    stats = _pf(**{U1: 5})
    stats["rules"]["filter rules"][f'@7 pass in quick on vtnet0 inet6 all label "{U1}"'] = {"evaluations": 2, "packets": 3, "bytes": 30}
    got = rh.parse_counters(stats)
    assert got[U1] == {"packets": 8, "bytes": 530, "evaluations": 12}
    # An md5 label is either an automatic rule or an unmigrated legacy rule: only searchRule (is_automatic) tells them apart.
    assert got["2f2c37025cd02b5cd29fd330f8e48954"]["packets"] == 9
    assert "2f2c37025cd02b5cd29fd330f8e48954" not in rh.configured_rules(
        {"rows": [{"uuid": "2f2c37025cd02b5cd29fd330f8e48954", "is_automatic": True}]})
    assert rh.parse_counters({}) == {} and rh.parse_counters({"rules": None}) == {}


def test_configured_rules_skip_automatic_ones():
    assert set(rh.configured_rules(_search(U1, U2, disabled=(U2,)))) == {U1, U2}
    assert rh.configured_rules(_search(U1, U2, disabled=(U2,)))[U2]["enabled"] is False


async def _sample(host_id, stats, search, at):
    async with SessionLocal() as db:
        host = await db.get(OpnsenseHost, __import__("uuid").UUID(host_id))
        from unittest.mock import AsyncMock, patch
        with patch.object(rh.client, "get_rule_stats", AsyncMock(side_effect=rh.OpnsenseAPIError("404"))), \
             patch.object(rh.client, "get_pf_rule_statistics", AsyncMock(return_value=stats)), \
             patch.object(rh.client, "search_rules", AsyncMock(return_value=search)):
            return await rh.sample_host(db, host, now=at)


async def _rows(host_id):
    async with SessionLocal() as db:
        return {r.rule_uuid: r for r in (await db.scalars(select(RuleHit))).all()}


@pytest.mark.asyncio
async def test_last_hit_tracking_survives_counter_resets(client, respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    host = await _create_host(client, "fw1", "https://fw1.test")
    day0 = datetime(2026, 1, 1, tzinfo=timezone.utc)
    day = lambda n: day0 + timedelta(days=n)  # noqa: E731
    await _sample(host["id"], _pf(**{U1: 0, U2: 7, U3: 0}), _search(U1, U2, U3), day(0))
    rows = await _rows(host["id"])
    assert rows[U1].last_hit_at is None and rows[U2].last_hit_at == day(0)       # already matching when first seen
    await _sample(host["id"], _pf(**{U1: 0, U2: 7, U3: 4}), _search(U1, U2, U3), day(1))
    rows = await _rows(host["id"])
    assert rows[U2].last_hit_at == day(0) and rows[U3].last_hit_at == day(1)     # U2 flat, U3 grew
    # pf reloaded (counters restart): U2 is lower but above zero -> hit since the reload; U1 at zero tells nothing
    await _sample(host["id"], _pf(**{U1: 0, U2: 2, U3: 0}), _search(U1, U2, U3), day(2))
    rows = await _rows(host["id"])
    assert rows[U2].last_hit_at == day(2) and rows[U3].last_hit_at == day(1) and rows[U1].last_hit_at is None
    # a rule that disappeared from the firewall is forgotten
    await _sample(host["id"], _pf(**{U1: 0, U2: 2}), _search(U1, U2), day(3))
    assert set(await _rows(host["id"])) == {U1, U2}


@pytest.mark.asyncio
async def test_unused_only_after_the_observation_window(client, respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    host = await _create_host(client, "fw1", "https://fw1.test")
    now = datetime.now(timezone.utc)
    await _sample(host["id"], _pf(**{U1: 0, U2: 5}), _search(U1, U2, U3, disabled=(U3,)), now - timedelta(days=10))
    async with SessionLocal() as db:
        states = {r.rule_uuid: rh.classify(r, now) for r in (await db.scalars(select(RuleHit))).all()}
        summary = await rh.unused_summary(db, __import__("uuid").UUID(host["id"]))
    assert states == {U1: "collecting", U2: "used", U3: "disabled"}
    assert summary == {"unused": [], "collecting": 1}
    await _sample(host["id"], _pf(**{U1: 0, U2: 5}), _search(U1, U2, U3, disabled=(U3,)), now - timedelta(days=1))
    async with SessionLocal() as db:
        row = (await db.scalars(select(RuleHit).where(RuleHit.rule_uuid == U1))).one()
        row.first_seen_at = now - timedelta(days=45)  # watched long enough
        await db.commit()
        summary = await rh.unused_summary(db, __import__("uuid").UUID(host["id"]))
    assert summary["unused"] == ["rule 1"]
    body = (await client.get(f"/api/hosts/{host['id']}/rule-hits")).json()
    assert body[0]["state"] == "unused" and body[0]["rule_uuid"] == U1  # unused rules first


def test_unused_finding_is_unknown_while_collecting_and_a_low_finding_when_found():
    xml = _config()
    ids = lambda f: {x["id"]: x for x in f}  # noqa: E731
    none_yet = ids(cs.evaluate(xml, firmware_status="none", newest_backup_age_s=1))
    assert "rules_unused" not in none_yet
    collecting = ids(cs.evaluate(xml, firmware_status="none", newest_backup_age_s=1, unused_rules={"unused": [], "collecting": 3}))
    assert collecting["rules_unused"]["passed"] is None
    clean = ids(cs.evaluate(xml, firmware_status="none", newest_backup_age_s=1, unused_rules={"unused": [], "collecting": 0}))
    assert clean["rules_unused"]["passed"] is True
    found = ids(cs.evaluate(xml, firmware_status="none", newest_backup_age_s=1, unused_rules={"unused": ["old vpn rule"], "collecting": 0}))
    assert found["rules_unused"]["passed"] is False and found["rules_unused"]["severity"] == "low"
    assert found["rules_unused"]["params"] == {"count": 1, "examples": ["old vpn rule"]}


# ── notifications ────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_critical_and_high_findings_become_problems_that_resolve_when_fixed(client, respx_mock):
    from app.database import SessionLocal
    from app.services import notification_checks
    _mock_host(respx_mock, _config(rules=_mvc_rule(interface="wan", descr="Allow ALL"),
                                   ssh="<ssh><enabled>enabled</enabled><permitrootlogin>1</permitrootlogin><passwordauth>1</passwordauth></ssh>"))
    host = await _create_host(client, "fw1", "https://fw1.test")
    async with SessionLocal() as db:
        assert await notification_checks.check_compliance(db) == {}  # nothing checked yet
    await client.post(f"/api/hosts/{host['id']}/compliance/check")
    async with SessionLocal() as db:
        problems = await notification_checks.check_compliance(db)
    assert set(problems) == {f"{host['id']}:wan_any_any", f"{host['id']}:ssh_hardened"}
    wan = problems[f"{host['id']}:wan_any_any"]
    assert wan["host_name"] == "fw1" and wan["schweregrad"] == "kritisch" and wan["beispiele"] == "Allow ALL" and wan["befund"].startswith("Keine Allow-all")
    # The firewall is fixed: next check, the problems are gone (-> "resolved").
    respx_mock.clear()
    _mock_host(respx_mock, _config())
    await client.post(f"/api/hosts/{host['id']}/compliance/check")
    async with SessionLocal() as db:
        assert await notification_checks.check_compliance(db) == {}


@pytest.mark.asyncio
async def test_alerts_are_off_by_default_and_unreachable_hosts_raise_none(client, respx_mock):
    from app.database import SessionLocal
    from app.services import notification_checks
    assert (await client.get("/api/notifications/settings")).json()["compliance_alerts_enabled"] is False
    assert (await client.put("/api/notifications/settings", json={"compliance_alerts_enabled": True})).json()["compliance_alerts_enabled"] is True
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    host = await _create_host(client, "fw1", "https://fw1.test")
    respx_mock.get(url__regex=r".*/core/backup/download/this").mock(return_value=httpx.Response(500))
    await client.post(f"/api/hosts/{host['id']}/compliance/check")
    async with SessionLocal() as db:
        assert await notification_checks.check_compliance(db) == {}


@pytest.mark.asyncio
async def test_one_truncated_config_does_not_stop_the_others(client, respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    bad = await _create_host(client, "a-bad", "https://bad.test")
    good = await _create_host(client, "b-good", "https://good.test")
    for base, body in (("bad", b"<opnsense><system><webgui>"), ("good", _config())):
        respx_mock.get(f"https://{base}.test/api/core/backup/download/this").mock(return_value=httpx.Response(200, content=body))
        respx_mock.get(f"https://{base}.test/api/core/firmware/status").mock(return_value=httpx.Response(200, json={"status": "none"}))
        respx_mock.get(f"https://{base}.test/api/firewall/filter_util/rule_stats").mock(return_value=httpx.Response(404, json={}))
        respx_mock.get(f"https://{base}.test/api/diagnostics/firewall/pf_statistics/rules").mock(return_value=httpx.Response(200, json={"rules": {"filter rules": {}}}))
        respx_mock.get(f"https://{base}.test/api/firewall/filter/searchRule").mock(return_value=httpx.Response(200, json={"rows": []}))
    resp = await client.post("/api/compliance/check")
    assert resp.status_code == 200, resp.text
    by_name = {h["host_name"]: h for h in resp.json()}
    assert by_name["a-bad"]["error"] == "invalid_config" and by_name["b-good"]["score"] is not None


# ── DNS and DHCP findings (1.44, WP-15) ─────────────────────────────────────
# Config excerpts: the Unbound section is the live one of the lab firewall (fixtures), the rest is built here.
from tests.opnsense_fixtures import FIXTURE_DIR  # noqa: E402

_UNBOUND_LAB = (FIXTURE_DIR / "config_unboundplus.xml").read_text(encoding="utf-8")
_WAN_IFACES = ('<wan><if>vtnet0</if><ipaddr>203.0.113.60</ipaddr><subnet>24</subnet></wan>'
               '<lan><if>vtnet1</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan>')


def _unbound(*, enabled="1", active="", default="allow", acls="", privateaddress=None, hideidentity="0", hideversion="0",
             dnssec="0", logqueries="0", dots=""):
    private = "<privateaddress>0.0.0.0/8,10.0.0.0/8</privateaddress>" if privateaddress is None else privateaddress
    return (f"<unboundplus><general><enabled>{enabled}</enabled><active_interface>{active}</active_interface><dnssec>{dnssec}</dnssec></general>"
            f"<advanced><hideidentity>{hideidentity}</hideidentity><hideversion>{hideversion}</hideversion><logqueries>{logqueries}</logqueries>"
            f"{private}</advanced><acls><default_action>{default}</default_action>{acls}</acls><dots>{dots}</dots></unboundplus>")


def _full(*, unbound="", rules="", extra="", opn="", interfaces=_WAN_IFACES):
    return (f"<opnsense><system><webgui><protocol>https</protocol></webgui><timeservers>x</timeservers></system>"
            f"<interfaces>{interfaces}</interfaces>{extra}<OPNsense><Firewall><Filter><rules>{rules}</rules></Filter></Firewall>"
            f"{unbound}{opn}</OPNsense></opnsense>").encode()


def _dns_rule(**kw):
    kw = {"interface": "wan", "protocol": "UDP", "dst": "(self)", "dport": "53", "descr": "dns in", **kw}
    return _mvc_rule(**kw)


def _acl(action, networks, enabled="1"):
    return f"<acl><enabled>{enabled}</enabled><name>x</name><action>{action}</action><networks>{networks}</networks></acl>"


DNS_IDS = ("dns_open_resolver", "dns_rebind_protection", "dns_dot_verify", "dns_identity", "dns_dnssec", "dns_query_logging")
DHCP_IDS = ("dhcp_on_wan", "dhcp_huge_lease")


def test_no_dns_checks_when_unbound_is_off():
    by_id = _run(_full(unbound=_unbound(enabled="0")))
    assert not set(DNS_IDS) & set(by_id)
    assert not set(DNS_IDS) & set(_run(_full()))  # no Unbound section at all
    assert set(DNS_IDS) <= set(_run(_full(unbound=_unbound())))


def test_the_live_lab_config_is_a_note_without_points_not_a_finding_when_no_rule_on_the_wan_comes_into_question():
    # test-fw-1 as the fixture has it: listens everywhere, default action allow, no rule from the WAN in this excerpt: the factory settings of Unbound.
    by_id = _run(_UNBOUND_LAB.encode())
    finding = by_id["dns_open_resolver"]
    assert (finding["passed"], finding["severity"], finding["params"]["certainty"]) == (False, "info", "none_found")
    assert finding["params"]["reason"] == "open_resolver_no_rule" and finding["params"]["count"] == 0 and cs.PENALTY[finding["severity"]] == 0
    assert by_id["dns_rebind_protection"]["passed"] is True and by_id["dns_dot_verify"]["passed"] is True
    assert by_id["dns_identity"]["passed"] is False and by_id["dns_dnssec"]["passed"] is False
    assert by_id["dns_query_logging"]["passed"] is True


def test_the_factory_settings_of_unbound_cost_no_points_for_the_open_resolver_note():
    findings = cs.evaluate(_full(unbound=_unbound()), firmware_status="none", newest_backup_age_s=1)
    by_id = {f["id"]: f for f in findings}
    assert by_id["dns_open_resolver"]["severity"] == "info" and by_id["dns_open_resolver"]["passed"] is False
    lost = {f["id"]: cs.PENALTY[f["severity"]] for f in findings if f["passed"] is False}
    assert "dns_open_resolver" in lost and lost["dns_open_resolver"] == 0
    assert cs.score(findings) == 100 - sum(lost.values())


def test_open_resolver_is_high_only_with_a_wan_rule_to_port_53():
    sure = _run(_full(unbound=_unbound(), rules=_dns_rule()))["dns_open_resolver"]
    assert (sure["passed"], sure["severity"], sure["params"]["certainty"]) == (False, "high", "sure")
    assert sure["params"]["examples"] == ["dns in"] and sure["params"]["reason"] == "open_resolver_sure"
    for rule in (_dns_rule(protocol="TCP/UDP"), _dns_rule(protocol="any", dport=""), _dns_rule(dst="any", dport="1-1024"),
                 _dns_rule(dst="wanip"), _dns_rule(dst="203.0.113.60")):
        found = _run(_full(unbound=_unbound(), rules=rule))["dns_open_resolver"]
        assert (found["severity"], found["params"]["certainty"]) == ("high", "sure"), rule
    # a rule that does not let DNS reach the firewall decides nothing: no rule comes into question, the finding is a note without points
    for rule in (_dns_rule(dport="443"), _dns_rule(protocol="ICMP"), _dns_rule(dst="lan"), _dns_rule(dst="192.0.2.77"),
                 _dns_rule(src="192.0.2.9"), _dns_rule(interface="lan"), _dns_rule(action="block"), _dns_rule(enabled="0"),
                 _dns_rule(direction="out")):
        found = _run(_full(unbound=_unbound(), rules=rule))["dns_open_resolver"]
        assert (found["severity"], found["params"]["certainty"], found["params"]["count"]) == ("info", "none_found", 0), rule


def test_open_resolver_is_medium_when_the_wan_rule_uses_an_alias():
    for rule in (_dns_rule(dport="DnsPorts"), _dns_rule(dst="FirewallAddrs"), _dns_rule(src="AllowedClients"), _dns_rule(src_not="1", src="lan"),
                 _dns_rule(extra="<sched>office</sched>")):
        found = _run(_full(unbound=_unbound(), rules=rule))["dns_open_resolver"]
        assert (found["passed"], found["severity"], found["params"]["certainty"]) == (False, "medium", "possible"), rule
        assert found["params"]["examples"] == ["dns in"]


def test_open_resolver_needs_listening_on_the_wan_and_an_allowing_acl():
    rules = _dns_rule()
    # listens only on the LAN, or the WAN is not among the chosen interfaces
    assert _run(_full(unbound=_unbound(active="lan"), rules=rules))["dns_open_resolver"]["passed"] is True
    assert _run(_full(unbound=_unbound(active="lan,wan"), rules=rules))["dns_open_resolver"]["severity"] == "high"
    # deny by default, only private nets allowed: the prod-like list (six entries, documentation ranges here)
    acls = "".join(_acl("allow", net) for net in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/25", "192.0.2.128/25", "2001:db8::/32", "fd00::/8"))
    assert _run(_full(unbound=_unbound(default="deny", acls=acls), rules=rules))["dns_open_resolver"]["passed"] is True
    assert _run(_full(unbound=_unbound(default="refuse", acls=acls), rules=rules))["dns_open_resolver"]["passed"] is True
    # an enabled allow entry for the whole address space opens it again; a disabled one, a deny one and "any v6 only" are read as written
    for net, expected in (("0.0.0.0/0", False), ("::/0", False), ("0.0.0.0/0,192.0.2.0/24", False)):
        assert _run(_full(unbound=_unbound(default="deny", acls=_acl("allow", net)), rules=rules))["dns_open_resolver"]["passed"] is expected
    assert _run(_full(unbound=_unbound(default="deny", acls=_acl("allow", "0.0.0.0/0", enabled="0")), rules=rules))["dns_open_resolver"]["passed"] is True
    assert _run(_full(unbound=_unbound(default="deny", acls=_acl("deny", "0.0.0.0/0")), rules=rules))["dns_open_resolver"]["passed"] is True
    assert _run(_full(unbound=_unbound(default="deny", acls=_acl("allow_snoop", "::/0")), rules=rules))["dns_open_resolver"]["passed"] is False


def test_a_missing_default_action_is_the_model_default_allow():
    # The field is Required with default "allow": a config.xml that lacks it is as open as one that says so.
    xml = _full(unbound=_unbound().replace("<default_action>allow</default_action>", ""), rules=_dns_rule())
    assert _run(xml)["dns_open_resolver"]["params"]["certainty"] == "sure"
    assert _run(_full(unbound=_unbound(default="deny").replace("<default_action>deny</default_action>", ""), rules=_dns_rule()))["dns_open_resolver"]["passed"] is False


def test_prod_like_config_has_no_open_resolver():
    # default action deny plus six allow entries, one net each; a pass rule for DNS from outside would not matter
    acls = "".join(_acl("allow", net) for net in ("192.0.2.0/25", "192.0.2.128/26", "198.51.100.0/24", "203.0.113.0/26", "2001:db8:1::/48", "fd00::/48"))
    by_id = _run(_full(unbound=_unbound(default="deny", acls=acls, privateaddress="<privateaddress>10.0.0.0/8</privateaddress>",
                                        hideidentity="1", hideversion="1", dnssec="1"), rules=_dns_rule()))
    assert by_id["dns_open_resolver"]["passed"] is True
    assert all(by_id[i]["passed"] for i in DNS_IDS)


def test_rebind_protection_fails_only_with_an_empty_address_list():
    assert _run(_full(unbound=_unbound(privateaddress="<privateaddress/>")))["dns_rebind_protection"]["passed"] is False
    assert _run(_full(unbound=_unbound(privateaddress="<privateaddress>  </privateaddress>")))["dns_rebind_protection"]["passed"] is False
    finding = _run(_full(unbound=_unbound(privateaddress="<privateaddress>10.0.0.0/8</privateaddress>")))["dns_rebind_protection"]
    assert (finding["passed"], finding["severity"]) == (True, "medium")
    # field not in the config at all = the model default (the private ranges) is in force
    assert _run(_full(unbound=_unbound(privateaddress=" ")))["dns_rebind_protection"]["passed"] is True


def _dot(domain="d.example.test", *, type_="dot", verify="", enabled="1", server="192.0.2.53"):
    return (f"<dot><enabled>{enabled}</enabled><type>{type_}</type><domain>{domain}</domain><server>{server}</server>"
            f"<verify>{verify}</verify></dot>")


def test_dot_without_verify_is_flagged_only_for_active_dot_rows():
    check = lambda dots: _run(_full(unbound=_unbound(dots=dots)))["dns_dot_verify"]  # noqa: E731
    assert check("")["passed"] is True
    assert check(_dot(verify="dns.example.test"))["passed"] is True
    failed = check(_dot() + _dot("e.example.test", verify="dns.example.test") + _dot(domain="", server="192.0.2.99"))
    assert (failed["passed"], failed["severity"], failed["params"]["count"]) == (False, "medium", 2)
    assert failed["params"]["examples"] == ["d.example.test", "192.0.2.99"]
    assert check(_dot(type_="forward"))["passed"] is True  # a plain forward has no TLS and so nothing to verify
    assert check(_dot(enabled="0"))["passed"] is True
    assert check(_dot().replace("<type>dot</type>", ""))["passed"] is False  # no type = the model default, DNS over TLS


def test_identity_dnssec_and_query_logging():
    by_id = _run(_full(unbound=_unbound(hideidentity="1", hideversion="0")))
    assert by_id["dns_identity"]["passed"] is False and by_id["dns_identity"]["severity"] == "low"
    assert _run(_full(unbound=_unbound(hideidentity="1", hideversion="1")))["dns_identity"]["passed"] is True
    dnssec = _run(_full(unbound=_unbound(dnssec="0")))["dns_dnssec"]
    assert (dnssec["passed"], dnssec["severity"]) == (False, "info")
    assert _run(_full(unbound=_unbound(dnssec="1")))["dns_dnssec"]["passed"] is True
    logging = _run(_full(unbound=_unbound(logqueries="1")))["dns_query_logging"]
    assert (logging["passed"], logging["severity"]) == (False, "info")
    assert _run(_full(unbound=_unbound(logqueries="0")))["dns_query_logging"]["passed"] is True


def test_dns_notes_cost_no_points_and_the_new_penalties_follow_the_severity():
    findings = cs.evaluate(_full(unbound=_unbound(), rules=_dns_rule()), firmware_status="none", newest_backup_age_s=1)
    by_id = {f["id"]: f for f in findings}
    lost = sum(cs.PENALTY[f["severity"]] for f in findings if f["passed"] is False)
    assert cs.score(findings) == 100 - lost
    assert by_id["dns_open_resolver"]["severity"] == "high" and cs.PENALTY["high"] == 15
    assert by_id["dns_dnssec"]["passed"] is False and by_id["dns_query_logging"]["passed"] is True
    assert {"dns_open_resolver", "dns_identity", "dns_dnssec"} <= {f["id"] for f in findings if f["passed"] is False}


_ISC = (FIXTURE_DIR / "config_isc_dhcp.xml").read_text(encoding="utf-8")


def _isc(wan="0", lan="1", lease=""):
    return (f"<dhcpd><lan>{'<enable>1</enable>' if lan == '1' else ''}{lease}</lan>"
            f"<wan>{'<enable>1</enable>' if wan == '1' else ''}</wan></dhcpd>")


def _dnsmasq(*, interface="lan", enable="1", lease="", start="192.0.2.100"):
    return (f"<dnsmasq><enable>{enable}</enable><dhcp_ranges uuid='a'><interface>{interface}</interface><start_addr>{start}</start_addr>"
            f"<end_addr>192.0.2.199</end_addr><lease_time>{lease}</lease_time></dhcp_ranges></dnsmasq>")


def _kea(*, interfaces="lan", enabled="1", lifetime="4000", subnet_lifetime=""):
    return (f"<Kea><dhcp4><general><enabled>{enabled}</enabled><interfaces>{interfaces}</interfaces><valid_lifetime>{lifetime}</valid_lifetime>"
            f"</general><subnets><subnet4 uuid='s'><subnet>192.0.2.0/24</subnet><valid_lifetime>{subnet_lifetime}</valid_lifetime></subnet4></subnets></dhcp4></Kea>")


def test_no_dhcp_checks_without_an_active_dhcp_server():
    assert not set(DHCP_IDS) & set(_run(_full()))
    assert not set(DHCP_IDS) & set(_run(_full(extra=_dnsmasq(enable="0"))))
    assert not set(DHCP_IDS) & set(_run(_full(extra=_isc(lan="0"))))
    assert not set(DHCP_IDS) & set(_run(_full(opn=_kea(enabled="0"))))
    assert set(DHCP_IDS) <= set(_run(_full(extra=_dnsmasq())))


def test_dhcp_on_wan_for_each_service():
    cases = {
        "ISC DHCP (wan)": _full(extra=_isc(wan="1")),
        "dnsmasq (wan)": _full(extra=_dnsmasq(interface="wan")),
        "Kea (wan)": _full(opn=_kea(interfaces="lan,wan")),
    }
    for expected, xml in cases.items():
        finding = _run(xml)["dhcp_on_wan"]
        assert (finding["passed"], finding["severity"]) == (False, "high"), expected
        assert finding["params"]["examples"] == [expected]
    for xml in (_full(extra=_isc()), _full(extra=_dnsmasq()), _full(opn=_kea())):
        assert _run(xml)["dhcp_on_wan"]["passed"] is True
    # a disabled server on the WAN is nothing to report
    assert _run(_full(extra=_isc(wan="0", lan="1")))["dhcp_on_wan"]["passed"] is True
    assert _run(_full(opn=_kea(interfaces="wan", enabled="0"), extra=_dnsmasq()))["dhcp_on_wan"]["passed"] is True
    # the ISC enable element is what counts, not its text "0"
    assert _run(_full(extra=_isc().replace("<wan></wan>", "<wan><enable>0</enable></wan>")))["dhcp_on_wan"]["passed"] is True


def test_dnsmasq_range_without_an_interface_counts_as_wan_when_its_addresses_are_in_the_wan_net():
    assert _run(_full(extra=_dnsmasq(interface="", start="203.0.113.100")))["dhcp_on_wan"]["passed"] is False
    assert _run(_full(extra=_dnsmasq(interface="", start="192.0.2.100")))["dhcp_on_wan"]["passed"] is True
    assert _run(_full(extra=_dnsmasq(interface="", start="::1000")))["dhcp_on_wan"]["passed"] is True


def test_the_lab_isc_fixture_serves_the_lan_only():
    by_id = _run(_ISC.encode())
    assert by_id["dhcp_on_wan"]["passed"] is True and by_id["dhcp_huge_lease"]["passed"] is True


def test_lease_of_exactly_seven_days_is_not_huge():
    week = 7 * 86400
    for xml_ok, xml_bad in (
        (_full(extra=_isc(lease=f"<defaultleasetime>{week}</defaultleasetime><maxleasetime>{week}</maxleasetime>")),
         _full(extra=_isc(lease=f"<defaultleasetime>3600</defaultleasetime><maxleasetime>{week + 1}</maxleasetime>"))),
        (_full(extra=_dnsmasq(lease=str(week))), _full(extra=_dnsmasq(lease=str(week + 1)))),
        (_full(opn=_kea(lifetime=str(week))), _full(opn=_kea(lifetime=str(week + 1)))),
        (_full(opn=_kea(subnet_lifetime=str(week))), _full(opn=_kea(subnet_lifetime=str(week + 1)))),
    ):
        assert _run(xml_ok)["dhcp_huge_lease"]["passed"] is True
        bad = _run(xml_bad)["dhcp_huge_lease"]
        assert (bad["passed"], bad["severity"], bad["params"]["count"]) == (False, "info", 1)


def test_infinite_dnsmasq_lease_and_the_example_text():
    finding = _run(_full(extra=_dnsmasq(lease="0")))["dhcp_huge_lease"]
    assert finding["passed"] is False and finding["params"]["examples"] == ["dnsmasq (lan): ∞"]
    assert _run(_full(extra=_dnsmasq(lease="")))["dhcp_huge_lease"]["passed"] is True  # unset = the default of a day
    month = _run(_full(extra=_dnsmasq(lease=str(30 * 86400))))["dhcp_huge_lease"]
    assert month["params"]["examples"] == ["dnsmasq (lan): 30 d"]
    # Kea 0 is not "infinite" and a lease time that is not a number is ignored
    assert _run(_full(opn=_kea(lifetime="0")))["dhcp_huge_lease"]["passed"] is True
    assert _run(_full(opn=_kea(lifetime="abc")))["dhcp_huge_lease"]["passed"] is True


def test_dhcp_notes_cost_no_points_but_dhcp_on_wan_does():
    findings = cs.evaluate(_full(extra=_dnsmasq(interface="wan", lease="0")), firmware_status="none", newest_backup_age_s=1)
    lost = {f["id"]: cs.PENALTY[f["severity"]] for f in findings if f["passed"] is False}
    assert lost["dhcp_on_wan"] == 15 and lost["dhcp_huge_lease"] == 0


def test_new_findings_have_titles_for_notifications():
    assert set(DNS_IDS) | set(DHCP_IDS) <= set(cs.TITLES_DE)  # the texts of the page itself are checked by scripts/check_i18n.py


def test_dns_and_dhcp_findings_carry_no_secrets_of_the_section():
    xml = _full(unbound=_unbound(), extra=_dnsmasq().replace("</dnsmasq>", "<secret>HUNTER2</secret></dnsmasq>")
                + "<OPNsense2><Kea><dhcp4><ddns><tsig_secret>TSIG123</tsig_secret></ddns></dhcp4></Kea></OPNsense2>")
    text = repr(cs.evaluate(xml, firmware_status=None, newest_backup_age_s=None))
    assert "HUNTER2" not in text and "TSIG123" not in text


# Unicode digits and overlong numbers from the firewall must not crash the security score of the host (review Q7-05)
@pytest.mark.parametrize("value", ["²", "٣٦٠٠", "３６００", "3 600", "-5", "9" * 5000])
def test_a_lease_time_that_is_no_plain_number_is_ignored_for_every_service(value):
    week = 7 * 86400
    for xml in (_full(extra=_isc(lease=f"<defaultleasetime>{value}</defaultleasetime><maxleasetime>{value}</maxleasetime>")),
                _full(extra=_dnsmasq(lease=value)), _full(opn=_kea(lifetime=value, subnet_lifetime=value))):
        found = _run(xml)["dhcp_huge_lease"]
        assert found["passed"] is True, (value, found)      # an unreadable lease time is "not set", never a crash and never "huge"
    assert cs._lease_seconds(" 3600 ", zero_is_infinite=False) == 3600 and cs._lease_seconds(str(week), zero_is_infinite=True) == week


@pytest.mark.parametrize("value", ["²", "٥٣", "9" * 5000, "53-" + "9" * 5000])
def test_a_port_that_is_no_plain_number_does_not_crash_and_never_counts_as_port_53(value):
    found = _run(_full(unbound=_unbound(), rules=_dns_rule(dport=value)))["dns_open_resolver"]
    assert found["params"]["certainty"] != "sure"


def test_a_wan_prefix_that_is_no_plain_number_is_no_wan_net():
    odd = ('<wan><if>vtnet0</if><ipaddr>203.0.113.60</ipaddr><subnet>²</subnet></wan>'
           '<lan><if>vtnet1</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan>')
    assert _run(_full(extra=_dnsmasq(interface="", start="203.0.113.100"), interfaces=odd))["dhcp_on_wan"]["passed"] is True
