"""Configuration import: hierarchy rules take placeholders, and a refused value keeps its reason (it used to be a bare "invalid value")."""
import pytest
import yaml
from sqlalchemy import select

from app.config_code.__main__ import format_errors
from app.config_code.loader import ConfigError
from app.database import SessionLocal
from app.models.alias import FirewallAlias
from app.models.host import OpnsenseHost
from app.models.policy_hierarchy_rule import PolicyHierarchyRule
from app.services.policy_hierarchy_deploy_service import _build_payload
from tests.config_code_seed import seed_everything
from tests.test_config_code_apply import apply, edit, export, plan, wipe_central_objects

TOKEN_URL = "https://user:hunter2@lists.example/drop.txt?token=s3cr3t-token-value"


async def _errors(change) -> list[dict]:
    with pytest.raises(ConfigError) as info:
        await plan(edit(await export(), change))
    return info.value.errors


async def _hierarchy_payloads() -> list:
    async with SessionLocal() as db:
        hosts = (await db.scalars(select(OpnsenseHost).order_by(OpnsenseHost.name))).all()
        rules = (await db.scalars(select(PolicyHierarchyRule).order_by(PolicyHierarchyRule.config_key))).all()
        return [_build_payload(rule, host) for rule in rules for host in hosts if host.name == "fw-filiale-1"]


async def test_hierarchy_rules_with_placeholders_go_through_export_and_import():
    await seed_everything()

    def change(d):
        d["policy_hierarchy_rules"][0].update(description="Bogons {{SITE}}", source_net="{{LAN_NET}}", destination_port="{{PORT}}")
        d["variables"]["fw-filiale-1"]["PORT"] = "443"

    await apply(edit(await export(), change))
    text, before = await export(), await _hierarchy_payloads()
    assert "{{LAN_NET}}" in text
    again = await plan(text)
    assert again.summary()["create"] == again.summary()["update"] == again.summary()["delete"] == 0
    await wipe_central_objects()
    await apply(text, prune=True)
    assert await export() == text and await _hierarchy_payloads() == before
    assert any(p["source_net"] == "10.20.30.0/24" and p["destination_port"] == "443" for p in before)


@pytest.mark.parametrize("section", ["rules", "policy_hierarchy_rules"])
async def test_the_two_family_refusals_have_their_own_codes(section):
    await seed_everything()
    hybrid = await _errors(lambda d: d[section][0].update(ipprotocol="inet46", source_net="10.0.0.1"))
    assert [(e["code"], e["path"].rsplit(".", 1)[-1]) for e in hybrid] == [("hybrid_literal", "source_net")]
    icmp = await _errors(lambda d: d[section][0].update(ipprotocol="inet", protocol="IPV6-ICMP"))
    assert [(e["code"], e["path"].rsplit(".", 1)[-1]) for e in icmp] == [("icmp6_family", "protocol")]
    assert "IPv4+IPv6" in format_errors(hybrid) and "IPV6-ICMP" in format_errors(icmp)


async def test_other_refusals_pass_the_sentence_of_the_server(monkeypatch):
    await seed_everything()
    errors = await _errors(lambda d: d["policy_hierarchy_rules"][0].update(source_net="not an address"))
    assert errors[0]["code"] == "refused" and errors[0]["params"]["message"].startswith("Quelle:")
    monkeypatch.setenv("OPNEXUS_LANG", "en")
    assert "Refused: Source: Allowed are any" in format_errors(errors)
    monkeypatch.setenv("OPNEXUS_LANG", "de")
    assert "Abgelehnt: Quelle: Erlaubt sind any" in format_errors(errors)


@pytest.mark.parametrize("change", [
    lambda d: d["rules"][0].update(description=" "),
    lambda d: d["rules"][0].update(interface="{{LAN_NET}}"),
    lambda d: d["rules"][0].update(source_net="{{lan_net}}"),
    lambda d: d["rules"][0].update(source_port="70000"),
    lambda d: d["rules"][0].update(destination_net="999.1.1.1"),
    lambda d: d["aliases"][0].update(entries=["not an address"]),
    lambda d: d["aliases"][0].update(type="host", entries=["192.0.2.7/32"]),
    lambda d: d["aliases"][0].update(type="host", entries=["192.0.2.0/24"]),
    lambda d: d["aliases"][0].update(type="port", entries=["70000"]),
    lambda d: d["aliases"][0].update(type="geoip", entries=["Germany"]),
    lambda d: d["aliases"][0].update(type="url", entries=["not-a-url"]),
    lambda d: d["aliases"][0].update(type="url", entries=[]),
])
async def test_every_reachable_sentence_has_an_english_one_for_the_console(change, monkeypatch):
    from app.config_code.__main__ import refusal_text

    await seed_everything()
    errors = await _errors(change)
    assert errors and all(e["code"] == "refused" for e in errors), errors
    monkeypatch.setenv("OPNEXUS_LANG", "en")
    for error in errors:
        english = refusal_text(error["params"]["message"])
        assert english and english != error["params"]["message"], error


async def test_an_address_with_a_token_never_gets_into_an_error():
    await seed_everything()
    async with SessionLocal() as db:
        alias = await db.scalar(select(FirewallAlias))
        alias.type, alias.content = "url", TOKEN_URL
        await db.commit()
    text = await export()
    assert "s3cr3t" not in text

    def as_host(d):
        d["aliases"][0]["type"] = "host"          # the masked line gets the stored address back, which a host alias refuses

    for change in (as_host,
                   lambda d: d["aliases"][0].update(type="host", entries=[TOKEN_URL.replace("https", "ftp")]),
                   lambda d: d["aliases"][0].update(type="geoip", entries=["lists.example/a/b?token=s3cr3t-token-value"]),
                   lambda d: d["aliases"][0].update(entries=[TOKEN_URL + "\x07"])):
        with pytest.raises(ConfigError) as info:
            await plan(edit(yaml.safe_dump(yaml.safe_load(text), sort_keys=False), change))
        said = repr(info.value.errors) + format_errors(info.value.errors)
        assert "s3cr3t" not in said and "hunter2" not in said, said
