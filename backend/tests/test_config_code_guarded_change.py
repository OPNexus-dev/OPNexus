"""Configuration as code: Guarded Change test profiles (section guarded_change_profiles, identity = firewall + profile name)."""
import uuid

import pytest
import yaml
from sqlalchemy import select

from app.config_code.loader import ConfigError
from app.database import SessionLocal
from app.models.audit import AuditEvent
from app.models.guarded_change import GuardedChangeProfile
from tests.config_code_seed import seed_everything
from tests.test_config_code_apply import apply, edit, export, plan

PROBE = {"id": "web-ok", "kind": "tcp", "dst": "198.18.110.61", "port": 18081, "mode": "gc_echo", "expect": "answered"}


def profiles_text(profiles: dict) -> str:
    return yaml.safe_dump({"opnexus_config": 1, "guarded_change_profiles": profiles}, sort_keys=False, allow_unicode=True)


def profile(name="Büro-LAN", **kw) -> dict:
    return {"name": name, "source_iface": "vtnet1_vlan10", "test_ip": "198.18.102.195", "window_seconds": 240,
            "probes": [dict(PROBE)], **kw}


async def stored() -> list[GuardedChangeProfile]:
    async with SessionLocal() as db:
        return (await db.scalars(select(GuardedChangeProfile).order_by(GuardedChangeProfile.name))).all()


async def test_profiles_round_trip_create_update_and_prune():
    await seed_everything()
    await apply(profiles_text({"fw-filiale-1": [profile(), profile("Gäste", test_ip="198.18.102.196")]}))
    rows = await stored()
    assert [(r.name, r.test_ip, r.window_seconds) for r in rows] == [("Büro-LAN", "198.18.102.195", 240), ("Gäste", "198.18.102.196", 240)]
    assert rows[0].probes[0]["id"] == "web-ok" and rows[0].probes[0]["timeout"] == 3.0     # stored as the UI stores it
    exported = yaml.safe_load(await export())["guarded_change_profiles"]
    assert [p["name"] for p in exported["fw-filiale-1"]] == ["Büro-LAN", "Gäste"]
    assert (await plan(await export())).summary()["update"] == 0       # exporting what was applied changes nothing
    # update one, keep the other (merge), then prune removes what the file no longer names
    await apply(profiles_text({"fw-filiale-1": [profile(window_seconds=600)]}))
    assert {r.name: r.window_seconds for r in await stored()} == {"Büro-LAN": 600, "Gäste": 240}
    await apply(profiles_text({"fw-filiale-1": [profile(window_seconds=600)]}), prune=True)
    assert [r.name for r in await stored()] == ["Büro-LAN"]
    async with SessionLocal() as db:
        actions = (await db.scalars(select(AuditEvent.action).where(AuditEvent.kind == "guarded_change"))).all()
    assert {"import_create", "import_update", "import_delete"} <= set(actions)


@pytest.mark.parametrize("bad, code", [
    ({"nope": [profile()]}, "unknown_host"),
    ({"fw-filiale-1": [profile(), profile()]}, "duplicate_object_key"),
    ({"fw-filiale-1": [profile(probes=[{**PROBE, "expect": "drop"}])]}, "bad_value"),      # no positive control
    ({"fw-filiale-1": [profile(test_ip="not-an-ip")]}, "bad_value"),
    ({"fw-filiale-1": [profile(window_seconds=10)]}, "bad_value"),
])
async def test_a_profile_the_web_interface_would_refuse_is_refused_with_its_place(bad, code):
    await seed_everything()
    with pytest.raises(ConfigError) as exc:
        await plan(profiles_text(bad))
    assert code in [e["code"] for e in exc.value.errors]


async def test_a_full_export_carries_profiles_and_a_profile_section_alone_changes_nothing_else():
    await seed_everything()
    await apply(profiles_text({"fw-filiale-2": [profile("Filiale")]}))
    full = await export()
    assert "guarded_change_profiles:" in full and "Filiale" in full
    p = await plan(edit(full, lambda d: d.pop("guarded_change_profiles")))
    assert p.summary()["update"] == 0 and p.summary()["delete"] == 0 and "guarded_change_profiles" not in p.touched
