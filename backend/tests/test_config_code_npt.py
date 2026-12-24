"""Config as code, section ``npt`` (1.47, B-6): round trip, prefix rules in the file, targets, prune."""
import pytest
import yaml
from sqlalchemy import select

from app.config_code.loader import ConfigError
from app.database import SessionLocal
from app.models.npt import NptRule
from tests.config_code_seed import seed_everything
from tests.test_config_code_apply import apply, edit, export, plan

pytestmark = pytest.mark.asyncio


async def test_the_export_has_an_npt_section_and_a_second_export_changes_nothing():
    await seed_everything()
    data = yaml.safe_load(await export())
    assert [n["key"] for n in data["npt"]] == ["npt-lan"]
    assert data["npt"][0]["source_net"] == "fd00:1234:5678::/48" and data["npt"][0]["destination_net"] == "2001:db8:abcd::/48"
    assert (await plan(await export())).summary()["update"] == 0


async def test_a_new_and_a_changed_npt_rule_are_applied():
    await seed_everything()

    def change(d):
        d["npt"][0]["log"] = True
        d["npt"].append({"key": "npt-guest", "description": "Guest", "interface": "wan", "source_net": "fd00:1234:9999::/48",
                         "destination_net": "", "trackif": "lan", "targets": {"groups": [], "hosts": ["fw-filiale-1"]}})

    await apply(edit(await export(), change))
    async with SessionLocal() as db:
        rows = {r.config_key: r for r in (await db.scalars(select(NptRule))).all()}
    assert rows["npt-lan"].log is True
    assert rows["npt-guest"].trackif == "lan" and rows["npt-guest"].destination_net == ""


@pytest.mark.parametrize("field,value", [
    ("source_net", "192.0.2.0/24"),                      # not IPv6
    ("destination_net", "2001:db8:abcd::/56"),           # other length
    ("destination_net", "nonsense"),
    ("trackif", "lan"),                                  # together with an external prefix
])
async def test_prefix_rules_are_checked_when_the_file_is_read(field, value):
    await seed_everything()
    with pytest.raises(ConfigError) as info:
        await plan(edit(await export(), lambda d: d["npt"][0].update({field: value})))
    assert all(e["path"].startswith("npt[0]") for e in info.value.errors)
    assert info.value.errors


async def test_prune_removes_an_npt_rule_the_file_no_longer_names_and_only_with_prune():
    await seed_everything()
    text = edit(await export(), lambda d: d.update(npt=[]))
    assert (await plan(text)).summary()["delete"] == 0
    assert (await plan(text, prune=True)).summary()["delete"] >= 1
