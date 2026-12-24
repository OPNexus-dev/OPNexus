"""Config as code: ``categories`` on rules and aliases (1.47, B-1b). Missing key / null = OpnNexus does not manage them, a list (also an empty one) = it does."""
import pytest
import yaml
from sqlalchemy import select

from app.config_code.loader import ConfigError
from app.database import SessionLocal
from app.models.alias import FirewallAlias
from app.models.category import FirewallCategory
from app.models.rule import FirewallRule
from tests.config_code_seed import seed_everything
from tests.test_config_code_apply import apply, by_key, edit, export, plan

pytestmark = pytest.mark.asyncio


def _doc(text):
    return yaml.safe_load(text)


async def test_objects_that_do_not_manage_categories_export_null_and_change_nothing():
    await seed_everything()
    data = _doc(await export())
    assert all(r["categories"] is None for r in data["rules"]) and all(a["categories"] is None for a in data["aliases"])
    assert (await plan(await export())).summary()["update"] == 0


async def test_a_file_from_before_this_field_still_plans_no_change():
    await seed_everything()

    def strip(d):
        for item in d["rules"] + d["aliases"]:
            item.pop("categories")
    assert (await plan(edit(await export(), strip))).summary()["update"] == 0


async def test_categories_are_applied_by_name_sorted_and_round_trip():
    await seed_everything()

    def change(d):
        d["categories"].append({"name": "Guests", "targets": {"groups": [], "hosts": ["fw-filiale-1"]}})
        d["rules"][0]["categories"] = ["Office", "Guests"]
        d["aliases"][0]["categories"] = []

    await apply(edit(await export(), change))
    async with SessionLocal() as db:
        rule = (await db.scalars(select(FirewallRule).where(FirewallRule.config_key == "allow-dns-lan"))).one()
        alias = (await db.scalars(select(FirewallAlias))).one()
        other = (await db.scalars(select(FirewallRule).where(FirewallRule.config_key == "block-all"))).one()
        assert rule.categories_managed and [c.name for c in rule.categories] == ["Guests", "Office"]
        assert alias.categories_managed and alias.categories == []
        assert other.categories_managed is False
    again = _doc(await export())
    assert again["rules"][0]["categories"] == ["Guests", "Office"] and again["aliases"][0]["categories"] == []
    assert (await plan(await export())).summary()["update"] == 0


async def test_dropping_the_list_stops_managing_without_deleting_the_category():
    await seed_everything()
    await apply(edit(await export(), lambda d: d["rules"][0].update(categories=["Office"])))
    await apply(edit(await export(), lambda d: d["rules"][0].update(categories=None)))
    async with SessionLocal() as db:
        rule = (await db.scalars(select(FirewallRule).where(FirewallRule.config_key == "allow-dns-lan"))).one()
        assert rule.categories_managed is False and rule.categories == []
        assert len((await db.scalars(select(FirewallCategory))).all()) == 1


async def test_an_unknown_category_is_an_error_naming_the_place():
    await seed_everything()
    with pytest.raises(ConfigError) as info:
        await plan(edit(await export(), lambda d: d["rules"][0].update(categories=["Nope"])))
    assert info.value.errors[0]["code"] == "unknown_category" and info.value.errors[0]["path"] == "rules[0].categories"


async def test_the_same_category_twice_in_one_list_is_refused():
    await seed_everything()
    with pytest.raises(ConfigError) as info:
        await plan(edit(await export(), lambda d: d["rules"][0].update(categories=["Office", "Office"])))
    assert info.value.errors[0]["code"] == "duplicate_entry"


async def test_a_category_that_a_rule_still_carries_is_not_pruned():
    await seed_everything()
    await apply(edit(await export(), lambda d: d["rules"][0].update(categories=["Office"])))

    def drop(d):
        d["categories"] = []
        d["rules"][0]["categories"] = ["Office"]
    with pytest.raises(ConfigError):
        await plan(edit(await export(), drop), prune=True)         # the rule names a category that the file no longer has

    def drop_both(d):
        d["categories"] = []
        d["rules"][0]["categories"] = None
    p = await plan(edit(await export(), drop_both), prune=True)
    assert by_key(p)[("categories", "Office")].action == "delete"
