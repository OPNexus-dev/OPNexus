"""Config as code, section ``categories`` (1.47, B-1a): round trip, name and colour rules in the file, targets, prune, the unique name."""
import pytest
import yaml
from sqlalchemy import select

from app.config_code.loader import ConfigError
from app.database import SessionLocal
from app.models.category import CategoryRevision, FirewallCategory
from tests.config_code_seed import seed_everything
from tests.test_config_code_apply import apply, edit, export, plan

pytestmark = pytest.mark.asyncio


async def test_the_export_has_a_categories_section_and_a_second_export_changes_nothing():
    await seed_everything()
    data = yaml.safe_load(await export())
    assert [c["name"] for c in data["categories"]] == ["Office"] and data["categories"][0]["color"] == "3366ff"
    assert data["categories"][0]["targets"]["groups"] == ["Filialen"]
    assert (await plan(await export())).summary()["update"] == 0


async def test_a_new_and_a_changed_category_are_applied_and_leave_a_revision():
    await seed_everything()

    def change(d):
        d["categories"][0]["color"] = "FF0000"
        d["categories"].append({"name": "Guests", "targets": {"groups": [], "hosts": ["fw-filiale-1"]}})

    await apply(edit(await export(), change))
    async with SessionLocal() as db:
        rows = {r.name: r for r in (await db.scalars(select(FirewallCategory))).all()}
        revisions = (await db.scalars(select(CategoryRevision))).all()
    assert rows["Office"].color == "ff0000" and rows["Guests"].color == ""
    assert len(revisions) >= 2
    assert (await plan(await export())).summary()["update"] == 0


@pytest.mark.parametrize("field,value", [
    ("name", "a,b"),              # no comma in a category name
    ("name", ""),
    ("color", "#3366ff"),
    ("color", "12345"),
    ("color", "zzzzzz"),
])
async def test_name_and_colour_rules_are_checked_when_the_file_is_read(field, value):
    await seed_everything()
    with pytest.raises(ConfigError) as info:
        await plan(edit(await export(), lambda d: d["categories"][0].update({field: value})))
    assert info.value.errors and all(e["path"].startswith("categories[0]") for e in info.value.errors)


async def test_two_names_that_differ_only_in_case_are_refused():
    await seed_everything()
    with pytest.raises(ConfigError):
        await plan(edit(await export(), lambda d: d["categories"].append({"name": "OFFICE", "targets": {"groups": [], "hosts": []}})))


async def test_prune_removes_a_category_the_file_no_longer_names_and_only_with_prune():
    await seed_everything()
    text = edit(await export(), lambda d: d.update(categories=[]))
    assert (await plan(text)).summary()["delete"] == 0
    assert (await plan(text, prune=True)).summary()["delete"] >= 1
    await apply(text, prune=True)
    async with SessionLocal() as db:
        assert (await db.scalars(select(FirewallCategory))).all() == []
