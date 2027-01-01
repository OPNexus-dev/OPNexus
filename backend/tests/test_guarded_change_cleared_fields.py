"""Deploy guarded with a field that was EMPTIED (port removed, categories taken away). The firewall changes only the fields it is
sent (gc_rules.php: setNodes), so an empty value has to travel like any other - else the old value stays while the operation reads
"confirmed". Fields OPNexus does not manage are never sent; a rollback puts the previous values back."""
import json
import uuid

import httpx
import pytest
from sqlalchemy import select

from app.database import SessionLocal
from app.models.category import CategoryDeployment, FirewallCategory
from app.models.host import OpnsenseHost
from app.models.rule import FirewallRule
from app.models.rule_deployment import RuleDeployment
from app.services.guarded_change import start_notes
from app.services.rule_deploy_service import _build_payload
from tests.test_guarded_change import FakePlugin, make_host, make_profile, run
from tests.test_guarded_change_rule_link import make_rule


class RuleFirewall(FakePlugin):
    """The rule model as gc_rules.php treats it: "add" creates, "set" changes ONLY the fields that are sent, an abort puts the
    previous values back."""

    def __init__(self, respx_mock, host="fw1"):
        super().__init__(respx_mock, host)
        self.rule, self.before, self.change, self.applied = {}, None, None, None
        self.categories = []
        respx_mock.get(f"https://{host}.test/api/firewall/category/search_item").mock(
            side_effect=lambda req: httpx.Response(200, json={"rows": self.categories}))
        # read before a guarded "set" (a rule changed to IPv4+IPv6 by hand on the firewall is refused)
        respx_mock.get(url__regex=rf"https://{host}\.test/api/firewall/filter/searchRule.*").mock(
            side_effect=lambda req: httpx.Response(200, json={"rows": [self.rule] if self.rule else []}))

    def arm(self, req):
        self.change = json.loads(req.content)["change"]
        return super().arm(req)

    def apply(self, req):
        op = self.ops.get(json.loads(req.content)["op_id"], {})
        if op.get("state") == "armed":
            self.before = dict(self.rule)
            self.rule = {**self.rule, **self.change["rule"]}
            self.applied = dict(self.rule)
        return super().apply(req)

    def abort(self, req):
        op = self.ops.get(json.loads(req.content)["op_id"], {})
        if op.get("state") in ("applied", "applying"):
            self.rule = dict(self.before)
        return super().abort(req)


async def guarded_deploy(client, host, profile, rule):
    built = (await client.get(f"/api/guarded-change/hosts/{host.id}/rules/{rule.id}/change")).json()
    started = await client.post(f"/api/guarded-change/hosts/{host.id}/operations",
                                json={"profile_id": str(profile.id), "change": built["change"], "source_rule_id": str(rule.id)})
    assert started.status_code == 200, started.text
    return built["change"], await run(uuid.UUID(started.json()["id"]))


async def edit(rule, **values):
    async with SessionLocal() as db:
        row = await db.get(FirewallRule, rule.id)
        for k, v in values.items():
            setattr(row, k, v)
        await db.commit()


async def recorded(rule, host):
    """(what OPNexus recorded as deployed, what the normal deploy would write now)."""
    async with SessionLocal() as db:
        dep = await db.scalar(select(RuleDeployment).where(RuleDeployment.rule_id == rule.id, RuleDeployment.host_id == host.id))
        row = await db.get(FirewallRule, rule.id)
        fresh = await db.get(OpnsenseHost, host.id)
        return dep.last_payload, _build_payload(row, fresh)


async def test_emptied_ports_are_emptied_on_the_firewall_and_nothing_else_is_touched(client, respx_mock):
    fw = RuleFirewall(respx_mock)
    host = await make_host()
    profile = await make_profile(host)
    rule = await make_rule(source_port="40000", destination_port="18085")
    _, op = await guarded_deploy(client, host, profile, rule)
    assert op.outcome == "confirmed" and fw.rule["destination_port"] == "18085" and fw.rule["source_port"] == "40000"
    fw.rule.update(source_not="1", gateway="WAN2_GW")                    # set by hand on the firewall: OPNexus does not manage them
    await edit(rule, source_port=None, destination_port=None, protocol="any")

    change, op = await guarded_deploy(client, host, profile, rule)

    assert change["op"] == "set" and change["rule"]["source_port"] == "" and change["rule"]["destination_port"] == ""
    assert op.outcome == "confirmed"
    assert (fw.rule["source_port"], fw.rule["destination_port"], fw.rule["protocol"]) == ("", "", "any")
    assert fw.rule["source_not"] == "1" and fw.rule["gateway"] == "WAN2_GW"
    assert not {"source_not", "gateway", "categories", "sequence", "placement"} & set(change["rule"])
    last, payload = await recorded(rule, host)
    assert last == payload, "the normal deploy must see nothing left to do"


async def test_a_rollback_puts_the_emptied_value_back(client, respx_mock):
    fw = RuleFirewall(respx_mock)
    host = await make_host()
    profile = await make_profile(host)
    rule = await make_rule()
    await guarded_deploy(client, host, profile, rule)
    before = dict(fw.rule)
    await edit(rule, destination_port=None)
    fw.post_overall = "failed"

    _, op = await guarded_deploy(client, host, profile, rule)

    assert op.change_state == "rolled_back"
    assert fw.applied["destination_port"] == ""                          # it was empty during the window ...
    assert fw.rule == before and fw.rule["destination_port"] == "18085"  # ... and is what it was afterwards
    last, payload = await recorded(rule, host)
    assert last["destination_port"] == "18085" and payload["destination_port"] == ""      # still open, and shown as open


async def test_an_emptied_port_of_a_block_rule_counts_as_every_port_for_the_start_note(client, respx_mock):
    """"set" keeps what it does not name: judged with the old port, a block that now covers the GUI port stayed unannounced."""
    RuleFirewall(respx_mock)
    host = await make_host()
    profile = await make_profile(host)
    rule = await make_rule()                                              # block, TCP, port 18085
    await guarded_deploy(client, host, profile, rule)
    await edit(rule, destination_port=None)
    change = (await client.get(f"/api/guarded-change/hosts/{host.id}/rules/{rule.id}/change")).json()["change"]
    async with SessionLocal() as db:
        fresh = await db.get(OpnsenseHost, host.id)
        notes = await start_notes.notes_on_host(db, fresh, change, None)
    assert [n["code"] for n in notes] == ["management_port"]


async def categorised_rule(fw, host, *names, **kw):
    """A rule that manages its categories, each rolled out to ``host`` under a UUID of that firewall."""
    rule = await make_rule(categories_managed=True, **kw)
    ids = []
    async with SessionLocal() as db:
        row = await db.get(FirewallRule, rule.id)
        for i, name in enumerate(names):
            category = FirewallCategory(id=uuid.uuid4(), name=name, color="")
            on_fw = f"aaaaaaaa-0000-0000-0000-00000000000{i}"
            db.add(category)
            db.add(CategoryDeployment(category_id=category.id, host_id=host.id, status="success", opnsense_category_uuid=on_fw,
                                      last_payload={"name": name}))
            fw.categories.append({"uuid": on_fw, "name": name, "color": "", "auto": "0"})
            row.categories.append(category)
            ids.append(str(category.id))
        await db.commit()
    return rule, ",".join(sorted(ids))


async def test_managed_categories_are_written_and_taken_away_again(client, respx_mock):
    fw = RuleFirewall(respx_mock)
    host = await make_host()
    profile = await make_profile(host)
    rule, central = await categorised_rule(fw, host, "web", "lab")

    change, op = await guarded_deploy(client, host, profile, rule)

    on_firewall = ",".join(sorted(r["uuid"] for r in fw.categories))
    assert change["rule"]["categories"] == on_firewall and fw.rule["categories"] == on_firewall
    assert op.outcome == "confirmed"
    last, payload = await recorded(rule, host)
    assert last["categories"] == central and last == payload             # recorded by the central ids, like the normal deploy

    async with SessionLocal() as db:
        row = await db.get(FirewallRule, rule.id)
        row.categories.clear()
        await db.commit()
    change, op = await guarded_deploy(client, host, profile, rule)
    assert change["rule"]["categories"] == "" and fw.rule["categories"] == "" and op.outcome == "confirmed"
    last, payload = await recorded(rule, host)
    assert last["categories"] == "" and last == payload


async def test_a_category_that_is_not_on_the_firewall_stops_the_guarded_deploy(client, respx_mock):
    fw = RuleFirewall(respx_mock)
    host = await make_host()
    rule, _ = await categorised_rule(fw, host, "web")
    async with SessionLocal() as db:
        dep = await db.scalar(select(CategoryDeployment).where(CategoryDeployment.host_id == host.id))
        dep.status = "pending"
        await db.commit()
    r = await client.get(f"/api/guarded-change/hosts/{host.id}/rules/{rule.id}/change")
    assert r.status_code == 409 and "web" in r.text
    async with SessionLocal() as db:
        dep = await db.scalar(select(CategoryDeployment).where(CategoryDeployment.host_id == host.id))
        dep.status = "success"
        await db.commit()
    fw.categories.clear()                                                # deleted by hand on the firewall
    r = await client.get(f"/api/guarded-change/hosts/{host.id}/rules/{rule.id}/change")
    assert r.status_code == 422 and "web" in r.text
    assert "arm" not in fw.calls
