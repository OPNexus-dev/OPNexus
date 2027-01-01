"""GitHub issue #9: a central alias whose content is a site variable is MEANT to differ between sites, so a rule with several targets may
name it (``checked_deploy._differs_by_site_variables``) - but only while every firewall holds exactly what the current definition gives for
it, rolled out and confirmed by OPNexus. Everything else is refused with ALIAS_CONTENT_DIFFERS as before."""
import json
import uuid

import httpx
import pytest
from sqlalchemy import update

from app.database import SessionLocal
from app.models.alias_deployment import AliasDeployment
from app.services.alias_deploy_service import sweep_expired_alias_deployments
from tests.approval_flow_support import ask, ask_ok, login, make_user
from tests.approval_support import set_mode
from tests.test_aliases import _alias_payload
from tests.test_rules import _create_host, _rule_payload

NAME = "CHROMECAST_DEVICES"
CONTENT = "{{CHROMECAST_STREAMERS}}"
VALUES = ("192.0.2.110, 192.0.2.111, 192.0.2.112", "198.51.100.50", "203.0.113.7")


class Firewall:
    """One firewall that keeps its aliases: what OPNexus writes is what the next search returns."""

    def __init__(self, respx_mock, base):
        self.aliases: dict[str, dict] = {}
        self.rules: list[dict] = []
        self.readable = True
        self.lan_label = "LAN"
        respx_mock.route(url__startswith=base).mock(side_effect=self.answer)

    def answer(self, request):
        path, method = request.url.path, request.method
        body = json.loads(request.content) if request.content.startswith(b"{") else {}
        if path.endswith("get_vip_status"):
            return httpx.Response(200, json={"rows": []})
        if path.endswith("/firewall/filter/getRule"):
            return httpx.Response(200, json={"rule": {"interface": {"lan": {"value": self.lan_label, "selected": 0}}}})
        if path.endswith("/firewall/alias/searchItem"):
            if not self.readable:
                return httpx.Response(500, json={"errorMessage": "broken"})
            return httpx.Response(200, json={"rows": list(self.aliases.values())})
        if path.endswith("/firewall/alias/addItem"):
            uid = str(uuid.uuid4())
            self.aliases[uid] = {**body["alias"], "uuid": uid}
            return httpx.Response(200, json={"result": "saved", "uuid": uid})
        if "/firewall/alias/setItem/" in path:
            uid = path.rsplit("/", 1)[1]
            self.aliases[uid] = {**body["alias"], "uuid": uid}
            return httpx.Response(200, json={"result": "saved"})
        if path.endswith("/firewall/filter/addRule"):
            self.rules.append(body["rule"])
            return httpx.Response(200, json={"result": "saved", "uuid": str(uuid.uuid4())})
        if method == "POST":
            return httpx.Response(200, json={"status": "ok"} if path.endswith(("/apply", "/reconfigure")) else {"result": "saved"})
        return httpx.Response(200, json={"rows": [], "total": 0})

    def row(self) -> dict:
        return next(r for r in self.aliases.values() if r["name"] == NAME)

    def by_hand(self, **fields):
        self.row().update(fields)


class World:
    def __init__(self, client, hosts, firewalls, alias):
        self.client, self.hosts, self.firewalls, self.alias = client, hosts, firewalls, alias

    async def roll_out_alias(self, confirm=True):
        done = await self.client.post(f"/api/aliases/{self.alias['id']}/deploy")
        assert done.status_code == 200, done.text
        # a refusal further down means nothing when the rollout itself did not work
        assert {d["status"] for d in done.json()["deployments"]} <= {"pending", "success"}, done.text
        if confirm:
            done = await self.client.post(f"/api/aliases/{self.alias['id']}/confirm")
            assert done.status_code == 200 and {d["status"] for d in done.json()["deployments"]} == {"success"}, done.text

    async def set_value(self, index, value):
        variables = {} if value is None else {"CHROMECAST_STREAMERS": value}
        done = await self.client.put(f"/api/hosts/{self.hosts[index]['id']}/variables", json={"variables": variables})
        assert done.status_code == 200, done.text

    async def deploy_rule(self, hosts=None):
        rule = await self.client.post("/api/rules", json=_rule_payload([h["id"] for h in hosts or self.hosts], source_net=NAME))
        assert rule.status_code == 201, rule.text
        return await self.client.post(f"/api/rules/{rule.json()['id']}/deploy")


async def _world(client, respx_mock, count=2, *, alias_on=None, content=CONTENT):
    """``count`` firewalls with their own value of the variable and the central alias, targeted at ``alias_on`` (indexes, default all)."""
    firewalls = [Firewall(respx_mock, f"https://fw{i + 1}.test") for i in range(count)]
    hosts = [await _create_host(client, f"fw{i + 1}", f"https://fw{i + 1}.test") for i in range(count)]
    world = World(client, hosts, firewalls, None)
    for index in range(count):
        await world.set_value(index, VALUES[index])
    targets = [hosts[i]["id"] for i in (range(count) if alias_on is None else alias_on)]
    resp = await client.post("/api/aliases", json=_alias_payload(targets, name=NAME, content=content, description="Streamers"))
    assert resp.status_code == 201, resp.text
    world.alias = resp.json()
    return world


def _assert_refused(world, resp, code="ALIAS_CONTENT_DIFFERS"):
    assert resp.status_code == 409, resp.text
    assert resp.json()["detail"]["code"] == code, resp.text
    assert resp.json()["detail"]["params"]["alias"] == NAME
    assert [fw.rules for fw in world.firewalls] == [[]] * len(world.firewalls)


def _assert_deployed(world, resp):
    assert resp.status_code == 200, resp.text
    assert [[r["source_net"] for r in fw.rules] for fw in world.firewalls] == [[NAME]] * len(world.firewalls)


@pytest.mark.asyncio
async def test_a_rule_for_two_sites_may_name_a_rolled_out_variable_alias(client, respx_mock):
    """Issue #9 end to end through the two deploy routes: one site with a comma list, the other with one address."""
    world = await _world(client, respx_mock)
    await world.roll_out_alias()
    assert [fw.row()["content"] for fw in world.firewalls] == ["192.0.2.110\n192.0.2.111\n192.0.2.112", "198.51.100.50"]
    _assert_deployed(world, await world.deploy_rule())


@pytest.mark.asyncio
async def test_an_alias_that_was_linked_counts_like_a_rolled_out_one(client, respx_mock):
    """The second site's alias was made by hand with exactly the right entries: rolling out links it instead of writing."""
    world = await _world(client, respx_mock)
    world.firewalls[1].aliases["hand"] = {"uuid": "hand", "name": NAME, "type": "host", "enabled": "1", "content": VALUES[1], "description": "Streamers"}
    await world.roll_out_alias()
    assert list(world.firewalls[1].aliases) == ["hand"]
    _assert_deployed(world, await world.deploy_rule())


@pytest.mark.asyncio
async def test_blanks_around_the_lines_of_the_firewall_are_the_same_content(client, respx_mock):
    world = await _world(client, respx_mock)
    await world.roll_out_alias()
    world.firewalls[0].by_hand(content=" 192.0.2.110 \n192.0.2.111\n\n192.0.2.112\n")      # as adopting and linking read it
    _assert_deployed(world, await world.deploy_rule())


@pytest.mark.asyncio
@pytest.mark.parametrize("change", [{"content": "198.51.100.51"}, {"content": "198.51.100.50\n198.51.100.51"}, {"type": "network"}, {"enabled": "0"}],
                         ids=["content", "one more entry", "type", "enabled"])
async def test_a_change_by_hand_is_refused(client, respx_mock, change):
    """Named as what it is: that firewall does not hold the definition."""
    world = await _world(client, respx_mock)
    await world.roll_out_alias()
    world.firewalls[1].by_hand(**change)
    if "content" not in change:      # type and enabled alone are no difference of content: give the check one to judge
        assert world.firewalls[0].row()["content"] != world.firewalls[1].row()["content"]
    _assert_refused(world, await world.deploy_rule(), "ALIAS_NOT_AS_DEFINED")


def _writes(respx_mock, host):
    return [c for c in respx_mock.calls if c.request.url.host == host and ("/firewall/alias/setItem/" in c.request.url.path
                                                                          or c.request.url.path.endswith("/firewall/alias/addItem"))]


def _dep(done, world, index):
    return next(d for d in done.json()["deployments"] if d["host_id"] == world.hosts[index]["id"])


@pytest.mark.asyncio
async def test_rolling_out_again_writes_the_definition_over_a_hand_change(client, respx_mock):
    """A variable alias is compared with the firewall: what somebody changed there by hand is written again, only there."""
    world = await _world(client, respx_mock)
    await world.roll_out_alias()
    world.firewalls[1].by_hand(content="198.51.100.51")
    _assert_refused(world, await world.deploy_rule(), "ALIAS_NOT_AS_DEFINED")
    before = (len(_writes(respx_mock, "fw1.test")), len(_writes(respx_mock, "fw2.test")))
    done = await client.post(f"/api/aliases/{world.alias['id']}/deploy")
    assert done.status_code == 200, done.text
    assert (_dep(done, world, 0)["status"], _dep(done, world, 1)["status"]) == ("success", "pending"), done.text
    assert world.firewalls[1].row()["content"] == VALUES[1]
    assert (len(_writes(respx_mock, "fw1.test")), len(_writes(respx_mock, "fw2.test"))) == (before[0], before[1] + 1)
    await client.post(f"/api/aliases/{world.alias['id']}/confirm")
    _assert_deployed(world, await world.deploy_rule())


@pytest.mark.asyncio
async def test_undoing_that_rollout_puts_the_hand_change_back(client, respx_mock):
    """Unconfirmed, the firewall gets what it had - the hand change, not an older definition."""
    world = await _world(client, respx_mock)
    await world.roll_out_alias()
    world.firewalls[1].by_hand(content="198.51.100.51")
    assert (await client.post(f"/api/aliases/{world.alias['id']}/deploy")).status_code == 200
    done = await client.post(f"/api/pending-confirmations/policy/alias/{world.alias['id']}/revert")
    assert done.status_code == 200 and done.json() == {"count": 1}, done.text
    async with SessionLocal() as db:       # "take back now" moves the deadline; the sweeper does the writing
        await sweep_expired_alias_deployments(db)
    assert world.firewalls[1].row()["content"] == "198.51.100.51"


@pytest.mark.asyncio
@pytest.mark.parametrize("change", [{"content": "198.51.100.51"}, {"enabled": "0"},
                                    {"content": "198.51.100.51", "description": "by hand"}], ids=["content", "enabled", "content-and-description"])
async def test_the_preview_shows_the_hand_change(client, respx_mock, change):
    world = await _world(client, respx_mock)
    await world.roll_out_alias()
    same = (await client.get(f"/api/aliases/{world.alias['id']}/preview")).json()
    assert [h["action"] for h in same["hosts"]] == ["unchanged", "unchanged"] and same["can_deploy"] is False
    assert same["basis"] == ""              # both firewalls were read: not "no live comparison"
    world.firewalls[1].by_hand(**change)
    plan = (await client.get(f"/api/aliases/{world.alias['id']}/preview")).json()
    fw2 = next(h for h in plan["hosts"] if h["host_id"] == world.hosts[1]["id"])
    assert fw2["action"] == "update" and plan["can_deploy"] is True, plan
    assert fw2["message"].startswith("Auf der Firewall geändert")
    assert [c["field"] for c in fw2["changes"]] == list(change), plan
    assert any("weicht von der Definition ab" in w for w in plan["warnings"])


@pytest.mark.asyncio
async def test_under_the_four_eyes_duty_a_hand_change_can_be_asked_for_and_is_written(client, respx_mock):
    """The stored state says "nothing to do": the request is accepted because the firewall says otherwise."""
    world = await _world(client, respx_mock)
    await world.roll_out_alias()
    await make_user(client, "aliasop", "operator")
    op = await login("aliasop")
    await set_mode("all")
    call = {"method": "POST", "path": f"/api/aliases/{world.alias['id']}/deploy"}
    assert (await ask(op, call)).status_code != 201                       # nothing differs: nothing to ask for
    world.firewalls[1].by_hand(content="198.51.100.51")
    made = await ask_ok(op, call)
    done = await client.post(f"/api/approvals/{made['id']}/approve", json={"comment": "ok"})
    assert done.status_code == 200 and done.json()["request"]["status"] == "executed", done.text
    assert world.firewalls[1].row()["content"] == VALUES[1]


@pytest.mark.asyncio
async def test_an_unreadable_firewall_is_said_and_not_written(client, respx_mock):
    world = await _world(client, respx_mock)
    await world.roll_out_alias()
    world.firewalls[1].by_hand(content="198.51.100.51")
    world.firewalls[1].readable = False
    plan = (await client.get(f"/api/aliases/{world.alias['id']}/preview")).json()
    assert any("ließ sich lesen" in w for w in plan["warnings"]), plan
    assert "kein Live-Abgleich" in plan["basis"]          # not every firewall was read
    world.firewalls[0].readable = False      # nothing read at all
    assert "kein Live-Abgleich" in (await client.get(f"/api/aliases/{world.alias['id']}/preview")).json()["basis"]
    world.firewalls[0].readable = True
    before = len(_writes(respx_mock, "fw2.test"))
    done = await client.post(f"/api/aliases/{world.alias['id']}/deploy")
    assert done.status_code == 200, done.text
    assert _dep(done, world, 1)["status"] == "success" and _dep(done, world, 1)["message"].startswith("Nicht mit der Firewall verglichen")
    assert len(_writes(respx_mock, "fw2.test")) == before


@pytest.mark.asyncio
async def test_a_plain_alias_is_not_compared_and_keeps_the_hand_change(client, respx_mock):
    world = await _world(client, respx_mock, content="192.0.2.110")
    await world.roll_out_alias()
    world.firewalls[1].by_hand(content="198.51.100.50")
    plan = (await client.get(f"/api/aliases/{world.alias['id']}/preview")).json()
    assert [h["action"] for h in plan["hosts"]] == ["unchanged", "unchanged"]
    await world.roll_out_alias(confirm=False)
    assert world.firewalls[1].row()["content"] == "198.51.100.50"


@pytest.mark.asyncio
async def test_after_a_changed_value_is_rolled_out_the_rule_passes(client, respx_mock):
    world = await _world(client, respx_mock)
    await world.roll_out_alias()
    await world.set_value(1, "198.51.100.60")
    _assert_refused(world, await world.deploy_rule(), "ALIAS_NOT_AS_DEFINED")      # the value changed and is not on the firewall yet
    await world.roll_out_alias()
    assert world.firewalls[1].row()["content"] == "198.51.100.60"
    _assert_deployed(world, await world.deploy_rule())


@pytest.mark.asyncio
async def test_a_changed_central_content_that_was_not_rolled_out_is_refused(client, respx_mock):
    world = await _world(client, respx_mock)
    await world.roll_out_alias()
    current = next(a for a in (await client.get("/api/aliases")).json() if a["id"] == world.alias["id"])
    done = await client.put(f"/api/aliases/{world.alias['id']}", json=_alias_payload(
        [h["id"] for h in world.hosts], name=NAME, content=CONTENT + "\n192.168.99.1", description="Streamers",
        expected_updated_at=current["updated_at"]))
    assert done.status_code == 200, done.text
    _assert_refused(world, await world.deploy_rule(), "ALIAS_NOT_AS_DEFINED")


@pytest.mark.asyncio
async def test_a_variable_that_is_missing_on_a_target_is_refused(client, respx_mock):
    world = await _world(client, respx_mock)
    await world.roll_out_alias()
    await world.set_value(1, None)
    _assert_refused(world, await world.deploy_rule(), "ALIAS_NOT_AS_DEFINED")


@pytest.mark.asyncio
@pytest.mark.parametrize("status", ["pending", "revert_failed", "error", "reverted"])
async def test_a_deployment_that_is_not_confirmed_is_refused(client, respx_mock, status):
    world = await _world(client, respx_mock)
    await world.roll_out_alias()
    async with SessionLocal() as db:
        await db.execute(update(AliasDeployment).where(AliasDeployment.host_id == uuid.UUID(world.hosts[1]["id"])).values(status=status))
        await db.commit()
    _assert_refused(world, await world.deploy_rule())


@pytest.mark.asyncio
async def test_an_alias_that_waits_for_its_confirmation_is_refused(client, respx_mock):
    world = await _world(client, respx_mock)
    await world.roll_out_alias(confirm=False)
    _assert_refused(world, await world.deploy_rule())


@pytest.mark.asyncio
async def test_a_target_without_a_deployment_is_refused_even_with_the_right_content(client, respx_mock):
    """The second site's alias was made by hand: it holds what OPNexus would write, but OPNexus never wrote or linked it."""
    world = await _world(client, respx_mock, alias_on=[0])
    await world.roll_out_alias()
    world.firewalls[1].aliases["hand"] = {"uuid": "hand", "name": NAME, "type": "host", "enabled": "1", "content": VALUES[1], "description": "Streamers"}
    _assert_refused(world, await world.deploy_rule())


@pytest.mark.asyncio
@pytest.mark.parametrize("third", ["unreadable", "without the alias"])
async def test_every_target_must_be_read_and_hold_the_alias(client, respx_mock, third):
    """Two firewalls differ by design; the third one decides."""
    world = await _world(client, respx_mock, 3)
    await world.roll_out_alias()
    if third == "unreadable":
        world.firewalls[2].readable = False
    else:
        world.firewalls[2].aliases.clear()
    _assert_refused(world, await world.deploy_rule(), "ALIAS_CONTENT_DIFFERS" if third == "unreadable" else "ALIAS_NOT_AS_DEFINED")


@pytest.mark.asyncio
async def test_a_literal_central_alias_that_differs_is_refused_as_before(client, respx_mock):
    world = await _world(client, respx_mock, content="192.0.2.110")
    await world.roll_out_alias()
    world.firewalls[1].by_hand(content="198.51.100.50")
    _assert_refused(world, await world.deploy_rule())


@pytest.mark.asyncio
async def test_a_hand_made_alias_that_differs_is_refused_as_before(client, respx_mock):
    world = await _world(client, respx_mock)
    assert (await client.delete(f"/api/aliases/{world.alias['id']}")).status_code in (200, 204)
    for firewall, value in zip(world.firewalls, VALUES):
        firewall.aliases["hand"] = {"uuid": "hand", "name": NAME, "type": "host", "enabled": "1", "content": value.split(",")[0], "description": ""}
    _assert_refused(world, await world.deploy_rule())
