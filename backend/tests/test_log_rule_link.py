"""R17: a log line whose rid is a rule OPNexus deployed on THAT firewall points at the OPNexus rule; nothing else is guessed."""
import uuid
from datetime import datetime, timezone

import pytest

from app.database import SessionLocal
from app.models.log_entry import FirewallLogEntry
from app.models.policy_hierarchy_rule_deployment import PolicyHierarchyRuleDeployment
from app.services import log_rule_service
from tests.test_logs import _create_host
from tests.test_rule_usage_overlap import _deploy_row, _rule

LIVE = "7c1f0b6e-2a9d-4c53-b8e1-3f4a5d6c7e80"            # the uuid the firewall gave the deployed rule
FLAT = LIVE.replace("-", "")


async def _line(host_id, rid, digest, label="some text"):
    async with SessionLocal() as db:
        db.add(FirewallLogEntry(host_id=uuid.UUID(host_id), timestamp=datetime.now(timezone.utc), action="pass", interface="lan", direction="in",
                                protocol="tcp", source_net="10.0.0.1", source_port="5000", destination_net="10.0.0.2", destination_port="443",
                                label=label, raw={"rid": rid} if rid is not None else {}, digest=digest))
        await db.commit()


def test_an_id_is_compared_without_dashes_or_case():
    assert log_rule_service.normalise(LIVE) == FLAT
    assert log_rule_service.normalise(FLAT.upper()) == FLAT
    for junk in (None, "", "anti-lockout rule", "12345", FLAT + "0", "zz" * 16, FLAT[:-1]):
        assert log_rule_service.normalise(junk) is None


@pytest.mark.asyncio
async def test_a_line_of_a_deployed_rule_names_the_rule(client, respx_mock):
    host = await _create_host(client, respx_mock, "fw-a", "https://fw-a.test")
    rule = await _rule(client, [host["id"]], "Web in", action="pass")
    await _deploy_row(rule["id"], host["id"], LIVE)
    await _line(host["id"], LIVE, "d-1")
    await _line(host["id"], FLAT, "d-2")                                    # a firewall that writes the id without dashes
    items = (await client.get("/api/logs")).json()["items"]
    assert len(items) == 2
    for item in items:
        assert item["rule"] == {"kind": "rule", "id": rule["id"], "name": "Web in"}


@pytest.mark.asyncio
async def test_lines_that_are_no_deployed_rule_get_no_link(client, respx_mock):
    host = await _create_host(client, respx_mock, "fw-a", "https://fw-a.test")
    await _line(host["id"], "3345e04986bd5750d23b77cbbb21271f", "d-1", label="anti-lockout rule")     # an automatic rule
    await _line(host["id"], None, "d-2")                                                              # no rid at all
    await _line(host["id"], "not an id", "d-3")
    items = (await client.get("/api/logs")).json()["items"]
    assert len(items) == 3 and all(i["rule"] is None for i in items)


@pytest.mark.asyncio
async def test_the_id_counts_on_the_firewall_it_was_written_by(client, respx_mock):
    """Two firewalls can hold an unrelated rule under the same id; the link must not cross over."""
    a = await _create_host(client, respx_mock, "fw-a", "https://fw-a.test")
    b = await _create_host(client, respx_mock, "fw-b", "https://fw-b.test")
    rule = await _rule(client, [a["id"]], "Only on A", action="pass")
    await _deploy_row(rule["id"], a["id"], LIVE)
    await _line(a["id"], LIVE, "a-1")
    await _line(b["id"], LIVE, "b-1")
    by_host = {i["host_id"]: i["rule"] for i in (await client.get("/api/logs")).json()["items"]}
    assert by_host[a["id"]]["name"] == "Only on A" and by_host[b["id"]] is None


@pytest.mark.asyncio
async def test_a_hierarchy_rule_is_found_too(client, respx_mock):
    from tests.test_policy_hierarchy import _create_group, _hrule_payload
    host = await _create_host(client, respx_mock, "fw-a", "https://fw-a.test")
    group = await _create_group(client, "Root")
    created = (await client.post("/api/policy-hierarchy/rules", json=_hrule_payload(group["id"], description="From the top"))).json()
    async with SessionLocal() as db:
        db.add(PolicyHierarchyRuleDeployment(policy_hierarchy_id=uuid.UUID(created["id"]), host_id=uuid.UUID(host["id"]), status="success",
                                             opnsense_policy_hierarchy_uuid=LIVE, last_payload={}))
        await db.commit()
    await _line(host["id"], LIVE, "h-1")
    ref = (await client.get("/api/logs")).json()["items"][0]["rule"]
    assert ref == {"kind": "hierarchy", "id": created["id"], "name": "From the top"}


@pytest.mark.asyncio
async def test_the_rules_of_a_page_are_looked_up_once_for_the_whole_page(client, respx_mock, monkeypatch):
    host = await _create_host(client, respx_mock, "fw-a", "https://fw-a.test")
    await _line(host["id"], None, "d-1")
    asked = []
    original = log_rule_service.resolve

    async def spy(db, rows):
        asked.append(len(rows))
        return await original(db, rows)
    monkeypatch.setattr("app.routers.logs.log_rule_service.resolve", spy)
    assert (await client.get("/api/logs")).status_code == 200 and asked == [1]
