"""R20 WP1: blueprints (model and CRUD), the derived variable/role schema, the delete guards, rights per role, the switch.

The central test is the equality test: ``blueprint_objects`` must name exactly the objects that ``effective_hosts`` lists a host
for after the host has really been put into the blueprint's groups (device groups and hierarchy group). If the two ever disagree, a
blueprint would show a different set than a host actually receives."""
import uuid
from datetime import datetime, timezone

import pytest
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import selectinload

from app.database import SessionLocal
from app.models.alias import FirewallAlias
from app.models.audit import AuditEvent
from app.models.blueprint import Blueprint, BlueprintRun
from app.models.ipsec_tunnel import IpsecTunnel
from app.models.one_to_one import OneToOneRule
from app.models.openvpn_instance import OpenVpnInstance
from app.models.outbound_nat import OutboundNatRule
from app.models.policy import DeviceGroup
from app.models.policy_hierarchy_group import PolicyHierarchyGroup
from app.models.policy_hierarchy_rule import PolicyHierarchyRule
from app.models.port_forward import PortForwardRule
from app.models.rule import FirewallRule
from app.models.wireguard_tunnel import WireguardTunnel
from app.services import blueprint_service, policy_hierarchy_service
from app.services.policy_hierarchy_target_service import hydrate_hierarchy_targets
from app.services.policy_service import effective_hosts
from tests.test_aliases import _alias_payload
from tests.test_api_tokens import _bearer, _login, _make
from tests.test_ipsec import _tunnel_payload as _ipsec_payload
from tests.test_one_to_one import _nat_payload as _o2o_payload
from tests.test_openvpn import _instance_payload as _ovpn_payload
from tests.test_operator_role import _operator
from tests.test_outbound_nat import _nat_payload as _onat_payload
from tests.test_policy_hierarchy import _hrule_payload
from tests.test_port_forward import _pf_payload
from tests.test_rules import _create_host, _rule_payload
from tests.test_wireguard import _tunnel_payload as _wg_payload

# Independent of the implementation under test: the models of everything that is targeted at groups.
_TARGETED = (FirewallRule, FirewallAlias, PortForwardRule, OneToOneRule, OutboundNatRule, IpsecTunnel, OpenVpnInstance, WireguardTunnel)

PW = "readonly-pass-123"


async def _post(client, path, body, status=201):
    resp = await client.post(path, json=body)
    assert resp.status_code == status, resp.text
    return resp.json()


async def _group(client, name, host_ids=()):
    return (await _post(client, "/api/groups", {"name": name, "host_ids": list(host_ids)}))["id"]


async def _hgroup(client, name, parent_id=None):
    return (await _post(client, "/api/policy-hierarchy/groups", {"name": name, "parent_id": parent_id}))["id"]


def _bp(name="Branch", **extra):
    return {"name": name, **extra}


async def _blueprint(client, name="Branch", **extra):
    return await _post(client, "/api/blueprints", _bp(name, **extra))


def _code(resp):
    return resp.json()["detail"]["code"]


# ── the equality test ─────────────────────────────────────────────────────────────────────────────────────────

async def _reached_by(host_id: str) -> set[tuple[str, str]]:
    """Every object (kind, description) that lists the host as an effective target, asked the way the deploy code asks."""
    reached: set[tuple[str, str]] = set()
    async with SessionLocal() as db:
        for model in _TARGETED:
            entities = (await db.scalars(select(model).options(
                selectinload(model.targets), selectinload(model.groups).selectinload(DeviceGroup.hosts)))).unique().all()
            await hydrate_hierarchy_targets(db, entities)
            for entity in entities:
                if host_id in {str(h.id) for h in effective_hosts(entity)}:
                    reached.add((model.__tablename__, blueprint_service._label(entity)))
        groups = list((await db.scalars(select(PolicyHierarchyGroup).options(selectinload(PolicyHierarchyGroup.hosts)))).all())
        for rule in (await db.scalars(select(PolicyHierarchyRule))).all():
            if host_id in {str(h.id) for h in policy_hierarchy_service.effective_hosts(rule, groups)}:
                reached.add((PolicyHierarchyRule.__tablename__, rule.description))
    return reached


async def _listed_by_blueprint(blueprint_id: str) -> set[tuple[str, str]]:
    async with SessionLocal() as db:
        row = await db.get(Blueprint, uuid.UUID(blueprint_id))
        tables = {kind: model.__tablename__ for kind, model, _ in blueprint_service._KINDS}
        tables[blueprint_service.HIERARCHY_RULE] = PolicyHierarchyRule.__tablename__
        return {(tables[o.kind], o.label) for o in await blueprint_service.blueprint_objects(db, row)}


@pytest.mark.asyncio
async def test_blueprint_objects_are_exactly_what_a_host_receives_after_joining(client):
    """Tree: root > mid > leaf, root > side. The blueprint stands on ``mid`` and device group ``blue``. A resource authored on root or
    mid reaches a host in mid; one authored on leaf or side does not."""
    existing = await _create_host(client, "existing", "https://existing.test")   # a host that already has direct targets somewhere
    blue = await _group(client, "blue")
    other = await _group(client, "other")
    root = await _hgroup(client, "root")
    mid = await _hgroup(client, "mid", root)
    leaf = await _hgroup(client, "leaf", mid)
    side = await _hgroup(client, "side", root)

    # Device-group targeted objects of every kind: one for the blueprint's group, one for another group.
    await _post(client, "/api/rules", _rule_payload([], description="rule blue", target_group_ids=[blue]))
    await _post(client, "/api/rules", _rule_payload([], description="rule other", target_group_ids=[other]))
    await _post(client, "/api/rules", _rule_payload([], description="rule both", target_group_ids=[other, blue]))
    await _post(client, "/api/rules", _rule_payload([existing["id"]], description="rule direct only"))   # a direct target: never part of it
    await _post(client, "/api/aliases", _alias_payload([], name="a_blue", target_group_ids=[blue]))
    await _post(client, "/api/aliases", _alias_payload([], name="a_other", target_group_ids=[other]))
    await _post(client, "/api/port-forward", _pf_payload([], description="pf blue", target_group_ids=[blue]))
    await _post(client, "/api/port-forward", _pf_payload([], description="pf other", target_group_ids=[other]))
    await _post(client, "/api/one-to-one", _o2o_payload([], description="o2o blue", target_group_ids=[blue]))
    await _post(client, "/api/outbound-nat", _onat_payload([], description="onat blue", target_group_ids=[blue]))
    await _post(client, "/api/outbound-nat", _onat_payload([], description="onat other", target_group_ids=[other]))
    await _post(client, "/api/ipsec/tunnels", _ipsec_payload([], description="ipsec blue", target_group_ids=[blue]))
    await _post(client, "/api/ipsec/tunnels", _ipsec_payload([], description="ipsec other", target_group_ids=[other]))
    await _post(client, "/api/openvpn/instances", _ovpn_payload([], description="ovpn other", target_group_ids=[other]))
    await _post(client, "/api/wireguard/tunnels", _wg_payload([], server_name="wg-blue", target_group_ids=[blue]))

    # Hierarchy-authored aliases and NAT: root and mid reach the blueprint's host, leaf and side do not.
    for name, group in (("a_root", root), ("a_mid", mid), ("a_leaf", leaf), ("a_side", side)):
        await _post(client, "/api/aliases", _alias_payload([], name=name, policy_hierarchy_group_id=group))
    for description, group in (("pf root", root), ("pf leaf", leaf), ("pf side", side)):
        await _post(client, "/api/port-forward", _pf_payload([], description=description, policy_hierarchy_group_id=group))
    await _post(client, "/api/one-to-one", _o2o_payload([], description="o2o mid", policy_hierarchy_group_id=mid))
    await _post(client, "/api/one-to-one", _o2o_payload([], description="o2o side", policy_hierarchy_group_id=side))
    await _post(client, "/api/outbound-nat", _onat_payload([], description="onat root", policy_hierarchy_group_id=root))
    await _post(client, "/api/outbound-nat", _onat_payload([], description="onat leaf", policy_hierarchy_group_id=leaf))
    # Hierarchy rules: the chain (mid, root) applies, a child and a sibling do not.
    for description, group in (("hr root", root), ("hr mid", mid), ("hr leaf", leaf), ("hr side", side)):
        await _post(client, "/api/policy-hierarchy/rules", _hrule_payload(group, description=description))

    blueprint = await _blueprint(client, group_ids=[blue], hierarchy_group_id=mid)
    listed = await _listed_by_blueprint(blueprint["id"])

    # Now really make a brand new host a member and ask the deploy code which objects reach it.
    fresh = await _create_host(client, "fresh", "https://fresh.test")
    assert await _reached_by(fresh["id"]) == set()                                  # before joining, nothing reaches it
    assert (await client.put(f"/api/groups/{blue}", json={"name": "blue", "host_ids": [fresh["id"]]})).status_code == 200
    assert (await client.patch(f"/api/hosts/{fresh['id']}", json={"policy_hierarchy_group_id": mid})).status_code == 200
    reached = await _reached_by(fresh["id"])

    assert listed == reached                                                        # the equality
    descriptions = {label for _, label in listed}
    assert descriptions == {"rule blue", "rule both", "a_blue", "pf blue", "o2o blue", "onat blue", "ipsec blue", "wg-blue",
                            "a_root", "a_mid", "pf root", "o2o mid", "onat root", "hr root", "hr mid"}   # and it is the set the design names
    assert not descriptions & {"rule other", "rule direct only", "a_other", "a_leaf", "a_side", "pf leaf", "pf side", "o2o side",
                               "onat leaf", "hr leaf", "hr side", "ovpn other", "ipsec other", "onat other", "pf other"}


@pytest.mark.asyncio
async def test_a_blueprint_without_groups_stands_for_nothing(client):
    await _post(client, "/api/rules", _rule_payload([], description="somewhere", target_group_ids=[await _group(client, "g")]))
    blueprint = await _blueprint(client)
    assert await _listed_by_blueprint(blueprint["id"]) == set()
    schema = (await client.get(f"/api/blueprints/{blueprint['id']}/schema")).json()
    assert schema["objects"]["total"] == 0 and schema["variables"] == [] and schema["unused_annotations"] == []


# ── CRUD ──────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_crud_roundtrip(client):
    g1, g2 = await _group(client, "g-one"), await _group(client, "g-two")
    hg = await _hgroup(client, "tree")
    host = await _create_host(client, "ref", "https://ref.test")
    made = await _blueprint(client, "Filiale", description="  small branch ", group_ids=[g2, g1, g1], hierarchy_group_id=hg,
                            options={"probes": [{"type": "ping", "target": "10.0.0.53"}, {"type": "ping", "target": "10.0.0.53"},
                                                {"type": "tcp", "target": "hq.example.org", "port": 443}],
                                     "reference_host_id": host["id"]})
    assert made["name"] == "Filiale" and made["description"] == "small branch" and made["created_by"] == "admin"
    assert [g["name"] for g in made["groups"]] == ["g-one", "g-two"] and sorted(made["group_ids"]) == sorted([g1, g2])
    assert made["hierarchy_group_id"] == hg and made["hierarchy_group_name"] == "tree"
    assert made["options"] == {"probes": [{"type": "ping", "target": "10.0.0.53", "port": None},
                                          {"type": "tcp", "target": "hq.example.org", "port": 443}], "reference_host_id": host["id"]}
    assert len(made["version"]) == 16
    assert (await client.get(f"/api/blueprints/{made['id']}")).json() == made
    assert [b["name"] for b in (await client.get("/api/blueprints")).json()] == ["Filiale"]

    changed = await client.put(f"/api/blueprints/{made['id']}", json=_bp("Filiale 2", group_ids=[g1], options={}))
    assert changed.status_code == 200, changed.text
    body = changed.json()
    assert body["name"] == "Filiale 2" and body["group_ids"] == [g1] and body["hierarchy_group_id"] is None
    assert body["options"] == {"probes": [], "reference_host_id": None} and body["version"] != made["version"]
    assert body["created_at"] == made["created_at"] and body["updated_at"] >= made["updated_at"]

    assert (await client.delete(f"/api/blueprints/{made['id']}")).status_code == 204
    gone = await client.get(f"/api/blueprints/{made['id']}")
    assert gone.status_code == 404 and _code(gone) == "BLUEPRINT_NOT_FOUND"
    assert (await client.put(f"/api/blueprints/{made['id']}", json=_bp())).status_code == 404
    assert (await client.delete(f"/api/blueprints/{made['id']}")).status_code == 404
    assert (await client.get("/api/blueprints")).json() == []
    assert (await client.delete(f"/api/groups/{g1}")).status_code == 204            # nothing holds the group any more


@pytest.mark.asyncio
async def test_names_are_unique_and_must_not_be_blank(client):
    first = await _blueprint(client, "One")
    second = await _blueprint(client, "Two")
    dup = await client.post("/api/blueprints", json=_bp("One"))
    assert dup.status_code == 409 and _code(dup) == "BLUEPRINT_NAME_TAKEN"
    clash = await client.put(f"/api/blueprints/{second['id']}", json=_bp("One"))
    assert clash.status_code == 409 and _code(clash) == "BLUEPRINT_NAME_TAKEN"
    assert (await client.put(f"/api/blueprints/{first['id']}", json=_bp("One", description="same name, own row"))).status_code == 200
    for bad in ("", "   "):
        assert (await client.post("/api/blueprints", json=_bp(bad))).status_code == 422


@pytest.mark.asyncio
async def test_references_must_exist(client):
    missing = str(uuid.uuid4())
    for field, body in (("group_ids", {"group_ids": [missing]}), ("hierarchy_group_id", {"hierarchy_group_id": missing}),
                        ("options.reference_host_id", {"options": {"reference_host_id": missing}})):
        resp = await client.post("/api/blueprints", json=_bp(**body))
        assert resp.status_code == 422, resp.text
        assert _code(resp) == "BLUEPRINT_INVALID" and resp.json()["detail"]["params"]["field"] == field
    assert (await client.get("/api/blueprints")).json() == []                       # nothing half-written


@pytest.mark.asyncio
async def test_probes_follow_the_rules_of_the_rollout_probes(client):
    for probes in ([{"type": "tcp", "target": "10.0.0.1"}],                                       # tcp needs a port
                   [{"type": "ping", "target": "10.0.0.1", "port": 22}],                          # ping has none
                   [{"type": "ping", "target": "bad target;rm"}],
                   [{"type": "icmp", "target": "10.0.0.1"}],
                   [{"type": "ping", "target": f"10.0.0.{i}"} for i in range(11)]):               # at most 10
        assert (await client.post("/api/blueprints", json=_bp(options={"probes": probes}))).status_code == 422, probes
    assert (await client.post("/api/blueprints", json=_bp(options={"unknown": 1}))).status_code == 422


@pytest.mark.asyncio
async def test_annotations_are_validated(client):
    ok = {"LAN_NET": {"label": "LAN", "kind": "network", "example": "192.0.2.0/24"}, "IF_GUEST": {"kind": "interface", "required": True}}
    made = await _blueprint(client, annotations=ok)
    assert made["annotations"]["LAN_NET"] == {"label": "LAN", "help": "", "kind": "network", "example": "192.0.2.0/24", "required": False}
    assert made["annotations"]["IF_GUEST"]["required"] is True
    bad = [{"lan_net": {}},                                             # not a variable name
           {"IF_": {}}, {"IF_lan": {}},                                 # not a role name
           {"LAN_NET": {"required": True}},                             # only a role can be required
           {"IF_GUEST": {"kind": "port"}},                              # a role is an interface
           {"LAN_NET": {"kind": "interface"}},                          # an ordinary variable is not
           {"LAN_NET": {"kind": "colour"}}, {"LAN_NET": {"label": "x" * 81}}, {"LAN_NET": {"help": "x" * 301}},
           {"LAN_NET": {"example": "x" * 81}}, {"LAN_NET": {"value": "10.0.0.0/24"}}]   # no value field exists
    for annotations in bad:
        assert (await client.post("/api/blueprints", json=_bp("bad", annotations=annotations))).status_code in (422,), annotations
    assert [b["name"] for b in (await client.get("/api/blueprints")).json()] == ["Branch"]


# ── version check (R23) ────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_save_over_somebody_elses_change_is_refused_with_who_and_when(client):
    made = await _blueprint(client, description="v1")
    stale = made["version"]
    second = await client.put(f"/api/blueprints/{made['id']}", json=_bp(description="v2", expected_version=stale))
    assert second.status_code == 200 and second.json()["version"] != stale
    refused = await client.put(f"/api/blueprints/{made['id']}", json=_bp(description="v3", expected_version=stale))
    assert refused.status_code == 409
    detail = refused.json()["detail"]
    assert detail["code"] == "EDIT_CONFLICT_BY" and detail["params"]["by"] == "admin"
    datetime.fromisoformat(detail["params"]["at"])
    assert (await client.get(f"/api/blueprints/{made['id']}")).json()["description"] == "v2"   # the refused save changed nothing
    # The current version is accepted; a client that sends none keeps working.
    assert (await client.put(f"/api/blueprints/{made['id']}", json=_bp(description="v3", expected_version=second.json()["version"]))).status_code == 200
    assert (await client.put(f"/api/blueprints/{made['id']}", json=_bp(description="v4"))).status_code == 200


@pytest.mark.asyncio
async def test_the_version_follows_every_editable_part(client):
    group, other_group = await _group(client, "va"), await _group(client, "vb")
    hg = await _hgroup(client, "vh")
    base = await _blueprint(client, group_ids=[group])
    seen = {base["version"]}
    for change in ({"description": "x"}, {"group_ids": [group, other_group]}, {"hierarchy_group_id": hg},
                   {"annotations": {"SITE": {"label": "Site"}}}, {"options": {"probes": [{"type": "ping", "target": "10.0.0.1"}]}}):
        body = _bp(**{"group_ids": [group], **change})
        resp = await client.put(f"/api/blueprints/{base['id']}", json=body)
        assert resp.status_code == 200, resp.text
        assert resp.json()["version"] not in seen, change                                 # every kind of change moves the version
        seen.add(resp.json()["version"])
    again = await client.put(f"/api/blueprints/{base['id']}", json=_bp(group_ids=[group, group], options={"probes": [{"type": "ping", "target": "10.0.0.1"}]}))
    assert again.json()["version"] == resp.json()["version"]                              # the same content has the same version


# ── the schema is derived ──────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_schema_is_derived_from_the_objects_and_never_holds_a_value(client):
    host = await _create_host(client, "fresh", "https://fresh.test")
    blue = await _group(client, "blue")
    other = await _group(client, "other")
    hg = await _hgroup(client, "tree")
    await _post(client, "/api/rules", _rule_payload([], description="lan ssh", source_net="{{LAN_NET}}", interface="{{IF_LAN}}", target_group_ids=[blue]))
    await _post(client, "/api/rules", _rule_payload([], description="guest web", interface="{{IF_GUEST}}", destination_net="{{GUEST_NET}}", target_group_ids=[blue]))
    await _post(client, "/api/aliases", _alias_payload([], name="dns", content="{{DNS_IP}}", target_group_ids=[blue]))
    await _post(client, "/api/aliases", _alias_payload([], name="plain", content="10.0.0.1", target_group_ids=[blue]))
    await _post(client, "/api/aliases", _alias_payload([], name="tree_alias", content="{{LAN_NET}}", policy_hierarchy_group_id=hg))
    await _post(client, "/api/policy-hierarchy/rules", _hrule_payload(hg, description="hr", interface="{{IF_HQ}}"))
    # Used by an object outside the blueprint only: must not appear.
    await _post(client, "/api/rules", _rule_payload([], description="elsewhere", source_net="{{ELSEWHERE}}", target_group_ids=[other]))
    # A value stored for the host must not leak into the schema either.
    assert (await client.put(f"/api/hosts/{host['id']}/variables", json={"variables": {"LAN_NET": "10.99.0.0/24", "ELSEWHERE": "1.2.3.4"}})).status_code == 200

    blueprint = await _blueprint(client, group_ids=[blue], hierarchy_group_id=hg, annotations={
        "LAN_NET": {"label": "LAN network", "help": "The inside network", "kind": "network", "example": "192.168.10.0/24"},
        "IF_GUEST": {"required": True, "label": "Guest interface"},
        "OLD_NAME": {"label": "was used once"}})
    schema = (await client.get(f"/api/blueprints/{blueprint['id']}/schema")).json()

    by_name = {v["name"]: v for v in schema["variables"]}
    assert list(by_name) == ["DNS_IP", "GUEST_NET", "LAN_NET", "IF_GUEST", "IF_HQ", "IF_LAN"]   # ordinary names first, roles last, each sorted
    assert "ELSEWHERE" not in by_name
    lan = by_name["LAN_NET"]
    assert (lan["label"], lan["help"], lan["kind"], lan["example"], lan["annotated"], lan["role"]) == (
        "LAN network", "The inside network", "network", "192.168.10.0/24", True, False)
    assert {(u["kind"], u["label"]) for u in lan["used_by"]} == {("rule", "lan ssh"), ("alias", "tree_alias")}
    assert by_name["DNS_IP"]["label"] == "DNS_IP" and by_name["DNS_IP"]["annotated"] is False and by_name["DNS_IP"]["kind"] is None
    assert by_name["DNS_IP"]["required"] is False and by_name["GUEST_NET"]["required"] is False         # an ordinary variable has no "optional" flag to read
    assert by_name["IF_GUEST"]["required"] is True and by_name["IF_GUEST"]["role"] is True and by_name["IF_GUEST"]["kind"] == "interface"
    assert by_name["IF_LAN"]["required"] is False and by_name["IF_LAN"]["kind"] == "interface"           # a role is optional unless annotated
    assert by_name["IF_HQ"]["used_by"][0]["kind"] == "policy_hierarchy_rule"
    assert schema["unused_annotations"] == ["OLD_NAME"]
    assert schema["objects"]["rule"] == 2 and schema["objects"]["alias"] == 3 and schema["objects"]["policy_hierarchy_rule"] == 1 and schema["objects"]["total"] == 6

    # An example is placeholder text only: no value, no default, and nothing from the host's stored values.
    dumped = str(schema)
    for forbidden in ("value", "default", "10.99.0.0/24", "1.2.3.4"):
        assert forbidden not in dumped, forbidden
    assert all(set(v) == {"name", "role", "label", "help", "kind", "example", "required", "annotated", "used_by"} for v in schema["variables"])
    stored = (await client.get(f"/api/hosts/{host['id']}/variables")).json()["variables"]
    assert {v["name"]: v["value"] for v in stored if v["value"]} == {"LAN_NET": "10.99.0.0/24", "ELSEWHERE": "1.2.3.4"}   # untouched
    assert (await client.get(f"/api/blueprints/{uuid.uuid4()}/schema")).status_code == 404


@pytest.mark.asyncio
async def test_schema_follows_the_objects_when_they_change(client):
    blue = await _group(client, "blue")
    rule = await _post(client, "/api/rules", _rule_payload([], description="r", source_net="{{LAN_NET}}", target_group_ids=[blue]))
    blueprint = await _blueprint(client, group_ids=[blue], annotations={"LAN_NET": {"label": "LAN"}})
    names = lambda s: [v["name"] for v in s["variables"]]       # noqa: E731
    assert names((await client.get(f"/api/blueprints/{blueprint['id']}/schema")).json()) == ["LAN_NET"]
    async with SessionLocal() as db:                                                      # the rule is edited behind the blueprint's back
        (await db.get(FirewallRule, uuid.UUID(rule["id"]))).source_net = "{{SITE_NET}}"
        await db.commit()
    schema = (await client.get(f"/api/blueprints/{blueprint['id']}/schema")).json()
    assert names(schema) == ["SITE_NET"] and schema["unused_annotations"] == ["LAN_NET"]


# ── delete guards ──────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_a_group_a_blueprint_names_cannot_be_deleted(client):
    group, spare = await _group(client, "named"), await _group(client, "spare")
    blueprint = await _blueprint(client, "Guarding", group_ids=[group])
    refused = await client.delete(f"/api/groups/{group}")
    assert refused.status_code == 409 and _code(refused) == "BLUEPRINT_GROUP_IN_USE"
    assert refused.json()["detail"]["params"] == {"blueprint": "Guarding"}
    assert (await client.delete(f"/api/groups/{spare}")).status_code == 204          # an unnamed group is still deletable
    assert (await client.put(f"/api/blueprints/{blueprint['id']}", json=_bp("Guarding", group_ids=[]))).status_code == 200
    assert (await client.delete(f"/api/groups/{group}")).status_code == 204
    # The same once the blueprint itself is gone.
    other = await _group(client, "named-2")
    made = await _blueprint(client, "Second", group_ids=[other])
    assert (await client.delete(f"/api/groups/{other}")).status_code == 409
    assert (await client.delete(f"/api/blueprints/{made['id']}")).status_code == 204
    assert (await client.delete(f"/api/groups/{other}")).status_code == 204


@pytest.mark.asyncio
async def test_a_hierarchy_group_a_blueprint_names_cannot_be_deleted(client):
    named, free = await _hgroup(client, "h-named"), await _hgroup(client, "h-free")
    blueprint = await _blueprint(client, "HG", hierarchy_group_id=named)
    refused = await client.delete(f"/api/policy-hierarchy/groups/{named}")
    assert refused.status_code == 409 and _code(refused) == "BLUEPRINT_GROUP_IN_USE"
    assert (await client.delete(f"/api/policy-hierarchy/groups/{free}")).status_code == 204
    await client.put(f"/api/blueprints/{blueprint['id']}", json=_bp("HG"))
    assert (await client.delete(f"/api/policy-hierarchy/groups/{named}")).status_code == 204


async def _open_run(host, blueprint, status="draft", host_id=None):
    async with SessionLocal() as db:
        run = BlueprintRun(blueprint_id=uuid.UUID(blueprint["id"]), blueprint_name=blueprint["name"], snapshot={}, host_id=uuid.UUID(host["id"]),
                           host_name=host["name"], status=status, stage=0, chunk=0, revision=0, created_by="admin",
                           created_at=datetime.now(timezone.utc))
        db.add(run)
        await db.commit()
        return run.id


@pytest.mark.asyncio
async def test_a_host_with_an_open_run_cannot_be_deleted_and_neither_can_the_blueprint(client):
    host = await _create_host(client, "setup-fw", "https://setup.test")
    blueprint = await _blueprint(client, "Running")
    run_id = await _open_run(host, blueprint, "running")
    refused = await client.delete(f"/api/hosts/{host['id']}", params={"confirm_name": "setup-fw"})
    assert refused.status_code == 409 and _code(refused) == "BLUEPRINT_RUN_ACTIVE"
    assert refused.json()["detail"]["params"] == {"blueprint": "Running"}
    refused = await client.delete(f"/api/blueprints/{blueprint['id']}")
    assert refused.status_code == 409 and _code(refused) == "BLUEPRINT_RUN_ACTIVE"
    assert (await client.get(f"/api/blueprints/{blueprint['id']}")).status_code == 200

    async with SessionLocal() as db:                                                      # the run ends
        (await db.get(BlueprintRun, run_id)).status = "succeeded"
        await db.commit()
    assert (await client.delete(f"/api/hosts/{host['id']}", params={"confirm_name": "setup-fw"})).status_code == 204
    assert (await client.delete(f"/api/blueprints/{blueprint['id']}")).status_code == 204
    async with SessionLocal() as db:                                                      # the record of the run stays, without its links
        run = await db.get(BlueprintRun, run_id)
        assert run.blueprint_id is None and run.host_id is None and run.blueprint_name == "Running" and run.host_name == "setup-fw"


@pytest.mark.asyncio
@pytest.mark.parametrize("status", ["draft", "ready", "running", "awaiting_confirm", "verifying"])
async def test_every_open_state_holds_the_host(client, status):
    host = await _create_host(client, f"fw-{status}", f"https://{status}.test")
    blueprint = await _blueprint(client, f"bp-{status}")
    await _open_run(host, blueprint, status)
    assert _code(await client.delete(f"/api/hosts/{host['id']}", params={"confirm_name": host["name"]})) == "BLUEPRINT_RUN_ACTIVE"


@pytest.mark.asyncio
@pytest.mark.parametrize("status", ["succeeded", "cancelled", "failed"])
async def test_a_finished_run_does_not_hold_the_host(client, status):
    host = await _create_host(client, f"done-{status}", f"https://done-{status}.test")
    await _open_run(host, await _blueprint(client, f"bp-{status}"), status)
    assert (await client.delete(f"/api/hosts/{host['id']}", params={"confirm_name": host["name"]})).status_code == 204


@pytest.mark.asyncio
async def test_one_open_run_per_host(client):
    host = await _create_host(client, "one-run", "https://one.test")
    blueprint = await _blueprint(client, "One")
    first = await _open_run(host, blueprint, "draft")
    with pytest.raises(IntegrityError):
        await _open_run(host, blueprint, "ready")
    async with SessionLocal() as db:
        (await db.get(BlueprintRun, first)).status = "cancelled"
        await db.commit()
    await _open_run(host, blueprint, "ready")                                             # a finished run does not count


# ── rights ─────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_rights_per_role(client):
    made = await _blueprint(client, "Rights")
    body = _bp("Rights 2")
    # read only: reads, never writes
    assert (await client.post("/api/users", json={"username": "bp-reader", "password": PW, "role": "read_only"})).status_code == 201
    reader = await _login("bp-reader", PW)
    operator = await _operator(client, "bp-operator")
    try:
        assert (await reader.get("/api/blueprints")).status_code == 200
        assert (await reader.get(f"/api/blueprints/{made['id']}")).status_code == 200
        assert (await reader.get(f"/api/blueprints/{made['id']}/schema")).status_code == 200
        for method, path, payload in (("POST", "/api/blueprints", body), ("PUT", f"/api/blueprints/{made['id']}", body),
                                      ("DELETE", f"/api/blueprints/{made['id']}", None)):
            denied = await reader.request(method, path, json=payload)
            assert denied.status_code == 403, (method, denied.text)
        assert (await client.get(f"/api/blueprints/{made['id']}")).status_code == 200      # and nothing happened

        # an operator prepares blueprints, also while deploying is admin-only (a blueprint changes nothing on a firewall by itself)
        await client.put("/api/settings/governance", json={"operators_may_deploy": False})
        created = await operator.post("/api/blueprints", json=body)
        assert created.status_code == 201, created.text
        assert (await operator.put(f"/api/blueprints/{created.json()['id']}", json=_bp("Rights 3"))).status_code == 200
        assert (await operator.get("/api/blueprints")).status_code == 200
        assert (await operator.delete(f"/api/blueprints/{created.json()['id']}")).status_code == 204
    finally:
        await client.put("/api/settings/governance", json={"operators_may_deploy": True})
        await reader.aclose()
        await operator.aclose()


@pytest.mark.asyncio
async def test_rights_for_api_tokens(client):
    made = await _blueprint(client, "Token")
    read_token = _bearer((await _make(client, "read", "bp-read"))["token"])
    deploy_token = _bearer((await _make(client, "deploy", "bp-deploy"))["token"])
    try:
        assert (await read_token.get("/api/blueprints")).status_code == 200
        assert (await read_token.get(f"/api/blueprints/{made['id']}/schema")).status_code == 200
        for method, path, payload in (("POST", "/api/blueprints", _bp("T")), ("PUT", f"/api/blueprints/{made['id']}", _bp("T")),
                                      ("DELETE", f"/api/blueprints/{made['id']}", None)):
            assert (await read_token.request(method, path, json=payload)).status_code == 403, method
        assert (await deploy_token.post("/api/blueprints", json=_bp("By token"))).status_code == 201     # a write-capable token may write
    finally:
        await read_token.aclose()
        await deploy_token.aclose()


def test_the_route_table_names_every_route_with_the_design_rights():
    from tests import access
    for method, path, writes in (("GET", "/api/blueprints", False), ("GET", "/api/blueprints/x", False), ("GET", "/api/blueprints/x/schema", False),
                                 ("POST", "/api/blueprints", True), ("PUT", "/api/blueprints/x", True), ("DELETE", "/api/blueprints/x", True)):
        assert access.denies("read", method, path) is writes, (method, path)
        assert access.operator_denies(method, path, may_deploy=False) is False, (method, path)    # policy.read / policy.write: no deploy tier
        assert access.is_rollout(method, path) is False, (method, path)


# ── the switch ─────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_the_switch_is_off_by_default_and_changes_nothing_that_exists(client):
    assert (await client.get("/api/settings/governance")).json()["blueprints_enabled"] is False
    group = await _group(client, "plain")
    host = await _create_host(client, "plain-fw", "https://plain.test")
    # With the switch off the existing answers carry nothing of blueprints, whether or not blueprints exist.
    await _blueprint(client, "Hidden", group_ids=[group])
    groups = (await client.get("/api/groups")).json()
    assert set(groups[0]) == {"id", "name", "description", "host_ids", "version"}
    host_keys = set((await client.get("/api/hosts")).json()[0])
    assert not any("blueprint" in key for key in host_keys)
    assert not any("blueprint" in key for key in (await client.get(f"/api/hosts/{host['id']}")).json())
    assert set((await client.get("/api/settings/governance")).json()) >= {"operators_may_deploy", "require_deploy_comment"}
    # The definition endpoints answer either way (docs/DESIGN-BLUEPRINT.md section 15): only the interface hides them.
    assert (await client.get("/api/blueprints")).status_code == 200


@pytest.mark.asyncio
async def test_the_switch_is_set_by_an_administrator_and_audited(client):
    current = (await client.get("/api/settings/governance")).json()
    assert (await client.put("/api/settings/governance", json={"blueprints_enabled": True, "expected_version": current["version"]})).json()["blueprints_enabled"] is True
    after = (await client.get("/api/settings/governance")).json()
    assert after["blueprints_enabled"] is True and after["version"] != current["version"]          # part of the edit version
    stale = await client.put("/api/settings/governance", json={"blueprints_enabled": False, "expected_version": current["version"]})
    assert stale.status_code == 409
    await client.put("/api/settings/governance", json={"blueprints_enabled": True})                  # no change: no second audit entry
    await client.put("/api/settings/governance", json={"blueprints_enabled": False})
    async with SessionLocal() as db:
        messages = (await db.scalars(select(AuditEvent.message).where(AuditEvent.kind == "settings", AuditEvent.entity_id == "governance",
                                                                       AuditEvent.message.like("Blueprints%")).order_by(AuditEvent.created_at))).all()
    assert messages == ["Blueprints eingeschaltet", "Blueprints ausgeschaltet"]

    assert (await client.post("/api/users", json={"username": "bp-op2", "password": PW, "role": "operator"})).status_code == 201
    operator = await _login("bp-op2", PW)
    try:
        assert (await operator.put("/api/settings/governance", json={"blueprints_enabled": True})).status_code == 403
        assert (await operator.get("/api/settings/governance")).json()["blueprints_enabled"] is False
    finally:
        await operator.aclose()


# ── audit ──────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_every_change_is_audited(client):
    group = await _group(client, "audited")
    made = await _blueprint(client, "Audited", group_ids=[group])
    await client.put(f"/api/blueprints/{made['id']}", json=_bp("Audited", description="changed", group_ids=[]))
    await client.delete(f"/api/blueprints/{made['id']}")
    async with SessionLocal() as db:
        events = (await db.scalars(select(AuditEvent).where(AuditEvent.kind == "blueprint", AuditEvent.status == "success")
                                   .order_by(AuditEvent.created_at))).all()
        requests = (await db.scalars(select(AuditEvent).where(AuditEvent.kind == "blueprint", AuditEvent.status == "accepted"))).all()
    assert [(e.action, e.entity_id, e.entity_name, e.actor) for e in events] == [(a, made["id"], "Audited", "admin") for a in ("create", "edit", "delete")]
    created, edited, deleted = (e.details for e in events)
    assert created["after"]["groups"] == ["audited"]
    assert edited["before"]["groups"] == ["audited"] and edited["after"]["groups"] == [] and edited["after"]["description"] == "changed"
    assert deleted["before"]["name"] == "Audited"
    assert len(requests) == 3                                                         # the request log of the three writes
    assert not any("secret" in str(e.details).lower() for e in events)
