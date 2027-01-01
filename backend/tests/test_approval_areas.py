"""Q-1 (1.47): the four-eyes duty by kind of change. The policy matrix mode x area x firewall (pure, on ``approval_policy``), the weakening code
``areas_removed`` and the unknown-area rule ("unclear = strict"). The routes are driven in test_approval_matrix.py."""
import uuid

import pytest

from app.database import SessionLocal
from app.models.approval import ApprovalSettings
from app.models.host import OpnsenseHost
from app.services import approval_policy, approval_registry as registry
from tests.approval_support import set_mode

ALL = registry.APPROVAL_AREAS


async def _hosts():
    """A (picked), B (cluster partner of A), C (a stranger)."""
    async with SessionLocal() as db:
        out = {}
        for name, cluster in (("fw-a", "pair"), ("fw-b", "pair"), ("fw-c", None)):
            host = OpnsenseHost(id=uuid.uuid4(), name=name, base_url=f"https://{name}.test", api_key="x", verify_tls=False, cluster_name=cluster)
            db.add(host)
            out[name] = host
        await db.commit()
        for host in out.values():
            await db.refresh(host)
        return out


async def _required(hosts, area, exempt, *, mode, picked=()):
    await set_mode(mode, host_ids=[hosts[n].id for n in picked], exempt_areas=exempt)
    async with SessionLocal() as db:
        return {n: await approval_policy.requires(db, hosts[n], approval_area=area) for n in hosts}


FREE = {"fw-a": False, "fw-b": False, "fw-c": False}
EVERY = {"fw-a": True, "fw-b": True, "fw-c": True}


@pytest.mark.asyncio
async def test_the_matrix_mode_area_firewall(client):
    hosts = await _hosts()
    for area in (*ALL, None):                                      # off: nothing is required, whatever the area
        assert await _required(hosts, area, ["policy"], mode="off") == FREE
    assert await _required(hosts, "policy", [], mode="all") == EVERY                                   # all, area under the duty
    assert await _required(hosts, "vpn", ["policy"], mode="all") == EVERY                              # another area exempt: this one still counts
    assert await _required(hosts, "policy", ["policy"], mode="all") == FREE                            # all, area exempt
    assert await _required(hosts, None, ["policy", "vpn", "network"], mode="all") == EVERY             # unknown area: the strictest case, exemptions ignored
    assert await _required(hosts, "policy", [], mode="selected", picked=["fw-a"]) == {"fw-a": True, "fw-b": True, "fw-c": False}   # the partner of a picked firewall too
    assert await _required(hosts, "policy", ["policy"], mode="selected", picked=["fw-a"]) == FREE      # selected, area exempt: the partner is free as well
    assert await _required(hosts, None, ["policy"], mode="selected", picked=["fw-a"]) == {"fw-a": True, "fw-b": True, "fw-c": False}
    assert await _required(hosts, "policy", [], mode="selected", picked=[]) == FREE                    # selected without a firewall: off


@pytest.mark.asyncio
async def test_the_default_is_the_old_behaviour_without_an_area(client):
    """A caller that names no area (not yet adapted, or an unknown one) is as strict as before Q-1."""
    hosts = await _hosts()
    await set_mode("all", exempt_areas=list(ALL))
    async with SessionLocal() as db:
        assert await approval_policy.requires(db, hosts["fw-a"]) is True
        assert [h.name for h in await approval_policy.required_hosts(db, list(hosts.values()))] == ["fw-a", "fw-b", "fw-c"]
        assert [h.name for h in await approval_policy.required_hosts(db, list(hosts.values()), approval_area="policy")] == []


@pytest.mark.asyncio
async def test_several_areas_are_required_when_any_of_them_is(client):
    """A batch of two areas (network and system) is under the duty as soon as one of them is."""
    hosts = await _hosts()
    await set_mode("all", exempt_areas=["network"])
    async with SessionLocal() as db:
        assert await approval_policy.requires(db, hosts["fw-a"], approval_area=frozenset({"network"})) is False
        assert await approval_policy.requires(db, hosts["fw-a"], approval_area=frozenset({"network", "system"})) is True
        assert await approval_policy.requires(db, hosts["fw-a"], approval_area=frozenset({"network", None})) is True
        assert await approval_policy.requires(db, hosts["fw-a"], approval_area=frozenset()) is True    # no area named: strict


def test_covers_area_is_pure_and_reads_a_bad_value_as_strict():
    row = ApprovalSettings(mode="all", exempt_areas=["vpn", "no-longer-known"])
    assert approval_policy.covers_area(row, "vpn") is False
    assert approval_policy.covers_area(row, "policy") is True
    assert approval_policy.covers_area(row, None) is True
    assert approval_policy.covers_area(None, "vpn") is True                                            # no row: nothing exempt (the gate is off then anyway)
    for bad in (None, "vpn", {"vpn": 1}, 5, [["vpn"]], [None]):                                           # anything that is not a list of keys: nothing is exempt
        assert approval_policy.covers_area(ApprovalSettings(mode="all", exempt_areas=bad), "vpn") is True, bad
    assert approval_policy.exempt_of(row) == frozenset({"vpn"})                                        # a key this release does not know is ignored


# ── Weakenings ──────────────────────────────────────────────────────────────────────────────────────────────────

def _state(mode="all", exempt=(), hosts=(), applies_to="everyone", self_approval=False):
    return {"mode": mode, "applies_to": applies_to, "allow_self_approval": self_approval, "hosts": list(hosts), "exempt_areas": list(exempt)}


def test_taking_an_area_out_of_the_duty_is_a_weakening():
    assert approval_policy.weakenings(_state(), _state(exempt=["network"])) == ["areas_removed"]
    assert approval_policy.weakenings(_state(exempt=["network"]), _state(exempt=["network", "system"])) == ["areas_removed"]
    sel = ["h1"]
    assert approval_policy.weakenings(_state("selected", hosts=sel), _state("selected", exempt=["vpn"], hosts=sel)) == ["areas_removed"]


def test_these_are_no_weakening_of_the_areas():
    assert approval_policy.weakenings(_state(exempt=["network"]), _state()) == []                               # an area taken back in
    assert approval_policy.weakenings(_state(exempt=["network", "system"]), _state(exempt=["system"])) == []
    assert approval_policy.weakenings(_state("off"), _state("all", exempt=["network"])) == []                   # switching ON with exemptions makes it stronger
    assert approval_policy.weakenings(_state("off"), _state("off", exempt=["network"])) == []                   # nothing was required before
    assert approval_policy.weakenings(_state(exempt=["network"]), _state(exempt=["network"])) == []            # nothing changed
    assert approval_policy.weakenings(_state("all"), _state("off", exempt=["network"])) == ["switched_off"]     # off is "switched_off", not also areas_removed
    assert approval_policy.weakenings(_state("selected", hosts=["h"]), _state("selected", hosts=[], exempt=["vpn"])) == ["switched_off"]


def test_the_areas_come_with_the_other_weakenings():
    old = _state("all")
    new = _state("selected", exempt=["vpn"], hosts=["h"], applies_to="non_approvers", self_approval=True)
    assert approval_policy.weakenings(old, new) == ["mode_lowered", "areas_removed", "non_approvers", "self_approval"]


def test_an_old_style_state_without_the_areas_still_works():
    """``settle_host_change`` and old callers pass dicts without ``exempt_areas``."""
    old = {"mode": "all", "applies_to": "everyone", "allow_self_approval": False, "hosts": []}
    assert approval_policy.weakenings(old, {**old}) == []
    assert approval_policy.weakenings(old, {**old, "exempt_areas": ["vpn"]}) == ["areas_removed"]


# R1-6 (1.47 live re-test): a category roll-out asked for approval although only "Firewall accounts and groups" was under the duty. The area of every
# register route, by the path it is served under, against the area names the settings page shows (Rules, aliases and NAT = policy, ...).
EXPECTED_AREA_BY_PREFIX: tuple[tuple[str, str], ...] = (
    ("/api/rules", "policy"), ("/api/aliases", "policy"), ("/api/categories", "policy"), ("/api/port-forward", "policy"), ("/api/one-to-one", "policy"),
    ("/api/npt", "policy"), ("/api/outbound-nat", "policy"), ("/api/policy-hierarchy", "policy"), ("/api/rule-order", "policy"),
    ("/api/ipsec", "vpn"), ("/api/openvpn", "vpn"), ("/api/wireguard", "vpn"),
    ("/api/certificates", "certificates"), ("/api/acme", "certificates"),
    ("/api/ids", "ids"), ("/api/plugin-jobs", "plugins"), ("/api/setting-rollouts", "system"),
    ("/api/fw-accounts", "accounts"), ("/api/fw-groups", "accounts"),
    ("/api/hosts/{host_id}/baseline", "policy"),
    ("/api/hosts/{host_id}/ha-sync", "network"), ("/api/hosts/{host_id}/dhcp", "network"),
)


def test_every_register_route_has_the_area_its_path_says():
    walked = []
    for route in registry.ROUTES:
        if route.kind in registry.NETWORK_KINDS or route.kind == "guarded_change":   # the area is the kind of change in the body (tested below and in test_approval_registry)
            continue
        expected = next((area for prefix, area in EXPECTED_AREA_BY_PREFIX if route.path.startswith(prefix)), None)
        assert expected is not None, f"{route.key} ({route.path}): add its path to EXPECTED_AREA_BY_PREFIX"
        assert registry.area_of(route) == expected, f"{route.key} ({route.path}) is in area {registry.area_of(route)!r}, the settings page says {expected!r}"
        walked.append(route.key)
    assert {"categories.deploy", "categories.delete", "categories.remove"} <= set(walked)


@pytest.mark.asyncio
async def test_a_category_is_under_the_duty_only_when_the_policy_area_is(client):
    """The duty for the accounts area alone must not catch a category (nor a rule); an account roll-out and the policy area must."""
    hosts = await _hosts()
    await set_mode("all", exempt_areas=[a for a in ALL if a != "accounts"])
    by_key = {r.key: r for r in registry.ROUTES}
    async with SessionLocal() as db:
        for key in ("categories.deploy", "categories.delete", "categories.remove", "rules.deploy"):
            assert await approval_policy.requires(db, hosts["fw-a"], approval_area=registry.area_of(by_key[key])) is False, key
        assert await approval_policy.requires(db, hosts["fw-a"], approval_area=registry.area_of(by_key["fw_accounts.deploy"])) is True
    await set_mode("all", exempt_areas=[a for a in ALL if a != "policy"])
    async with SessionLocal() as db:
        assert await approval_policy.requires(db, hosts["fw-a"], approval_area=registry.area_of(by_key["categories.deploy"])) is True
