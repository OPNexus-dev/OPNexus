"""R18 (A2), T1: the register of the routes under the approval duty covers EXACTLY the firewall-writing routes of the route table.

A new route that changes a firewall (a deploy-tier right in the policy, vpn or certificates area, the network changes, a handler
that reaches a deploy or firewall-write function) must be added to the register or to one of the lists of what is deliberately not
gated, or these tests go red. That is what keeps "a new write path without a decision" out of the product."""
import ast
import inspect
import re
import textwrap
import uuid

import pytest

from app import permissions, route_index
from app.main import app
from app.route_permissions import ROUTES as TABLE
from app.services import approval_registry as registry

PERMISSION_OF = {(m, p): perm for m, p, perm, _ in TABLE}
G = set(registry.BY_ROUTE)
LISTS = {"way_back": registry.WAY_BACK, "operational": registry.OPERATIONAL, "central": registry.CENTRAL, "exempt": registry.EXEMPT,
         "guarded_change_beta": registry.GUARDED_CHANGE_BETA}
NETWORK = ("POST", "/api/hosts/{host_id}/network/changes")


def test_there_are_64_gated_routes_with_unique_keys():
    assert len(registry.ROUTES) == 64 == len(registry.BY_KEY) == len(registry.BY_ROUTE)    # 63 of 1.48 + guarded_change.start
    per_area = {}
    for route in registry.ROUTES:
        per_area[route.key.split(".")[0]] = per_area.get(route.key.split(".")[0], 0) + 1
    assert per_area == {"rules": 4, "aliases": 3, "port_forward": 3, "one_to_one": 3, "npt": 3, "categories": 3, "outbound_nat": 3, "hierarchy": 4, "order": 1, "ipsec": 3,
                        "openvpn": 3, "wireguard": 3, "certificates": 2, "acme_accounts": 3, "acme_requests": 3, "network": 2, "ha_sync": 1, "dhcp_lease": 1, "plugin_jobs": 1, "ids_profile": 3, "ids_rollouts": 1, "setting_rollouts": 1, "baseline": 1, "fw_groups": 2, "fw_accounts": 6, "guarded_change": 1}


def test_every_kind_of_the_register_has_exactly_one_area():
    """Q-1: the table kind -> area is EQUAL to the kinds of the register (a stale entry shows up too), the two network kinds and Guarded Change take the area of the body."""
    kinds = {route.kind for route in registry.ROUTES} - {"network", "network_batch", "guarded_change"}
    assert kinds == set(registry.AREA_OF_KIND), sorted(kinds ^ set(registry.AREA_OF_KIND))
    assert set(registry.AREA_OF_KIND.values()) <= set(registry.APPROVAL_AREAS)
    assert registry.AREA_OF_KIND["npt"] == registry.AREA_OF_KIND["one_to_one"] == registry.AREA_OF_KIND["category"] == "policy"
    assert registry.AREA_OF_KIND["ids_profile"] == "ids"
    assert len(registry.APPROVAL_AREAS) == len(set(registry.APPROVAL_AREAS)) == 8
    assert registry.APPROVAL_AREAS == ("policy", "vpn", "certificates", "network", "accounts", "system", "plugins", "ids")


def test_every_network_kind_has_exactly_one_area():
    from app.services import network_batch_service, network_change_service
    assert set(network_change_service.FIELDS) == set(registry.NETWORK_KIND_AREA), sorted(set(network_change_service.FIELDS) ^ set(registry.NETWORK_KIND_AREA))
    assert network_batch_service.BATCH_KINDS <= set(registry.NETWORK_KIND_AREA)
    assert set(registry.NETWORK_KIND_AREA.values()) <= {"network", "system"}
    # cron jobs run as root on the firewall, tunables and syslog targets are system settings: never "network" (DESIGN-Q1 3.1)
    assert {k for k, a in registry.NETWORK_KIND_AREA.items() if a == "system"} == {"tunable", "cron_job", "syslog_destination"}


BODIES = {"network": {"kind": "vlan", "action": "add", "fields": {}}, "network_batch": {"items": [{"kind": "dns_host", "action": "add", "fields": {}}]},
          "guarded_change": {"change": {"op": "delete", "uuid": "0" * 36}}}


def test_area_of_every_route_is_known():
    assert set(registry.BY_KEY) == {r.key for r in registry.ROUTES}
    for key, route in registry.BY_KEY.items():
        area = registry.area_of(route, BODIES.get(route.kind))
        assert area in registry.APPROVAL_AREAS, (key, area)
        assert registry.areas_of(route, BODIES.get(route.kind)) == frozenset({area})


def test_the_area_of_each_register_route_is_the_documented_one():
    """The table of docs/PLAN-1.47-DESIGN-Q1.md 3.3, written out: a change of an entry is a decision, not a side effect."""
    expected = {}
    for key, route in registry.BY_KEY.items():
        prefix = key.split(".")[0]
        expected[key] = ("policy" if prefix in ("rules", "aliases", "port_forward", "one_to_one", "npt", "categories", "outbound_nat", "hierarchy", "order", "baseline", "guarded_change")
                         else "vpn" if prefix in ("ipsec", "openvpn", "wireguard")
                         else "certificates" if prefix in ("certificates", "acme_accounts", "acme_requests")
                         else "plugins" if prefix == "plugin_jobs"
                         else "ids" if prefix in ("ids_profile", "ids_rollouts")
                         else "system" if prefix == "setting_rollouts"
                         else "accounts" if prefix in ("fw_groups", "fw_accounts")
                         else "network")
    assert {k: registry.area_of(r, BODIES.get(r.kind)) for k, r in registry.BY_KEY.items()} == expected


def test_an_unknown_kind_is_the_strictest_case():
    network = registry.BY_KEY["network.execute"]
    for body in ({"kind": "neu", "action": "add"}, {"action": "add"}, {}, None, {"kind": ["vlan"]}, {"kind": 5}):
        assert registry.area_of(network, body) is None, body
        assert registry.areas_of(network, body) == frozenset({None}), body
    batch = registry.BY_KEY["network.batch_execute"]
    assert registry.areas_of(batch, {"items": []}) == frozenset({None})
    assert registry.areas_of(batch, {"items": [{"kind": "dns_host"}, {"kind": "neu"}]}) == frozenset({"network", None})
    assert registry.areas_of(batch, {"items": "dns_host"}) == frozenset({None})
    assert registry.areas_of(batch, None) == frozenset({None})


def test_the_network_route_follows_the_kind_in_the_body_and_a_batch_the_kinds_of_its_rows():
    network, batch = registry.BY_KEY["network.execute"], registry.BY_KEY["network.batch_execute"]
    assert registry.area_of(network, {"kind": "vlan"}) == "network"
    for kind in ("tunable", "cron_job", "syslog_destination"):
        assert registry.area_of(network, {"kind": kind}) == "system"
    assert registry.areas_of(batch, {"items": [{"kind": "dns_host"}, {"kind": "kea_subnet"}]}) == frozenset({"network"})
    assert registry.areas_of(batch, {"items": [{"kind": "dns_host"}, {"kind": "cron_job"}]}) == frozenset({"network", "system"})
    assert registry.area_of(batch, {"items": [{"kind": "dns_host"}, {"kind": "cron_job"}]}) is None     # two areas have no single one


def test_area_of_reads_a_request_model_like_a_dict():
    from app.schemas.network import NetworkChangeRequest
    from app.schemas.network_batch import NetworkBatchItem, NetworkBatchRequest
    network, batch = registry.BY_KEY["network.execute"], registry.BY_KEY["network.batch_execute"]
    assert registry.area_of(network, NetworkChangeRequest(kind="vlan", action="add", fields={})) == "network"
    assert registry.areas_of(batch, NetworkBatchRequest(items=[NetworkBatchItem(kind="dns_host", action="add")])) == frozenset({"network"})


def test_the_guarded_change_route_follows_the_type_of_the_change_in_the_body():
    start = registry.BY_KEY["guarded_change.start"]
    for change, areas in (({"op": "add", "rule": {}}, {"policy"}), ({"type": "alias"}, {"policy"}), ({"type": "route"}, {"network"}),
                          ({"type": "wireguard_peer"}, {"vpn"}), ({"type": "vip"}, {"network"}),
                          ({"type": "changeset", "parts": [{"op": "add"}, {"type": "gateway"}]}, {"policy", "network"}),
                          ({"type": "neu"}, {None}), ({"type": "changeset", "parts": []}, {None}), ({"type": ["route"]}, {None})):
        assert registry.areas_of(start, {"change": change}) == frozenset(areas), change
    for body in (None, {}, {"change": "x"}):
        assert registry.areas_of(start, body) == frozenset({None}), body


def test_every_guarded_change_change_type_has_an_area():
    """A change type added to the Guarded Change check without an area here is red (an unknown one would be the strictest case)."""
    from app.services.guarded_change import service as gc_service
    types = set(gc_service.TYPE_VALIDATORS)      # every type besides the filter rule; any other is refused (_validate_change)
    assert len(types) >= 7 and types <= set(registry.GUARDED_CHANGE_TYPE_AREA), types - set(registry.GUARDED_CHANGE_TYPE_AREA)


def test_available_areas_are_the_ones_with_routes():
    available = registry.available_areas()
    assert available == ("policy", "vpn", "certificates", "network", "accounts", "system", "plugins", "ids")        # every area has a route in this release
    assert list(available) == [a for a in registry.APPROVAL_AREAS if a in available]    # in catalogue order


def test_every_firewall_writing_route_is_classified_exactly_once():
    candidates = {(m, p) for (m, p), perm in PERMISSION_OF.items() if perm in registry.FIREWALL_WRITE_PERMISSIONS} | {NETWORK}
    unclassified = sorted(candidates - registry.CLASSIFIED)
    assert unclassified == [], "routes that write to a firewall and are in neither the register nor a list of what is not gated:\n" + "\n".join(map(str, unclassified))
    for name, group in LISTS.items():
        assert not (G & group), f"{name} overlaps the register: {sorted(G & group)}"
    names = list(LISTS)
    for i, a in enumerate(names):
        for b in names[i + 1:]:
            assert not (LISTS[a] & LISTS[b]), f"{a} and {b} overlap: {sorted(LISTS[a] & LISTS[b])}"


def test_no_entry_points_at_a_route_that_does_not_exist():
    for (method, path) in registry.CLASSIFIED:
        assert (method, path) in PERMISSION_OF, f"{method} {path} is not in the route table"


def test_every_gated_route_is_a_deploy_tier_route_asked_for_with_the_write_right_of_its_area():
    for route in registry.ROUTES:
        needed = PERMISSION_OF[(route.method, route.path)]
        assert permissions.BY_NAME[needed].tier == "deploy", route.key
        asking = permissions.BY_NAME[route.request_permission]
        if route.key == "fw_accounts.secret_ticket":
            assert asking.name == needed == "accounts.deploy"      # a ticket is of use only to a person who may run the secret action: asking needs the right to run it
            continue
        assert asking.tier == "prepare", route.key                                    # someone who may only prepare can ask
        assert asking.area == needed.split(".")[0] or (route.kind in ("network", "network_batch") and asking.name == "hosts.prepare"), route.key
        assert registry.route_permission(route) == needed


def test_the_ways_back_are_never_in_the_register():
    for method, path in registry.WAY_BACK:
        assert (method, path) not in G
        assert path.rsplit("/", 1)[-1] in ("confirm", "revert", "retry-rollback", "retry", "restore", "cancel", "acknowledge", "revert-now", "undo", "abort"), path


def test_the_undo_of_an_ids_rollout_is_gated_and_no_way_back():
    """1.47 review H1: it writes an OLD state forward (maybe IPS on), so it is a register route, bound to the firewall in its path; revert-now and retry-rollback stay ways back."""
    undo = "/api/ids/profiles/{profile_id}/deployments/{host_id}/undo"
    assert ("POST", undo) in G and ("POST", undo) not in registry.WAY_BACK
    route = registry.BY_KEY["ids_profile.undo"]
    assert route.host_param == "host_id" and route.action in registry.HOST_ACTIONS and registry.area_of(route) == "ids"
    assert {("POST", f"/api/ids/profiles/{{profile_id}}/deployments/{{host_id}}/{what}") for what in ("revert-now", "retry-rollback")} <= registry.WAY_BACK


def test_the_network_route_takes_the_risk_list_as_an_acknowledgement_the_requester_cannot_give():
    """Q7-03: `acknowledged_risks` is a body field of the network change and an acknowledgement, so the request drops it and the approver supplies it."""
    route = registry.BY_KEY["network.execute"]
    assert {"acknowledge", "acknowledged_risks"} == route.ack and route.ack <= route.body
    from app.services.approval_service import _clean_call
    _, body = _clean_call(route, None, {"kind": "vlan", "action": "add", "fields": {}, "preview_token": "t" * 64, "acknowledge": True,
                                        "acknowledged_risks": ["management_interface"]}, "")
    assert body == {"kind": "vlan", "action": "add", "fields": {}, "preview_token": "t" * 64}


def test_the_one_exception_is_the_rule_cleanup_deploy():
    assert registry.EXEMPT == {("POST", "/api/hosts/{host_id}/rule-cleanup/{op_id}/deploy")}


def test_every_entry_names_its_handler_and_the_handler_is_that_route():
    flat = {(m, path): route for path, route in route_index._flatten(app.routes) for m in route.methods}
    for route in registry.ROUTES:
        match = re.fullmatch(r"(routers/\w+\.py):(\d+) (\w+)", route.source)
        assert match, route.source
        endpoint = flat[(route.method, route.path)].endpoint
        assert endpoint.__name__ == match.group(3) and endpoint.__module__.replace("app.", "").replace(".", "/") + ".py" == match.group(1), route.key


def test_a_route_that_asks_for_a_body_or_query_field_names_only_fields_the_endpoint_has():
    for route in registry.ROUTES:
        assert route.ack <= route.body | route.query | {"items[].acknowledge_management_risk"}, route.key
        if route.action in ("delete",) and route.kind not in ("rule", "hierarchy_rule", "ipsec", "openvpn", "wireguard"):
            assert not route.query, route.key


# ── The static check: a handler that reaches a write function is in the register or a list ─────────────────────────────────────────────

_WRITES = re.compile(
    r"^(deploy_\w+|undeploy_\w+|push_\w+|revert_\w+|reassert_\w+|move_rule\w*|register_account|sign_certificate_request|delete_certificate\w*|delete_account|scramble_password|remove_otp|revoke_api_key|remove_from_host"
    r"|network_change_service\.execute|create_operation|create_rollout|network_batch_service\.execute(_leased)?|ha_sync_restart_service\.execute|kea_lease_delete_service\.execute|opnsense_client\.(add|set|del|apply|reconfigure|move|toggle|reboot|upgrade|install|flush|restart|start|stop|import|restore|create|delete)\w*)$")
_CLIENT_NAMES = ("client", "opnsense_client", "c")


def _reached_names(fn) -> set[str]:
    tree = ast.parse(textwrap.dedent(inspect.getsource(fn)))
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            names.add(node.id)
        elif isinstance(node, ast.Attribute):
            names.add(node.attr)
            if isinstance(node.value, ast.Name):
                names.add(f"{node.value.id}.{node.attr}")
                if node.value.id in _CLIENT_NAMES:
                    names.add(f"opnsense_client.{node.attr}")
    return names


def _write_handlers() -> dict[tuple[str, str], list[str]]:
    found = {}
    for path, route in route_index._flatten(app.routes):
        if not route.endpoint.__module__.startswith("app.routers"):
            continue
        hits = sorted(n for n in _reached_names(route.endpoint) if _WRITES.match(n))
        for method in route.methods - {"GET", "HEAD", "OPTIONS"}:
            if hits:
                found[(method, path)] = hits
    return found


def test_registry_static_write_calls():
    found = _write_handlers()
    assert len(found) > 40                                                    # the scan really finds the deploy handlers (a scan that finds nothing proves nothing)
    unknown = {k: v for k, v in found.items() if k not in registry.CLASSIFIED}
    assert unknown == {}, "handlers that reach a deploy or firewall-write function but are in no list of the approval register:\n" + "\n".join(f"{k}: {v}" for k, v in unknown.items())


def test_the_static_scan_knows_the_gated_routes_themselves():
    found = _write_handlers()
    # the single and the bulk deploy of rules reach the write only through the shared _deploy_checked
    assert {k for k in G if k not in found} <= {("POST", "/api/rules/bulk/deploy"), ("POST", "/api/rules/{rule_id}/deploy"),
                                                 ("POST", "/api/plugin-jobs/{job_id}/start"),
                                                 ("POST", "/api/setting-rollouts/{job_id}/start"),
                                                 ("POST", "/api/ids/rollouts/{job_id}/start"),
                                                 ("POST", "/api/ids/profiles/{profile_id}/deployments/{host_id}/undo"),      # the undo writes through deploy.undo_deployment (a pending deployment)
                                                 ("POST", "/api/fw-accounts/{account_id}/secret-tickets"),      # a ticket writes nothing to a firewall: it is the permission to run a secret action (B-2c)
                                                 ("POST", "/api/hosts/{host_id}/baseline/fix")}      # the start only enforces; the write is the job runner's (baseline.fix reaches it through baseline_fix_service.execute)

# ── Reading a stored call against the register ──────────────────────────────────────────────────────────────────────────────────────────

A, B = uuid.uuid4(), uuid.uuid4()


@pytest.mark.parametrize("method,path,key,params", [
    ("POST", f"/api/rules/{A}/deploy", "rules.deploy", {"rule_id": A}),
    ("DELETE", f"/api/rules/{A}", "rules.delete", {"rule_id": A}),
    ("POST", f"/api/rules/{A}/deployments/{B}/remove", "rules.remove", {"rule_id": A, "host_id": B}),
    ("POST", "/api/rules/bulk/deploy", "rules.bulk_deploy", {}),
    ("post", f"/api/ipsec/tunnels/{A}/deploy", "ipsec.deploy", {"tunnel_id": A}),
    ("POST", f"/api/hosts/{A}/network/changes", "network.execute", {"host_id": A}),
    ("POST", f"/api/rule-order/hosts/{A}/move", "order.move", {"host_id": A}),
    ("POST", f"/api/policy-hierarchy/groups/{A}/reassert-ordering", "hierarchy.reassert", {"group_id": A}),
    ("DELETE", f"/api/acme/certificates/{A}", "acme_requests.delete", {"request_id": A}),
])
def test_a_canonical_call_finds_its_entry(method, path, key, params):
    found = registry.match(method, path)
    assert found is not None and found[0].key == key and found[1] == params


@pytest.mark.parametrize("path", [
    f"/api/rules/{A}/deploy/", f"//api/rules/{A}/deploy", f"/api/rules/{str(A).upper()}/deploy", f"/api/rules/{A}/deploy?x=1",
    f"/api/rules/../rules/{A}/deploy", f"/api/rules/{A}/./deploy", f"/api/rules/{str(A).replace('-', '')}/deploy", "/api/rules/not-a-uuid/deploy",
    f"/api/RULES/{A}/deploy", f"/api/rules/{A}/deploy%00", f"/api/rules/{A}/confirm", f"/api/rules/{A}", "/api/settings/governance", "/api/rules/bulk/deploy/",
    f"/api/rules/{A}%2Fdeploy", f"/api/rules/{A}/deploy#x",
])
def test_anything_but_the_exact_canonical_path_is_not_a_known_call(path):
    assert registry.match("POST", path) is None


def test_the_method_must_fit():
    assert registry.match("GET", f"/api/rules/{A}/deploy") is None
    assert registry.match("POST", f"/api/rules/{A}") is None
    assert registry.match("DELETE", f"/api/rules/{A}") is not None


def test_a_uuid_in_the_path_must_be_the_canonical_text_of_itself():
    assert registry.match("POST", f"/api/rules/{A}/deploy")[1] == {"rule_id": A}
    assert registry.match("POST", "/api/rules/00000000-0000-0000-0000-00000000000g/deploy") is None


def test_the_marker_of_an_undo_survives_the_approval_path():
    """P2-21 (found in the P2-20 delta review): `undo_of` is part of the stored call of a single change and of a batch. Else an undo that needs an approval would
    lose the marker that makes a second undo of the same entry impossible."""
    assert "undo_of" in registry.BY_KEY["network.execute"].body
    assert "undo_of" in registry.BY_KEY["network.batch_execute"].body


def test_a_wireguard_tunnel_is_named_by_server_and_peer_not_by_its_uuid():
    # RV21b A1: the title of the request read 'Roll out WireGuard tunnel "6cc0d11f-..."'.
    from types import SimpleNamespace
    tunnel = SimpleNamespace(id=uuid.uuid4(), server_name="rv20a-wg0", peer_name="laptop")
    assert registry.object_name(tunnel) == "rv20a-wg0 → laptop"
    # an object with a name of its own keeps it; one with nothing at all still falls back to its id
    assert registry.object_name(SimpleNamespace(id="x1", name="web1")) == "web1"
    assert registry.object_name(SimpleNamespace(id="x2")) == "x2"
