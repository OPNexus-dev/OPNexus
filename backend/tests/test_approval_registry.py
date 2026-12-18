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
LISTS = {"way_back": registry.WAY_BACK, "operational": registry.OPERATIONAL, "central": registry.CENTRAL, "exempt": registry.EXEMPT}
NETWORK = ("POST", "/api/hosts/{host_id}/network/changes")


def test_there_are_42_gated_routes_with_unique_keys():
    assert len(registry.ROUTES) == 42 == len(registry.BY_KEY) == len(registry.BY_ROUTE)
    per_area = {}
    for route in registry.ROUTES:
        per_area[route.key.split(".")[0]] = per_area.get(route.key.split(".")[0], 0) + 1
    assert per_area == {"rules": 4, "aliases": 3, "port_forward": 3, "one_to_one": 3, "outbound_nat": 3, "hierarchy": 4, "order": 1, "ipsec": 3,
                        "openvpn": 3, "wireguard": 3, "certificates": 2, "acme_accounts": 3, "acme_requests": 3, "network": 2, "ha_sync": 1, "dhcp_lease": 1}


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
        assert asking.tier == "prepare", route.key                                    # someone who may only prepare can ask
        assert asking.area == needed.split(".")[0] or (route.kind in ("network", "network_batch") and asking.name == "hosts.prepare"), route.key
        assert registry.route_permission(route) == needed


def test_the_ways_back_are_never_in_the_register():
    for method, path in registry.WAY_BACK:
        assert (method, path) not in G
        assert path.rsplit("/", 1)[-1] in ("confirm", "revert", "retry-rollback", "retry", "restore", "cancel", "acknowledge"), path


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
    r"^(deploy_\w+|undeploy_\w+|push_\w+|revert_\w+|reassert_\w+|move_rule\w*|register_account|sign_certificate_request|delete_certificate\w*|delete_account"
    r"|network_change_service\.execute|network_batch_service\.execute(_leased)?|ha_sync_restart_service\.execute|kea_lease_delete_service\.execute|opnsense_client\.(add|set|del|apply|reconfigure|move|toggle|reboot|upgrade|install|flush|restart|start|stop|import|restore|create|delete)\w*)$")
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
    assert {k for k in G if k not in found} <= {("POST", "/api/rules/bulk/deploy"), ("POST", "/api/rules/{rule_id}/deploy")}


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
