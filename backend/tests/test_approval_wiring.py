"""R18 (A3): the gate calls in the routers are exactly the register - read from the source, not from behaviour.

Every route of the register has ONE ``approval_gate.enforce(...)`` (the bulk deploy one ``enforce_bulk``), in the handler the register names (the
single-rule deploy in the helper both rule deploys share), at the top level of the handler and before the first call that writes to a
firewall. No other function of the application calls the gate: not the ways back, not the rule cleanup, not the central drafts."""
import ast
import inspect
import pathlib
import re
import textwrap

import pytest

import app as app_package
from app import route_index
from app.main import app
from app.services import approval_registry as registry

APP_DIR = pathlib.Path(app_package.__file__).parent
GATE_CALLS = {"enforce", "enforce_bulk"}
# calls that write to a firewall (or start a write): the gate must come before the first of them in its function
WRITES = re.compile(r"^(deploy_\w+|undeploy_\w+|push_\w+|revert_\w+|reassert_\w+|move_rule\w*|register_account|sign_certificate_request|delete_certificate\w*"
                    r"|delete_account|delete_certificate_request|execute|del_\w+|add_\w+|set_\w+|apply\w*|reconfigure_\w+|scramble_\w+|remove_otp|revoke_api_key)$")
SHARED_HELPER = {"rules.deploy": "_deploy_checked"}      # the single and the bulk deploy of rules share one function


def _gate_calls() -> list[dict]:
    found = []
    for path in sorted(APP_DIR.rglob("*.py")):
        rel = path.relative_to(APP_DIR).as_posix()
        if rel == "services/approval_gate.py":
            continue
        tree = ast.parse(path.read_text())
        parents = {child: parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)}
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in GATE_CALLS
                    and isinstance(node.func.value, ast.Name) and node.func.value.id == "approval_gate"):
                continue
            function = node
            while not isinstance(function, (ast.AsyncFunctionDef, ast.FunctionDef)):
                function = parents[function]
            if function.name == "gate":
                # R22-0: the six deploy routes hand their gate to services/checked_deploy.py as a small nested ``async def gate(...)``
                # whose one statement is the call; the handler (or the shared helper) around it is the function the register names.
                function = parents[function]
                while not isinstance(function, (ast.AsyncFunctionDef, ast.FunctionDef)):
                    function = parents[function]
            statement = parents[node]
            found.append({"file": rel, "function": function, "fn_name": function.name, "call": node, "attr": node.func.attr, "line": node.lineno,
                          "key": node.args[0].value if node.args and isinstance(node.args[0], ast.Constant) else None,
                          "statement": parents[statement], "parent_of_statement": parents[parents[statement]],
                          "kwargs": {k.arg for k in node.keywords}})
    return found


CALLS = _gate_calls()
BY_KEY = {c["key"]: c for c in CALLS if c["key"] is not None}


def test_every_call_names_a_key_of_the_register_and_every_key_has_exactly_one_call():
    assert all(c["key"] is not None for c in CALLS), "a gate call whose first argument is not a string literal"
    assert sorted(c["key"] for c in CALLS) == sorted(registry.BY_KEY), \
        f"missing: {sorted(set(registry.BY_KEY) - set(BY_KEY))}, extra or doubled: {[c['key'] for c in CALLS if c['key'] not in registry.BY_KEY]}"


def test_the_gate_is_only_called_from_the_routers():
    assert {c["file"] for c in CALLS} <= {f"routers/{name}.py" for name in (
        "rules", "aliases", "port_forward", "one_to_one", "npt", "categories", "outbound_nat", "policy_hierarchy", "rule_order", "ipsec", "openvpn", "wireguard",
        "certificates", "network", "network_batch", "ha_sync", "dhcp_lease_delete", "plugin_jobs", "ids_profiles", "ids_rollouts", "setting_rollouts", "baseline_fix", "fw_groups", "fw_accounts")}
    assert len({c["file"] for c in CALLS}) == 24                                      # IDS/IPS profiles (1.47 B-3), the twelve routers of DESIGN-APPROVAL 5.4, NPTv6 (1.47 B-6), categories (1.47 B-1a), the batch change (1.44 P2-06), the sync trigger (1.45 K3) and forgetting a lease (1.46 K6)


@pytest.mark.parametrize("key", sorted(registry.BY_KEY))
def test_the_call_is_in_the_handler_the_register_names(key):
    route, call = registry.BY_KEY[key], BY_KEY[key]
    file, _line, handler = registry._HANDLERS[key]
    assert call["file"] == file
    assert call["fn_name"] == SHARED_HELPER.get(key, handler), (key, call["fn_name"])
    assert call["attr"] == ("enforce_bulk" if route.bulk else "enforce")


@pytest.mark.parametrize("key", sorted(registry.BY_KEY))
def test_the_arguments_fit_the_route(key):
    route, call = registry.BY_KEY[key], BY_KEY[key]["call"]
    assert isinstance(call.args[1], ast.Name) and call.args[1].id == "db"
    assert len(call.args) == 3 and isinstance(call.args[2], (ast.Name, ast.Await, ast.Call)), key
    names = BY_KEY[key]["kwargs"]
    assert ("host" in names) == (route.action in registry.HOST_ACTIONS), (key, names)               # exactly the removes (the revoking of a key and the undo of an IDS roll-out) name the firewall they act on
    assert ("payload" in names) == (route.kind in ("network", "network_batch", "rule_order", "ha_sync", "dhcp_lease", "plugin_job", "ids_profile", "ids_rollout", "setting_rollout", "baseline_fix")
                                    or (route.kind in registry.ACCOUNT_KINDS and route.action != "remove")), (key, names)
    assert names <= {"host", "payload"}
    for keyword in call.keywords:
        if keyword.arg == "host":
            # deployment.host; the firewall accounts (1.47 B-2a) look the firewall up first and pass it by name
            assert (isinstance(keyword.value, ast.Attribute) and keyword.value.attr == "host") or (route.kind in registry.ACCOUNT_KINDS and isinstance(keyword.value, ast.Name) and keyword.value.id == "host")
        else:
            assert isinstance(keyword.value, ast.Name) and keyword.value.id in (("payload", "body") if route.kind in registry.ACCOUNT_KINDS else ("payload",))
    if route.kind not in ("network", "network_batch", "rule_order", "ha_sync", "dhcp_lease", "baseline_fix", *registry.ACCOUNT_KINDS) and not route.bulk:
        assert isinstance(call.args[2], ast.Name) and call.args[2].id in ("rule", "alias", "category", "tunnel", "instance", "group", "cert", "account", "req", "job", "profile"), key
    if route.kind in ("network", "network_batch", "rule_order", "ha_sync", "dhcp_lease", "baseline_fix"):
        assert isinstance(call.args[2], ast.Name) and call.args[2].id == "host"


@pytest.mark.parametrize("key", sorted(registry.BY_KEY))
def test_the_gate_stands_at_the_top_of_its_handler_before_any_write(key):
    entry = BY_KEY[key]
    parent = entry["parent_of_statement"]
    # a plain statement of the function body (a remove of a VPN object: inside "async with resource_lease", itself a body statement)
    assert isinstance(parent, (ast.AsyncFunctionDef, ast.AsyncWith)), (key, type(parent))
    if isinstance(parent, ast.AsyncWith):
        assert key.endswith(".remove") and key.split(".")[0] in ("ipsec", "openvpn", "wireguard"), key
        assert parent in entry["function"].body
    assert isinstance(entry["statement"], ast.Expr) and isinstance(entry["statement"].value, ast.Await), key     # "await approval_gate.enforce(...)" on its own
    earlier = []
    for node in ast.walk(entry["function"]):
        if isinstance(node, ast.Call) and node.lineno < entry["line"]:
            name = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
            if WRITES.match(name):
                earlier.append((name, node.lineno))
    assert earlier == [], (key, "a write happens before the gate", earlier)


@pytest.mark.parametrize("key", sorted(registry.BY_KEY))
def test_nothing_that_writes_to_a_firewall_stands_after_a_missing_gate(key):
    """The handler (or the shared helper) really does write further down - the order test above is not vacuous."""
    entry = BY_KEY[key]
    after = [n for n in ast.walk(entry["function"]) if isinstance(n, ast.Call) and n.lineno > entry["line"]]
    names = {n.func.attr if isinstance(n.func, ast.Attribute) else getattr(n.func, "id", "") for n in after}
    if key in ("rules.bulk_deploy",):
        return                                                                                  # its writes are in the shared helper the loop calls
    if key == "fw_accounts.secret_ticket":
        assert "create_ticket" in names                                                         # a ticket writes only its own row: it is the permission, the write comes later and holds the ticket
        return
    assert any(WRITES.match(n) or n in ("push_to_host", "_refuse_unacknowledged_removal", "execute", "execute_leased", "move_rule", "reassert_group_ordering", "start_job", "undo_deployment") for n in names), (key, names)


def test_both_rule_deploys_go_through_the_shared_helper():
    functions = {}
    tree = ast.parse((APP_DIR / "routers/rules.py").read_text())
    for node in ast.walk(tree):
        if isinstance(node, ast.AsyncFunctionDef):
            functions[node.name] = {n.func.id for n in ast.walk(node) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)}
    assert "_deploy_checked" in functions["deploy"] and "_deploy_checked" in functions["bulk_deploy"]
    assert "enforce_bulk" not in str(BY_KEY["rules.deploy"]["attr"]) and BY_KEY["rules.bulk_deploy"]["fn_name"] == "bulk_deploy"


def test_no_way_back_no_cleanup_no_central_draft_and_no_operation_calls_the_gate():
    lists = {"way_back": registry.WAY_BACK, "exempt": registry.EXEMPT, "central": registry.CENTRAL, "operational": registry.OPERATIONAL}
    checked = 0
    for path, route in route_index._flatten(app.routes):
        for method in route.methods - {"HEAD", "OPTIONS"}:
            for name, members in lists.items():
                if (method, path) in members:
                    source = textwrap.dedent(inspect.getsource(route.endpoint))
                    assert "approval_gate" not in source and "enforce" not in source, (name, method, path)
                    checked += 1
    assert checked == len(registry.WAY_BACK | registry.EXEMPT | registry.CENTRAL | registry.OPERATIONAL)


def test_the_cleanup_and_the_order_drafts_are_not_wired():
    forbidden = ("routers/rule_cleanup.py", "routers/maintenance.py", "routers/rollouts.py", "routers/restore.py", "routers/services.py", "routers/snapshots.py")
    assert not [c for c in CALLS if c["file"] in forbidden]
    # the two order drafts of the hierarchy are central (3.2 "Z"): only deploy, delete, remove and reassert of that router are gated
    assert sorted(c["key"] for c in CALLS if c["file"] == "routers/policy_hierarchy.py") == sorted(["hierarchy.deploy", "hierarchy.delete", "hierarchy.reassert", "hierarchy.remove"])


@pytest.mark.parametrize("key", sorted(registry.BY_KEY))
def test_where_a_handler_takes_the_policy_lock_itself_the_gate_comes_after_it(key):
    """The gate computes the fingerprint the endpoint then acts on: under the same lock (DESIGN-APPROVAL 5.3). Handlers that load through
    ``_load_*`` take the lock there; those that take it by hand (certificates, network, reassert, the move of a rule) take it first."""
    entry = BY_KEY[key]
    locks = [n.lineno for n in ast.walk(entry["function"]) if isinstance(n, ast.Call) and getattr(n.func, "id", "") == "policy_lock"]
    if key in ("acme_accounts.register", "acme_requests.sign"):
        assert locks == []              # they wait for a CA: holding the lock for that long would stop every deploy (documented in the report)
    elif key.split(".")[0] in ("certificates", "acme_accounts", "acme_requests", "network", "order") or key == "hierarchy.reassert":
        assert locks and max(locks) < entry["line"], (key, locks, entry["line"])
