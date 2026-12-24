"""The three secret actions of firewall accounts are wired the way the four-eyes duty needs (1.47, B-2b/B-2c). They are not in the approval register (an approver must never
run, or see the answer of, a call with a secret), so this test is what keeps them from becoming a way around the duty: each handler asks the person's password again and
calls the service, and each service function looks for the ticket FIRST, before it reads a firewall or writes one. Read from the source, no database."""
import ast
import pathlib

import pytest

from app import permissions, route_permissions
from app.services import approval_registry as registry

APP = pathlib.Path(__file__).resolve().parent.parent / "app"
ROUTER = APP / "routers" / "fw_account_secrets.py"
SERVICE = APP / "services" / "fw_account_secret_service.py"
SERVICE_OF = {"/api/fw-accounts/{account_id}/password": "set_password", "/api/fw-accounts/{account_id}/otp/new": "new_otp",
              "/api/fw-accounts/{account_id}/hosts/{host_id}/api-keys": "create_api_key"}


def _functions(path: pathlib.Path) -> dict[str, ast.AsyncFunctionDef]:
    return {n.name: n for n in ast.walk(ast.parse(path.read_text())) if isinstance(n, ast.AsyncFunctionDef)}


def _calls(function: ast.AST) -> list[tuple[int, str]]:
    out = []
    for node in ast.walk(function):
        if isinstance(node, ast.Call):
            f = node.func
            name = f"{f.value.id}.{f.attr}" if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name) else f.attr if isinstance(f, ast.Attribute) else getattr(f, "id", "")
            out.append((node.lineno, name))
    return sorted(out)


def _handler_of(path: str) -> ast.AsyncFunctionDef:
    for node in _functions(ROUTER).values():
        for dec in node.decorator_list:
            if isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute) and dec.func.attr == "post" and dec.args and isinstance(dec.args[0], ast.Constant):
                if "/api/fw-accounts" + dec.args[0].value == path:
                    return node
    raise AssertionError(f"no handler for {path}")


def test_the_three_secret_routes_are_the_secret_steps_and_not_in_the_register():
    assert {p for _m, p in registry.SECRET_STEP} == set(SERVICE_OF) and {m for m, _p in registry.SECRET_STEP} == {"POST"}
    assert not registry.SECRET_STEP & set(registry.BY_ROUTE)
    assert registry.SECRET_STEP <= registry.CLASSIFIED


def test_every_secret_route_is_a_session_only_route_for_accounts_deploy():
    rows = {(m, p): (perm, flags) for m, p, perm, flags in route_permissions.ROUTES}
    for method, path in registry.SECRET_STEP:
        assert rows[(method, path)] == ("accounts.deploy", "s"), path
    held = next(p for p in permissions.CATALOGUE if p.name == "accounts.deploy")
    assert held.admin_only and held.secret


@pytest.mark.parametrize("path", sorted(SERVICE_OF))
def test_the_handler_asks_the_persons_password_before_it_calls_the_service(path):
    handler = _handler_of(path)
    calls = _calls(handler)
    reauth = [line for line, name in calls if name == "svc.reauth"]
    work = [line for line, name in calls if name == f"svc.{SERVICE_OF[path]}"]
    assert reauth and work and min(reauth) < min(work), calls
    assert [line for line, name in calls if name == "_no_store"], "the answer must not be cached"


@pytest.mark.parametrize("name", sorted(SERVICE_OF.values()))
def test_the_service_looks_for_the_ticket_before_it_reads_or_writes_a_firewall(name):
    calls = _calls(_functions(SERVICE)[name])
    ticket = [line for line, n in calls if n == "find_ticket"]
    assert ticket, f"{name} never asks for the ticket"
    first_firewall = [line for line, n in calls if n in ("_prepare",) or n.startswith("opnsense_client.") or n.startswith("fw_account_live.")]
    assert min(ticket) < min(first_firewall), calls
    used = [line for line, n in calls if n == "_use"]
    writes = [line for line, n in calls if n.startswith("opnsense_client.")]
    assert used and min(used) < min(writes), "the ticket is used up before the first write"


def test_a_secret_is_only_an_argument_the_client_functions_take_nothing_else_and_nothing_logs_it():
    source = SERVICE.read_text()
    tree = ast.parse(source)
    assert not [n for n in ast.walk(tree) if isinstance(n, ast.Call) and getattr(n.func, "attr", "") in ("debug", "info", "warning", "error", "exception", "critical")]
    assert "logger" not in source and "print(" not in source
    for name in ("set_password", "new_otp", "create_api_key"):
        for call_line, call_name in _calls(_functions(SERVICE)[name]):
            assert call_name != "audit_service.persist", "the audit goes through _record only"


def test_the_audit_record_of_a_secret_action_has_no_room_for_a_value():
    """``_record`` takes the person, the firewall, the status and a small ``extra`` (a reason word, the hint of a key): it has no parameter a secret could come through."""
    record = _functions(SERVICE)["_record"]
    parameters = {a.arg for a in record.args.args + record.args.kwonlyargs}
    assert parameters == {"db", "account", "host", "action", "status", "user", "via_ticket", "extra"}
    for name in ("set_password", "new_otp", "create_api_key"):
        for node in ast.walk(_functions(SERVICE)[name]):
            if isinstance(node, ast.Call) and getattr(node.func, "id", "") == "_record":
                extra = next((k.value for k in node.keywords if k.arg == "extra"), None)
                if extra is not None:
                    assert isinstance(extra, ast.Dict) and {k.value for k in extra.keys} <= {"reason", "key_hint"}, ast.dump(extra)
