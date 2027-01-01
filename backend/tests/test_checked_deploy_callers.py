"""Who may call the checked deploy without the R18 gate (Opus review of R22-0, finding 3).

``origin`` is a statement of the caller, nothing verifies it. So the places allowed to say "job" or "run" are listed by name; a route
(``app/routers/**``) must always pass the gate of its route and never set ``origin`` itself.
"""
import ast
from pathlib import Path

APP = Path(__file__).resolve().parents[1] / "app"
# Modules that may call the checked deploy with a non-request origin (background job, blueprint run) - keep this list short.
ORIGIN_ALLOWED = {"services/checked_deploy.py", "services/rule_deploy_entry.py", "services/rule_lifecycle_service.py",
                  "services/blueprint_run_service.py"}
NAMES = {"deploy_checked", "_deploy_checked"}


def _calls(path: Path):
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Call):
            f = node.func
            name = f.attr if isinstance(f, ast.Attribute) else getattr(f, "id", None)
            if name in NAMES:
                yield node


def test_routers_always_pass_their_gate_and_never_set_the_origin():
    seen = 0
    for path in sorted((APP / "routers").rglob("*.py")):
        for call in _calls(path):
            seen += 1
            kw = {k.arg for k in call.keywords}
            assert "origin" not in kw and "strict_guard" not in kw, f"{path.name}:{call.lineno} sets origin/strict_guard in a route"
            if isinstance(call.func, ast.Attribute) and call.func.attr == "deploy_checked" or getattr(call.func, "attr", None) == "deploy_checked":
                assert "gate" in kw, f"{path.name}:{call.lineno} calls the checked deploy without the gate of its route"
    assert seen >= 6, "the scan found no calls: the test is blind"


def test_only_named_modules_use_a_non_request_origin():
    seen = 0
    for path in sorted(APP.rglob("*.py")):
        rel = path.relative_to(APP).as_posix()
        for call in _calls(path):
            origin = next((k.value for k in call.keywords if k.arg == "origin"), None)
            if origin is None:
                continue
            seen += 1
            if isinstance(origin, ast.Constant) and origin.value == "request":
                continue
            assert rel in ORIGIN_ALLOWED, f"{rel}:{call.lineno} uses a non-request origin and is not in ORIGIN_ALLOWED"
    assert seen >= 1


def test_only_the_expiry_job_lifts_entries_without_a_request():
    """1.48 N2: the block list's expiry job writes without a request (no approval), and only what LIFTS expired blocks:
    ``alias_deploy_service.lift_on_host`` checks that itself. Nothing else may use it."""
    callers = {path.relative_to(APP).as_posix() for path in APP.rglob("*.py") for node in ast.walk(ast.parse(path.read_text(encoding="utf-8")))
               if isinstance(node, ast.Call) and getattr(node.func, "attr", getattr(node.func, "id", None)) == "lift_on_host"}
    assert callers == {"services/blocklist_service.py"}
