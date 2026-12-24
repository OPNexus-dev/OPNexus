#!/usr/bin/env python3
"""Every audit action and result the backend can write has a text in both catalogs (`audit.action.*`, `audit.status.*`).

Run from the repository root:  python3 scripts/check_audit_texts.py      (plain Python, nothing to install)
The audit list, the change report, the wallboard and the dashboard show an action id as a readable operation name. An id without a catalog text still
gets a readable fallback in the web interface (lib/audit.ts humanizes it), but it is then English in the German interface: this check makes the
catalog complete instead. Exits non-zero for
  * an action written by a literal `action="..."` (or `"action": "..."`) in backend/app that has no `audit.action.<id>` text,
  * an action the middleware derives from the path of a write route (the last path segment, `delete`, `edit`, `create`, security kinds, `auth/...`) without one,
  * a literal result `status="..."` of an audit entry without an `audit.status.<id>` text,
  * a text that is missing in one language.
A change of a network object is `<kind>.<add|set|del>` and is covered by `network.kinds.<kind>`. Ids that are no audit actions (the same words
as arguments of other calls) are listed in NOT_AUDIT_ACTIONS / NOT_AUDIT_STATUS below."""
import ast
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
APP = ROOT / "backend" / "app"
HELPERS = {"_audit", "audit", "_event", "audit_view", "audit_personal_view"}
UUID = "00000000-0000-4000-8000-000000000000"

# Words that appear as action="..." / status="..." elsewhere (log fields, argparse, wire payloads of the firewall) and are never shown as an audit entry.
NOT_AUDIT_ACTIONS = {"", "/", ",", "Block", "alert", "store_true", "blocked", "invalid_after_variables", "missing_cert", "missing_variable", "not_applicable",
                     "later", "retained", "link_renewed", "muted", "probe", "adopt", "rules_update", "add", "set", "del",
                     "failed", "ok", "no name", "submitted"}
NOT_AUDIT_KINDS = set()
NOT_AUDIT_STATUS = {"confirmed_permanent", "fail", "fehlt auf einem Knoten", "forbidden", "none", "resolved", "reverted_unhealthy", "uncertain"}


def flatten(node, prefix=""):
    out = {}
    for key, value in node.items():
        if isinstance(value, dict):
            out.update(flatten(value, f"{prefix}{key}."))
        else:
            out[f"{prefix}{key}"] = value
    return out


def catalog(lang):
    return flatten(json.loads((ROOT / f"frontend/lib/i18n/{lang}.json").read_text(encoding="utf-8")))


def literal_ids():
    actions, statuses, kinds = {}, {}, {}
    for path in APP.rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        where = str(path.relative_to(ROOT))
        for m in re.finditer(r"""\baction\s*=\s*(['"])([^'"{]*)\1|["']action["']\s*:\s*(['"])([^'"{]*)\3""", text):
            actions.setdefault(m.group(2) if m.group(1) else m.group(4), where)
        for m in re.finditer(r"""\bstatus\s*=\s*(['"])([^'"{]*)\1""", text):
            statuses.setdefault(m.group(2), where)
        # the helpers every service has for its audit entries: _audit(run, "verify", "failed") = (subject, action, result)
        for node in ast.walk(ast.parse(text)):
            if isinstance(node, ast.Call) and getattr(node.func, "id", getattr(node.func, "attr", "")) in ("persist", "make_event"):
                for kw in node.keywords:
                    if kw.arg == "kind" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                        kinds.setdefault(kw.value.value, where)
            if isinstance(node, ast.Call) and getattr(node.func, "id", getattr(node.func, "attr", "")) in HELPERS:
                strings = [a.value for a in node.args if isinstance(a, ast.Constant) and isinstance(a.value, str)]
                if strings:
                    actions.setdefault(strings[0], where)
                if len(strings) > 1:
                    statuses.setdefault(strings[1], where)
    return actions, statuses, kinds


def dict_literal(tree, name):
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in node.targets):
            return ast.literal_eval(node.value)
    raise SystemExit(f"{name} not found in auth_middleware.py")


def route_actions():
    """(action, route) for every write route, the way auth_middleware.AuthMiddleware.dispatch derives it."""
    source = (APP / "auth_middleware.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    kinds = dict_literal(tree, "kinds")
    security = dict_literal(tree, "_SECURITY_KINDS")
    collections = dict_literal(tree, "_COLLECTIONS")
    result = {}
    for path in (APP / "routers").glob("*.py"):
        mod = ast.parse(path.read_text(encoding="utf-8"))
        prefixes = {}
        for node in ast.walk(mod):
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call) and getattr(node.value.func, "id", "") == "APIRouter":
                prefix = next((k.value.value for k in node.value.keywords if k.arg == "prefix"), "")
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        prefixes[target.id] = prefix
        for node in ast.walk(mod):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for dec in node.decorator_list:
                if not (isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute) and isinstance(dec.func.value, ast.Name)
                        and dec.func.attr in ("post", "put", "patch", "delete") and dec.args and isinstance(dec.args[0], ast.Constant)):
                    continue
                prefix = prefixes.get(dec.func.value.id, "")
                full = (prefix if prefix.startswith("/api") else "/api" + prefix) + dec.args[0].value
                method = dec.func.attr.upper()
                parts = re.sub(r"\{[^}]*\}", UUID, full).strip("/").split("/")
                if len(parts) < 2 or full.endswith(("/preview", "/carp-preview", "/revisions", "/import/plan", "/network/exists")) or full == "/api/settings/dashboard":
                    continue
                if parts[1] in security:
                    ids = [p for p in parts[2:] if re.fullmatch(r"[0-9a-f-]{36}", p)]
                    tail = parts[-1]
                    if parts[1] == "auth":
                        action = "/".join(parts[2:])
                    elif method == "POST" and parts[1] == "approvals" and len(parts) == 2:
                        action = "approval_requested"
                    elif method == "DELETE":
                        action = "delete"
                    elif ids and tail != UUID:
                        action = tail
                    elif method in ("PUT", "PATCH"):
                        action = "edit"
                    elif not ids and tail not in collections and len(parts) > 2:
                        action = tail
                    else:
                        action = "create"
                    action = action[:40]
                else:
                    kind = kinds.get(parts[1])
                    if not kind:
                        continue
                    if kind == "ids_profile" and len(parts) > 2 and parts[2] == "profiles":
                        parts = parts[:2] + parts[3:]
                    elif kind == "ids_profile" and len(parts) > 2 and parts[2] == "rollouts":
                        kind, parts = "ids_rollout", parts[:2] + parts[3:]
                    action = "delete" if method == "DELETE" else parts[-1] if len(parts) > 3 else "edit" if method in ("PUT", "PATCH") else "create"
                    if action == UUID:
                        continue                  # a path ending in an id has no action word of its own (the entry is a create/edit/delete of the object)
                result.setdefault(action, f"{method} {full}")
    return result


def main():
    en, de = catalog("en"), catalog("de")
    problems = []

    def known(key_prefix, value, kind=None):
        key = f"{key_prefix}.{value}"
        if key not in en and f"{key}.self" in en:
            key = f"{key}.self"          # an action word that is also the start of dotted ones (batch, batch.execute): its own text is <word>.self
        if key in en:
            if key not in de:
                problems.append(f"{key}: missing in de.json")
            return True
        return False

    actions, statuses, kinds = literal_ids()
    for action, where in sorted(actions.items()):
        if action in NOT_AUDIT_ACTIONS or known("audit.action", action):
            continue
        if re.fullmatch(r"[a-z0-9_]+\.(add|set|del)", action) and f"network.kinds.{action.rsplit('.', 1)[0]}" in en:
            continue
        problems.append(f"audit action '{action}' (written in {where}) has no text audit.action.{action}")
    for action, route in sorted(route_actions().items()):
        if action in NOT_AUDIT_ACTIONS or known("audit.action", action):
            continue
        problems.append(f"audit action '{action}' (derived from the route {route}) has no text audit.action.{action}")
    for kind, where in sorted(kinds.items()):
        if kind not in NOT_AUDIT_KINDS and f"audit.kind.{kind}" not in en:
            problems.append(f"audit kind '{kind}' (written in {where}) has no text audit.kind.{kind}")
    for status, where in sorted(statuses.items()):
        if status in NOT_AUDIT_STATUS or known("audit.status", status):
            continue
        problems.append(f"audit result '{status}' (written in {where}) has no text audit.status.{status}")
    for problem in problems:
        print("FAIL:", problem)
    print(f"{len(actions)} literal actions, {len(statuses)} literal results checked, {len(problems)} problems")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
