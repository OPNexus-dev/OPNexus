"""Consistency: every risk, warning and block code the backend can send has a text in German and English.

The change dialogs (NetworkChangeModal, the batch and approval views, the sync button) look the code up as
`network.risks.<code>`, `network.warnings.<code>` or `network.blocks.<code>`; the ISC move assistant as
`dhcp.migration.block.<code>`. A missing key is shown to the user as the bare key, and for a risk that is the
very text that is supposed to explain why a confirmation is asked for.

The codes are read from the source (no guessing from a list that would age): every `risk("code", ...)` /
`_risk("code", ...)` call in `app/services` (the protection modules `kea_settings_guard`, `kea_ha_guard`,
`network_kinds_*`, `network_change_service`, `network_batch_service`, `ha_sync_restart_service` ...) and every
`MigrationBlock(code="...")` in `routers/dhcp_migration.py`. A code that is built at run time (a variable, not
a literal) has to be listed in DYNAMIC_CODES below with its possible values, so it cannot slip through.

The catalogs live in `frontend/lib/i18n`. The backend test container only gets `backend/`: without the
frontend tree the test is skipped (run it from a full checkout, or with both trees copied).
"""
import ast
import json
import pathlib

import pytest

BACKEND = pathlib.Path(__file__).resolve().parents[1]
ROOT = BACKEND.parent
CATALOGS = ROOT / "frontend" / "lib" / "i18n"

pytestmark = pytest.mark.skipif(not (CATALOGS / "de.json").exists(), reason="frontend/lib/i18n not next to backend/ (backend-only copy)")

TABLES = ("risks", "warnings", "blocks")
RISK_CALLS = {"risk", "_risk"}
# Codes that are not a literal at the call: (file, name of the variable) -> the values it can take.
DYNAMIC_CODES = {
    ("app/services/kea_settings_guard.py", "code"): {"kea_disable", "kea_interface_removed"},
}
# Helpers whose second argument is the code of a block: _add_block(row, "code", ...).
BLOCK_HELPERS = {"_add_block": 1}


def _catalog(lang: str) -> dict:
    return json.loads((CATALOGS / f"{lang}.json").read_text(encoding="utf-8"))


def _table_of(call: ast.Call, parents: dict) -> str | None:
    """`risks.append(risk(..))`, `row["blocks"].append(..)`, `plan.warnings.append(..)`: the table the code is sent in (None: not decidable here)."""
    parent = parents.get(call)
    if isinstance(parent, ast.Call) and isinstance(parent.func, ast.Attribute) and parent.func.attr in ("append", "insert", "add"):
        target = parent.func.value
        if isinstance(target, ast.Subscript) and isinstance(target.slice, ast.Constant):
            name = str(target.slice.value)
        elif isinstance(target, ast.Attribute):
            name = target.attr
        elif isinstance(target, ast.Name):
            name = target.id
        else:
            return None
        for table in TABLES:
            if name == table or name.endswith("_" + table):
                return table
    return None


def _scan_file(path: pathlib.Path) -> list[tuple[str, str | None, int]]:
    """[(code, table or None, line)] of the codes a file sends; raises on a code the test cannot resolve."""
    rel = path.relative_to(BACKEND).as_posix()
    tree = ast.parse(path.read_text(encoding="utf-8"))
    parents = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
    found: list[tuple[str, str | None, int]] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func.id if isinstance(node.func, ast.Name) else None
        if func in RISK_CALLS and node.args:
            arg = node.args[0]
        elif func in BLOCK_HELPERS and len(node.args) > BLOCK_HELPERS[func]:
            arg = node.args[BLOCK_HELPERS[func]]
        else:
            continue
        table = "blocks" if func in BLOCK_HELPERS else _table_of(node, parents)
        if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
            found.append((arg.value, table, node.lineno))
        elif isinstance(arg, ast.IfExp) and all(isinstance(b, ast.Constant) and isinstance(b.value, str) for b in (arg.body, arg.orelse)):
            found.extend((b.value, table, node.lineno) for b in (arg.body, arg.orelse))      # risk("a" if x else "b"): both texts must exist
        elif isinstance(arg, ast.Name) and (rel, arg.id) in DYNAMIC_CODES:
            found.extend((code, table, node.lineno) for code in sorted(DYNAMIC_CODES[(rel, arg.id)]))
        elif isinstance(arg, ast.Name) and _is_parameter(node, arg.id, parents):
            continue                                   # a helper that forwards its argument: its callers are scanned (BLOCK_HELPERS)
        else:
            raise AssertionError(f"{rel}:{node.lineno}: the code of {ast.unparse(node)[:60]!r} is not a literal; list its values in DYNAMIC_CODES")
    return found


def _is_parameter(node: ast.AST, name: str, parents: dict) -> bool:
    while node in parents:
        node = parents[node]
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return name in {a.arg for a in node.args.args + node.args.kwonlyargs}
    return False


def _service_codes() -> dict[str, list[tuple[str | None, str]]]:
    codes: dict[str, list[tuple[str | None, str]]] = {}
    for path in sorted((BACKEND / "app" / "services").glob("*.py")):
        for code, table, line in _scan_file(path):
            codes.setdefault(code, []).append((table, f"{path.name}:{line}"))
    return codes


def _migration_codes() -> dict[str, str]:
    path = BACKEND / "app" / "routers" / "dhcp_migration.py"
    tree = ast.parse(path.read_text(encoding="utf-8"))
    out: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "MigrationBlock":
            for kw in node.keywords:
                if kw.arg == "code":
                    assert isinstance(kw.value, ast.Constant), f"dhcp_migration.py:{node.lineno}: MigrationBlock code is not a literal"
                    out[kw.value.value] = f"dhcp_migration.py:{node.lineno}"
    return out


def test_the_scan_sees_the_protection_modules():
    """Guard against a scan that silently finds nothing (a renamed helper): codes of the modules named in the task must be seen."""
    codes = _service_codes()
    assert len(codes) > 100
    for expected in ("kea_ha_name_not_in_peers", "kea_ha_dhcp_gap", "kea_ha_delete_peer_while_on", "kea_disable", "dns_acl_cuts_networks",
                     "hasync_partner_restarts", "management_interface", "dhcp_isc_configured_inactive"):
        assert expected in codes, expected
    assert {table for places in codes.values() for table, _ in places} >= set(TABLES)
    assert len(_migration_codes()) >= 9


@pytest.mark.parametrize("lang", ["de", "en"])
def test_every_risk_warning_and_block_code_has_a_text(lang):
    catalog = _catalog(lang)["network"]
    missing = []
    for code, places in sorted(_service_codes().items()):
        for table, where in places:
            tables = (table,) if table else TABLES
            if not any(isinstance(catalog.get(t, {}).get(code), str) and catalog[t][code].strip() for t in tables):
                missing.append(f"{code} ({'network.' + table if table else 'network.risks|warnings|blocks'}, {where})")
    assert not missing, f"no {lang} text for: " + "; ".join(missing)


@pytest.mark.parametrize("lang", ["de", "en"])
def test_every_migration_block_code_has_a_text(lang):
    blocks = _catalog(lang)["dhcp"]["migration"]["block"]
    missing = [f"{code} ({where})" for code, where in sorted(_migration_codes().items()) if not (isinstance(blocks.get(code), str) and blocks[code].strip())]
    assert not missing, f"no {lang} text in dhcp.migration.block for: " + "; ".join(missing)
