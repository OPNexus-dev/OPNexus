#!/usr/bin/env python3
"""The tables of the four-eyes areas (1.47, Q-1) are the same in the backend and in the web interface.

Run from the repository root:  python3 scripts/check_approval_areas.py   (optional: a different root as the first argument; used by the tests)

The server decides every call (backend/app/services/approval_registry.py: APPROVAL_AREAS, AREA_OF_KIND, NETWORK_KIND_AREA). The buttons only guess the
area for their LABEL ("Roll out" or "Request approval") from frontend/lib/approvalAreas.ts. A table that drifts would label a button wrongly (the
server's 409 still protects), so this script reads both with no backend start (`ast` for Python, a plain scan for the TypeScript object) and fails when
  * the list of areas differs (names or order),
  * a table has a different set of keys, or a key with another area,
  * an area has no text in the settings (en.json and de.json: approvals.settings.area.<area> and .areaHint.<area>) or in the alarm text
    (backend/app/services/notification_i18n.py: _AREA_NAMES).
Exits non-zero for every difference.
"""
import ast
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else pathlib.Path(__file__).resolve().parent.parent
REGISTRY = ROOT / "backend/app/services/approval_registry.py"
AREAS_TS = ROOT / "frontend/lib/approvalAreas.ts"
I18N = ROOT / "backend/app/services/notification_i18n.py"


def literal(node: ast.AST):
    """A tuple/dict of constants, with ``**dict.fromkeys((keys...), "value")`` entries spelled out."""
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, (ast.Tuple, ast.List)):
        return tuple(literal(e) for e in node.elts)
    if isinstance(node, ast.Dict):
        out = {}
        for key, value in zip(node.keys, node.values):
            if key is None:        # **dict.fromkeys(keys, value)
                if not (isinstance(value, ast.Call) and isinstance(value.func, ast.Attribute) and value.func.attr == "fromkeys"):
                    raise ValueError("only **dict.fromkeys(...) is understood in a table")
                keys, area = literal(value.args[0]), literal(value.args[1])
                out.update(dict.fromkeys(keys, area))
            else:
                out[literal(key)] = literal(value)
        return out
    raise ValueError(f"not a literal: {ast.dump(node)[:80]}")


def python_tables() -> dict:
    tree = ast.parse(REGISTRY.read_text(encoding="utf-8"))
    found = {}
    for node in tree.body:
        target = node.targets[0] if isinstance(node, ast.Assign) else getattr(node, "target", None)
        if isinstance(target, ast.Name) and target.id in ("APPROVAL_AREAS", "AREA_OF_KIND", "NETWORK_KIND_AREA"):
            found[target.id] = literal(node.value)
    return found


def ts_block(source: str, name: str) -> str:
    match = re.search(rf"export const {name}\b[^=]*=\s*(\[[^\]]*\]|\{{.*?\n\}})", source, re.S)
    return match.group(1) if match else ""


def typescript_tables() -> dict:
    source = AREAS_TS.read_text(encoding="utf-8")
    areas = tuple(re.findall(r'"([a-z_]+)"', ts_block(source, "APPROVAL_AREAS")))
    pair = re.compile(r'^\s*([A-Za-z0-9_]+):\s*"([a-z_]+)",?\s*$', re.M)
    return {"APPROVAL_AREAS": areas,
            "AREA_OF_KIND": dict(pair.findall(ts_block(source, "AREA_OF_KIND"))),
            "NETWORK_KIND_AREA": dict(pair.findall(ts_block(source, "NETWORK_KIND_AREA")))}


def main() -> int:
    problems: list[str] = []
    py, ts = python_tables(), typescript_tables()
    for name in ("APPROVAL_AREAS", "AREA_OF_KIND", "NETWORK_KIND_AREA"):
        if name not in py or not py[name]:
            problems.append(f"{name} not found in {REGISTRY.relative_to(ROOT)}")
            continue
        if not ts[name]:
            problems.append(f"{name} not found in {AREAS_TS.relative_to(ROOT)}")
            continue
        if name == "APPROVAL_AREAS":
            if tuple(py[name]) != tuple(ts[name]):
                problems.append(f"APPROVAL_AREAS differs: backend {list(py[name])} / frontend {list(ts[name])}")
            continue
        for key in sorted(set(py[name]) - set(ts[name])):
            problems.append(f"{name}: '{key}' ({py[name][key]}) is in the backend only")
        for key in sorted(set(ts[name]) - set(py[name])):
            problems.append(f"{name}: '{key}' ({ts[name][key]}) is in the frontend only")
        for key in sorted(set(py[name]) & set(ts[name])):
            if py[name][key] != ts[name][key]:
                problems.append(f"{name}: '{key}' is '{py[name][key]}' in the backend, '{ts[name][key]}' in the frontend")
    areas = py.get("APPROVAL_AREAS") or ()
    for table in ("AREA_OF_KIND", "NETWORK_KIND_AREA"):
        for key, area in (py.get(table) or {}).items():
            if area not in areas:
                problems.append(f"{table}: '{key}' has the unknown area '{area}'")
    for language in ("en", "de"):
        catalog = json.loads((ROOT / f"frontend/lib/i18n/{language}.json").read_text(encoding="utf-8"))["approvals"]["settings"]
        for area in areas:
            for section in ("area", "areaHint"):
                if not (catalog.get(section) or {}).get(area):
                    problems.append(f"{language}.json: approvals.settings.{section}.{area} is missing")
    names = re.search(r"_AREA_NAMES\s*=\s*\{(.*?)\n\}", I18N.read_text(encoding="utf-8"), re.S)
    named = set(re.findall(r'^\s*"([a-z_]+)":\s*\(', names.group(1), re.M)) if names else set()
    for area in areas:
        if area not in named:
            problems.append(f"notification_i18n._AREA_NAMES has no text for '{area}'")
    for problem in problems:
        print(problem, file=sys.stderr)
    if problems:
        print(f"check_approval_areas: {len(problems)} problem(s)", file=sys.stderr)
        return 1
    print(f"check_approval_areas: {len(areas)} areas, {len(py['AREA_OF_KIND'])} kinds, {len(py['NETWORK_KIND_AREA'])} network kinds: backend and frontend agree")
    return 0


if __name__ == "__main__":
    sys.exit(main())
