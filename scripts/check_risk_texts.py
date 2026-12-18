#!/usr/bin/env python3
"""Every risk, warning and block code that the backend can send for a network change has its sentence in both languages, in the section the
web interface looks it up in.

Run from the repository root:  python3 scripts/check_risk_texts.py   (optional: a different root as the first argument; used by the tests)

The preview dialog shows a code as `t("network.blocks.<code>")`, `t("network.risks.<code>")` or `t("network.warnings.<code>")`, depending on the
LIST the backend put it in. A text under the wrong section is not found and the person sees the bare key. This script reads the backend with `ast`
(no backend start needed) and collects

  * `risk("code", ...)` / `_risk("code", ...)` and `_add_block(row, "code", ...)` with a text as the code,
  * a code held in a local variable (`code = "a" if x else "b"` ... `risk(code)`): every text assigned to that variable in the same function,

and decides the section from the list the call is appended to (`blocks`, `warnings`, otherwise `risks`; `row["blocks"]` is a block, `batch_risks` a risk).
A call that is not appended to a list (returned, built into a larger list) has no section the script can see: such a code must exist in at least one of
the three sections. Exits non-zero for every code whose text is missing in de.json or en.json.
"""
import ast
import json
import pathlib
import sys

SECTIONS = ("blocks", "risks", "warnings")
RISK_FUNCTIONS = {"risk", "_risk"}


def _section_of(name: str) -> str:
    name = name.lower()
    if "block" in name:
        return "blocks"
    if "warn" in name:
        return "warnings"
    return "risks"


def _local_texts(function: ast.AST, variable: str) -> set[str]:
    """Every text assigned to `variable` inside `function` (also the branches of `a if c else b`)."""
    found: set[str] = set()
    for node in ast.walk(function):
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == variable for t in node.targets):
            found |= {n.value for n in ast.walk(node.value) if isinstance(n, ast.Constant) and isinstance(n.value, str)}
    return found


def collect(backend_app: pathlib.Path) -> tuple[dict[str, set[tuple[str, str]]], list[str]]:
    """({code: {(section or "any", "file:line"), ...}}, [problems of the scan itself])."""
    codes: dict[str, set[tuple[str, str]]] = {}
    problems: list[str] = []
    for path in sorted(backend_app.rglob("*.py")):
        if "__pycache__" in path.parts:
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        parent = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}

        def enclosing_function(node):
            while node in parent:
                node = parent[node]
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    return node
            return tree

        def section_for(node) -> str:
            while node in parent:
                node = parent[node]
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in ("append", "extend"):
                    return _section_of(ast.unparse(node.func.value))
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Return)):
                    break
            return "any"

        for node in ast.walk(tree):
            if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Name):
                continue
            if node.func.id in RISK_FUNCTIONS and node.args:
                arg, section = node.args[0], section_for(node)
            elif node.func.id == "_add_block" and len(node.args) >= 2:
                arg, section = node.args[1], "blocks"
            else:
                continue
            where = f"{path.relative_to(backend_app.parent.parent)}:{node.lineno}"
            if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                found = {arg.value}
            elif isinstance(arg, ast.Name):
                function = enclosing_function(node)
                if isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)) and arg.id in {a.arg for a in function.args.args + function.args.kwonlyargs}:
                    continue    # a helper that passes its parameter on (`_add_block`): its callers are checked with their own literal
                found = _local_texts(function, arg.id)
                if not found:
                    problems.append(f"{where}: the code `{arg.id}` is no text the scan can resolve; give it a literal or extend scripts/check_risk_texts.py")
            elif (isinstance(arg, ast.IfExp)
                  and all(isinstance(branch, ast.Constant) and isinstance(branch.value, str) for branch in (arg.body, arg.orelse))):
                found = {arg.body.value, arg.orelse.value}    # risk("a" if x else "b"): both texts must exist
            else:
                found = set()
                problems.append(f"{where}: the code is no text and no variable the scan can resolve")
            for code in found:
                codes.setdefault(code, set()).add((section, where))
    return codes, problems


def _flatten(node, prefix="") -> dict[str, str]:
    out: dict[str, str] = {}
    for key, value in node.items():
        if isinstance(value, dict):
            out.update(_flatten(value, f"{prefix}{key}."))
        else:
            out[f"{prefix}{key}"] = value
    return out


def check(root: pathlib.Path) -> tuple[list[str], int]:
    """(problems, number of codes checked)."""
    codes, problems = collect(root / "backend" / "app")
    catalogs = {lang: _flatten(json.loads((root / "frontend/lib/i18n" / f"{lang}.json").read_text(encoding="utf-8"))) for lang in ("de", "en")}
    for code in sorted(codes):
        for section, where in sorted(codes[code]):
            wanted = SECTIONS if section == "any" else (section,)
            for lang, catalog in catalogs.items():
                keys = [f"network.{s}.{code}" for s in wanted]
                if not any(k in catalog and str(catalog[k]).strip() for k in keys):
                    shown = keys[0] if len(keys) == 1 else f"network.<{'|'.join(wanted)}>.{code}"
                    other = [f"network.{s}.{code}" for s in SECTIONS if f"network.{s}.{code}" in catalog]
                    hint = f" (the text is under {other[0]}: the dialog looks in the section of the list the backend uses)" if other else ""
                    problems.append(f"{where}: {shown} missing in {lang}.json{hint}")
    return problems, len(codes)


def main() -> int:
    root = pathlib.Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else pathlib.Path(__file__).resolve().parent.parent
    problems, count = check(root)
    for line in problems:
        print(f"check_risk_texts: {line}", file=sys.stderr)
    print(f"check_risk_texts: {count} risk/warning/block codes checked in 2 languages, {len(problems)} problems")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
