#!/usr/bin/env python3
"""Consistency check for the DE/EN catalogs (frontend/lib/i18n/{de,en}.json).

Run from the repository root:  python3 scripts/check_i18n.py
Exits non-zero if
  * a catalog holds the same key twice in one object (Python's json and JSON.parse keep the LAST one and drop the other without a word),
  * the two catalogs differ in keys or in {placeholders},
  * a backend ErrorCode has no `errors.<CODE>` entry,
  * the frontend references a static key (`t("a.b")`, `errorMessage(e, "a.b")`)
    that does not exist,
  * a key built at run time (`t(`ids.field.${c.field}`)`) points to a prefix without any catalog entry, or - for the families listed in DYNAMIC_FAMILIES, whose
    members the backend decides (the changed fields of a preview) - lacks a member in either language. A text that is only looked up at run time was missing
    exactly once (`ids.field.schedule`, UI acceptance 1.47 U2) and showed up as a raw key in a dialog.
"""
import ast
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
FRONTEND = ROOT / "frontend"


def flatten(node, prefix=""):
    out = {}
    for key, value in node.items():
        if isinstance(value, dict):
            out.update(flatten(value, f"{prefix}{key}."))
        else:
            out[f"{prefix}{key}"] = value
    return out


problems = []


def load_catalog(lang):
    """The catalog as a dict; a key twice in the same object is a problem (the later text would silently win)."""
    def no_duplicates(pairs):
        seen = set()
        for key, _ in pairs:
            if key in seen:
                problems.append(f"duplicate key in {lang}.json: {key} (twice in the same object, first key of it: {pairs[0][0]})")
            seen.add(key)
        return dict(pairs)
    return json.loads((FRONTEND / f"lib/i18n/{lang}.json").read_text(encoding="utf-8"), object_pairs_hook=no_duplicates)


def placeholders(text):
    """The {names} of a text; a plural `{n, plural, one {# row} other {# rows}}` counts as the placeholder `n` (its branches are text)."""
    # a choice by a word `{object, select, a {..} other {..}}` counts as the placeholder `object` and as the placeholders its branches name
    text = re.sub(r"\{(\w+), select,((?: \w+ \{(?:[^{}]|\{\w+\})*\})+)\}", lambda m: "{" + m.group(1) + "}" + "".join(re.findall(r"\{\w+\}", m.group(2))), text)
    return re.findall(r"\{(\w+)\}", re.sub(r"\{(\w+), plural, one \{[^{}]*\} other \{[^{}]*\}\}", r"{\1}", text))


de = flatten(load_catalog("de"))
en = flatten(load_catalog("en"))

for key in sorted(set(de) ^ set(en)):
    problems.append(f"key only in {'de' if key in de else 'en'}: {key}")
for key in sorted(set(de) & set(en)):
    if sorted(placeholders(de[key])) != sorted(placeholders(en[key])):
        problems.append(f"placeholder mismatch: {key}")
    if not de[key].strip() or not en[key].strip():
        problems.append(f"empty text: {key}")

codes = re.findall(r'^\s+\w+ = "(\w+)"', (ROOT / "backend/app/errors.py").read_text(encoding="utf-8"), re.M)
for code in codes:
    for lang, catalog in (("de", de), ("en", en)):
        if f"errors.{code}" not in catalog:
            problems.append(f"ErrorCode {code} missing in {lang}.json")

sources = [p for d in ("app", "components", "lib") for p in (FRONTEND / d).rglob("*.ts*") if "i18n" not in p.parts]
used = set()
for path in sources:
    text = path.read_text(encoding="utf-8")
    for match in re.finditer(r"""\b(?:t|translate)\(\s*(?:language\s*,\s*)?(["'])([^"'`$]+?)\1""", text):
        used.add(match.group(2))
    for match in re.finditer(r"""(?:errorMessage|errRef\.current)\([^,()]+,\s*(["'])([^"']+)\1""", text):
        used.add(match.group(2))
for key in sorted(used):
    if key not in de or key not in en:
        problems.append(f"referenced but missing: {key}")



def backend_dict_keys(rel_path, function, target="return"):
    """The constant string keys of the dict a backend function returns, plus the constant keys assigned to its `payload[...]` variable (AST, nothing is imported)."""
    tree = ast.parse((ROOT / rel_path).read_text(encoding="utf-8"))
    keys = set()
    for fn in ast.walk(tree):
        if not (isinstance(fn, ast.FunctionDef) and fn.name == function):
            continue
        for node in ast.walk(fn):
            if isinstance(node, ast.Dict) and target == "return":
                keys.update(k.value for k in node.keys if isinstance(k, ast.Constant) and isinstance(k.value, str))
            if isinstance(node, ast.Subscript) and isinstance(node.value, ast.Name) and node.value.id == "payload" and isinstance(node.slice, ast.Constant) and isinstance(node.ctx, ast.Store):
                keys.add(node.slice.value)
    return keys


def backend_nested_keys(rel_path, function, skip=()):
    """The "section_key" names of the nested dict a backend function returns (`{"server": {"port": ...}}` gives `server_port`), without the `skip`ped ones."""
    tree = ast.parse((ROOT / rel_path).read_text(encoding="utf-8"))
    names = set()
    for fn in ast.walk(tree):
        if not (isinstance(fn, ast.FunctionDef) and fn.name == function):
            continue
        for node in ast.walk(fn):
            if isinstance(node, ast.Return) and isinstance(node.value, ast.Dict):
                for section, inner in zip(node.value.keys, node.value.values):
                    if isinstance(section, ast.Constant) and isinstance(inner, ast.Dict):
                        names.update(f"{section.value}_{k.value}" for k in inner.keys if isinstance(k, ast.Constant) and f"{section.value}_{k.value}" not in skip)
    return names


# prefix of a run-time key family -> the members the backend can send (every one needs a text in both languages)
DYNAMIC_FAMILIES = {
    # the changed fields of the VPN reviews (RV18a, B2): every field of the payloads the backend rolls out has a readable name; the secrets keep their own label
    "review.vpnField.wireguard.": lambda: backend_nested_keys("backend/app/services/wireguard_deploy_service.py", "build_payloads"),
    "review.vpnField.ipsec.": lambda: backend_nested_keys("backend/app/services/ipsec_deploy_service.py", "build_payloads", skip=("connection_connection",)),
    "review.vpnField.openvpn.": lambda: backend_nested_keys("backend/app/services/openvpn_deploy_service.py", "build_payloads"),
    "ids.field.": lambda: backend_dict_keys("backend/app/services/ids_profile_deploy_service.py", "_base_payload") | backend_dict_keys("backend/app/services/ids_profile_deploy_service.py", "_build_payload"),
}
for prefix, members in DYNAMIC_FAMILIES.items():
    for member in sorted(members()):
        for lang, catalog in (("de", de), ("en", en)):
            if f"{prefix}{member}" not in catalog:
                problems.append(f"run-time key family {prefix}*: {prefix}{member} missing in {lang}.json (the backend can send the field `{member}`)")

dynamic_prefixes = set()
for path in sources:
    for match in re.finditer(r"""\b(?:t|translate)\(\s*(?:language\s*,\s*)?`([^`$]*)\$\{""", path.read_text(encoding="utf-8")):
        dynamic_prefixes.add(match.group(1))
for prefix in sorted(dynamic_prefixes):
    if prefix.endswith(".") and not any(key.startswith(prefix) for key in de):
        problems.append(f"run-time key family without any entry: {prefix}*")

print(f"{len(de)} keys, {len(codes)} error codes, {len(used)} statically referenced keys")
if problems:
    print("\n".join(problems))
    sys.exit(1)
print("i18n catalogs consistent")
