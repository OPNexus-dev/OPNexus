#!/usr/bin/env python3
"""The dashboard catalog (1.47, A-15) is the same in the frontend and the backend, and every entry has its texts.

Run from the repository root:  python3 scripts/check_dashboard_cards.py   (optional: a different root as the first argument; used by the tests)

Compared:
  * the keys of the entries that are ready (`ready: true`) in `frontend/lib/dashboardCards.ts` with `TILE_KEYS` / `CARD_KEYS` in
    `backend/app/services/dashboard_layout_service.py`; an entry that is not ready (prepared for a later package) must not be in the backend list,
  * `FACTORY_LAYOUT_V1` in both files (same lists, same order) and that no entry that came after the first dashboard is in it,
  * every entry (also the prepared ones) has a title in en.json and de.json,
  * every ready card has a component and an icon in `frontend/components/dashboard/cardViews.tsx`, every ready tile has a view,
  * every right an entry names is in the permission catalogue of the backend (`backend/app/permissions.py`).
Exits non-zero with one line per problem.
"""
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else pathlib.Path(__file__).resolve().parent.parent
problems: list[str] = []


def text(path: str) -> str:
    return (ROOT / path).read_text(encoding="utf-8")


ts = text("frontend/lib/dashboardCards.ts")
service = text("backend/app/services/dashboard_layout_service.py")
views = text("frontend/components/dashboard/cardViews.tsx")


def catalog(name: str) -> list[dict]:
    block = re.search(rf"export const {name}: readonly CatalogEntry\[\] = \[(.*?)\n\];", ts, re.S)
    if not block:
        problems.append(f"frontend/lib/dashboardCards.ts: {name} not found")
        return []
    entries = []
    for line in block.group(1).splitlines():
        m = re.search(r'\{ key: "(\w+)", titleKey: "([\w.]+)", permissions: (null|\[[^\]]*\]), ready: (true|false) \}', line)
        if m:
            perms = [] if m.group(3) == "null" else re.findall(r'"([\w.]+)"', m.group(3))
            entries.append({"key": m.group(1), "title": m.group(2), "permissions": perms, "ready": m.group(4) == "true"})
    return entries


def backend_tuple(name: str) -> list[str]:
    m = re.search(rf"^{name}: tuple\[str, \.\.\.\] = \((.*?)\)$", service, re.M)
    if not m:
        problems.append(f"dashboard_layout_service.py: {name} not found")
        return []
    return re.findall(r'"(\w+)"', m.group(1))


def factory_ts() -> dict:
    m = re.search(r'tiles: Object\.freeze\(\[([^\]]*)\]\).*?cards: Object\.freeze\(\[([^\]]*)\]\)', ts, re.S)
    if not m:
        problems.append("dashboardCards.ts: FACTORY_LAYOUT_V1 not found")
        return {}
    return {"tiles": re.findall(r'"(\w+)"', m.group(1)), "cards": re.findall(r'"(\w+)"', m.group(2))}


def factory_py() -> dict:
    m = re.search(r'FACTORY_LAYOUT_V1: dict = \{(.*?)\n\}', service, re.S)
    if not m:
        problems.append("dashboard_layout_service.py: FACTORY_LAYOUT_V1 not found")
        return {}
    body = m.group(1)
    tiles = re.search(r'"tiles": \[([^\]]*)\]', body)
    cards = re.search(r'"cards": \[([^\]]*)\]', body)
    return {"tiles": re.findall(r'"(\w+)"', tiles.group(1)) if tiles else [], "cards": re.findall(r'"(\w+)"', cards.group(1)) if cards else []}


tiles, cards = catalog("TILE_CATALOG"), catalog("CARD_CATALOG")
for kind, entries, backend in (("tile", tiles, backend_tuple("TILE_KEYS")), ("card", cards, backend_tuple("CARD_KEYS"))):
    ready = [e["key"] for e in entries if e["ready"]]
    if ready != backend:
        problems.append(f"{kind} keys differ: frontend (ready) {ready} vs backend {backend}")
    for e in entries:
        if not e["ready"] and e["key"] in backend:
            problems.append(f"{kind} {e['key']} is prepared (ready: false) but the backend already accepts it")

if factory_ts() != factory_py():
    problems.append(f"FACTORY_LAYOUT_V1 differs: frontend {factory_ts()} vs backend {factory_py()}")
newer = re.search(r"NEW_IN_147: tuple\[str, \.\.\.\] = \((.*?)\)", service, re.S)
for key in re.findall(r'"(\w+)"', newer.group(1)) if newer else []:
    for group, listed in factory_py().items():
        if key in listed:
            problems.append(f"FACTORY_LAYOUT_V1 {group} holds {key}, which came after the first dashboard (a different factory layout would be a V2)")

catalogs = {lang: json.loads(text(f"frontend/lib/i18n/{lang}.json")) for lang in ("en", "de")}


def has(tree: dict, dotted: str) -> bool:
    node = tree
    for part in dotted.split("."):
        if not isinstance(node, dict) or part not in node:
            return False
        node = node[part]
    return isinstance(node, str)


for entry in tiles + cards:
    for lang, tree in catalogs.items():
        if not has(tree, entry["title"]):
            problems.append(f"{entry['key']}: title {entry['title']} missing in {lang}.json")

card_views = re.search(r"export const CARD_VIEWS: Record<string, View> = \{(.*?)\n\};", views, re.S)
tile_views = re.search(r"export const TILE_VIEWS: Record<string, View> = \{(.*?)\n\};", views, re.S)
icons = re.search(r"export const CARD_ICONS: Record<string, typeof Network> = \{(.*?)\n\};", views, re.S)
for entry in cards:
    if entry["ready"] and not re.search(rf"^\s+{entry['key']}:", card_views.group(1) if card_views else "", re.M):
        problems.append(f"card {entry['key']} is ready but has no component in CARD_VIEWS")
    if not re.search(rf"\b{entry['key']}:", icons.group(1) if icons else ""):
        problems.append(f"card {entry['key']} has no icon in CARD_ICONS")
for entry in tiles:
    if entry["ready"] and not re.search(rf"^\s+{entry['key']}:", tile_views.group(1) if tile_views else "", re.M):
        problems.append(f"tile {entry['key']} is ready but has no view in TILE_VIEWS")

permissions = set(re.findall(r'_p\("([\w.]+)"', text("backend/app/permissions.py")))
if len(permissions) < 20:
    problems.append("backend/app/permissions.py: the permission catalogue (_p(...) lines) was not found")
for entry in tiles + cards:
    for right in entry["permissions"]:
        if right not in permissions:
            problems.append(f"{entry['key']}: the right {right} is not in the permission catalogue")

if problems:
    print("\n".join(problems))
    sys.exit(1)
print(f"dashboard catalog consistent ({len([e for e in tiles if e['ready']])} tiles, {len([e for e in cards if e['ready']])} cards ready, {len([e for e in cards if not e['ready']])} prepared)")
