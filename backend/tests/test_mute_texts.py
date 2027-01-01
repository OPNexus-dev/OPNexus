"""The mute dialog names every alarm type that is never muted (live test B, F7: it named 3 of 8).

The list is read from the source of the service (NEVER_MUTED); every type needs a word in the English and the German text of the dialog
(`frontend/lib/i18n`, key `alarms.neverMuted`). A new type fails here until the text names it. The backend test container only gets `backend/`:
without the frontend tree the test is skipped (run it from a full checkout)."""
import json
import pathlib
import re

import pytest

BACKEND = pathlib.Path(__file__).resolve().parents[1]
CATALOGS = BACKEND.parent / "frontend" / "lib" / "i18n"
SERVICE = BACKEND / "app" / "services" / "notification_mute_service.py"

pytestmark = pytest.mark.skipif(not (CATALOGS / "de.json").exists(), reason="frontend/lib/i18n not next to backend/ (backend-only copy)")

# type -> (word in the English text, word in the German text)
WORDS = {
    "revert_failed": ("rollback", "rollback"),
    "carp_auto_revert_failed": ("auto-revert", "auto-revert"),
    "carp_split_brain": ("masters in a carp pair", "master in einem carp-paar"),
    "ha_split_brain": ("high availability", "hochverfügbarkeit"),
    "approvals_disabled": ("approval duty", "freigabepflicht"),
    "network_batch_partial": ("network batch", "netzwerk-stapel"),
    "maintenance_unknown": ("maintenance state", "wartungszustand"),
    "setting_api_damaged": ("disturbed after a tunable change", "nach einer tunable-änderung gestört"),
    "alarm_muted": ("change of a mute", "änderung einer stummschaltung"),
    "proxy_change_failed": ("addresses or ports", "adressen oder ports"),
    "guarded_change_attention": ("conflict of guarded change", "konflikt von guarded change"),
}


def _never_muted() -> set[str]:
    source = SERVICE.read_text(encoding="utf-8")
    block = re.search(r"NEVER_MUTED = frozenset\(\{(.*?)\}\)", source, re.S).group(1)
    return set(re.findall(r'"([a-z_]+)"', block))


def _text(lang: str) -> str:
    catalog = json.loads((CATALOGS / f"{lang}.json").read_text(encoding="utf-8"))
    return next(v["neverMuted"] for v in catalog.values() if isinstance(v, dict) and "neverMuted" in v).lower()


def test_the_dialog_names_every_type_that_is_never_muted():
    types = _never_muted()
    assert len(types) == 11, types
    assert types == set(WORDS), f"NEVER_MUTED changed: update the dialog text (alarms.neverMuted, EN and DE) and WORDS here: {types ^ set(WORDS)}"
    for index, lang in enumerate(("en", "de")):
        text = _text(lang)
        for problem_type, words in WORDS.items():
            assert words[index] in text, f"{lang}: the text names nothing for {problem_type} ({words[index]!r})"
