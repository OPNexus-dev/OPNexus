"""0.1.37 (review): the HA sync target runs again only after a CLEAN end; after conflict/failed it stays held until the
resolution is verified by the firewall."""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src", "opnsense", "scripts", "guardedchange"))
import pytest  # noqa: E402

import gc_common as C  # noqa: E402
import gc_guard as G  # noqa: E402
import gc_hasync as HS  # noqa: E402
import gc_types as T  # noqa: E402

OP = "0f6b0d5e-8a4c-4f0e-9a51-3b8a3e8a5a10"


class Fake(T.ChangeType):
    name = "fake_sync"
    outcome = "rolled_back"

    def rollback(self, j, boot=False):
        j.d["state"] = Fake.outcome

    def resolve_check(self, d):
        return {"verified": True, "resolution": {}, "event": {}}


@pytest.fixture
def env(monkeypatch, tmp_path):
    monkeypatch.setattr(C, "JDIR", str(tmp_path))
    monkeypatch.setattr(C, "OPS", str(tmp_path))
    monkeypatch.setitem(T.TYPES, "fake_sync", Fake())
    calls = []
    monkeypatch.setattr(HS, "release", lambda d: (calls.append("release"), d.__setitem__("sync_hold_active", False), True)[2])
    for name in ("stop_deadmen", "runtime_cleanup", "check_overdue"):
        monkeypatch.setattr(G, name, lambda *a, **k: None)
    monkeypatch.setattr(G, "config_lock_free", lambda: True)
    monkeypatch.setattr(C, "lab_faults", lambda: {})
    monkeypatch.setattr(C, "alert", lambda *a, **k: None)
    monkeypatch.setattr(C, "log", lambda *a, **k: None)
    d = {"op_id": OP, "type": "fake_sync", "change": {"type": "fake_sync", "op": "x"}, "state": "applied", "attempts": 0,
         "deadline_ts": C.now() - 1, "token_sha256": "a" * 64, "sync_hold": {"held": True, "target": "198.18.102.6"},
         "sync_hold_active": True}
    with open(G.jpath(OP), "w") as f:
        json.dump(d, f)
    return calls


def test_a_clean_rollback_releases_the_sync(env):
    Fake.outcome = "rolled_back"
    G.do_expire(OP, "test")
    d = G.read(OP)
    assert d["state"] == "rolled_back" and env == ["release"] and d["sync_hold_active"] is False


@pytest.mark.parametrize("outcome", ["conflict", "neutralized", "failed"])
def test_an_unclean_end_keeps_the_sync_held_until_the_resolution(env, monkeypatch, outcome):
    Fake.outcome = outcome
    G.do_expire(OP, "test")
    d = G.read(OP)
    assert d["state"] == outcome and env == [] and d["sync_hold_active"] is True
    if outcome in G.RESOLVABLE:
        monkeypatch.setattr(G, "check_token", lambda d, t: None)
        out = G.cmd_resolve(OP, "t" * 40, "checked by hand")
        assert out["verified"] is True and env == ["release"] and G.read(OP)["sync_hold_active"] is False
