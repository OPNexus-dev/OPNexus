"""0.1.26 (B5.3): change sets - several changes in one operation, composed from the existing change types."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src", "opnsense", "scripts", "guardedchange"))
import pytest  # noqa: E402

import gc_common as C  # noqa: E402
import gc_guard as G  # noqa: E402
import gc_type_changeset as CS  # noqa: E402
import gc_types as T  # noqa: E402

OP = "0f6b0d5e-8a4c-4f0e-9a51-3b8a3e8a5a10"
SPEC = {"op_id": OP, "token_sha256": "a" * 64, "window_s": 120, "iface": "vtnet1", "test_ip": "198.18.102.199",
        "coverage_fingerprint": "b" * 64}


class Log(list):
    pass


LOG = Log()


class Fake(T.ChangeType):
    """A part type whose behaviour each test sets per object id (change["id"])."""
    ops = ("set",)
    version = 1
    refuse_arm, refuse_write, rollback_to, proof_ok, mgmt = set(), set(), {}, {}, {}

    def validate(self, ch):
        if "id" not in ch:
            raise T.Refused("bad_request", "id missing")

    def arm(self, d, ch, iface):
        LOG.append(("arm", self.name, ch["id"], d["marker"]))
        if ch["id"] in self.refuse_arm:
            raise T.Refused("out_of_scope", "not this one", why="test")
        out = {"pre": {"v": "old"}, "uuid": ch["id"]}
        if ch["id"] in self.mgmt:
            out.update(T.management_gate(d, [self.mgmt[ch["id"]]]))
        return out

    def write(self, d):
        LOG.append(("write", self.name, d["change"]["id"]))
        if d["change"]["id"] in self.refuse_write:
            return {"status": "refused", "raw": {"why": "opnsense says no"}}
        return {"status": "ok", "journal": {"post": {"v": "new"}}, "object_id": d["change"]["id"]}

    def written(self, d):
        return d.get("post") is not None

    def after_write(self, d, result):
        LOG.append(("load", self.name, d["change"]["id"], d["state"]))
        return {"visible": True, "journal": {"pf_visible": True}, "event": {}, "alert": None}

    def effect_proof(self, d):
        ok = self.proof_ok.get(d["change"]["id"], True)
        return {"ok": ok, "saved": {"ok": ok, "differences": {}}, "active": {"ok": True}, "reason": None if ok else "nope"}

    def current(self, d, object_id=None):
        return {"v": "new"}

    def changed_since_apply(self, d, cur):
        return cur != d.get("post")

    def rollback(self, j, boot=False):
        LOG.append(("rollback", self.name, j.d["change"]["id"], j.d["state"]))
        j.event("restore", id=j.d["change"]["id"])
        j.d["state"] = self.rollback_to.get(j.d["change"]["id"], "rolled_back")
        if boot:
            j.d["pf_verification_pending"] = True

    def verify_after_boot(self, d):
        return True, False

    def operation_check(self, d, final):
        return [], {"id": d["change"]["id"]}

    def resolve_check(self, d):
        return {"verified": True, "resolution": {"id": d["change"]["id"]}, "event": {}}

    def object_ids(self, d):
        return [d["change"]["id"]]


class FakeA(Fake):
    name = "fake_a"


class FakeB(Fake):
    name = "fake_b"


class J:
    def __init__(self, d):
        self.d = d

    def event(self, what, **kv):
        self.d.setdefault("events", []).append({"event": what, **kv})

    def save(self):
        pass


@pytest.fixture(autouse=True)
def fakes(monkeypatch):
    T.load()
    monkeypatch.setitem(T.TYPES, "fake_a", FakeA())
    monkeypatch.setitem(T.TYPES, "fake_b", FakeB())
    for cls in (Fake, FakeA, FakeB):
        monkeypatch.setattr(cls, "refuse_arm", set())
        monkeypatch.setattr(cls, "refuse_write", set())
        monkeypatch.setattr(cls, "rollback_to", {})
        monkeypatch.setattr(cls, "proof_ok", {})
        monkeypatch.setattr(cls, "mgmt", {})
    monkeypatch.setattr(C, "ruleset_fingerprint", lambda: "fp")
    LOG.clear()


def change(*ids):
    return {"type": "changeset", "op": "apply",
            "parts": [{"type": "fake_a" if i.startswith("a") else "fake_b", "op": "set", "id": i} for i in ids]}


def armed(*ids, ack=False):
    ch = change(*ids)
    d = {"op_id": OP, "marker": f"[gc:{OP[:8]}]", "change": ch, "type": "changeset", "iface": "vtnet1",
         "deadline_ts": C.now() + 120, "state": "armed", "attempts": 0, "management_path_ack": ack}
    d.update(T.get("changeset").arm(d, ch, "vtnet1"))
    return d


def applied(*ids):
    d = armed(*ids)
    d["state"] = "applying"
    r = T.get("changeset").write_j(J(d))
    assert r["status"] == "ok"
    d["state"] = "applied"
    return d


# ------------------------------------------------------------------ shape

def test_the_set_is_registered_and_names_its_part_types():
    cat = T.catalogue()["changeset"]
    assert cat["ops"] == ["apply"] and cat["max_parts"] == CS.MAX_PARTS
    assert {"rule", "alias", "route", "wireguard_peer", "interface_ip"} <= set(cat["part_types"])
    assert "changeset" not in cat["part_types"]


@pytest.mark.parametrize("bad", [
    {"type": "changeset", "op": "apply", "parts": []},
    {"type": "changeset", "op": "apply", "parts": [{"type": "fake_a", "op": "set", "id": "a1"}]},          # one part: no set
    {"type": "changeset", "op": "apply", "parts": [{"type": "fake_a", "op": "set", "id": f"a{i}"} for i in range(CS.MAX_PARTS + 1)]},
    {"type": "changeset", "op": "run", "parts": [{"type": "fake_a", "op": "set", "id": "a1"}] * 2},
    {"type": "changeset", "op": "apply", "parts": [{"type": "fake_a", "op": "set", "id": "a1"}, change("a2", "b2")]},   # nested
    {"type": "changeset", "op": "apply", "parts": [{"type": "fake_a", "op": "set", "id": "a1"}, {"type": "fake_b", "op": "set"}]},
    {"type": "changeset", "op": "apply", "parts": [{"type": "fake_a", "op": "set", "id": "a1", "management_path": "ack"},
                                                    {"type": "fake_b", "op": "set", "id": "b1"}]},
    {"type": "changeset", "op": "apply", "parts": [{"type": "interface_ip", "op": "set", "interface": "opt1", "ipaddr": "198.18.209.1", "subnet": "24"},
                                                    {"type": "interface_ip", "op": "set", "interface": "opt2", "ipaddr": "198.18.219.1", "subnet": "24"}]},
])
def test_a_malformed_set_is_refused_before_anything_happens(bad):
    with pytest.raises(T.Refused) as e:
        G.validate_spec(dict(SPEC, change=bad))
    assert e.value.code == "bad_request"


def test_a_refused_part_names_its_index():
    bad = {"type": "changeset", "op": "apply", "parts": [{"type": "fake_a", "op": "set", "id": "a1"}, {"type": "fake_b", "op": "set"}]}
    with pytest.raises(T.Refused) as e:
        G.validate_spec(dict(SPEC, change=bad))
    assert e.value.kv["part"] == 1 and "part 1 (fake_b)" in e.value.detail


# ------------------------------------------------------------------ arm

def test_arm_arms_every_part_in_order_with_its_own_marker():
    d = armed("a1", "b1", "a2")
    assert [x[2] for x in LOG] == ["a1", "b1", "a2"]
    markers = [x[3] for x in LOG]
    assert len(set(markers)) == 3 and all(len(m) == len("[gc:12345678]") for m in markers)
    assert markers[0] == f"[gc:{OP[:7]}0]" and markers[2] == f"[gc:{OP[:7]}2]"
    assert [p["state"] for p in d["parts"]] == ["armed"] * 3
    assert d["parts"][1]["pre"] == {"v": "old"} and "pre" not in d          # part fields stay in the part
    assert d["marker"] == f"[gc:{OP[:8]}]"                                   # the set's own marker is untouched


def test_one_refused_part_refuses_the_whole_set_and_names_it():
    FakeA.refuse_arm = {"a2"}
    with pytest.raises(T.Refused) as e:
        armed("a1", "b1", "a2")
    assert e.value.code == "out_of_scope" and e.value.kv == {"why": "test", "part": 2}
    assert not [x for x in LOG if x[0] == "write"]


def test_two_parts_on_the_same_object_are_refused():
    with pytest.raises(T.Refused) as e:
        armed("a1", "a1")
    assert "same object" in e.value.detail


def test_the_management_path_of_any_part_needs_the_one_acknowledgement_of_the_set():
    FakeB.mgmt = {"b1": "route covers the OPNexus peer"}
    with pytest.raises(T.Refused) as e:
        armed("a1", "b1")
    assert e.value.code == "management_path"
    d = armed("a1", "b1", ack=True)
    assert d["management_path"] == {"ack": True, "affected": ["route covers the OPNexus peer"]}


# ------------------------------------------------------------------ write

def test_write_writes_and_loads_part_after_part():
    d = applied("a1", "b1")
    assert [x[:3] for x in LOG if x[0] in ("write", "load")] == [("write", "fake_a", "a1"), ("load", "fake_a", "a1"),
                                                                 ("write", "fake_b", "b1"), ("load", "fake_b", "b1")]
    assert [p["state"] for p in d["parts"]] == ["applied", "applied"]
    assert all(p["post"] == {"v": "new"} and p["pf_visible"] for p in d["parts"])
    aw = T.get("changeset").after_write(d, {})
    assert aw["journal"]["pf_visible"] is True


def test_a_refused_part_undoes_the_written_ones_in_reverse_order():
    FakeB.refuse_write = {"b2"}
    d = armed("a1", "b1", "b2", "a3")
    d["state"] = "applying"
    r = T.get("changeset").write_j(J(d))
    assert r["status"] == "refused" and r["raw"]["part"] == 2
    assert [x[2] for x in LOG if x[0] == "rollback"] == ["b1", "a1"]
    assert [p["state"] for p in d["parts"]] == ["rolled_back", "rolled_back", "apply_failed", "armed"]
    assert not [x for x in LOG if x[0] == "write" and x[2] == "a3"]                  # nothing after the refused part


def test_an_undo_that_is_not_proven_leaves_the_rest_to_the_dead_men():
    FakeB.refuse_write = {"b2"}
    FakeB.rollback_to = {"b1": "conflict"}
    d = armed("a1", "b1", "b2")
    d["state"] = "applying"
    with pytest.raises(RuntimeError):
        T.get("changeset").write_j(J(d))
    assert [p["state"] for p in d["parts"]] == ["applied", "conflict", "apply_failed"]
    assert T.get("changeset").written(d)                                             # a1 is still in place


def test_effect_proof_holds_only_if_every_part_holds():
    d = applied("a1", "b1")
    assert T.get("changeset").effect_proof(d)["ok"] is True
    FakeB.proof_ok = {"b1": False}
    p = T.get("changeset").effect_proof(d)
    assert p["ok"] is False and p["reason"].startswith("part 1 (fake_b)") and len(p["parts"]) == 2


# ------------------------------------------------------------------ rollback

def test_rollback_goes_in_reverse_and_ends_rolled_back():
    d = applied("a1", "b1", "a2")
    LOG.clear()
    d["attempts"] = 1
    T.get("changeset").rollback(J(d))
    assert [x[2] for x in LOG] == ["a2", "b1", "a1"]
    assert [x[3] for x in LOG] == ["applied"] * 3                                   # each part sees its own state
    assert d["state"] == "rolled_back" and d["finished_at"]
    assert {e.get("part") for e in d["events"] if e["event"] == "restore"} == {0, 1, 2}


def test_a_conflict_in_one_part_does_not_stop_the_others():
    FakeB.rollback_to = {"b1": "conflict"}
    d = applied("a1", "b1", "a2")
    d["attempts"] = 1
    T.get("changeset").rollback(J(d))
    assert [p["state"] for p in d["parts"]] == ["rolled_back", "conflict", "rolled_back"]
    assert d["state"] == "conflict"


def test_a_failed_part_stops_the_rollback_and_the_next_attempt_continues_there():
    FakeB.rollback_to = {"b1": "rollback_failed"}
    d = applied("a1", "b1", "a2")
    d["attempts"] = 1
    T.get("changeset").rollback(J(d))
    assert [p["state"] for p in d["parts"]] == ["applied", "rollback_failed", "rolled_back"]
    assert d["state"] == "rollback_failed"
    LOG.clear()
    FakeB.rollback_to = {}
    d["attempts"] = 2
    T.get("changeset").rollback(J(d))
    assert [x[2] for x in LOG] == ["b1", "a1"]                                      # a2 is not rolled back twice
    assert d["state"] == "rolled_back"


def test_a_set_whose_rollback_fails_stays_open_however_often_it_was_tried():
    """0.1.46 (review H5): the set was "failed" (given up for good) after MAX_ATTEMPTS."""
    FakeB.rollback_to = {"b1": "rollback_failed"}
    d = applied("a1", "b1")
    d["attempts"] = T.MAX_ATTEMPTS * 3
    T.get("changeset").rollback(J(d))
    assert d["state"] == "rollback_failed" and d["rollback_failure"]["code"] == "ROLLBACK_VERIFICATION_FAILED"


def test_a_boot_rollback_waits_for_the_verification_of_its_parts():
    d = applied("a1", "b1")
    d["attempts"] = 1
    T.get("changeset").rollback(J(d), boot=True)
    assert d["pf_verification_pending"] is True
    assert T.get("changeset").verify_after_boot(d) == (True, False)


def test_a_part_that_was_never_written_is_not_rolled_back():
    d = armed("a1", "b1")
    d["state"], d["attempts"] = "applying", 1
    d["parts"][0]["state"] = "applied"
    T.get("changeset").rollback(J(d))
    assert [x[2] for x in LOG if x[0] == "rollback"] == ["a1"]
    assert d["state"] == "rolled_back"


# ------------------------------------------------------------------ views, confirm, verify

def test_a_confirmed_set_shows_its_parts_as_confirmed():
    d = applied("a1", "b1")
    d["state"] = "confirmed"
    assert [v["state"] for _, v in CS.part_views(d)] == ["confirmed", "confirmed"]
    assert [n for n, _ in CS.part_views(d)] == ["fake_a", "fake_b"]


def test_confirm_refuses_if_any_part_was_changed_after_apply():
    d = applied("a1", "b1")
    t = T.get("changeset")
    assert t.changed_since_apply(d, t.current(d)) is False
    assert t.changed_since_apply(d, [{"v": "new"}, {"v": "foreign"}]) is True


def test_the_firewall_check_hands_every_part_to_its_own_type(monkeypatch):
    d = applied("a1", "b1")
    d["state"] = "confirmed"
    plain = {"op_id": "1" * 8 + OP[8:], "state": "confirmed", "change": {"type": "fake_a", "op": "set", "id": "a9"}, "type": "fake_a"}
    seen = {}

    def check(self, js, af):
        seen[self.name] = sorted(x["change"]["id"] for x in js)
        return {"problems": []}
    monkeypatch.setattr(Fake, "firewall_check", check)
    monkeypatch.setattr(G, "all_journals", lambda include_archive=False: [d, plain])
    monkeypatch.setattr(C, "_last_seq", lambda: 0)
    monkeypatch.setattr(C, "_max_seq_in_files", lambda tail=65536: 0)
    monkeypatch.setattr(C, "current_stream", lambda: None)
    for name, typ in T.TYPES.items():
        if name not in ("fake_a", "fake_b", "changeset"):
            monkeypatch.setattr(type(typ), "firewall_check", lambda self, js, af: {"problems": []})
    out = G.cmd_verify(None)
    assert seen == {"fake_a": ["a1", "a9"], "fake_b": ["b1"]}                        # one call per type, all its journals
    assert out["verified"] is True


def test_resolve_and_lock_and_compare_cover_every_part():
    d = applied("a1", "b1")
    t = T.get("changeset")
    assert t.object_ids(d) == ["a1", "b1"]
    assert t.resolve_check(d)["verified"] is True
    assert [p["part"] for p in t.compare(d)["parts"]] == [0, 1]
    probs, fields = t.operation_check(dict(d, state="rolled_back"), G.FINAL)
    assert probs == [] and [p["id"] for p in fields["parts"]] == ["a1", "b1"]


# ------------------------------------------------------------------ 0.1.44: review B6R-01 / B6R-02

def test_two_vip_parts_get_their_own_password_files():
    import gc_type_changeset as CS
    import gc_type_vip as VT
    d = {"op_id": "0f6b0d5e-8a4c-4f0e-9a51-3b8a3e8a5a10", "state": "armed",
         "parts": [{"type": "vip", "state": "armed", "marker": CS.part_marker("0f6b0d5e-8a4c-4f0e-9a51-3b8a3e8a5a10", i)} for i in (0, 1)]}
    a, b = VT.secret_file(CS.view(d, 0), "vippw"), VT.secret_file(CS.view(d, 1), "vippw")
    assert a != b and a.endswith(".p0.vippw") and b.endswith(".p1.vippw")
    assert VT.secret_file({"op_id": d["op_id"]}, "vippw").endswith(f"{d['op_id']}.vippw")      # a single operation


def test_a_part_the_broken_rollback_never_reached_carries_the_failure():
    import gc_type_changeset as CS
    d = {"op_id": "0f6b0d5e-8a4c-4f0e-9a51-3b8a3e8a5a10", "state": "rollback_failed",
         "parts": [{"type": "rule", "state": "rolled_back"}, {"type": "route", "state": "applied"}]}
    assert CS.view(d, 1)["state"] == "rollback_failed" and CS.view(d, 0)["state"] == "rolled_back"


def test_a_part_that_changes_an_existing_object_is_not_its_own_duplicate():
    """Live finding RV1: a set/delete part names its object as journal uuid AND change uuid - the duplicate check counted it
    twice and refused every change set with such a part ("parts 0 and 0 change the same object")."""
    old = FakeA.object_ids
    FakeA.object_ids = lambda self, d: [d["change"]["id"], d["change"]["id"]]      # journal uuid + change uuid
    try:
        armed("a1", "a2")                                                        # two objects: fine
        with pytest.raises(T.Refused):
            armed("a1", "a1")                                                    # one object twice: still refused
    finally:
        FakeA.object_ids = old
