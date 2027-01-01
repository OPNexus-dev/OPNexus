"""0.1.53: like the rule's, the marker of a new static route, gateway or virtual IP leaves the description once the
operation is confirmed (0.1.52 and older left it there); also for the parts of a change set."""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src", "opnsense", "scripts", "guardedchange"))
import pytest  # noqa: E402

import gc_type_changeset as CS  # noqa: E402
import gc_type_gateway as GW  # noqa: E402
import gc_type_route as RT  # noqa: E402
import gc_type_vip as VIP  # noqa: E402

U = "11111111-2222-3333-4444-555555555555"
U2 = "11111111-2222-3333-4444-666666666666"
MARK = "[gc:abcd1234]"
TYPES = [("route", RT, RT.RouteType, {"network": "198.51.100.0/24", "gateway": "WAN_GW", "enabled": "1"}),
         ("gateway", GW, GW.GatewayType, {"name": "GW2", "gateway": "198.51.100.1", "priority": "255"}),
         ("vip", VIP, VIP.VipType, {"mode": "ipalias", "subnet": "198.51.100.9", "password_set": "0"})]


def helper(objects, status="ok"):
    """the type's local PHP helper: get, and set with the expected current values (refused otherwise, as the PHP does)"""
    sets = []

    def php(*a):
        kind, obj = objects[a[1]]
        if a[0] == "get":
            return {"status": "ok", kind: dict(obj)}
        assert a[0] == "set", a
        fields, expected = json.loads(a[2]), json.loads(a[3])
        if status != "ok" or expected != obj:
            return {"status": "changed_since_arm" if status == "ok" else status}
        sets.append((a[1], fields))
        obj.update(fields)
        return {"status": "ok", "uuid": a[1], kind: dict(obj)}
    return php, sets


def journal(fields, descr, op="add"):
    obj = dict(fields, descr=descr)
    return {"change": {"op": op}, "uuid": U, "marker": MARK, "post": dict(obj)}, obj


@pytest.mark.parametrize("kind,mod,typ,fields", TYPES, ids=[t[0] for t in TYPES])
@pytest.mark.parametrize("descr,clean", [("branch office " + MARK, "branch office"), (MARK, "")], ids=["text", "bare"])
def test_the_marker_goes_after_the_confirmation_and_the_journal_follows(monkeypatch, kind, mod, typ, fields, descr, clean):
    d, obj = journal(fields, descr)
    php, sets = helper({U: (kind, obj)})
    monkeypatch.setattr(mod, "php", php)
    typ().after_confirm(d)
    assert sets == [(U, {"descr": clean})]                 # only the description is written
    assert obj == dict(fields, descr=clean) and d["post"] == obj and d["marker_removed"] is True


@pytest.mark.parametrize("kind,mod,typ,fields", TYPES, ids=[t[0] for t in TYPES])
def test_a_changed_object_and_a_renamed_one_are_left_alone(monkeypatch, kind, mod, typ, fields):
    for d, obj in (journal(fields, "kept " + MARK, op="set"), journal(fields, "renamed by someone")):
        php, sets = helper({U: (kind, obj)})
        monkeypatch.setattr(mod, "php", php)
        typ().after_confirm(d)
        assert sets == [] and "marker_removed" not in d


@pytest.mark.parametrize("kind,mod,typ,fields", TYPES, ids=[t[0] for t in TYPES])
def test_a_refused_write_is_reported(monkeypatch, kind, mod, typ, fields):
    d, obj = journal(fields, "x " + MARK)
    php, _ = helper({U: (kind, obj)}, status="failed")
    monkeypatch.setattr(mod, "php", php)
    with pytest.raises(RuntimeError, match="marker not removed: failed"):
        typ().after_confirm(d)                             # the guard records it as after_confirm_failed
    assert d["post"]["descr"] == "x " + MARK and "marker_removed" not in d


def test_every_route_of_a_change_set_loses_its_own_marker(monkeypatch):
    fields = TYPES[0][3]
    objects = {U: ("route", dict(fields, descr="a [gc:abcd1231]")),
               U2: ("route", dict(fields, network="203.0.113.0/24", descr="[gc:abcd1232]"))}
    php, sets = helper(objects)
    monkeypatch.setattr(RT, "php", php)
    parts = [{"change": {"type": "route", "op": "add"}, "type": "route", "uuid": u, "marker": CS.part_marker("abcd123", i),
              "state": "applied", "post": dict(objects[u][1])} for i, u in ((1, U), (2, U2))]
    d = {"op_id": "abcd123", "type": "changeset", "state": "confirmed", "marker": "[gc:abcd123]",
         "change": {"type": "changeset", "op": "apply"}, "parts": parts}
    CS.T.get("changeset").after_confirm(d)
    assert sets == [(U, {"descr": "a"}), (U2, {"descr": ""})]
    assert [p["post"]["descr"] for p in d["parts"]] == ["a", ""] and all(p["marker_removed"] for p in d["parts"])
    assert d["marker"] == "[gc:abcd123]" and "marker_removed" not in d
