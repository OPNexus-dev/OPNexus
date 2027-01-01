"""Local unit tests of the sequenced alert stream (0.1.7)."""
import json
import os
import sys
import threading

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src", "opnsense", "scripts", "guardedchange"))
import pytest  # noqa: E402

import gc_common as C  # noqa: E402


@pytest.fixture
def jdir(tmp_path, monkeypatch):
    for name, fn in (("ALERTS", "ALERTS.jsonl"), ("ALERT_SEQ", "ALERTS.seq"), ("ALERT_STREAM", "ALERTS.stream"),
                     ("ALERT_LOCK", "ALERTS.lock")):
        monkeypatch.setattr(C, name, str(tmp_path / fn))
    monkeypatch.setattr(C, "ensure_dirs", lambda: None)
    monkeypatch.setattr(C, "syslog", lambda *a, **k: None)
    monkeypatch.setattr(C, "log", lambda *a, **k: None)
    return tmp_path


def test_every_alert_gets_the_next_number_of_one_stream(jdir):
    a, b = C.alert("op1", "x"), C.alert("op2", "y")
    assert (a["seq"], b["seq"]) == (1, 2) and a["stream"] == b["stream"] and b["id"] == f"{b['stream']}:2"
    r = C.alerts_after(1, a["stream"])
    assert [x["seq"] for x in r["alerts"]] == [2] and r["last_seq"] == 2 and not r["reset"] and not r["more"]


def test_reading_is_by_number_not_by_time(jdir, monkeypatch):
    monkeypatch.setattr(C, "now", lambda: 2_000_000_000.0)      # a clock far in the future
    C.alert("op1", "late")
    monkeypatch.setattr(C, "now", lambda: 1_000.0)              # then far in the past
    C.alert("op1", "later")
    r = C.alerts_after(0)
    assert [x["alert"] for x in r["alerts"]] == ["late", "later"]


def test_older_lines_without_numbers_are_numbered_once(jdir):
    with open(C.ALERTS, "w") as f:
        f.write(json.dumps({"t": 1, "op_id": "a", "alert": "old1"}) + "\n" + json.dumps({"t": 2, "op_id": "b", "alert": "old2"}) + "\n")
    r = C.alerts_after(0)
    assert [(x["seq"], x["alert"]) for x in r["alerts"]] == [(1, "old1"), (2, "old2")]
    assert C.alert("c", "new")["seq"] == 3
    assert [x["seq"] for x in C.alerts_after(0)["alerts"]] == [1, 2, 3]


def test_rotation_makes_a_gap_visible(jdir, monkeypatch):
    monkeypatch.setattr(C, "ALERT_CAP", 200)
    for i in range(30):
        C.alert("op", f"a{i}", pad="x" * 40)
    r = C.alerts_after(0)
    assert r["oldest_seq"] > 1 and r["last_seq"] == 30         # rotated away: OPNexus sees the gap (oldest > cursor + 1)


def test_a_new_stream_is_reported_as_reset(jdir):
    first = C.alert("op", "a")["stream"]
    os.remove(C.ALERT_STREAM)
    os.remove(C.ALERT_SEQ)
    os.remove(C.ALERTS)
    second = C.alert("op", "b")["stream"]
    r = C.alerts_after(5, first)
    assert second != first and r["reset"] and [x["alert"] for x in r["alerts"]] == ["b"]


def test_paging(jdir, monkeypatch):
    for i in range(7):
        C.alert("op", f"a{i}")
    r = C.alerts_after(0, None, limit=3)
    assert [x["seq"] for x in r["alerts"]] == [1, 2, 3] and r["more"]


def test_concurrent_writers_never_share_or_skip_a_number(jdir):
    def w(n):
        for i in range(25):
            C.alert(f"op{n}", f"a{i}")
    ts = [threading.Thread(target=w, args=(n,)) for n in range(4)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    seqs = [x["seq"] for x in C.alerts_after(0, limit=1000)["alerts"]]
    assert seqs == list(range(1, 101))


# ------------------------------------------------------------------ 0.1.10 (review R6R-02 / R6R-03 / R6R-11)

def test_a_partial_last_line_does_not_swallow_the_next_alarm(jdir):
    first = C.alert("op1", "a")
    with open(C.ALERTS, "a") as f:
        f.write('{"seq": 2, "stream": "x", "alert": "ROLLBACK_VERIF')          # crash / full disk mid-write
    nxt = C.alert("op1", "ROLLBACK_VERIFICATION_FAILED")
    r = C.alerts_after(0, first["stream"])
    assert "ROLLBACK_VERIFICATION_FAILED" in [x["alert"] for x in r["alerts"]]
    unreadable = [x for x in r["unsequenced"] if x["alert"] == "alert_line_unreadable"]
    assert len(unreadable) == 1 and unreadable[0]["id"].startswith("unreadable:")
    assert nxt["seq"] == 3                       # the number 2 seen in the partial line is never re-used
    again = C.alerts_after(0, first["stream"])   # stable id: OPNexus stores it once
    assert [x["id"] for x in again["unsequenced"]] == [unreadable[0]["id"]]


def test_a_lagging_counter_never_reuses_a_number(jdir):
    C.alert("op1", "a")
    C.alert("op1", "b")
    with open(C.ALERT_SEQ, "w") as f:
        f.write("1")                             # the rename of the counter was lost (crash)
    c = C.alert("op1", "c")
    assert c["seq"] == 3


def test_a_lost_counter_file_never_renumbers_from_one(jdir):
    a = C.alert("op1", "a")
    C.alert("op1", "b")
    os.remove(C.ALERT_SEQ)
    c = C.alert("op1", "c")
    r = C.alerts_after(0, a["stream"])
    assert c["seq"] == 3 and [x["seq"] for x in r["alerts"]] == [1, 2, 3]
    assert [x["alert"] for x in r["alerts"]] == ["a", "b", "c"]


def test_all_unsequenced_alarms_are_delivered_with_a_total(jdir):
    C.alert("op1", "a")
    with open(C.ALERTS, "a") as f:
        for i in range(60):
            f.write(json.dumps({"seq": None, "id": f"unsequenced:{i}:1", "alert": "lock_timeout_alarm"}) + "\n")
    r = C.alerts_after(0)
    assert len(r["unsequenced"]) == 60 and r["unsequenced_total"] == 60


def test_a_broken_line_does_not_break_the_plain_alarm_list(jdir):
    """rc1 acceptance (AS1 -> W5): the CLI `alerts` and the old `since` API form parsed every line strictly, so one
    partial line made the whole firewall-side alarm list fail with JSONDecodeError. 0.1.11 reads them tolerantly."""
    C.alert("op1", "before")
    with open(C.ALERTS, "a") as f:
        f.write('{"t": 1, "alert": "lab_PARTI')                 # partial line, no newline
    C.alert("op1", "after")
    with open(C.ALERTS, "a") as f:
        f.write("42\n")                                           # valid JSON, but no object
    rows = C.alerts_tail(200)
    assert [r["alert"] for r in rows] == ["before", "alert_line_unreadable", "after", "alert_line_unreadable"]
    assert all(r["id"].startswith("unreadable:") for r in rows if r["alert"] == "alert_line_unreadable")
    seqd = C.alerts_after(0)
    assert [r["alert"] for r in seqd["alerts"]] == ["before", "after"]
    assert [r["alert"] for r in seqd["unsequenced"]] == ["alert_line_unreadable"] * 2 and seqd["unsequenced_total"] == 2


def test_the_old_since_api_form_lists_broken_lines_and_filters_by_time(jdir, monkeypatch):
    import gc_api
    monkeypatch.setattr(C, "now", lambda: 1000.0)
    C.alert("op1", "old")
    monkeypatch.setattr(C, "now", lambda: 2000.0)
    C.alert("op1", "new")
    with open(C.ALERTS, "a") as f:
        f.write('{"t": 3000, "alert": "x\n')
    res = gc_api.handle("alerts", {"since": "1500"})
    assert [a["alert"] for a in res["alerts"]] == ["new", "alert_line_unreadable"]
    with pytest.raises(gc_api.G.Refused):
        gc_api.handle("alerts", {"since": "soon"})
