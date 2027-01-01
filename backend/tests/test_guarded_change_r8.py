"""Guarded Change b25 follow-ups from the first hands-on test (2026-12-14)."""
from tests.test_guarded_change import PROBES, FakePlugin, make_host, make_profile, run, start


async def test_a_probe_that_must_be_answered_but_is_refused_before_the_change_applies_nothing(respx_mock):
    fw = FakePlugin(respx_mock)
    fw.pre_result = {"ok": "refused"}              # nothing listens on the destination port: RST
    host = await make_host()
    op = await run((await start(await make_profile(host))).id)
    assert (op.outcome, op.change_state, op.holds_lock) == ("inconclusive", "not_applied", False)
    assert "arm" not in fw.calls and "apply" not in fw.calls
    assert "Die Probe „ok“ erwartet nach der Änderung eine Antwort von 198.18.110.61:18081" in op.message
    assert "Nichts wurde geändert" in op.message
    assert any(e["event"] == "pretest_contradiction" and e["probes"] == ["ok"] for e in op.events)


async def test_an_answered_baseline_goes_on(respx_mock):
    fw = FakePlugin(respx_mock)
    fw.pre_result = {"ok": "answered"}
    host = await make_host()
    op = await run((await start(await make_profile(host))).id)
    assert op.outcome == "confirmed" and "arm" in fw.calls


async def test_a_stated_expectation_before_is_not_second_guessed(respx_mock):
    fw = FakePlugin(respx_mock)
    fw.pre_result = {"ok": "refused"}
    host = await make_host()
    probes = [dict(PROBES[0], expect_before="blocked")] + PROBES[1:]
    op = await run((await start(await make_profile(host, probes))).id)
    assert op.outcome == "confirmed" and "arm" in fw.calls
