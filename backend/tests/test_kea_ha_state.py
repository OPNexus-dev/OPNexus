"""Kea HA state from the Kea log (1.45 K4, gate G1): the normaliser with the live log fixtures of lab package L-K0, the privacy rules (no MAC address,
no client id, no raw line anywhere), the cache, errors, the route, the check `dhcp.kea_single_node` and the alarm "Kea HA: partner not reachable".

Fixtures: kea_log_ha_states_primary / _standby (live, 26.7.10, test-fw-1/2; names host-a / host-b; the per-client lines are not in them, the capture tool drops
them). The per-client lines of the tests below are written here (documentation MAC 00:00:5e:00:53:xx, the range the lab used)."""
import json
import logging

import httpx
import pytest

from app.database import SessionLocal
from app.schemas.dhcp import KeaHa, KeaPeer
from app.schemas.kea_ha_state import KeaHaState
from app.services import kea_ha_checks, kea_ha_service, kea_ha_state_service as svc, notification_checks
from app.services.kea_ha_service import KeaHaRead
from app.services.opnsense_client import OpnsenseAPIError, OpnsenseForbiddenError
from tests import opnsense_fixtures as fx

MAC = "00:00:5e:00:53:10"
PREFIX = " INFO  [kea-dhcp4.ha-hooks.0x4967b6ab1010] "


def _rows(name):
    return fx.load(name)["rows"]


def _upto(name, stamp):
    """The rows of a live fixture up to (and including) a time: the log as it looked then (newest first, as the firewall answers)."""
    return {"rows": [r for r in _rows(name) if r["timestamp"] <= stamp], "total": 0}


def _row(stamp, text):
    return {"timestamp": stamp, "parser": "SysLogFormatRFC5424", "facility": 16, "severity": "Informational", "process_name": "kea-dhcp4", "pid": "1", "rnum": 1,
            "line": PREFIX + text}


def _answer(*rows):
    return {"rows": list(rows), "total": len(rows)}


def _hb(stamp, name="host-a", partner="host-b"):
    return _row(stamp, f"HA_HEARTBEAT_COMMUNICATIONS_FAILED {name}: failed to send heartbeat to {partner} (http://192.0.2.3:8001/): Operation timed out")


def _started(stamp, name="host-a"):
    return _row(stamp, f"HA_SERVICE_STARTED {name}: started high availability service in hot-standby mode as primary server")


def _client_line(stamp, ident="HA_COMMUNICATION_INTERRUPTED_CLIENT4"):
    return _row(stamp, f"{ident} host-a: communication is interrupted for client: hwtype=1 {MAC}, client-id=01:{MAC}, tid=0x1a2b3c4d")


# ── the live fixtures ────────────────────────────────────────────────────────────────────────────────────────────────

def test_the_primary_at_the_end_of_the_run_is_in_hot_standby_and_answers_dhcp():
    s = svc.normalise(fx.load("kea_log_ha_states_primary"), own_name="host-a")
    assert (s.status, s.state, s.partner_state, s.changed_at, s.local_dhcp) == ("ok", "hot-standby", "ready", "2026-12-14T22:44:01", "on")
    assert s.partner_interrupted is False and s.interrupted_since is None and s.interrupted_seconds is None
    assert [(e.at, e.kind, e.from_state, e.to_state, e.partner_state) for e in s.recent[:2]] == [
        ("2026-12-14T22:44:01", "transition", "ready", "hot-standby", "ready"), ("2026-12-14T22:43:41", "transition", "syncing", "ready", "waiting")]
    assert len(s.recent) == svc.MAX_RECENT and s.truncated is False


def test_the_standby_of_the_same_run():
    s = svc.normalise(fx.load("kea_log_ha_states_standby"), own_name="host-b")
    assert (s.state, s.partner_state, s.changed_at, s.local_dhcp) == ("hot-standby", "hot-standby", "2026-12-14T22:44:12", "on")


def test_a_node_whose_partner_is_cut_off_says_so_and_since_when():
    """The primary at 22:38:23 (Kea of the standby stopped): three failed heartbeats, 'interrupted', then HOT-STANDBY -> PARTNER-DOWN."""
    s = svc.normalise(_upto("kea_log_ha_states_primary", "2026-12-14T22:38:23"), own_name="host-a")
    assert (s.state, s.partner_state, s.changed_at) == ("partner-down", "undefined", "2026-12-14T22:38:23")
    assert s.partner_interrupted is True and s.interrupted_since == "2026-12-14T22:37:42" and s.interrupted_seconds == 41


def test_a_longer_cut_off_of_the_standby_is_measured_by_the_lines_of_the_log():
    s = svc.normalise(_upto("kea_log_ha_states_standby", "2026-12-14T22:31:47"), own_name="host-b")
    assert s.state == "partner-down" and s.interrupted_since == "2026-12-14T22:30:23" and s.interrupted_seconds == 84
    # the cut-off ended when the partner came back (a change with a known partner state): no run any more
    back = svc.normalise(_upto("kea_log_ha_states_standby", "2026-12-14T22:32:08"), own_name="host-b")
    assert back.state == "hot-standby" and back.partner_state == "ready" and back.partner_interrupted is False


def test_a_restart_after_the_last_change_means_waiting_and_ends_the_run():
    s = svc.normalise(_upto("kea_log_ha_states_primary", "2026-12-14T22:41:55"), own_name="host-a")
    assert (s.state, s.partner_state, s.changed_at, s.local_dhcp) == ("waiting", "unknown", "2026-12-14T22:41:55", "off")
    assert s.recent[0].kind == "restart" and s.recent[0].from_state is None and s.partner_interrupted is False
    # one timed-out heartbeat after it is noise: Kea itself waits for more
    one = svc.normalise(_upto("kea_log_ha_states_primary", "2026-12-14T22:42:16"), own_name="host-a")
    assert one.state == "waiting" and one.partner_interrupted is False


def test_two_failed_heartbeats_after_a_restart_are_a_partner_that_is_not_there():
    """Kea without its partner (live: 'waiting', DHCP off, a failed heartbeat about every 21 s, no 'interrupted' line)."""
    s = svc.normalise(_answer(_hb("2026-12-14T22:20:20"), _hb("2026-12-14T22:19:59"), _row("2026-12-14T22:19:40", "HA_LOCAL_DHCP_DISABLE local DHCP service is disabled while the host-a is in the WAITING state"),
                              _started("2026-12-14T22:19:40")), own_name="host-a")
    assert (s.state, s.local_dhcp, s.partner_interrupted, s.interrupted_seconds) == ("waiting", "off", True, 21)


def test_lines_of_another_name_are_ignored_when_the_node_knows_its_name():
    """The standby of the lab was started once with the name of the primary (the config sync of an explicit name): its log holds host-a lines too."""
    window = _upto("kea_log_ha_states_standby", "2026-12-14T22:37:22")
    assert svc.normalise(window, own_name="host-b").state == "hot-standby"
    assert svc.normalise(window, own_name="host-b").changed_at == "2026-12-14T22:35:16"
    assert svc.normalise(window).state == "waiting"                    # without a name every line counts


def test_no_line_is_unknown_never_healthy():
    for answer in (_answer(), _answer(_row("2026-12-14T22:00:00", "HA_INIT_OK loading High Availability hooks library successful")), {"rows": [], "total_rows": 0}):
        s = svc.normalise(answer, own_name="host-a")
        assert (s.status, s.state, s.partner_state, s.changed_at, s.local_dhcp, s.partner_interrupted, s.recent) == ("ok", "unknown", "unknown", None, "unknown", False, [])
    for broken in (None, [], {"rows": "x"}, {"nothing": 1}):
        assert svc.normalise(broken).status == "unavailable" and svc.normalise(broken).state == "unknown"


def test_a_line_that_does_not_match_is_dropped_not_guessed():
    odd = _row("2026-12-14T22:00:00", "HA_STATE_TRANSITION host-a: server moves from WAITING to READY, partner is READY")      # not the format of 26.7.10
    s = svc.normalise(_answer(odd, _row("not a time", "HA_SERVICE_STARTED host-a: started high availability service"), {"line": 5}, "x", None), own_name="host-a")
    assert s.state == "unknown" and s.recent == []
    word = svc.normalise(_answer(_row("2026-12-14T22:00:00", "HA_STATE_TRANSITION host-a: server transitions from WAITING to BOGUS-STATE state, partner state is READY")))
    assert word.state == "unknown" and word.partner_state == "ready"        # a state word that is not on the list never reaches the answer as it is


def _cfg_failed(stamp, name="host-a"):
    return _row(stamp, f"HA_CONFIGURATION_FAILED failed to configure High Availability hooks library: no peer configuration specified for the '{name}'")


def _cfg_ok(stamp):
    return [_row(stamp, "HA_INIT_OK loading High Availability hooks library successful"), _row(stamp, "HA_CONFIGURATION_SUCCESSFUL HA hook library has been successfully configured")]


def _transition(stamp, a="READY", b="HOT-STANDBY", partner="READY", name="host-a"):
    return _row(stamp, f"HA_STATE_TRANSITION {name}: server transitions from {a} to {b} state, partner state is {partner}")


def test_the_partner_state_is_the_one_of_the_last_change_of_this_node():
    """Kea writes `partner state is Z` only when THIS node changes; the partner can change later unseen. The value is kept as it is (the card labels it)."""
    s = svc.normalise(_answer(_transition("2026-12-14T22:00:00", "SYNCING", "READY", "WAITING")), own_name="host-a")
    assert (s.state, s.partner_state, s.changed_at) == ("ready", "waiting", "2026-12-14T22:00:00")
    assert s.partner_interrupted is False                              # a partner other than hot-standby is no reason to say "cut off"


def test_a_stale_partner_word_raises_no_single_node_finding():
    ok = svc.apply_service(svc.normalise(_answer(_transition("2026-12-14T22:00:00", "SYNCING", "READY", "WAITING")), own_name="host-a"), "running")
    f = kea_ha_checks.single_node_finding(_ha(), ok, 2)
    assert f.passed is True and f.params == {"state": "ready", "partner": "waiting"}


def test_the_window_is_two_thousand_rows():
    assert svc.ROW_COUNT == 2000 and svc.MAX_ROWS == svc.ROW_COUNT


def test_a_failed_configuration_after_the_last_success_is_unknown_with_a_finding():
    rows = [_cfg_failed("2026-12-14T22:10:00"), *_cfg_ok("2026-12-14T22:05:00"), _transition("2026-12-14T22:06:00")]
    s = svc.normalise(_answer(*rows), own_name="host-a")
    assert s.config_failed is True and (s.state, s.partner_state, s.changed_at) == ("unknown", "unknown", None)
    assert [e.at for e in s.recent] == ["2026-12-14T22:06:00"]          # the older changes stay listed, they are not the state
    assert svc.normalise(_answer(_cfg_failed("2026-12-14T22:10:00")), own_name="host-a").config_failed is True      # no success at all
    assert svc.normalise(_answer(_cfg_failed("2026-12-14T22:10:00")), own_name="host-a").state == "unknown"


def test_a_success_or_a_change_after_the_failure_ends_it():
    later_ok = svc.normalise(_answer(*_cfg_ok("2026-12-14T22:20:00"), _transition("2026-12-14T22:21:00"), _cfg_failed("2026-12-14T22:10:00")), own_name="host-a")
    assert later_ok.config_failed is False and later_ok.state == "hot-standby"
    only_ok = svc.normalise(_answer(_cfg_ok("2026-12-14T22:20:00")[1], _cfg_failed("2026-12-14T22:10:00")), own_name="host-a")
    assert only_ok.config_failed is False
    after_change = svc.normalise(_answer(_transition("2026-12-14T22:30:00"), _cfg_failed("2026-12-14T22:10:00")), own_name="host-a")
    assert after_change.config_failed is False and after_change.state == "hot-standby"


def test_a_failure_of_another_name_or_the_live_fixture_does_not_count():
    assert svc.normalise(_answer(_cfg_failed("2026-12-14T22:10:00", name="host-b")), own_name="host-a").config_failed is False
    live = svc.normalise(fx.load("kea_log_ha_states_primary"), own_name="host-a")      # the live log holds a failure at its oldest end, a success after it
    assert live.config_failed is False and live.state == "hot-standby"


def test_the_failure_keeps_nothing_of_its_text():
    odd = _row("2026-12-14T22:10:00", f"HA_CONFIGURATION_FAILED failed to configure High Availability hooks library: bad value {MAC}")
    assert svc.normalise(_answer(odd), own_name="host-a").config_failed is False          # a MAC address in a line: dropped like any client line
    other = _row("2026-12-14T22:10:00", "HA_CONFIGURATION_FAILED failed to configure High Availability hooks library: something else is wrong")
    s = svc.normalise(_answer(other), own_name="host-a")
    assert s.config_failed is True and "something" not in s.model_dump_json()
    assert svc.normalise(_answer(_row("2026-12-14T22:10:00", "HA_CONFIGURATION_FAILED unexpected shape")), own_name="host-a").config_failed is False


def test_a_full_window_is_marked_truncated():
    many = [_row(f"2026-12-14T22:{i // 60:02d}:{i % 60:02d}", "HA_INIT_OK x") for i in range(svc.ROW_COUNT)]
    assert svc.normalise({"rows": many, "total": len(many)}).truncated is True
    assert svc.normalise({"rows": many[:3], "total": 40}).truncated is True
    assert svc.normalise({"rows": many[:3], "total": 3}).truncated is False


# ── 1.46 V0 (F-1): the log of the shared Kea service also holds the lines of kea-dhcp6 ──────────────────────────────────────────

def _v6(row, **kw):
    """The same line as written by the DHCPv6 daemon (derived from a live row: process name and logger tag changed)."""
    return {**row, "process_name": "kea-dhcp6", "line": row["line"].replace("kea-dhcp4", "kea-dhcp6"), **kw}


def test_the_lines_of_kea_dhcp6_do_not_move_the_dhcpv4_card():
    """A DHCPv6 HA pair (set up in the OPNsense interface) writes HA_STATE_TRANSITION of its own. The v4 card keeps the v4 state, whatever is newer."""
    v4 = _rows("kea_log_ha_states_primary")
    clean = svc.normalise({"rows": v4, "total": len(v4)}, own_name="host-a")
    newer = _v6(_transition("2026-12-14T23:30:00", "HOT-STANDBY", "PARTNER-DOWN", "UNDEFINED"))
    dhcp6 = _v6(_row("2026-12-14T23:30:01", "HA_LOCAL_DHCP_DISABLE local DHCP service is disabled while the host-a is in the PARTNER-DOWN state"))
    beats = [_v6(_hb("2026-12-14T23:30:%02d" % i)) for i in range(5)]
    mixed = svc.normalise({"rows": [dhcp6, newer, *beats, *v4], "total": 0}, own_name="host-a")
    assert (mixed.state, mixed.partner_state, mixed.changed_at, mixed.local_dhcp) == (clean.state, clean.partner_state, clean.changed_at, clean.local_dhcp) \
        == ("hot-standby", "ready", "2026-12-14T22:44:01", "on")
    assert mixed.partner_interrupted is False and [e.at for e in mixed.recent] == [e.at for e in clean.recent]


def test_the_process_can_be_asked_for_and_a_row_without_a_process_name_is_judged_by_its_logger_tag():
    row6 = _v6(_transition("2026-12-14T23:30:00", "READY", "HOT-STANDBY", "READY"))
    assert svc.normalise(_answer(row6), own_name="host-a").state == "unknown"
    assert svc.normalise(_answer(row6), own_name="host-a", process="kea-dhcp6").state == "hot-standby"
    bare = {k: v for k, v in row6.items() if k != "process_name"}
    assert svc.normalise(_answer(bare), own_name="host-a").state == "unknown"             # logger tag `[kea-dhcp6.ha-hooks...]`
    assert svc.normalise(_answer(bare), own_name="host-a", process="kea-dhcp6").state == "hot-standby"
    plain = {k: v for k, v in _transition("2026-12-14T23:30:00").items() if k != "process_name"}
    assert svc.normalise(_answer({**plain, "line": plain["line"].replace("[kea-dhcp4.ha-hooks.0x4967b6ab1010] ", "")}), own_name="host-a").state == "hot-standby"   # neither: kept, as before


# ── privacy: nothing of a client leaves, nothing of a line is kept ────────────────────────────────────────────────────────────

def test_the_per_client_lines_are_dropped_on_the_spot():
    """The live shapes: `HA_COMMUNICATION_INTERRUPTED_CLIENT4` and `..._UNACKED` carry a MAC address, a client id and a transaction id."""
    lines = [_client_line("2026-12-14T22:27:53"), _client_line("2026-12-14T22:27:53", "HA_COMMUNICATION_INTERRUPTED_CLIENT4_UNACKED"),
             _row("2026-12-14T22:27:53", f"HA_COMMUNICATION_INTERRUPTED_CLIENT4 host-b: hwtype=1 {MAC}, client-id=01:{MAC}")]
    s = svc.normalise(_answer(*lines, *_rows("kea_log_ha_states_standby")[:2]), own_name="host-b")
    dumped = s.model_dump_json()
    assert MAC not in dumped and "00:00:5e" not in dumped and "client" not in dumped.lower() and "hwtype" not in dumped
    assert s.state == "hot-standby" and s.partner_interrupted is False          # the client lines took part in nothing
    only = svc.normalise(_answer(*lines))
    assert only.state == "unknown" and only.partner_interrupted is False and only.recent == []


def test_a_line_with_a_client_or_a_mac_in_it_is_no_state_line_whatever_its_identifier():
    """Layer one on its own: the identifier is a good one, the text talks about a client. (A failed heartbeat line is matched by its start only.)"""
    for text in (f"HA_HEARTBEAT_COMMUNICATIONS_FAILED host-a: failed to send heartbeat to host-b (client {MAC})",
                 f"HA_HEARTBEAT_COMMUNICATIONS_FAILED host-a: failed to send heartbeat, hwtype=1 {MAC}",
                 "HA_HEARTBEAT_COMMUNICATIONS_FAILED host-a: failed to send heartbeat for client-id 01:02"):
        assert svc._is_client_line(PREFIX + text) is True, text
        assert svc._event(_row("2026-12-14T22:00:00", text)) is None, text
    assert svc._is_client_line(PREFIX + "HA_STATE_TRANSITION host-a: server transitions from WAITING to READY state, partner state is READY") is False
    two = svc.normalise(_answer(*[_row(f"2026-12-14T22:00:{i:02d}", f"HA_HEARTBEAT_COMMUNICATIONS_FAILED host-a: failed to send heartbeat (client {MAC})") for i in (40, 20)]))
    assert two.partner_interrupted is False


def test_only_the_identifiers_on_the_list_are_looked_at():
    """Layer two on its own: `HA_X_CLIENT4` is not `HA_X` (the whole word counts), and an identifier that is not on the list is dropped."""
    assert svc._ident(PREFIX + "HA_COMMUNICATION_INTERRUPTED_CLIENT4 host-b: x") is None
    assert svc._ident(PREFIX + "HA_COMMUNICATION_INTERRUPTED_CLIENT4_UNACKED host-b: x") is None
    assert svc._ident(PREFIX + "HA_LEASE_UPDATE_COMMIT_FAILED host-b: x") is None
    assert svc._ident(PREFIX + "HA_COMMUNICATION_INTERRUPTED host-b: communication with host-a is interrupted") is not None
    assert svc._ident(PREFIX + "no identifier here") is None


@pytest.mark.asyncio
async def test_no_raw_line_is_logged_or_kept(caplog, monkeypatch):
    caplog.set_level(logging.DEBUG)
    raw = _answer(_client_line("2026-12-14T22:27:53"), *_rows("kea_log_ha_states_primary"))

    async def log(host, *, row_count):
        return raw
    monkeypatch.setattr("app.services.opnsense_client.kea_log_ha", log)
    svc.reset()
    host = type("H", (), {"id": "privacy-host"})()
    state = await svc.read_cached(host, own_name="host-a")
    assert state.state == "hot-standby"
    assert MAC not in caplog.text and "kea-dhcp4" not in caplog.text and "HA_STATE_TRANSITION" not in caplog.text
    stored = repr(svc._cache)
    assert MAC not in stored and "kea-dhcp4" not in stored and "ha-hooks" not in stored and "HA_STATE_TRANSITION" not in stored
    assert all(isinstance(value[1], KeaHaState) for value in svc._cache.values())          # the cached value is the normalised model, nothing else


# ── the read: errors, cache ─────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.fixture(autouse=True)
def _fresh():
    svc.reset()
    kea_ha_service.reset()
    yield
    svc.reset()
    kea_ha_service.reset()


class _Host:
    def __init__(self, id_):
        self.id = id_


@pytest.mark.asyncio
@pytest.mark.parametrize("error,status", [(OpnsenseForbiddenError("403 /diagnostics/log/core/kea: no"), "forbidden"), (OpnsenseAPIError("boom"), "unavailable")])
async def test_an_error_is_unknown_never_a_state(monkeypatch, error, status):
    async def log(host, *, row_count):
        raise error
    monkeypatch.setattr("app.services.opnsense_client.kea_log_ha", log)
    s = await svc.read(_Host("e1"), own_name="host-a")
    assert (s.status, s.state, s.partner_state, s.partner_interrupted) == (status, "unknown", "unknown", False)


@pytest.mark.asyncio
async def test_the_state_is_cached_for_thirty_seconds_per_firewall_and_name(monkeypatch):
    calls = []

    async def log(host, *, row_count):
        calls.append((host.id, row_count))
        return fx.load("kea_log_ha_states_primary")
    monkeypatch.setattr("app.services.opnsense_client.kea_log_ha", log)
    clock = [1000.0]
    monkeypatch.setattr(svc.time, "monotonic", lambda: clock[0])
    a = _Host("c1")
    first = await svc.read_cached(a, own_name="host-a")
    clock[0] += svc.CACHE_SECONDS - 1
    await svc.read_cached(a, own_name="host-a")
    assert len(calls) == 1 and calls[0] == ("c1", svc.ROW_COUNT)
    await svc.read_cached(_Host("c2"), own_name="host-a")
    await svc.read_cached(a, own_name="host-b")
    assert len(calls) == 3                                             # per firewall and per name
    clock[0] += 2
    await svc.read_cached(a, own_name="host-a")
    assert len(calls) == 4                                             # expired
    first.state = "waiting"                                            # a caller changing its copy does not change the cache
    assert (await svc.read_cached(a, own_name="host-a")).state == "hot-standby"


@pytest.mark.asyncio
async def test_a_refused_log_is_cached_too(monkeypatch):
    calls = []

    async def log(host, *, row_count):
        calls.append(1)
        raise OpnsenseForbiddenError("403")
    monkeypatch.setattr("app.services.opnsense_client.kea_log_ha", log)
    for _ in range(3):
        assert (await svc.read_cached(_Host("c9"), own_name="x")).status == "forbidden"
    assert len(calls) == 1


def test_a_stopped_kea_holds_no_state_whatever_the_log_last_said():
    live = svc.normalise(fx.load("kea_log_ha_states_primary"), own_name="host-a")
    for service in ("stopped", "disabled"):
        s = svc.apply_service(live, service)
        assert (s.state, s.partner_state, s.partner_interrupted, s.service) == ("unknown", "unknown", False, service)
    running = svc.apply_service(live, "running")
    assert running.state == "hot-standby" and running.service == "running"
    assert svc.apply_service(live, "").service == "" and live.service == ""            # unknown service state: the log state stands, the input is not changed


# ── the check dhcp.kea_single_node ────────────────────────────────────────────────────────────────────────────────────────────────

PEERS = [KeaPeer(name="host-a", role="primary", url_host="192.0.2.2", url_port=8001), KeaPeer(name="host-b", role="standby", url_host="192.0.2.3", url_port=8001)]


def _ha(enabled=True) -> KeaHaRead:
    return KeaHaRead("ok", KeaHa(enabled=enabled, this_server_name_effective="host-a", explicit_name=False, peers=PEERS, kea_state="running"), True)


def _state(**kw) -> KeaHaState:
    return KeaHaState(status="ok", ha_enabled=True, **kw)


def test_single_node_found_when_the_partner_is_cut_off():
    cut = svc.apply_service(svc.normalise(_upto("kea_log_ha_states_primary", "2026-12-14T22:38:23"), own_name="host-a"), "running")
    f = kea_ha_checks.single_node_finding(_ha(), cut, 2)
    assert (f.id, f.severity, f.passed) == ("dhcp.kea_single_node", "warning", False)
    assert f.params == {"state": "partner-down", "since": "2026-12-14T22:37:42", "dhcp": "on", "partner_in_opnexus": True}
    assert kea_ha_checks.single_node_finding(_ha(), cut, 1).params["partner_in_opnexus"] is False        # the partner is not a firewall of OPNexus: said, not decided by it
    waiting = _state(state="waiting", partner_interrupted=True, interrupted_since="2026-12-14T22:00:00", local_dhcp="off")
    assert kea_ha_checks.single_node_finding(_ha(), waiting, 2).passed is False


def test_single_node_passes_only_on_a_running_pair():
    ok = svc.apply_service(svc.normalise(fx.load("kea_log_ha_states_primary"), own_name="host-a"), "running")
    f = kea_ha_checks.single_node_finding(_ha(), ok, 1)
    assert f.passed is True and f.params == {"state": "hot-standby", "partner": "ready"}
    assert kea_ha_checks.single_node_finding(_ha(), _state(state="ready", partner_state="ready"), 2).passed is True


@pytest.mark.parametrize("state,reason", [
    (KeaHaState(status="forbidden"), "log_forbidden"), (KeaHaState(status="unavailable"), "log_unavailable"),
    (_state(state="hot-standby", service="stopped"), "kea_off"), (_state(state="hot-standby", service="disabled"), "kea_off"),
    (_state(state="unknown"), "no_state_line"), (_state(state="waiting"), "starting"), (_state(state="syncing"), "starting")])
def test_single_node_undecided_never_passed_when_it_cannot_be_judged(state, reason):
    f = kea_ha_checks.single_node_finding(_ha(), state, 2)
    assert f.passed is None and f.params == {"reason": reason}


def test_single_node_has_nothing_to_say_without_ha_or_a_reading():
    assert kea_ha_checks.single_node_finding(_ha(enabled=False), _state(state="partner-down"), 2) is None
    assert kea_ha_checks.single_node_finding(KeaHaRead("unavailable"), _state(state="partner-down"), 2) is None
    assert kea_ha_checks.single_node_finding(KeaHaRead("none"), _state(), 2) is None
    assert kea_ha_checks.single_node_finding(KeaHaRead("ok", None), _state(), 2) is None


# ── the route ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────────

LOG_PATH = "/api/diagnostics/log/core/kea"


@pytest.fixture(autouse=True)
def _vip_and_backup(respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    respx_mock.get(url__regex=r".*/core/backup/download/this$").mock(return_value=httpx.Response(403, json={}))


def _serve(respx_mock, base, *, ha="1", name="host-a", kea="running", log=None):
    from tests.test_dhcp_service import DNSMASQ, ISC, KEA, MISSING, SERVICES, _dnsmasq, _services
    from tests.test_kea_ha_checks import CTRL, CTRL_ANSWER, PEERS as PEERS_PATH, STATUS, _kea_answer
    detection = {DNSMASQ: _dnsmasq(enable="0"), KEA: _kea_answer(enabled=ha, name=name), ISC: MISSING, SERVICES: _services(),
                 CTRL: httpx.Response(200, json=CTRL_ANSWER), STATUS: httpx.Response(200, json={"status": kea})}
    for path, reply in detection.items():
        respx_mock.get(f"{base}/api{path}").mock(return_value=reply)
    respx_mock.get(f"{base}/api{PEERS_PATH}").mock(return_value=httpx.Response(200, json=fx.load("kea_search_peer")))
    return respx_mock.post(f"{base}{LOG_PATH}").mock(return_value=log or httpx.Response(200, json=fx.load("kea_log_ha_states_primary")))


@pytest.mark.asyncio
async def test_the_route_reads_the_log_once_with_the_ha_phrase_and_gives_the_normalised_state(client, respx_mock):
    from tests.test_dhcp_service import _host
    base = "https://198.51.100.201"
    host_id = await _host(client, "fw-ks1", base)
    log = _serve(respx_mock, base)
    r = await client.get(f"/api/hosts/{host_id}/dhcp/ha/state")
    assert r.status_code == 200, r.text
    body = r.json()
    assert (body["status"], body["state"], body["partner_state"], body["local_dhcp"], body["service"], body["ha_enabled"]) == ("ok", "hot-standby", "ready", "on", "running", True)
    assert [f["id"] for f in body["findings"]] == ["dhcp.kea_single_node"] and body["findings"][0]["passed"] is True
    assert log.call_count == 1
    request = log.calls.last.request
    assert request.method == "POST" and request.url.path == LOG_PATH and not request.url.path.endswith("clear")
    assert json.loads(request.content) == {"current": 1, "rowCount": svc.ROW_COUNT, "searchPhrase": "HA_"}
    assert "kea-dhcp4" not in r.text and "line" not in body and "rows" not in body and "HA_" not in r.text      # no log text leaves
    await client.get(f"/api/hosts/{host_id}/dhcp/ha/state")
    assert log.call_count == 1                                          # 30 s cache
    assert not [c for c in respx_mock.calls if str(c.request.url).endswith("/clear")]


@pytest.mark.asyncio
async def test_the_route_with_a_client_line_in_the_answer_returns_none_of_it(client, respx_mock):
    from tests.test_dhcp_service import _host
    base = "https://198.51.100.202"
    host_id = await _host(client, "fw-ks2", base)
    answer = fx.load("kea_log_ha_states_primary")
    answer["rows"].insert(0, _client_line("2026-12-14T22:50:00"))
    _serve(respx_mock, base, log=httpx.Response(200, json=answer))
    r = await client.get(f"/api/hosts/{host_id}/dhcp/ha/state")
    assert r.status_code == 200 and MAC not in r.text and "00:00:5e" not in r.text and "client" not in r.text.lower()
    assert r.json()["state"] == "hot-standby" and r.json()["changed_at"] == "2026-12-14T22:44:01"


@pytest.mark.asyncio
async def test_a_stopped_kea_has_no_state_even_if_the_log_says_hot_standby(client, respx_mock):
    from tests.test_dhcp_service import _host
    base = "https://198.51.100.203"
    host_id = await _host(client, "fw-ks3", base)
    _serve(respx_mock, base, kea="stopped")
    body = (await client.get(f"/api/hosts/{host_id}/dhcp/ha/state")).json()
    assert (body["state"], body["service"], body["local_dhcp"]) == ("unknown", "stopped", "off")
    assert body["findings"][0]["passed"] is None and body["findings"][0]["params"] == {"reason": "kea_off"}


@pytest.mark.asyncio
async def test_without_the_right_to_read_the_log_the_card_says_forbidden(client, respx_mock):
    from tests.test_dhcp_service import _host
    base = "https://198.51.100.204"
    host_id = await _host(client, "fw-ks4", base)
    _serve(respx_mock, base, log=httpx.Response(403, json={"status": 403, "message": "Forbidden"}))
    body = (await client.get(f"/api/hosts/{host_id}/dhcp/ha/state")).json()
    assert (body["status"], body["state"]) == ("forbidden", "unknown") and body["findings"][0]["params"] == {"reason": "log_forbidden"}


@pytest.mark.asyncio
async def test_ha_off_or_no_kea_asks_for_no_log(client, respx_mock):
    from tests.test_dhcp_service import _host
    base = "https://198.51.100.205"
    host_id = await _host(client, "fw-ks5", base)
    log = _serve(respx_mock, base, ha="0")
    body = (await client.get(f"/api/hosts/{host_id}/dhcp/ha/state")).json()
    assert (body["status"], body["ha_enabled"], body["state"], body["findings"]) == ("ok", False, "unknown", [])
    assert log.call_count == 0
    assert (await client.get("/api/hosts/00000000-0000-4000-8000-000000000001/dhcp/ha/state")).status_code == 404


@pytest.mark.asyncio
async def test_the_node_is_judged_against_the_cluster_in_opnexus(client, respx_mock):
    from tests.test_dhcp_service import _host
    base = "https://198.51.100.206"
    host_id = await _host(client, "fw-ks6", base, cluster="ks-solo")
    cut = _upto("kea_log_ha_states_primary", "2026-12-14T22:38:23")
    _serve(respx_mock, base, log=httpx.Response(200, json=cut))
    body = (await client.get(f"/api/hosts/{host_id}/dhcp/ha/state")).json()
    assert body["state"] == "partner-down" and body["partner_interrupted"] is True and body["interrupted_seconds"] == 41
    assert body["findings"][0]["passed"] is False and body["findings"][0]["params"]["partner_in_opnexus"] is False


@pytest.mark.asyncio
async def test_the_route_is_open_for_the_generic_mcp_reader_it_holds_no_personal_data(client):
    from tests.test_api_tokens import _bearer, _make
    from tests.test_mcp import HOST, REFUSED, _call
    token = await _make(client, "admin")
    async with _bearer(token["token"]) as api:
        result = await _call(api, "api_get", path=f"/api/hosts/{HOST}/dhcp/ha/state")
    assert result["content"][0]["text"] != REFUSED and "HOST_NICHT_GEFUNDEN" in result["content"][0]["text"]


def test_the_route_has_a_read_permission_and_no_approval_entry():
    from app import route_permissions
    rows = [r for r in route_permissions.ROUTES if r[1] == "/api/hosts/{host_id}/dhcp/ha/state"]
    assert rows == [("GET", "/api/hosts/{host_id}/dhcp/ha/state", "hosts.read", "")]


# ── the alarm ────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────

async def _cluster_host(client, name, base, cluster="ka"):
    from tests.test_dhcp_service import _host
    return await _host(client, name, base, cluster=cluster)


def _patch_node(monkeypatch, read, state):
    async def read_cached(host):
        return read

    async def observe(host, ha):
        return state() if callable(state) else state
    monkeypatch.setattr(kea_ha_service, "read_cached", read_cached)
    monkeypatch.setattr(svc, "observe", observe)


def _cut(seconds, **kw) -> KeaHaState:
    return _state(state="partner-down", partner_interrupted=True, interrupted_since="2026-12-14T22:00:00", interrupted_seconds=seconds, **kw)


async def _run():
    async with SessionLocal() as db:
        return await notification_checks.check_kea_ha_partner(db)


@pytest.mark.asyncio
async def test_the_alarm_opens_after_the_threshold_and_names_no_client(client, monkeypatch):
    host_id = await _cluster_host(client, "fw-ka1", "https://198.51.100.211")
    _patch_node(monkeypatch, _ha(), _cut(299))
    assert dict(await _run()) == {}                                       # five minutes (default) not yet reached
    _patch_node(monkeypatch, _ha(), _cut(300))
    problems = await _run()
    assert list(problems) == [f"{host_id}|"]
    ctx = problems[f"{host_id}|"]
    assert ctx == {"host_id": host_id, "host_name": "fw-ka1", "cluster_name": "ka", "zustand": "partner-down", "seit": "2026-12-14T22:00:00 (Firewall-Zeit)",
                   "dauer_min": 5, "schwelle_min": 5, "hinweis": notification_checks._KEA_HA_HINT}
    assert MAC not in json.dumps(ctx)


@pytest.mark.asyncio
async def test_the_threshold_is_a_setting_and_the_alarm_has_a_switch(client, monkeypatch):
    await _cluster_host(client, "fw-ka2", "https://198.51.100.212")
    _patch_node(monkeypatch, _ha(), _cut(130))
    assert (await client.put("/api/settings/system", json={"values": {"kea_ha_alarm_minutes": 2}})).status_code == 200
    try:
        assert len(await _run()) == 1                                    # 130 s >= 2 min
        assert (await client.put("/api/settings/system", json={"values": {"kea_ha_alarm_enabled": False}})).status_code == 200
        assert dict(await _run()) == {}
    finally:
        await client.put("/api/settings/system", json={"values": {"kea_ha_alarm_minutes": None, "kea_ha_alarm_enabled": None}})


@pytest.mark.asyncio
async def test_the_setting_has_limits_and_a_default(client):
    from app import runtime_settings
    assert runtime_settings.value("kea_ha_alarm_minutes") == 5 and runtime_settings.value("kea_ha_alarm_enabled") is True
    assert (await client.put("/api/settings/system", json={"values": {"kea_ha_alarm_minutes": 0}})).status_code == 422
    assert (await client.put("/api/settings/system", json={"values": {"kea_ha_alarm_minutes": 1441}})).status_code == 422


@pytest.mark.asyncio
async def test_the_alarm_stays_quiet_for_a_healthy_pair_ha_off_or_a_firewall_outside_a_cluster(client, monkeypatch):
    from tests.test_dhcp_service import _host
    await _cluster_host(client, "fw-ka3", "https://198.51.100.213")
    await _host(client, "fw-ka3-solo", "https://198.51.100.214")           # no cluster: not looked at
    _patch_node(monkeypatch, _ha(), _state(state="hot-standby", partner_state="hot-standby"))
    assert dict(await _run()) == {}
    _patch_node(monkeypatch, _ha(enabled=False), _cut(9999))
    assert dict(await _run()) == {}


@pytest.mark.asyncio
async def test_an_unreadable_log_or_settings_leave_an_open_problem_as_it_is(client, monkeypatch):
    host_id = await _cluster_host(client, "fw-ka4", "https://198.51.100.215")
    for read, state in ((_ha(), KeaHaState(status="forbidden")), (_ha(), KeaHaState(status="unavailable")), (KeaHaRead("unavailable"), _cut(9999))):
        _patch_node(monkeypatch, read, state)
        problems = await _run()
        assert dict(problems) == {} and f"{host_id}|" in problems.preserve_prefixes


@pytest.mark.asyncio
async def test_the_alarm_is_wired_into_the_notification_service():
    from app.services import notification_delivery, notification_i18n, notification_service as ns
    entry = next(c for c in ns._CHECKS if c[0] == "kea_ha_partner")
    assert entry[1] is ns.ALWAYS and entry[2] is notification_checks.check_kea_ha_partner
    assert notification_delivery._LABELS["kea_ha_partner"] == "Kea-HA: Partner nicht erreichbar"
    assert notification_i18n.LABELS_EN["kea_ha_partner"] == "Kea HA: partner not reachable"
    from app.models.notification import NotificationProblem
    problem = NotificationProblem(problem_type="kea_ha_partner", dedup_key="k", context={
        "host_name": "fw-a", "zustand": "partner-down", "seit": "2026-12-14T22:00:00 (Firewall-Zeit)", "dauer_min": 7, "schwelle_min": 5, "hinweis": notification_checks._KEA_HA_HINT})
    subject, body = notification_delivery.render_message(problem, "opened", "en")
    assert subject == "OPNexus: Kea HA: partner not reachable"
    assert "duration_min: 7" in body and "2026-12-14T22:00:00 (firewall time)" in body and "running without its partner" in body
    assert "Firewall-Zeit" not in body and "Partner" not in body.replace("partner", "")
    de_subject, de_body = notification_delivery.render_message(problem, "resolved", "de")
    assert de_subject == "OPNexus: Kea-HA: Partner nicht erreichbar behoben" and "Firewall-Zeit" in de_body
    problem.status = "resolved"
    assert ns._closed_by_switch(problem) is False


@pytest.mark.asyncio
async def test_switching_the_alarm_off_closes_without_a_resolved_message(client):
    from app.models.notification import NotificationProblem
    from app.services import notification_service as ns
    problem = NotificationProblem(problem_type="kea_ha_partner", dedup_key="k2", context={})
    assert ns._closed_by_switch(problem) is False
    assert (await client.put("/api/settings/system", json={"values": {"kea_ha_alarm_enabled": False}})).status_code == 200
    try:
        assert ns._closed_by_switch(problem) is True
    finally:
        await client.put("/api/settings/system", json={"values": {"kea_ha_alarm_enabled": None}})
