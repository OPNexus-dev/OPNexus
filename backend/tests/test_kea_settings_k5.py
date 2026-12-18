"""1.46 K5: the eleven Kea settings that were left out until then (`general.service_sockets_*`, `decline_probation_period`, `dhcp_socket_type`, `compatibility` and
the six `lexpire.*` numbers). Names, types and limits are those of KeaDhcpv4.xml 26.7.10 (and the live capture kea_dhcpv4_get). The surrounding flow and the
older protection are tested in test_kea_settings.py."""
import pytest

from app.services import kea_settings_guard as guard, network_change_service as svc
from tests.test_kea_settings import K5, _codes, _firewall, _param, _plan, world  # noqa: F401
from tests.test_network_changes import MGMT, _audit, _execute, _preview, opnexus_seen  # noqa: F401

NUMBERS = ["general.service_sockets_max_retries", "general.service_sockets_retry_wait_time", "general.decline_probation_period", "lexpire.hold_reclaimed_time",
           "lexpire.reclaim_timer_wait_time", "lexpire.flush_reclaimed_timer_wait_time", "lexpire.max_reclaim_time", "lexpire.max_reclaim_leases", "lexpire.unwarned_reclaim_cycles"]


def test_the_eleven_fields_are_whitelisted_with_the_names_of_the_model():
    assert set(guard.K5_FIELDS) == K5 and K5 <= svc.FIELDS["kea_settings"] and len(K5) == 11
    assert set(NUMBERS) | {"general.dhcp_socket_type", "general.compatibility"} == K5
    assert guard.NUMBER_MIN["lexpire.reclaim_timer_wait_time"] == 1 and all(guard.NUMBER_MIN[n] == 0 for n in NUMBERS if n != "lexpire.reclaim_timer_wait_time")


@pytest.mark.asyncio
@pytest.mark.parametrize("field", NUMBERS)
@pytest.mark.parametrize("value", ["abc", "-1", "1.5", "4294967296", "1e3", "٣", "1 0", "99999999999999999999"])
async def test_a_number_that_is_not_a_whole_number_in_range_is_a_422_with_the_field_name(client, respx_mock, world, field, value):
    host_id, fw = await _firewall(client, respx_mock, "fw-k5a")
    resp = await _preview(client, host_id, kind="kea_settings", action="set", fields={field: value})
    assert resp.status_code == 422 and resp.json()["detail"]["code"] == "NETWORK_FIELD_INVALID" and resp.json()["detail"]["params"]["field"] == field
    assert not fw.backup.called and not fw.set.called


@pytest.mark.asyncio
@pytest.mark.parametrize("field", [n for n in NUMBERS if n != "lexpire.reclaim_timer_wait_time"])
@pytest.mark.parametrize("value", ["", "0", "1", "600", "4294967295"])
async def test_a_number_inside_the_limits_or_empty_is_accepted(client, respx_mock, world, field, value):
    host_id, _ = await _firewall(client, respx_mock, "fw-k5b")
    resp = await _preview(client, host_id, kind="kea_settings", action="set", fields={field: value})
    assert resp.status_code == 200, resp.text


@pytest.mark.asyncio
async def test_the_pause_between_reclaim_runs_takes_no_zero_but_may_be_empty(client, respx_mock, world):
    """KeaDhcpv4.xml: `reclaim_timer_wait_time` has MinimumValue 1, the others 0."""
    host_id, _ = await _firewall(client, respx_mock, "fw-k5c")
    zero = await _preview(client, host_id, kind="kea_settings", action="set", fields={"lexpire.reclaim_timer_wait_time": "0"})
    assert zero.status_code == 422 and zero.json()["detail"]["params"]["field"] == "lexpire.reclaim_timer_wait_time"
    for good in ("1", "10", ""):
        assert (await _preview(client, host_id, kind="kea_settings", action="set", fields={"lexpire.reclaim_timer_wait_time": good})).status_code == 200, good


@pytest.mark.asyncio
@pytest.mark.parametrize("value", ["tcp", "RAW", "", "udp,raw"])
async def test_a_socket_type_other_than_udp_or_raw_is_refused(client, respx_mock, world, value):
    host_id, fw = await _firewall(client, respx_mock, "fw-k5d")
    resp = await _preview(client, host_id, kind="kea_settings", action="set", fields={"general.dhcp_socket_type": value})
    assert resp.status_code == 422 and resp.json()["detail"]["params"]["field"] == "general.dhcp_socket_type" and not fw.set.called


@pytest.mark.asyncio
@pytest.mark.parametrize("value", ["nope", "lenient-option-parsing,nope", "exclude-first-last-24;lenient-option-parsing", "ALL"])
async def test_a_compatibility_flag_the_model_does_not_know_is_refused(client, respx_mock, world, value):
    host_id, fw = await _firewall(client, respx_mock, "fw-k5e")
    resp = await _preview(client, host_id, kind="kea_settings", action="set", fields={"general.compatibility": value})
    assert resp.status_code == 422 and resp.json()["detail"]["params"]["field"] == "general.compatibility" and not fw.set.called


@pytest.mark.asyncio
@pytest.mark.parametrize("value", ["lenient-option-parsing", "exclude-first-last-24,ignore-dhcp-server-identifier,ignore-rai-link-selection,lenient-option-parsing", ""])
async def test_a_known_set_of_flags_or_none_is_accepted(client, respx_mock, world, value):
    host_id, _ = await _firewall(client, respx_mock, "fw-k5f")
    assert (await _preview(client, host_id, kind="kea_settings", action="set", fields={"general.compatibility": value})).status_code == 200


# ── verdicts ──────────────────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_switching_to_udp_is_a_risk_and_back_to_raw_or_staying_on_udp_is_not(client, respx_mock, world):
    host_id, fw = await _firewall(client, respx_mock, "fw-k5g")
    plan = await _plan(client, host_id, **{"general.dhcp_socket_type": "udp"})
    assert _codes(plan["risks"]) == ["kea_socket_udp"] and plan["requires_acknowledgement"] is True and plan["can_execute"] is True
    assert (await _plan(client, host_id, **{"general.dhcp_socket_type": "raw"}))["risks"] == []
    fw.state["general"]["dhcp_socket_type"] = {"udp": {"value": "udp", "selected": 1}, "raw": {"value": "raw", "selected": 0}}
    assert "kea_socket_udp" not in _codes((await _plan(client, host_id, **{"general.dhcp_socket_type": "udp", "general.valid_lifetime": "7200"}))["risks"])


@pytest.mark.asyncio
async def test_the_udp_risk_needs_the_acknowledgement_at_the_execute(client, respx_mock, world):
    host_id, fw = await _firewall(client, respx_mock, "fw-k5h")
    change = {"kind": "kea_settings", "action": "set", "fields": {"general.dhcp_socket_type": "udp"}}
    plan = (await _preview(client, host_id, **change)).json()
    refused = await _execute(client, host_id, plan["token"], **change)
    assert refused.status_code == 409 and refused.json()["detail"]["code"] == "NETWORK_ACK_REQUIRED" and not fw.set.called
    done = await _execute(client, host_id, plan["token"], ack=True, risks=["kea_socket_udp"], **change)
    assert done.status_code == 200, done.text
    assert fw.posted == [{"dhcpv4": {"general": {"dhcp_socket_type": "udp"}}}]


@pytest.mark.asyncio
async def test_a_timing_number_is_a_warning_with_the_count_and_no_confirmation(client, respx_mock, world):
    host_id, _ = await _firewall(client, respx_mock, "fw-k5i")
    plan = await _plan(client, host_id, **{"general.decline_probation_period": "300", "lexpire.max_reclaim_leases": "100", "general.valid_lifetime": "7200"})
    assert _param(plan, "warnings", "kea_timing_changed") == {"count": 2} and plan["requires_acknowledgement"] is False
    again = await _plan(client, host_id, **{"general.valid_lifetime": "7200"})
    assert "kea_timing_changed" not in _codes(again["warnings"]), "the lease time is not one of the clean-up numbers"
    same = await _plan(client, host_id, **{"general.decline_probation_period": ""})
    assert same["changes"] == [] and "kea_timing_changed" not in _codes(same["warnings"]), "empty to empty is no change"


@pytest.mark.asyncio
async def test_a_compatibility_flag_is_a_warning_that_names_the_flag_and_the_same_set_in_another_order_is_no_change(client, respx_mock, world):
    host_id, fw = await _firewall(client, respx_mock, "fw-k5j")
    plan = await _plan(client, host_id, **{"general.compatibility": "lenient-option-parsing"})
    assert _param(plan, "warnings", "kea_compat_changed") == {"flags": "lenient-option-parsing"}
    fw.state["general"]["compatibility"] = {name: {"value": name, "selected": 1 if name in ("exclude-first-last-24", "lenient-option-parsing") else 0} for name in guard.COMPAT_FLAGS}
    same = await _plan(client, host_id, **{"general.compatibility": "lenient-option-parsing, exclude-first-last-24,lenient-option-parsing"})
    assert same["changes"] == [] and "kea_compat_changed" not in _codes(same["warnings"])
    one = await _plan(client, host_id, **{"general.compatibility": "lenient-option-parsing"})
    assert _param(one, "warnings", "kea_compat_changed") == {"flags": "exclude-first-last-24"}, "the flag that was switched off"


@pytest.mark.asyncio
async def test_the_fields_are_written_as_a_partial_set_in_their_own_sections_and_audited(client, respx_mock, world):
    host_id, fw = await _firewall(client, respx_mock, "fw-k5k")
    change = {"kind": "kea_settings", "action": "set", "fields": {"lexpire.hold_reclaimed_time": "3600", "general.compatibility": "lenient-option-parsing", "general.decline_probation_period": "900"}}
    plan = (await _preview(client, host_id, **change)).json()
    done = await _execute(client, host_id, plan["token"], **change)
    assert done.status_code == 200 and done.json()["verified"] is True, done.text
    assert fw.posted == [{"dhcpv4": {"general": {"compatibility": "lenient-option-parsing", "decline_probation_period": "900"}, "lexpire": {"hold_reclaimed_time": "3600"}}}]
    assert fw.state["lexpire"]["hold_reclaimed_time"] == "3600" and fw.reconfigure.called
    assert any(e.action == "kea_settings.set" and e.status == "applied" for e in await _audit(host_id))


@pytest.mark.asyncio
async def test_a_batch_may_carry_the_new_fields_and_gets_the_same_verdicts(client, respx_mock, world):
    host_id, _ = await _firewall(client, respx_mock, "fw-k5l")
    items = [{"kind": "kea_settings", "action": "set", "fields": {"general.dhcp_socket_type": "udp"}}]
    resp = await client.post(f"/api/hosts/{host_id}/network/batches/preview", json={"items": items})
    assert resp.status_code == 200, resp.text
    assert "kea_socket_udp" in _codes(resp.json()["risks"])
