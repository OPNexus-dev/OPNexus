"""NPTv6 (1.47, B-6): adopting rules that exist on a firewall, and the drift check between the two firewalls of a pair."""
import httpx
import pytest

from app.database import SessionLocal
from app.services import notification_checks
from tests.test_nat_drift import _create_host as _create_cluster_host, _vip_empty
from tests.test_object_adopt import _host, _search, _writes

INTERNAL = "fd00:1234:5678::/48"
EXTERNAL = "2001:db8:abcd::/48"


def npt_row(**over):
    row = {"uuid": "n1", "enabled": "1", "interface": "wan", "%interface": "WAN", "source_net": INTERNAL, "destination_net": EXTERNAL,
           "trackif": "", "log": "0", "sequence": "1", "description": "Prefix LAN"}
    row.update(over)
    return row


@pytest.mark.asyncio
async def test_npt_adopt_lists_candidates_with_reasons_and_adopts_without_writing(client, respx_mock):
    host_id = await _host(client, respx_mock)
    _search(respx_mock, "npt/searchRule", [
        npt_row(),
        npt_row(uuid="n2", interface="wan,lan", description="multi"),
        npt_row(uuid="n3", description=""),
        npt_row(uuid="n4", description="cut", destination_net="2001:db8:abcd::/56"),
        npt_row(uuid="n5", description="both", trackif="lan"),
        npt_row(uuid="n6", description="track", destination_net="", trackif="lan", enabled="0", log="1"),
    ])
    rows = {r["uuid"]: r for r in (await client.get(f"/api/npt/unmanaged?host_id={host_id}")).json()}
    assert rows["n1"]["adoptable"] and rows["n6"]["adoptable"]
    assert rows["n2"]["reasons"] == ["interface_not_single"]
    assert rows["n3"]["reasons"] == ["no_description"]
    assert rows["n4"]["reasons"] == ["prefix_length_mismatch"]
    assert rows["n5"]["reasons"] == ["trackif_and_destination"]

    rule = (await client.post("/api/npt/adopt", json={"host_id": host_id, "uuid": "n6"})).json()
    assert (rule["trackif"], rule["destination_net"], rule["enabled"], rule["log"]) == ("lan", "", False, True)
    preview = (await client.get(f"/api/npt/{rule['id']}/preview")).json()
    assert [h["action"] for h in preview["hosts"]] == ["unchanged"]
    assert _writes(respx_mock) == []


@pytest.mark.asyncio
async def test_npt_adopt_refuses_a_rule_that_cannot_be_taken_over(client, respx_mock):
    host_id = await _host(client, respx_mock)
    _search(respx_mock, "npt/searchRule", [npt_row(uuid="n3", description="")])
    resp = await client.post("/api/npt/adopt", json={"host_id": host_id, "uuid": "n3"})
    assert resp.status_code in (409, 422), resp.text


@pytest.mark.asyncio
async def test_nat_drift_names_an_npt_rule_that_only_one_firewall_of_the_pair_has(client, respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json=_vip_empty()))
    await _create_cluster_host(client, "fw-a", "https://fw-a.test", "ha")
    await _create_cluster_host(client, "fw-b", "https://fw-b.test", "ha")
    respx_mock.get("https://fw-a.test/api/firewall/npt/searchRule").mock(return_value=httpx.Response(200, json={"rows": [npt_row()]}))
    respx_mock.get("https://fw-b.test/api/firewall/npt/searchRule").mock(return_value=httpx.Response(200, json={"rows": []}))
    for path in ("d_nat", "one_to_one", "source_nat"):
        respx_mock.get(url__regex=rf".*/firewall/{path}/searchRule").mock(return_value=httpx.Response(200, json={"rows": []}))

    async with SessionLocal() as db:
        problems = await notification_checks.check_nat_drift(db)

    assert len(problems) == 1
    row = next(iter(problems.values()))
    assert row["nat_type"] == "NPTv6" and row["description"] == "Prefix LAN"
    assert row["present_on"] == ["fw-a"] and row["missing_from"] == ["fw-b"]


@pytest.mark.asyncio
async def test_nat_drift_treats_a_firewall_without_nptv6_as_not_checkable_not_as_drift(client, respx_mock):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json=_vip_empty()))
    await _create_cluster_host(client, "fw-a", "https://fw-a.test", "ha")
    await _create_cluster_host(client, "fw-b", "https://fw-b.test", "ha")
    respx_mock.get("https://fw-a.test/api/firewall/npt/searchRule").mock(return_value=httpx.Response(200, json={"rows": [npt_row()]}))
    respx_mock.get("https://fw-b.test/api/firewall/npt/searchRule").mock(return_value=httpx.Response(404, json={}))
    for path in ("d_nat", "one_to_one", "source_nat"):
        respx_mock.get(url__regex=rf".*/firewall/{path}/searchRule").mock(return_value=httpx.Response(200, json={"rows": []}))

    async with SessionLocal() as db:
        problems = await notification_checks.check_nat_drift(db)

    assert problems == {}


@pytest.mark.asyncio
async def test_npt_adopt_names_what_stays_as_it_is_in_the_list_and_in_the_answer(client, respx_mock):
    """Live finding 10: a rule with categories says so, before and after taking it over (the categories are never sent by OPNexus)."""
    host_id = await _host(client, respx_mock)
    _search(respx_mock, "npt/searchRule", [npt_row(uuid="n1", categories="cat-uuid-1"), npt_row(uuid="n2", description="plain", categories="")])
    rows = {r["uuid"]: r for r in (await client.get(f"/api/npt/unmanaged?host_id={host_id}")).json()}
    assert rows["n1"]["kept"] == ["sequence", "categories"] and rows["n2"]["kept"] == ["sequence"]
    adopted = (await client.post("/api/npt/adopt", json={"host_id": host_id, "uuid": "n1"})).json()
    assert adopted["kept"] == ["sequence", "categories"]
    plain = (await client.post("/api/npt/adopt", json={"host_id": host_id, "uuid": "n2"})).json()
    assert plain["kept"] == ["sequence"]
    assert "kept" not in (await client.get("/api/npt")).json()[0], "the list of central rules does not carry it"
