"""Categories (1.47, B-1a): adopting categories a firewall already has. Taking over only records the object; the identity is the name."""
import pytest

from tests.test_object_adopt import _host, _search, _writes


def row(name, **over):
    r = {"uuid": f"uuid-{name}", "name": name, "color": "3366ff", "auto": "0", "used": "0"}
    r.update(over)
    return r


@pytest.mark.asyncio
async def test_category_adopt_lists_candidates_with_reasons_and_adopts_without_writing(client, respx_mock):
    host_id = await _host(client, respx_mock)
    _search(respx_mock, "category/search_item", [row("Office"), row("Made by OPNsense", auto="1"), row("Guests", color="")])
    rows = {r["title"]: r for r in (await client.get(f"/api/categories/unmanaged?host_id={host_id}")).json()}
    assert rows["Office"]["adoptable"] and rows["Guests"]["adoptable"]
    assert rows["Made by OPNsense"]["reasons"] == ["auto_category"] and not rows["Made by OPNsense"]["adoptable"]

    category = (await client.post("/api/categories/adopt", json={"host_id": host_id, "uuid": "uuid-Office"})).json()
    assert (category["name"], category["color"]) == ("Office", "3366ff")
    preview = (await client.get(f"/api/categories/{category['id']}/preview")).json()
    assert [h["action"] for h in preview["hosts"]] == ["unchanged"]
    assert _writes(respx_mock) == []


@pytest.mark.asyncio
async def test_an_adopted_category_is_only_let_go_of_when_it_is_deleted(client, respx_mock):
    """A category OPNexus did not create is never deleted on the firewall."""
    host_id = await _host(client, respx_mock)
    _search(respx_mock, "category/search_item", [row("Office")])
    category = (await client.post("/api/categories/adopt", json={"host_id": host_id, "uuid": "uuid-Office"})).json()
    assert (await client.delete(f"/api/categories/{category['id']}")).status_code == 204
    assert _writes(respx_mock) == []


@pytest.mark.asyncio
async def test_a_name_that_exists_centrally_in_another_case_is_refused(client, respx_mock):
    host_id = await _host(client, respx_mock)
    assert (await client.post("/api/categories", json={"name": "office", "color": "", "target_host_ids": [host_id]})).status_code == 201
    _search(respx_mock, "category/search_item", [row("Office", uuid="u1")])
    rows = (await client.get(f"/api/categories/unmanaged?host_id={host_id}")).json()
    assert rows[0]["reasons"] == ["name_conflict_case"] and not rows[0]["adoptable"]


@pytest.mark.asyncio
async def test_a_name_that_is_central_already_is_linkable(client, respx_mock):
    host_id = await _host(client, respx_mock)
    created = (await client.post("/api/categories", json={"name": "Office", "color": "3366ff", "target_host_ids": [host_id]})).json()
    _search(respx_mock, "category/search_item", [row("Office")])
    rows = (await client.get(f"/api/categories/unmanaged?host_id={host_id}")).json()
    assert rows[0]["reasons"] == ["name_exists"] and rows[0]["linkable"] is True
    assert rows[0]["matches"][0]["id"] == created["id"]
