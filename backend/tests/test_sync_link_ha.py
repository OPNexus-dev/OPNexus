"""1.48 P0-6: after OPNsense's HA config sync the receiver holds 1:1 NAT, outbound NAT, port forwards and aliases under the source's UUID: every write
resolves it first (services/sync_link.py, the pattern of tests/test_npt_ha.py)."""
import uuid as uuidlib

import httpx
import pytest
from sqlalchemy import select

from app.database import SessionLocal
from app.models.host import OpnsenseHost
from app.services import sync_link

from tests.test_rules import _create_host

A, B = "https://sync-a.test", "https://sync-b.test"
CASES = [
    (sync_link.ONE_TO_ONE, "/api/one-to-one", "one_to_one/searchRule", "one_to_one/delRule", "one_to_one/apply"),
    (sync_link.OUTBOUND_NAT, "/api/outbound-nat", "source_nat/searchRule", "source_nat/delRule", "source_nat/apply"),
    (sync_link.PORT_FORWARD, "/api/port-forward", "d_nat/searchRule", "d_nat/delRule", "d_nat/apply"),
    (sync_link.ALIAS, "/api/aliases", "alias/searchItem", "alias/delItem", "alias/reconfigure"),
]


def _payload(kind, host_ids):
    if kind is sync_link.ALIAS:
        from tests.test_aliases import _alias_payload
        return _alias_payload(host_ids)
    if kind is sync_link.ONE_TO_ONE:
        from tests.test_one_to_one import _nat_payload as build
    elif kind is sync_link.OUTBOUND_NAT:
        from tests.test_outbound_nat import _nat_payload as build
    else:
        from tests.test_port_forward import _pf_payload as build
    return build(host_ids)


async def _pair(client, respx_mock, kind, url):
    """A central object deployed on both nodes of a cluster; B still has the old UUID, the sync has put A's copy there."""
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=httpx.Response(200, json={"rows": []}))
    ids = []
    for name, base in (("sync-a", A), ("sync-b", B)):
        host = await _create_host(client, name, base)
        assert (await client.patch(f"/api/hosts/{host['id']}", json={"cluster_name": "pair"})).status_code == 200
        ids.append(host["id"])
    resp = await client.post(url, json=_payload(kind, ids))
    assert resp.status_code == 201, resp.text
    object_id = uuidlib.UUID(resp.json()["id"])
    async with SessionLocal() as db:
        for host_id, remote in zip(ids, ("uuid-a", "uuid-b-old")):
            db.add(kind.deployment(**{kind.object_column: object_id, kind.uuid_column: remote}, host_id=uuidlib.UUID(host_id), status="success",
                                   last_payload={"description": "x"}))
        await db.commit()
    return object_id, ids


def _mock_node(respx_mock, base, search, delete, apply):
    respx_mock.get(url__regex=rf"{base}/api/firewall/{search}.*").mock(return_value=httpx.Response(200, json={"rows": [{"uuid": "uuid-a"}]}))
    gone = respx_mock.post(f"{base}/api/firewall/{delete}/uuid-a").mock(return_value=httpx.Response(200, json={"result": "deleted"}))
    respx_mock.post(f"{base}/api/firewall/{apply}").mock(return_value=httpx.Response(200, json={"status": "ok"}))
    return gone


@pytest.mark.asyncio
@pytest.mark.parametrize("kind,url,search,delete,apply", CASES, ids=[c[0].audit for c in CASES])
async def test_a_revert_takes_back_the_copy_the_sync_made_and_audits_the_relink(client, respx_mock, kind, url, search, delete, apply):
    object_id, (_, b) = await _pair(client, respx_mock, kind, url)
    gone = _mock_node(respx_mock, B, search, delete, apply)
    async with SessionLocal() as db:
        deployment = await db.scalar(select(kind.deployment).where(kind.deployment.host_id == uuidlib.UUID(b)))
        resolved = await sync_link.follow(db, kind, deployment, await db.get(OpnsenseHost, uuidlib.UUID(b)))
        assert resolved.uuid == "uuid-a" and resolved.relinked_from == "sync-a"
        assert getattr(deployment, kind.uuid_column) == "uuid-a"
        await db.commit()
    events = (await client.get("/api/audit", params={"kind": kind.audit})).json()
    assert "relink" in {e["action"] for e in (events["items"] if isinstance(events, dict) else events)}
    assert not gone.called


@pytest.mark.asyncio
@pytest.mark.parametrize("kind,url,search,delete,apply", CASES, ids=[c[0].audit for c in CASES])
async def test_deleting_the_object_removes_the_copy_on_both_nodes(client, respx_mock, kind, url, search, delete, apply):
    """The partner's row is deleted first or second: in both orders B finds the copy."""
    object_id, _ = await _pair(client, respx_mock, kind, url)
    on_a, on_b = _mock_node(respx_mock, A, search, delete, apply), _mock_node(respx_mock, B, search, delete, apply)
    resp = await client.delete(f"{url}/{object_id}")
    assert resp.status_code == 204, resp.text
    assert on_a.called and on_b.called
