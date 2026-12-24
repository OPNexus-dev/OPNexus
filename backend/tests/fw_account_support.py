"""Helpers shared by the tests of the firewall accounts (1.47, B-2a)."""
from datetime import datetime, timedelta, timezone

from httpx import AsyncClient, Response
from sqlalchemy import select, text

import uuid

from app.database import Base, SessionLocal
from app.models.fw_account import FwAccountDeployment, FwGroupDeployment
from app.models.host import OpnsenseHost
from tests.fw_account_replica import Replica
from tests.test_rules import _create_host

BASE = "https://fw1.test"


async def setup(client: AsyncClient, respx_mock, name: str = "fw1", base: str = BASE, **replica):
    respx_mock.get(url__regex=r".*/get_vip_status").mock(return_value=Response(200, json={"rows": []}))      # what registering a firewall asks for its status
    host = await _create_host(client, name, base)
    return host, Replica(respx_mock, base, **replica)


def group_body(name="ops", hosts=(), **over) -> dict:
    return {"name": name, "description": "", "privileges": ["page-dashboard-all"], "source_networks": [], "target_host_ids": list(hosts), **over}


def account_body(username="jdoe", hosts=(), **over) -> dict:
    return {"username": username, "full_name": "John Doe", "email": "", "comment": "", "disabled": False, "expires": None, "shell": "", "privileges": [],
            "admin_group": False, "memberships_managed": True, "ssh_keys_managed": True, "ssh_keys": [], "group_ids": [], "ensure": "present",
            "target_host_ids": list(hosts), **over}


async def mk_group(client, hosts, **over) -> dict:
    resp = await client.post("/api/fw-groups", json=group_body(hosts=hosts, **over))
    assert resp.status_code == 201, resp.text
    return resp.json()


async def mk_account(client, hosts, **over) -> dict:
    resp = await client.post("/api/fw-accounts", json=account_body(hosts=hosts, **over))
    assert resp.status_code == 201, resp.text
    return resp.json()


async def trust_tls(*host_ids) -> None:
    """The test firewalls are made with ``verify_tls`` off (the replica does not care): the actions that carry a secret are only sent over a verified connection."""
    async with SessionLocal() as db:
        for host_id in host_ids:
            (await db.get(OpnsenseHost, uuid.UUID(str(host_id)))).verify_tls = True
        await db.commit()


async def rolled_out(client, respx_mock, *, hosts=("fw1",), account="jdoe", trust=True, **account_over):
    """Firewalls with a replica each, one account rolled out to all of them and confirmed. Returns (host dicts, replicas, the account)."""
    made, replicas = [], []
    for n, name in enumerate(hosts):
        host, replica = await setup(client, respx_mock, name, f"https://{name}.test")
        made.append(host)
        replicas.append(replica)
    if trust:
        await trust_tls(*[h["id"] for h in made])
    obj = await mk_account(client, [h["id"] for h in made], username=account, **account_over)
    assert (await deploy(client, "fw-accounts", obj["id"])).status_code == 200
    assert (await client.post(f"/api/fw-accounts/{obj['id']}/confirm")).status_code == 200
    return made, replicas, obj


async def preview_token(client, kind: str, obj_id: str, host_ids=None) -> str:
    resp = await client.get(f"/api/{kind}/{obj_id}/preview", params={"host_ids": host_ids} if host_ids else None)
    assert resp.status_code == 200, resp.text
    return resp.json()["token"]


async def deploy(client, kind: str, obj_id: str, *, host_ids=None, risks=None, comment=None):
    token = await preview_token(client, kind, obj_id, host_ids)
    body = {"preview_token": token}
    if host_ids:
        body["host_ids"] = list(host_ids)
    if risks:
        body["acknowledged_risks"] = list(risks)
    if comment:
        body["comment"] = comment
    return await client.post(f"/api/{kind}/{obj_id}/deploy", json=body)


async def expire_pending() -> None:
    """The confirmation window is over: the sweeper may take the open changes back."""
    async with SessionLocal() as db:
        for model in (FwAccountDeployment, FwGroupDeployment):
            for dep in (await db.scalars(select(model).where(model.status.in_(("pending", "error"))))).all():
                dep.revert_deadline = datetime.now(timezone.utc) - timedelta(seconds=5)
        await db.commit()


async def dump_database() -> str:
    """Every row of every table as text (the sink the marker tests search)."""
    parts = []
    async with SessionLocal() as db:
        for table in Base.metadata.sorted_tables:
            rows = (await db.execute(text(f'SELECT row_to_json(t)::text FROM "{table.name}" t'))).scalars().all()
            parts.extend(rows)
    return "\n".join(parts)
