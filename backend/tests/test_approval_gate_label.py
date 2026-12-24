"""The audit trail says "awaiting approval" only for a call somebody can still ask an approval for (``can_request``); a refusal nobody can ask for stays an ordinary refusal."""
import uuid

import pytest
from fastapi import HTTPException

from app.database import SessionLocal
from app.models.host import OpnsenseHost
from app.services import approval_gate
from tests import approval_support
from tests.approval_support import load_object
from tests.fw_account_support import mk_account, setup

ALL_BUT_DECIDE = [p for p in approval_support.ADMIN_PERMISSIONS if p != "approvals.decide"]


async def _refuse_as(held, client, respx_mock):
    await approval_support.set_mode("all")
    host, _ = await setup(client, respx_mock)
    account = await mk_account(client, [host["id"]])
    async with SessionLocal() as db:
        obj = await load_object("fw_accounts.deploy", account["id"], db)
        with approval_support.caller(uuid.uuid4(), held=held) as ctx:
            with pytest.raises(HTTPException) as refused:
                await approval_gate.enforce("fw_accounts.deploy", db, obj, payload={})
            return refused.value.detail["params"]["can_request"], bool(ctx.get("approval_required"))


@pytest.mark.asyncio
async def test_a_refusal_somebody_can_ask_for_is_awaiting_approval(client, respx_mock):
    assert await _refuse_as(ALL_BUT_DECIDE, client, respx_mock) == (True, True)


@pytest.mark.asyncio
async def test_a_refusal_nobody_can_ask_for_is_an_ordinary_refusal(client, respx_mock):
    held = [p for p in ALL_BUT_DECIDE if p != "approvals.request"]
    assert await _refuse_as(held, client, respx_mock) == (False, False)


@pytest.mark.asyncio
async def test_the_refused_start_of_a_whole_run_is_no_awaiting_approval_either(client, respx_mock):
    await approval_support.set_mode("all")
    host, _ = await setup(client, respx_mock)
    async with SessionLocal() as db:
        row = await db.get(OpnsenseHost, uuid.UUID(host["id"]))
        with approval_support.caller(uuid.uuid4(), held=ALL_BUT_DECIDE) as ctx:
            with pytest.raises(HTTPException) as refused:
                await approval_gate.initial_run(db, row, unproven=["web"])
            assert refused.value.detail["params"]["can_request"] is False
            assert not ctx.get("approval_required")
