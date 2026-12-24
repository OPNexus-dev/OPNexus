"""R1-5 (1.47 live re-test): the approver of a request to roll out a firewall account sees the same field table as the Rollout tab (read-only, no secret)."""
import pytest

from tests.approval_support import set_mode
from tests.fw_account_secret_support import deployer_client
from tests.fw_account_support import account_body, preview_token, rolled_out


@pytest.mark.asyncio
async def test_the_request_to_roll_out_an_account_carries_its_field_changes_with_readable_rights(client, respx_mock):
    hosts, (replica,), account = await rolled_out(client, respx_mock)
    updated = await client.put(f"/api/fw-accounts/{account['id']}", json={**account_body(hosts=[hosts[0]["id"]], comment="second version", privileges=["page-dashboard-all"]), "expected_updated_at": account["updated_at"]})
    assert updated.status_code == 200, updated.text
    await set_mode("all")
    person = await deployer_client(client)
    try:
        token = await preview_token(client, "fw-accounts", account["id"], [hosts[0]["id"]])
        call = {"method": "POST", "path": f"/api/fw-accounts/{account['id']}/deploy", "body": {"preview_token": token, "host_ids": [hosts[0]["id"]]}}
        asked = await person.post("/api/approvals", json={"call": call, "comment": "please"})
        assert asked.status_code == 201, asked.text
        detail = (await client.get(f"/api/approvals/{asked.json()['id']}")).json()
    finally:
        await person.aclose()
    row = next(h for h in detail["preview"]["hosts"] if h["host_name"] == "fw1")
    changes = {c["field"]: c for c in row["changes"]}
    assert changes["comment"]["after"] == "second version"
    assert changes["priv"]["names"] == {"page-dashboard-all": "Dashboard"}        # the readable name of the catalogue of that firewall, the id stays the value
    assert not {"password", "scrambled_password", "otp_seed"} & set(changes)        # a field table, never a secret


@pytest.mark.asyncio
async def test_the_ssh_keys_of_a_request_are_a_number_not_a_masked_text(client, respx_mock):
    """S-D5: the field `authorizedkeys` matches the secret-name rule of the scrubber (`auth`), which replaced the COUNT by "[redacted]" - the approver read "NaN keys"."""
    from tests.fw_account_marks import ED25519_KEY
    hosts, _replicas, account = await rolled_out(client, respx_mock)
    updated = await client.put(f"/api/fw-accounts/{account['id']}", json={**account_body(hosts=[hosts[0]["id"]], ssh_keys=[ED25519_KEY]), "expected_updated_at": account["updated_at"]})
    assert updated.status_code == 200, updated.text
    await set_mode("all")
    person = await deployer_client(client)
    try:
        token = await preview_token(client, "fw-accounts", account["id"], [hosts[0]["id"]])
        call = {"method": "POST", "path": f"/api/fw-accounts/{account['id']}/deploy", "body": {"preview_token": token, "host_ids": [hosts[0]["id"]]}}
        asked = await person.post("/api/approvals", json={"call": call, "comment": "keys"})
        assert asked.status_code == 201, asked.text
        detail = (await client.get(f"/api/approvals/{asked.json()['id']}")).json()
    finally:
        await person.aclose()
    row = next(h for h in detail["preview"]["hosts"] if h["host_name"] == "fw1")
    keys = next(c for c in row["changes"] if c["field"] == "authorizedkeys")
    assert keys["kind"] == "count" and keys["after"] == 1 and isinstance(keys["after"], int), keys
    assert "ssh-ed25519" not in str(detail)                                          # the key text itself is not in the picture


def test_the_scrubber_hides_a_secret_field_of_a_change_row_but_not_a_count():
    from app.services import redaction
    assert redaction.scrub({"field": "password", "before": "a", "after": "b"}) == {"field": "password", "before": "[redacted]", "after": "[redacted]"}
    assert redaction.scrub({"field": "authorizedkeys", "before": None, "after": 2, "kind": "count"}) == {"field": "authorizedkeys", "before": None, "after": 2, "kind": "count"}
    assert redaction.scrub({"field": "authorizedkeys", "before": "ssh-ed25519 AAAA x", "after": "y"})["after"] == "[redacted]"       # a text under that name is still hidden


# ── RV2-3: who sees the table, the audit entry, bounded reads ─────────────────────────────────────────────────────────────────────

async def _asked(client, respx_mock, comment="second version"):
    hosts, _replicas, account = await rolled_out(client, respx_mock)
    updated = await client.put(f"/api/fw-accounts/{account['id']}", json={**account_body(hosts=[hosts[0]["id"]], comment=comment), "expected_updated_at": account["updated_at"]})
    assert updated.status_code == 200, updated.text
    await set_mode("all")
    person = await deployer_client(client)
    try:
        token = await preview_token(client, "fw-accounts", account["id"], [hosts[0]["id"]])
        call = {"method": "POST", "path": f"/api/fw-accounts/{account['id']}/deploy", "body": {"preview_token": token, "host_ids": [hosts[0]["id"]]}}
        asked = await person.post("/api/approvals", json={"call": call, "comment": "please"})
        assert asked.status_code == 201, asked.text
    finally:
        await person.aclose()
    return hosts, asked.json()["id"]


async def _reader(client, permissions):
    import uuid
    from tests.test_dhcp_leases import _account
    role = f"viewer-{uuid.uuid4().hex[:8]}"
    assert (await client.post("/api/roles", json={"name": role, "permissions": permissions})).status_code == 201
    return await _account(client, f"viewer-{uuid.uuid4().hex[:6]}", role)


@pytest.mark.asyncio
async def test_an_approver_without_hosts_accounts_does_not_get_the_request_or_its_field_table(client, respx_mock):
    _hosts, approval_id = await _asked(client, respx_mock)
    reader = await _reader(client, ["hosts.read", "approvals.read"])
    try:
        resp = await reader.get(f"/api/approvals/{approval_id}")
    finally:
        await reader.aclose()
    assert resp.status_code == 404 and "second version" not in resp.text


def test_the_field_table_of_accounts_is_stripped_from_a_picture_for_a_reader_without_the_right():
    from app.services import approval_registry as registry
    picture = {"name": "x", "hosts": [{"host_id": "h1", "host_name": "fw1", "action": "update", "changes": [{"field": "comment", "before": "a", "after": "b"}]},
                                      {"host_id": "h2", "host_name": "fw2", "action": "unchanged"}], "items": [{"preview": {"hosts": [{"host_id": "h3", "changes": [{"field": "x"}]}]}}]}
    stripped = registry.strip_account_changes(picture)
    assert "changes" not in stripped["hosts"][0] and stripped["hosts"][0]["action"] == "update" and stripped["hosts"][1] == picture["hosts"][1]
    assert "changes" not in stripped["items"][0]["preview"]["hosts"][0] and "changes" in picture["hosts"][0]            # the original is not changed
    assert registry.account_changes_shown(picture) == {"h1": ("fw1", 1), "h3": ("", 1)}


@pytest.mark.asyncio
async def test_showing_the_field_table_is_audited_with_the_firewall_and_the_number_of_rows_only(client, respx_mock):
    from sqlalchemy import select
    from app.database import SessionLocal
    from app.models.audit import AuditEvent
    _hosts, approval_id = await _asked(client, respx_mock, comment="private-comment-xyz")
    assert (await client.get(f"/api/approvals/{approval_id}")).status_code == 200
    async with SessionLocal() as db:
        rows = (await db.scalars(select(AuditEvent).where(AuditEvent.kind == "fw_account", AuditEvent.action == "approval_changes_view"))).all()
    assert rows and all(r.host_name and r.details["rows"] >= 1 for r in rows)
    assert "private-comment-xyz" not in " ".join(str(r.details) + str(r.message) for r in rows)


@pytest.mark.asyncio
async def test_reading_the_firewalls_for_the_field_table_is_bounded_in_parallel_and_in_time(client, respx_mock, monkeypatch):
    """Many firewalls, each slow: at most FIELD_CHANGE_CONCURRENCY at a time, a slow one keeps its row without a table, and the whole call stays within the total."""
    import asyncio, time
    from types import SimpleNamespace
    from app.services import approval_registry as registry, fw_account_deploy_service as engine

    class Obj:
        pass
    hosts = [SimpleNamespace(id=f"h{i}", name=f"fw{i}") for i in range(8)]
    monkeypatch.setattr("app.services.fw_account_service.effective_hosts", lambda obj: hosts)
    monkeypatch.setattr(engine, "adapter_of", lambda obj: None)
    state = {"now": 0, "peak": 0}

    async def slow(db, adapter, obj, host, **kwargs):
        state["now"] += 1
        state["peak"] = max(state["peak"], state["now"])
        try:
            await asyncio.sleep(5 if host.name == "fw0" else 0.05)
        finally:
            state["now"] -= 1
        return SimpleNamespace(changes=[{"field": "comment", "before": "a", "after": host.name}])
    monkeypatch.setattr(engine, "check_host", slow)
    monkeypatch.setattr(registry, "FIELD_CHANGE_HOST_TIMEOUT", 0.5)
    plan = {"hosts": [{"host_id": h.id, "host_name": h.name, "action": "update"} for h in hosts]}
    route = registry.BY_KEY["fw_accounts.deploy"]
    started = time.monotonic()
    out = await registry.with_field_changes(route, None, Obj(), plan)
    assert time.monotonic() - started < 3
    assert state["peak"] <= registry.FIELD_CHANGE_CONCURRENCY
    assert "changes" not in out["hosts"][0]                                          # the slow one keeps its row as it is
    assert all(r["changes"][0]["after"] == r["host_name"] for r in out["hosts"][1:])


@pytest.mark.asyncio
async def test_the_whole_field_table_read_gives_up_after_the_total_time(monkeypatch):
    import asyncio, time
    from types import SimpleNamespace
    from app.services import approval_registry as registry, fw_account_deploy_service as engine
    hosts = [SimpleNamespace(id=f"h{i}", name=f"fw{i}") for i in range(3)]
    monkeypatch.setattr("app.services.fw_account_service.effective_hosts", lambda obj: hosts)
    monkeypatch.setattr(engine, "adapter_of", lambda obj: None)

    async def hang(*a, **k):
        await asyncio.sleep(30)
    monkeypatch.setattr(engine, "check_host", hang)
    monkeypatch.setattr(registry, "FIELD_CHANGE_HOST_TIMEOUT", 60)
    monkeypatch.setattr(registry, "FIELD_CHANGE_TOTAL_TIMEOUT", 0.3)
    plan = {"hosts": [{"host_id": h.id, "host_name": h.name, "action": "create"} for h in hosts]}
    started = time.monotonic()
    out = await registry.with_field_changes(registry.BY_KEY["fw_accounts.deploy"], None, object(), plan)
    assert time.monotonic() - started < 2 and out["hosts"] == plan["hosts"]


def test_a_row_that_only_claims_to_be_a_count_stays_hidden_under_a_secret_field_name():
    from app.services import redaction
    assert redaction.scrub({"field": "authorizedkeys", "before": None, "after": 2, "kind": "count"})["after"] == 2
    assert redaction.scrub({"field": "authorizedkeys", "before": 1, "after": 2, "kind": "count"}) == {"field": "authorizedkeys", "before": 1, "after": 2, "kind": "count"}
    for after in ("ssh-ed25519 AAAA x", "2", 2.5, True, ["a"]):
        row = redaction.scrub({"field": "authorizedkeys", "before": None, "after": after, "kind": "count"})
        assert row["after"] == "[redacted]", after


# ── RV3-B1: personal data (e-mail address, note) of the field table needs the right that /accounts needs ─────────────────────────────

@pytest.mark.asyncio
async def test_a_reader_with_hosts_accounts_but_without_accounts_write_gets_the_field_table_without_email_and_note(client, respx_mock):
    hosts, _replicas, account = await rolled_out(client, respx_mock)
    updated = await client.put(f"/api/fw-accounts/{account['id']}", json={**account_body(hosts=[hosts[0]["id"]], comment="private-note-xyz", email="who@example.com", full_name="Jane Roe"),
                                                                           "expected_updated_at": account["updated_at"]})
    assert updated.status_code == 200, updated.text
    await set_mode("all")
    person = await deployer_client(client)
    try:
        token = await preview_token(client, "fw-accounts", account["id"], [hosts[0]["id"]])
        call = {"method": "POST", "path": f"/api/fw-accounts/{account['id']}/deploy", "body": {"preview_token": token, "host_ids": [hosts[0]["id"]]}}
        asked = await person.post("/api/approvals", json={"call": call, "comment": "please"})
        assert asked.status_code == 201, asked.text
    finally:
        await person.aclose()
    approval_id = asked.json()["id"]
    reader = await _reader(client, ["hosts.read", "approvals.read", "hosts.accounts"])
    try:
        shown = await reader.get(f"/api/approvals/{approval_id}")
    finally:
        await reader.aclose()
    assert shown.status_code == 200, shown.text
    assert "private-note-xyz" not in shown.text and "who@example.com" not in shown.text
    rows = {c["field"]: c for h in shown.json()["preview"]["hosts"] for c in h.get("changes", [])}
    assert rows["comment"]["after"] == "" and rows["email"]["after"] == "" and rows["comment"].get("personal_hidden") is True      # the row stays, the value is gone
    assert rows["descr"]["after"] == "Jane Roe"                                                                                       # the name of the person behind it stays readable
    full = (await client.get(f"/api/approvals/{approval_id}")).json()                                                               # the admin (accounts.write) still sees everything
    assert "private-note-xyz" in str(full) and "who@example.com" in str(full)


def test_hide_personal_changes_blanks_only_the_personal_fields_and_keeps_the_original():
    from app.services import approval_registry as registry
    picture = {"hosts": [{"host_id": "h1", "changes": [{"field": "email", "before": "a@example.com", "after": "b@example.com"}, {"field": "shell", "before": "", "after": "/bin/sh"},
                                                       {"field": "comment", "before": None, "after": "x"}]}]}
    hidden = registry.hide_personal_changes(picture)
    by = {c["field"]: c for c in hidden["hosts"][0]["changes"]}
    assert by["email"] == {"field": "email", "before": "", "after": "", "personal_hidden": True} and by["comment"]["after"] == "" and by["shell"]["after"] == "/bin/sh"
    assert "personal_hidden" not in by["shell"] and picture["hosts"][0]["changes"][0]["after"] == "b@example.com"
