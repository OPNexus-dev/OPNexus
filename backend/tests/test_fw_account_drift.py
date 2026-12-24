"""U1 (1.47): a change made by hand on a firewall after OPNexus rolled an account out is ONE fact for the comparison page, the accounts list, the rollout tab and the
check. Every reading of the firewall (the comparison, the check) stores what it found on the deployment; the list and the preview show that, and rolling out again puts the
account back."""
import pytest
from httpx import AsyncClient

from tests.fw_account_support import deploy, mk_account, rolled_out


async def _account(client, account_id) -> dict:
    resp = await client.get(f"/api/fw-accounts/{account_id}")
    assert resp.status_code == 200, resp.text
    return resp.json()


async def _row(client, account_id, host_name="fw1") -> dict:
    return next(d for d in (await _account(client, account_id))["deployments"] if d["host_name"] == host_name)


@pytest.mark.asyncio
async def test_a_settled_account_shows_no_deviation_before_anybody_changed_anything(client: AsyncClient, respx_mock):
    hosts, (replica,), account = await rolled_out(client, respx_mock)
    body = await _account(client, account["id"])
    assert body["workflow_state"] == "synced" and body["workflow_counts"]["drift"] == 0
    assert body["deployments"][0]["drift_fields"] == []          # (the roll-out itself has read the firewall, so there may be a reading time)
    check = (await client.get(f"/api/fw-accounts/{account['id']}/target-check")).json()["hosts"][0]
    assert check["drift"] == []


@pytest.mark.asyncio
async def test_a_hand_change_is_found_by_the_comparison_and_then_shown_by_list_detail_and_preview(client: AsyncClient, respx_mock):
    hosts, (replica,), account = await rolled_out(client, respx_mock)
    replica.users["jdoe"]["comment"] = "hand change"
    fleet = (await client.get("/api/fw-accounts/fleet")).json()
    cell = next(a for a in fleet["accounts"] if a["name"] == "jdoe")["hosts"][hosts[0]["id"]]
    assert cell["deviates"] is True                                                        # the comparison says it ...
    listed = next(a for a in (await client.get("/api/fw-accounts")).json() if a["id"] == account["id"])
    assert listed["workflow_state"] == "drift" and listed["workflow_counts"]["drift"] == 1          # ... and so does the list ...
    assert listed["deployments"][0]["drift_fields"] == ["comment"] and listed["deployments"][0]["drift_checked_at"]
    preview = (await client.get(f"/api/fw-accounts/{account['id']}/preview")).json()
    assert preview["hosts"][0]["action"] == "update" and preview["hosts"][0]["drift"] == ["comment"]       # ... and the rollout can put it back
    assert preview["can_deploy"] is True


@pytest.mark.asyncio
async def test_the_check_finds_the_hand_change_too_without_the_comparison_page(client: AsyncClient, respx_mock):
    hosts, (replica,), account = await rolled_out(client, respx_mock)
    replica.users["jdoe"]["comment"] = "hand change"
    check = (await client.get(f"/api/fw-accounts/{account['id']}/target-check")).json()["hosts"][0]
    assert check["drift"] == ["comment"]
    assert any(c["field"] == "comment" and c["before"] == "hand change" for c in check["changes"])      # what rolling out again would undo
    assert (await _row(client, account["id"]))["drift_fields"] == ["comment"]                           # and it is kept: the list shows it from now on
    assert (await _account(client, account["id"]))["workflow_state"] == "drift"


@pytest.mark.asyncio
async def test_rolling_out_again_puts_it_back_and_clears_the_deviation(client: AsyncClient, respx_mock):
    hosts, (replica,), account = await rolled_out(client, respx_mock)
    replica.users["jdoe"]["comment"] = "hand change"
    await client.get(f"/api/fw-accounts/{account['id']}/target-check")
    assert (await deploy(client, "fw-accounts", account["id"])).status_code == 200
    assert replica.users["jdoe"]["comment"] == ""
    assert (await client.post(f"/api/fw-accounts/{account['id']}/confirm")).status_code == 200
    body = await _account(client, account["id"])
    assert body["workflow_state"] == "synced" and body["deployments"][0]["drift_fields"] == []


@pytest.mark.asyncio
async def test_a_reading_that_finds_the_hand_change_undone_clears_the_mark(client: AsyncClient, respx_mock):
    hosts, (replica,), account = await rolled_out(client, respx_mock)
    replica.users["jdoe"]["comment"] = "hand change"
    await client.get(f"/api/fw-accounts/{account['id']}/target-check")
    replica.users["jdoe"]["comment"] = ""                                                  # somebody put it back by hand
    await client.get("/api/fw-accounts/fleet")
    assert (await _account(client, account["id"]))["workflow_state"] == "synced"


@pytest.mark.asyncio
async def test_an_account_removed_by_hand_is_a_deviation_too(client: AsyncClient, respx_mock):
    hosts, (replica,), account = await rolled_out(client, respx_mock)
    del replica.users["jdoe"]
    await client.get("/api/fw-accounts/fleet")
    row = await _row(client, account["id"])
    assert row["drift_fields"] == ["absent"]
    assert (await _account(client, account["id"]))["workflow_state"] == "drift"


@pytest.mark.asyncio
async def test_groups_get_the_same_marker_from_the_check(client: AsyncClient, respx_mock):
    from tests.fw_account_support import mk_group, setup, trust_tls
    host, replica = await setup(client, respx_mock)
    await trust_tls(host["id"])
    group = await mk_group(client, [host["id"]])
    assert (await deploy(client, "fw-groups", group["id"])).status_code == 200
    assert (await client.post(f"/api/fw-groups/{group['id']}/confirm")).status_code == 200
    replica.groups["ops"]["description"] = "hand change"
    check = (await client.get(f"/api/fw-groups/{group['id']}/target-check")).json()["hosts"][0]
    assert check["drift"] == ["description"]
    listed = next(g for g in (await client.get("/api/fw-groups")).json() if g["id"] == group["id"])
    assert listed["workflow_state"] == "drift" and listed["deployments"][0]["drift_fields"] == ["description"]


@pytest.mark.asyncio
async def test_the_sign_in_facts_follow_the_reading_so_they_agree_with_the_comparison(client: AsyncClient, respx_mock):
    """U1: the sign-in tab said "Unknown" for a second factor the comparison called "No second factor": a new account has none, and a reading says what the firewall has."""
    hosts, (replica,), account = await rolled_out(client, respx_mock)
    assert (await _row(client, account["id"]))["otp_state"] == "none"
    replica.users["jdoe"]["otp_seed"] = "SEED-SET-BY-HAND"
    await client.get(f"/api/fw-accounts/{account['id']}/target-check")
    assert (await _row(client, account["id"]))["otp_state"] == "set"
    replica.users["jdoe"]["otp_seed"] = ""
    await client.get("/api/fw-accounts/fleet")
    assert (await _row(client, account["id"]))["otp_state"] == "none"


async def _db_deployment():
    from sqlalchemy import select
    from app.database import SessionLocal
    from app.models.fw_account import FwAccountDeployment
    async with SessionLocal() as db:
        return (await db.scalars(select(FwAccountDeployment))).one()


@pytest.mark.asyncio
async def test_a_reading_that_a_confirmed_deploy_overtook_writes_no_false_deviation(client: AsyncClient, respx_mock, monkeypatch):
    """M1: the comparison reads up to 100 firewalls for tens of seconds. A deploy + confirm that finishes meanwhile put the firewall back; the (old) reading still shows the
    hand change and must not be written on top of the fresh deployment (a false "deviates", workflow state "drift")."""
    from app.services import fw_account_live
    hosts, (replica,), account = await rolled_out(client, respx_mock)
    replica.users["jdoe"]["comment"] = "hand change"
    await client.get(f"/api/fw-accounts/{account['id']}/target-check")                      # the deviation is known, so a deploy puts it back
    real_read, fired = fw_account_live.read, []

    async def read_then_a_deploy_finishes(host):
        live = await real_read(host)                                                      # what the firewall said BEFORE the deploy ...
        if not fired:
            fired.append(1)
            assert (await deploy(client, "fw-accounts", account["id"])).status_code == 200          # ... and now a deploy + confirm finishes
            assert (await client.post(f"/api/fw-accounts/{account['id']}/confirm")).status_code == 200
        return live

    monkeypatch.setattr(fw_account_live, "read", read_then_a_deploy_finishes)
    fleet = (await client.get("/api/fw-accounts/fleet")).json()
    assert fired
    cell = next(a for a in fleet["accounts"] if a["name"] == "jdoe")["hosts"][hosts[0]["id"]]
    assert cell["deviates"] is None                                                       # no statement from a reading that is out of date
    body = await _account(client, account["id"])
    assert body["deployments"][0]["drift_fields"] == [] and body["workflow_state"] == "synced"


@pytest.mark.asyncio
async def test_a_reading_does_not_overwrite_a_second_factor_that_was_set_meanwhile(client: AsyncClient, respx_mock, monkeypatch):
    """M1: ``new_otp`` set the state to "set" while the (older) reading still saw no second factor: the reading must not turn it back into "none"."""
    from sqlalchemy import update
    from app.database import SessionLocal
    from app.models.fw_account import FwAccountDeployment
    from app.services import fw_account_live
    hosts, (replica,), account = await rolled_out(client, respx_mock)
    assert (await _row(client, account["id"]))["otp_state"] == "none"
    real_read = fw_account_live.read

    async def read_then_an_otp_is_set(host):
        live = await real_read(host)
        async with SessionLocal() as db:
            await db.execute(update(FwAccountDeployment).values(otp_state="set"))
            await db.commit()
        return live

    monkeypatch.setattr(fw_account_live, "read", read_then_an_otp_is_set)
    await client.get("/api/fw-accounts/fleet")
    assert (await _db_deployment()).otp_state == "set"


@pytest.mark.asyncio
async def test_an_up_to_date_reading_is_still_recorded_and_the_lock_is_released(client: AsyncClient, respx_mock):
    hosts, (replica,), account = await rolled_out(client, respx_mock)
    replica.users["jdoe"]["comment"] = "hand change"
    await client.get("/api/fw-accounts/fleet")
    assert (await _db_deployment()).drift_fields == ["comment"]
    assert (await deploy(client, "fw-accounts", account["id"])).status_code == 200              # a deploy right after is not blocked by a lock the reading left behind


@pytest.mark.asyncio
async def test_the_comparison_says_missing_for_an_account_removed_by_hand_where_it_was_rolled_out(client: AsyncClient, respx_mock):
    """R1-1: the list says "deviates", so the comparison must not say "no account here" as if it never was there."""
    hosts, (one, two), account = await rolled_out(client, respx_mock, hosts=("fw1", "fw2"))
    del one.users["jdoe"]                                                                    # removed by hand on fw1
    fleet = (await client.get("/api/fw-accounts/fleet")).json()
    row = next(a for a in fleet["accounts"] if a["name"] == "jdoe")
    assert row["missing_on"] == [hosts[0]["id"]] and hosts[0]["id"] not in row["hosts"] and hosts[1]["id"] in row["hosts"]
    assert row["central_id"] == account["id"]
    # an account nobody else has (it is gone from every firewall it was rolled out to) is still a row
    del two.users["jdoe"]
    fleet = (await client.get("/api/fw-accounts/fleet")).json()
    row = next(a for a in fleet["accounts"] if a["name"] == "jdoe")
    assert sorted(row["missing_on"]) == sorted(h["id"] for h in hosts) and row["hosts"] == {}
    # an account that was never rolled out to a firewall is not "missing" there
    other = await mk_account(client, [hosts[0]["id"]], username="neverdeployed")
    fleet = (await client.get("/api/fw-accounts/fleet")).json()
    assert all(a["name"] != "neverdeployed" for a in fleet["accounts"]) and other["id"]
