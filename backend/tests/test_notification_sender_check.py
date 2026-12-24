"""RV19 B-N1: the sender address of the e-mail channel must be one plain address (bare or with a display name), in the settings and in the test."""
import pytest

JUNK = ["not an address", "<>", "a@b@c", "ops@example.com Bcc: evil@example.com", "ops@", "@example.com", "ops@example..com", "o ps@example.com",
        "ops@example.com>", "Ops, Team <ops@example.com>", "ops@exämple.de", "a" * 70 + "@example.com", "ops@example.com, other@example.com", "ops@example.com\nBcc: x@y.example"]
GOOD = ["ops@example.com", "OPNexus <ops@example.com>", '"OPNexus, Ops" <ops@example.com>', "<ops@example.com>", "ops+fw@mail.example.com", "opnexus@localhost", ""]
TEST = {"channel": "email", "smtp_host": "smtp.example.org", "smtp_port": 25, "smtp_security": "none", "smtp_to_addresses": ["admin@example.com"]}


def _code(resp):
    return resp.json()["detail"]["code"]


@pytest.mark.asyncio
@pytest.mark.parametrize("address", JUNK)
async def test_a_sender_that_is_no_plain_address_is_refused_with_a_named_422(client, address):
    saved = await client.put("/api/notifications/settings", json={"smtp_from_address": address})
    assert saved.status_code == 422 and _code(saved) == "NOTIFICATION_SENDER_INVALID", (address, saved.text)
    test = await client.post("/api/notifications/test", json={**TEST, "smtp_from_address": address})
    assert test.status_code == 422 and _code(test) == "NOTIFICATION_SENDER_INVALID", (address, test.text)


@pytest.mark.asyncio
@pytest.mark.parametrize("address", GOOD)
async def test_a_plain_sender_is_saved(client, address):
    saved = await client.put("/api/notifications/settings", json={"smtp_from_address": address})
    assert saved.status_code == 200, (address, saved.text)


@pytest.mark.asyncio
async def test_a_refused_sender_changes_nothing(client):
    await client.put("/api/notifications/settings", json={"smtp_from_address": "ops@example.com"})
    assert (await client.put("/api/notifications/settings", json={"smtp_from_address": "not an address"})).status_code == 422
    assert (await client.get("/api/notifications/settings")).json()["smtp_from_address"] == "ops@example.com"

