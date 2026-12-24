"""Helpers of the tests of the secret actions of firewall accounts (1.47, B-2b/B-2c)."""
import uuid

from app.config import settings
from tests.fw_account_replica import Replica
from tests.fw_account_marks import TYPED_PW
from tests.test_dhcp_leases import PW, _account

OWN_PASSWORD = settings.admin_password
DEPLOYER_PERMISSIONS = ["hosts.read", "hosts.accounts", "accounts.write", "accounts.deploy", "approvals.read", "approvals.request"]


def own(client) -> str:
    """The person's OWN OPNexus password, asked again (the admin of the test client, or the one of a person ``deployer_client`` made)."""
    return getattr(client, "own_password", OWN_PASSWORD)


def password_body(hosts, password=TYPED_PW, current_password=None, **over) -> dict:
    return {"current_password": current_password if current_password is not None else OWN_PASSWORD, "host_ids": [h["id"] if isinstance(h, dict) else h for h in hosts], "password": password, **over}


async def set_password(client, account, hosts, **over):
    over.setdefault("current_password", own(client))
    return await client.post(f"/api/fw-accounts/{account['id']}/password", json=password_body(hosts, **over))


async def new_otp(client, account, hosts, **over):
    return await client.post(f"/api/fw-accounts/{account['id']}/otp/new", json={"current_password": own(client), "host_ids": [h["id"] for h in hosts], **over})


async def new_key(client, account, host, **over):
    return await client.post(f"/api/fw-accounts/{account['id']}/hosts/{host['id']}/api-keys", json={"current_password": own(client), **over})


def secret_writes(replica: Replica) -> list:
    """The calls that carried a typed password or an OTP seed."""
    return [c for c in replica.writes() if c[1].startswith("/auth/user/set/") and c[2] and ("password" in c[2]["user"] or "otp_seed" in c[2]["user"])]


async def deployer_client(client):
    """A person whose role holds ``accounts.deploy`` but not ``approvals.decide`` (a custom role: the built-in operator role never holds it). Logs in with ``_account``'s
    password, which is the person's OWN password for the asking-again step (``own()`` finds it)."""
    role = f"dep-{uuid.uuid4().hex[:8]}"
    assert (await client.post("/api/roles", json={"name": role, "permissions": DEPLOYER_PERMISSIONS})).status_code == 201
    person = await _account(client, f"deployer-{uuid.uuid4().hex[:6]}", role)
    person.own_password = PW
    return person


async def ask_ticket(person, account, action, hosts):
    call = {"method": "POST", "path": f"/api/fw-accounts/{account['id']}/secret-tickets", "body": {"action": action, "host_ids": [h["id"] for h in hosts]}}
    return await person.post("/api/approvals", json={"call": call, "comment": "please let me do this"})


async def tickets_of(client, account) -> list:
    resp = await client.get(f"/api/fw-accounts/{account['id']}/secret-tickets")
    assert resp.status_code == 200, resp.text
    return resp.json()


def self_signed_pem() -> str:
    """A real (throw-away) certificate: the client builds an SSL context from a pin, so a pin in a test that is meant to count must load."""
    from datetime import datetime, timedelta, timezone
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "fw.test")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=30)).sign(key, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.PEM).decode()
