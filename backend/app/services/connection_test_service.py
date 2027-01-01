"""Try a firewall BEFORE it is added (1.48 A3): reachable, certificate, API key and the rights the core functions need.

Read-only: only GET requests go to the firewall, and nothing is stored. The host object is never added to a session and the
secret is handed to the client for the calling task only (``opnsense_client.trying_secret``).
"""
import asyncio
import logging
import uuid

from app.models.host import OpnsenseHost
from app.services import opnsense_client

logger = logging.getLogger(__name__)

# The first call decides about reachability, certificate and key - the same one adding a firewall uses. Then one read per core
# function; the names are those of the privileges in OPNsense (System > Access > Users), see docs/API-RECHTE.md.
FIRST_RIGHT = "Interfaces: Virtual IPs: Status"
CORE_RIGHTS = (
    ("Firewall: Rules [new]", opnsense_client.search_rules),
    ("Firewall: Aliases", opnsense_client.search_aliases),
    ("Lobby: Dashboard", opnsense_client.get_system_resources),
    ("System: Gateways", opnsense_client.get_gateway_status),
    ("Status: Services", opnsense_client.search_services),
)


def _result(reachable: str, certificate: str, credentials: str, rights: list[dict], reason: str | None = None) -> dict:
    return {
        "reachable": reachable, "certificate": certificate, "credentials": credentials, "rights": rights, "reason": reason,
        # The firewall can be added: the call that adding it makes went through.
        "can_connect": reason is None,
    }


async def _right(host: OpnsenseHost, name: str, read) -> dict:
    try:
        await read(host)
    except opnsense_client.OpnsenseForbiddenError:
        return {"name": name, "state": "missing"}
    except opnsense_client.OpnsenseAPIError:
        return {"name": name, "state": "unknown"}
    return {"name": name, "state": "ok"}


async def run(*, base_url: str, api_key: str, api_secret: str, verify_tls: bool, tls_ca_pem: str | None) -> dict:
    host = OpnsenseHost(id=uuid.uuid4(), name="connection-test", base_url=base_url, api_key=api_key, verify_tls=verify_tls, tls_ca_pem=tls_ca_pem)
    # "ok" for the certificate means checked (pinned or signed by a known authority); "unchecked" says verification is switched off.
    certificate = "ok" if verify_tls else "unchecked"
    with opnsense_client.trying_secret(host, api_secret):
        try:
            await opnsense_client.get_vip_status(host)
        except opnsense_client.OpnsenseForbiddenError:
            # The key was accepted (a wrong one is a 401): only the right is missing.
            rights = [{"name": FIRST_RIGHT, "state": "missing"}]
            rights += await asyncio.gather(*(_right(host, name, read) for name, read in CORE_RIGHTS))
            return _result("ok", certificate, "ok", rights, reason="forbidden")
        except opnsense_client.OpnsenseAPIError as exc:
            text = str(exc)
            logger.info("Connection test for %s failed: %s", base_url, text)
            if text.startswith("401 "):
                return _result("ok", certificate, "failed", [], reason="credentials")
            if "TLS-Zertifikat" in text or "CERTIFICATE_VERIFY_FAILED" in text:
                return _result("ok", "failed", "skipped", [], reason="tls")
            if "Verbindung zu" in text:
                return _result("failed", "skipped", "skipped", [], reason="unreachable")
            return _result("ok", certificate, "unknown", [], reason="other")
        rights = [{"name": FIRST_RIGHT, "state": "ok"}]
        rights += await asyncio.gather(*(_right(host, name, read) for name, read in CORE_RIGHTS))
    return _result("ok", certificate, "ok", rights)
