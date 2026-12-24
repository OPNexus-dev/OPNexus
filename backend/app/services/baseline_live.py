"""1.47 A-12: what a firewall has NOW for one object, in the words of OPNexus (the payload it would take to send exactly this).

One search call (the same the take-over of objects uses), then the same translation as the comparison with a backup (``baseline_map``). It is the rollback
target of a repair: when an unconfirmed repair is taken back, the object gets this state again. An object that cannot be translated without distortion
(a field outside what OPNexus can send, a combination it refuses) is NOT repaired: nothing could be said about what the "rollback" would restore.
"""
from app.models.host import OpnsenseHost
from app.services import baseline_map, rule_adopt_service
from app.services import object_adopt_service as adopt
from app.services.adopt_common import clean
from app.services.deploy_flow import ReassertRefused


async def live_rows(kind: str, host: OpnsenseHost) -> list[dict]:
    if kind == "rule":
        return [r for r in await rule_adopt_service._live_rows(host) if not r.get("is_automatic")]      # noqa: SLF001
    return await adopt.KINDS[kind].fetch(host)


async def live_payload(kind: str, host: OpnsenseHost, remote_uuid: str) -> dict:
    """The payload of the object ``remote_uuid`` as the firewall has it now. Raises ``ReassertRefused`` (``not_on_firewall``, ``live_not_translatable``)."""
    row = next((r for r in await live_rows(kind, host) if clean(r.get("uuid")).lower() == remote_uuid.lower()), None)
    if row is None:
        raise ReassertRefused("not_on_firewall")
    values, reasons = baseline_map.translate(kind, row)
    if values is None:
        raise ReassertRefused("live_not_translatable", {"reasons": reasons})
    return baseline_map.payload_of(kind, values)
