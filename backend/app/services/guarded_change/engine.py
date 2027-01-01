"""Guarded Change alpha: the durable state machine of one operation (runs in the leader's background loop).

Phases (state)                       remote call (idempotent on the firewall)
  queued       capability + version   GET  info
  preflight    coverage               POST preflight
  pretest      baseline tests         POST probestart (phase pre, expectations "observe"/expect_before)
  pretest_wait                        GET  proberesult
  arming       local rollback guard   POST arm      (op_id + token hash; readiness of both dead-men, cron, boot hooks)
  applying     the ONE rule change    POST apply    (only from armed; re-runs the preflight; proves it in pf)
  posttest     management + tests     GET  info (fresh connection) ; POST probestart (phase post)
  posttest_wait                       GET  proberesult
  awaiting_keep  basic protection:    GET  status   (the change is live; a person has to press "keep")
  confirming   management + confirm   GET  info ; POST confirm (token + ruleset fingerprint of the post-tests)
  aborting     local rollback         POST abort (token)
  reconciling  outcome unknown        GET  status   -> continue, abort, or map the firewall's final state
  overdue      deadline + grace over, rollback not proven: GET status, POST abort every 30 s (alarm)
  released     released WITHOUT proof by an admin (firewall long unreachable): write lock and alarm stay, GET status
               only (+ abort while open) until the firewall's journal is final -> reconciled, lock released or conflict
  done         outcome: confirmed | rolled_back | conflict | failed | inconclusive | refused

Basic protection (op.level "basic", plugin >= 0.1.49): no test profile, no pre- or post-test. queued -> preflight ->
arming -> applying -> awaiting_keep -> confirming -> done. "confirming" is POST mgmtprobe (a new connection) followed by
POST confirm with the ruleset fingerprint of exactly that probe. Without "keep" the firewall rolls back at its deadline.

Rules
* No rule change without a guard whose readiness the firewall proved (arm answer, readiness.ready).
* A lost or broken answer never counts as success: the phase goes to `reconciling`, which reads the firewall's own
  journal. If the firewall stays unreachable, the operation stays open (write lock held) and says so.
* A reboot of the firewall inside the window ends the operation (the firewall rolled back at boot); nothing is
  re-applied automatically.
* "inconclusive" is never a passed mandatory test.
* Processing is claimed per row with a lease (FOR UPDATE SKIP LOCKED): after a backend restart or a leader change the
  next process continues from the database state. The lease is renewed while a step runs (heartbeat), and every
  commit is version-checked (version_id_col): a step that raced a user action or another process is discarded and the
  next tick starts again from the committed row (0.1.6 / r5, review F1, F11).
"""
import asyncio
import logging
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import or_, select, update
from sqlalchemy.orm.exc import StaleDataError

from app import leader
from app.database import SessionLocal, write_lock_taken
from app.services.policy_service import try_policy_lock
from app.models.host import OpnsenseHost
from app.models.guarded_change import GuardedChangeOperation, GuardedChangeRollout
from app.services import opnsense_client as client
from app.services.guarded_change import fwapi, service, vip_secrets
from app.services.guarded_change.service import (CHANGED_RULE, NotNow, create_operation, event, instance_id, keep_request, now,
                                             redact_change, step_profile, step_refusal, token_for, token_sha256)

logger = logging.getLogger(__name__)

ACTIVE = ("queued", "preflight", "pretest", "pretest_wait", "arming", "linked_armed", "applying", "posttest", "posttest_wait",
          "linked_wait", "awaiting_keep", "confirming", "aborting", "reconciling", "overdue", "released")
REMOTE_WRITES = ("arming", "applying", "confirming")       # re-checked against the committed row right before the call
HEARTBEAT = 30
OVERDUE_GRACE = timedelta(seconds=30)       # same grace as the firewall guard (gc_guard.OVERDUE_GRACE)
OVERDUE_ABORT_EVERY = timedelta(seconds=30)
FW_OPEN = {"armed", "applying", "applied", "rollback_failed", "rollback_blocked"}
LEASE = timedelta(seconds=90)
TICK = 2.0
PROBE_WAIT_LIMIT = timedelta(seconds=150)
RETEST_MIN_LEFT = 75          # seconds of the window needed for one more post-test + confirm
POSTTEST_MIN_LEFT = 25        # r6 (R6-01): never START a post-test run with less of the window left
LINKED_MIN_LEFT = 30          # B5.5: a linked operation gives up waiting for its partners with less of the window left
MAX_PRE_CHANGE_ERRORS = 5
FINAL_OK = {"confirmed", "rolled_back", "rolled_back_merged", "expired_unapplied"}
FW_FINAL = FINAL_OK | {"neutralized", "conflict", "failed", "apply_failed", "arm_failed"}
OWNER = instance_id()


class Unreachable(Exception):
    """No usable answer from the firewall (connection, timeout, broken HTTP, 5xx)."""


async def call(fn, *args):
    try:
        return await fn(*args)
    except client.GuardedChangeLockedError:
        raise
    except client.OpnsenseAmbiguousError as exc:
        raise Unreachable(str(exc)) from exc
    except client.OpnsenseForbiddenError as exc:
        return {"status": "refused", "code": "forbidden", "detail": str(exc)[:300]}
    except client.OpnsenseAPIError as exc:
        if getattr(exc, "status", None) is None or "Verbindung" in str(exc):
            raise Unreachable(str(exc)) from exc
        return {"status": "refused", "code": f"http_{exc.status}", "detail": str(exc)[:300]}


def finish(op: GuardedChangeOperation, outcome: str, change_state: str, message: str, release: bool) -> None:
    op.state, op.outcome, op.change_state, op.message = "done", outcome, change_state, message
    op.finished_at = now()
    if (op.change or {}) != redact_change(op.change or {}):   # review M5: an ended operation holds no CARP password
        op.change = redact_change(op.change)
    if release:
        op.holds_lock = False
    event(op, "finished", outcome=outcome, change_state=change_state, lock_released=release)
    _audit_outcome(op)


def audit_status(op: GuardedChangeOperation) -> str:
    """The outcome in the words of the audit trail (and of its change report)."""
    if op.outcome == "confirmed":
        return "success"
    if op.outcome == "conflict":
        return "error"                    # someone else changed the object: a person has to decide
    if op.change_state == "not_applied":
        return "rejected"                 # refused, failed or inconclusive before the write: nothing was changed
    if op.change_state == "rolled_back":
        return "reverted"
    return "revert_failed"                # the rollback is not proven: the unconfirmed change may still be active


def _change_summary(change: dict) -> str:
    if not isinstance(change, dict):
        return ""
    if change.get("type") == "changeset":
        return "changeset " + ", ".join(_change_summary(p) for p in change.get("parts") or [])
    return f"{change.get('type') or 'rule'} {change.get('op') or ''}".strip()


def _audit_outcome(op: GuardedChangeOperation) -> None:
    """Audit entry for the end of an operation, in the SAME transaction as the outcome (written only if the outcome is),
    under the correlation id of the request that started it (otherwise the operation's own id: started by a rollout)."""
    from sqlalchemy.orm import object_session
    from app.services import audit_service
    session = object_session(op)
    if session is None:
        return
    created = next((e for e in op.events or [] if e.get("event") == "created"), {})
    comment = (created.get("source") or {}).get("comment")          # a guarded rule deploy: why it went out, also when it failed
    token = audit_service.context.set({"actor": f"{op.created_by or 'system'} (Guarded Change)"[:150],
                                       "id": created.get("audit_id") or str(op.id)})
    try:
        session.add(audit_service.make_event(
            kind="guarded_change", action="operation", status=audit_status(op), entity_id=str(op.id),
            entity_name=f"Guarded Change {op.host_name}: {_change_summary(op.change)}"[:255],
            host_id=str(op.host_id) if op.host_id else None, host_name=op.host_name, message=(op.message or "")[:1000],
            details={"outcome": op.outcome, "change_state": op.change_state, "lock_released": not op.holds_lock,
                     "change": redact_change(op.change), "rollout_id": str(op.rollout_id) if op.rollout_id else None,
                     **({"comment": comment} if comment else {})}))
    finally:
        audit_service.context.reset(token)


def _seconds_left(op) -> float | None:
    return (op.deadline_at - now()).total_seconds() if op.deadline_at else None


def _rule_part(op: GuardedChangeOperation) -> tuple[dict, dict] | None:
    """B5.3: the ONE rule part (add/set) of a change set and its journal part on the firewall, else None (no rule part
    or several - then "the changed rule" is not one rule)."""
    ch = op.change or {}
    rules = [(i, p) for i, p in enumerate(ch.get("parts") or []) if (p.get("type") or "rule") == "rule" and p.get("op") in ("add", "set")]
    if ch.get("type") != "changeset" or len(rules) != 1:
        return None
    i, part = rules[0]
    fw_parts = (op.fw_status or {}).get("parts") or []
    return part, (fw_parts[i] if i < len(fw_parts) and isinstance(fw_parts[i], dict) else {})


def probe_spec(op: GuardedChangeOperation, phase: str) -> dict:
    prof = op.profile
    uuid_ = (op.fw_status or {}).get("uuid") or op.change.get("uuid")
    rp = _rule_part(op)
    if rp is not None:
        uuid_ = rp[1].get("uuid") or rp[0].get("uuid")
    probes = []
    for p in prof["probes"]:
        q = {k: v for k, v in p.items() if k not in ("expect_before",) and v is not None}
        if phase == "pre":
            q["expect"] = p.get("expect_before") or "observe"
            if p.get("expect_rule") == CHANGED_RULE:
                q.pop("expect_rule", None)        # the rule does not exist / does not decide yet
        elif p.get("expect_rule") == CHANGED_RULE:
            if op.change.get("op") == "delete" or op.change.get("type") in ("alias", "route", "wireguard_peer", "interface_ip", "gateway", "vip", "vlan_interface") \
                    or (op.change.get("type") == "changeset" and (rp is None or not uuid_)):
                q.pop("expect_rule", None)        # the deleted rule decides nothing any more; the result counts
            else:
                q["expect_rule"] = uuid_
        probes.append(q)
    if phase == "post":
        derived, _why = behaviour_probe(op)
        if derived:
            probes.append(derived)
    return {"op_id": str(op.id), "phase": phase, "iface": prof["source_iface"], "test_ip": prof["test_ip"], "probes": probes}


def behaviour_probe(op: GuardedChangeOperation) -> tuple[dict | None, str]:
    """r6: a behaviour test of the change ITSELF, derived from the rule the firewall SAVED, only where that is safe and
    unambiguous: TCP, one destination host, one destination port, the test IP inside the rule's source, no source
    port. pass -> the rule must create the state of the flow ("passed", no answer from the destination needed);
    block -> dropped by this rule; reject -> refused by this rule. Otherwise: the reason, and the effect proof rests
    on the active-ruleset comparison alone (shown as such)."""
    import ipaddress
    prof = op.profile or {}
    ch, fw = op.change or {}, op.fw_status or {}
    if ch.get("type") == "changeset":            # B5.3: derived from the set's one rule part, if it has exactly one
        rp = _rule_part(op)
        if rp is None:
            return None, ("Änderungspaket ohne genau eine neue oder geänderte Regel: die Wirkung prüfen die Proben des "
                          "Prüfprofils (die Firewall weist jeden Teil einzeln nach)")
        ch, fw = rp
    if ch.get("op") == "delete":
        return None, "Regel gelöscht: was danach gilt, prüfen die Proben des Prüfprofils"
    if ch.get("type") == "alias":
        return None, "Alias-Inhalt geändert: die Wirkung prüfen die Proben des Prüfprofils (die Firewall prüft die pf-Tabelle)"
    if ch.get("type") == "route":
        return None, "Route geändert: die Wirkung prüfen die Proben des Prüfprofils (die Firewall prüft die Routing-Tabelle)"
    if ch.get("type") == "vlan_interface" and ch.get("op") == "delete":
        return None, ("VLAN-Netz gelöscht: die Wirkung prüfen die Proben des Prüfprofils (die Firewall prüft, dass Zuweisung, "
                      "VLAN und Gerät weg sind)")
    if ch.get("type") == "vlan_interface":
        return None, ("Neues VLAN-Netz: die Wirkung prüfen die Proben des Prüfprofils (die Firewall prüft Gerät, VLAN-Tag und "
                      "Adresse)")
    if ch.get("type") == "vip":
        return None, ("Virtuelle IP geändert: die Wirkung prüfen die Proben des Prüfprofils (die Firewall prüft Adresse, Maske und "
                      "VHID am Gerät)")
    if ch.get("type") == "gateway":
        return None, ("Gateway geändert: die Wirkung prüfen die Proben des Prüfprofils (die Firewall prüft Default-Route und "
                      "Routen über das Gateway in der Routing-Tabelle)")
    if ch.get("type") == "interface_ip" and ch.get("op") == "remove":
        return None, ("Schnittstellen-Adresse entfernt: die Wirkung prüfen die Proben des Prüfprofils (die Firewall prüft, "
                      "dass das Gerät keine IPv4-Adresse mehr trägt)")
    if ch.get("type") == "interface_ip":
        return None, ("Schnittstellen-Adresse geändert: die Wirkung prüfen die Proben des Prüfprofils (die Firewall prüft "
                      "die Adresse am Gerät)")
    if ch.get("type") == "wireguard_peer":
        return None, ("WireGuard-Peer geändert: die Wirkung prüfen die Proben des Prüfprofils (die Firewall prüft Gerät, "
                      "Routen und den Handshake)")
    if any(p.get("expect_rule") == CHANGED_RULE for p in prof.get("probes") or []):
        return None, "das Prüfprofil enthält einen eigenen Verhaltenstest der Änderung"
    rule, uuid_ = fw.get("post") or {}, fw.get("uuid")
    if not rule or not uuid_:
        return None, "gespeicherte Regel unbekannt"
    if rule.get("enabled") != "1":
        return None, "Regel ist deaktiviert (Nachweis: nicht im aktiven Regelwerk)"
    if (rule.get("protocol") or "").upper() != "TCP":
        return None, f"Protokoll {rule.get('protocol') or 'any'}: nur TCP ist sicher und eindeutig testbar"
    try:
        dst = ipaddress.ip_network(rule.get("destination_net") or "", strict=False)
    except ValueError:
        return None, f"Ziel {rule.get('destination_net')!r} ist kein einzelner Host"
    if dst.version != 4 or dst.prefixlen != 32 or rule.get("destination_not") == "1":
        return None, f"Ziel {rule.get('destination_net')!r} ist kein einzelner Host"
    port = rule.get("destination_port") or ""
    if not port.isdigit():
        return None, f"Zielport {port!r} ist kein einzelner Port"
    if rule.get("source_port") or rule.get("source_not") == "1":
        return None, "Quellport oder negierte Quelle"
    src, tip = rule.get("source_net") or "any", prof.get("test_ip", "")
    if (rule.get("direction") or "in") == "out" and src != "any":
        # plugin 0.1.41: pf checks an outbound rule after NAT - whether the test client's address is still the source
        # there (no NAT) or the firewall's (NAT) is not known here
        return None, f"ausgehende Regel mit Quelle {src!r}: pf prüft die Quelle nach NAT, aus der Test-IP nicht sicher ableitbar"
    try:
        ifaces = [x for x in (rule.get("interface") or "").split(",") if x]
        inside = src == "any" or src in ifaces or ipaddress.ip_address(tip) in ipaddress.ip_network(src, strict=False)
    except ValueError:
        inside = False
    if not inside:
        return None, f"Test-IP liegt nicht sicher in der Quelle {src!r}"
    expect = {"pass": "passed", "block": "drop", "reject": "reject"}.get(rule.get("action", "pass"))
    if expect is None:
        return None, f"Aktion {rule.get('action')!r}"
    return ({"id": "auto-behaviour", "kind": "tcp", "dst": str(dst.network_address), "port": int(port), "mode": "connect",
             "expect": expect, "expect_rule": uuid_, "timeout": 3}, "aus der gespeicherten Regel abgeleitet")


def summarize_probe(res: dict) -> dict:
    """What the UI shows; the full evidence stays in the JSON column."""
    return res


# ------------------------------------------------------------------ steps

PRE_APPLY = ("queued", "preflight", "pretest", "pretest_wait", "arming", "linked_armed", "applying")


class HostAt:
    """Beta 2.3: the host reached at ANOTHER address during an operation (a new management address that is only
    adopted after the confirmation). Everything but base_url comes from the stored host."""

    def __init__(self, host, base_url: str):
        self._host, self.base_url = host, base_url

    def __getattr__(self, name):
        return getattr(self._host, name)


def management_switch(op, host) -> str | None:
    """The firewall named a new management address at arm (its management connections arrive on the interface address
    the change replaces) and OPNexus reaches it at exactly the old one: the URL at the new address, else None."""
    from urllib.parse import urlsplit, urlunsplit
    ma = (op.fw_status or {}).get("management_address") or {}
    old, new = ma.get("old"), ma.get("new")
    if not old or not new or not host.base_url:
        return None
    u = urlsplit(host.base_url)
    if u.hostname != old:
        return None
    return urlunsplit((u.scheme, new + (f":{u.port}" if u.port else ""), u.path, u.query, u.fragment))


async def adopt_management_address(op, host) -> None:
    """After the confirmation (never before): the host's address follows the firewall's new management address."""
    new = management_switch(op, host)
    if op.outcome != "confirmed" or not new:
        return
    old = host.base_url
    host.base_url = new
    event(op, "management_address_switched", old=old, new=new)
    op.message = (op.message or "") + f" Management-Adresse der Firewall in OPNexus umgestellt: {old} → {new}."
    try:
        from app.services import audit_service
        await audit_service.persist(kind="guarded_change", action="management_address_switched", status="success",
                                    entity_id=str(host.id), entity_name=f"{host.name}"[:255], host_id=str(host.id),
                                    host_name=host.name, message=f"Host-Adresse nach bestätigter Änderung: {old} → {new}",
                                    details={"op_id": str(op.id), "old": old, "new": new})
    except Exception:  # noqa: BLE001 - the switch itself is in the operation's events
        logger.exception("audit of the management address switch failed")


async def step(db, op: GuardedChangeOperation, host: OpnsenseHost) -> None:
    handler = {
        "queued": s_queued, "preflight": s_preflight, "pretest": s_pretest, "pretest_wait": s_pretest_wait,
        "arming": s_arming, "applying": s_applying, "posttest": s_posttest, "posttest_wait": s_posttest_wait,
        "confirming": s_confirming, "aborting": s_aborting, "reconciling": s_reconciling, "overdue": s_overdue,
        "released": s_released, "linked_wait": s_linked_wait, "linked_armed": s_linked_armed, "awaiting_keep": s_awaiting_keep,
    }[op.state]
    # B5.5: a linked operation does not go on when a partner failed - it rolls back too (before the confirmation)
    if op.rollout_id and op.state in ("queued", "preflight", "pretest", "pretest_wait", "arming", "linked_armed", "applying",
                                       "posttest", "posttest_wait", "linked_wait"):
        bad = partner_failed(await linked_siblings(op))
        if bad:
            msg = (f"Verbundener Vorgang: Partner {bad['host']} endete mit „{bad['outcome'] or bad['state']}“ – "
                   "alle Firewalls werden zurückgebaut.")
            event(op, "linked_partner_failed", partner=bad["host"], outcome=bad["outcome"], state=bad["state"])
            if op.state in ("queued", "preflight", "pretest", "pretest_wait"):
                finish(op, "refused", "not_applied", msg + " Hier wurde nichts geändert.", release=True)
                return
            op.intended_outcome, op.message = "failed", msg
            op.resume_state, op.state = op.state, "aborting"
            return
    # Beta 2.3: after the apply a new management address is tried first, the old one as fallback (rolled back)
    new = management_switch(op, host) if op.state not in PRE_APPLY else None
    hosts = [HostAt(host, new), host] if new else [host]
    try:
        for i, h in enumerate(hosts):
            try:
                await handler(op, h)
                break
            except Unreachable:
                if i == len(hosts) - 1:
                    raise
                event(op, "management_address_unreachable", tried=new, fallback=host.base_url)
        op.unreachable_since = None
    except Unreachable as exc:
        await on_unreachable(op, str(exc))
    await adopt_management_address(op, host)
    check_overdue(op)


def check_overdue(op) -> None:
    """Fristüberschreitung: the deadline (+ grace) is over and the rollback is not proven - whatever phase OPNexus was
    in. Own alarmed state; it ends only with the firewall's final journal state (or a person's release without proof)."""
    # Based on the armed deadline and the firewall state, not on change_state (review F8): after a lost or failed apply
    # answer OPNexus still says "not_applied" while the firewall may be applying or blocked.
    if op.state in ("done", "overdue", "released") or not op.deadline_at:
        return
    if now() < op.deadline_at + OVERDUE_GRACE:
        return
    if op.fw_state in FW_FINAL:
        return
    op.overdue_since = op.overdue_since or now()
    op.resume_state, op.state = op.state, "overdue"
    op.message = ("Frist überschritten: Rückbau auf der Firewall nicht nachgewiesen"
                  + (f" (zuletzt bekannter Firewall-Zustand: {op.fw_state})" if op.fw_state else "") + ". Keine maximale Rückrollzeit "
                  "garantiert, solange z. B. eine fremde Konfigurationssperre gehalten wird oder die Firewall nicht antwortet.")
    event(op, "overdue", firewall_state=op.fw_state, came_from=op.resume_state)


async def s_overdue(op, host):
    r = await call(fwapi.status, host, str(op.id))
    if r.get("status") != "ok":
        raise Unreachable(f"status: {r.get('code')}")
    fw = r["operation"]
    op.fw_status, op.fw_state = fw, fw.get("state")
    note_unknown_change(op, fw)
    if fw.get("state") in FW_FINAL and fw.get("final", True):
        event(op, "overdue_ended", firewall_state=fw.get("state"))
        # Beta 2.4 (MP3): the provisional overdue text described what OPNexus did NOT know; the firewall's journal now
        # says what happened - replace it instead of prefixing the result with a stale "not proven"
        await map_final(op, fw, "Frist überschritten, OPNexus erreichte die Firewall erst danach wieder")
        return
    await abort_while_open(op, host, fw)


def note_unknown_change(op, fw) -> None:
    """The firewall is writing, blocked or failing to roll back: whatever OPNexus believed, the change may be live."""
    if fw.get("state") in ("applying", "applied", "rollback_blocked", "rollback_failed") and op.change_state == "not_applied":
        op.change_state = "unknown"
        event(op, "change_state_unknown", firewall_state=fw.get("state"))


async def abort_while_open(op, host, fw) -> None:
    last = next((e["t"] for e in reversed(op.events) if e["event"] == "overdue_abort_sent"), None)
    if fw.get("state") in FW_OPEN and (last is None or now() - datetime.fromisoformat(last) > OVERDUE_ABORT_EVERY):
        event(op, "overdue_abort_sent", firewall_state=fw.get("state"))
        r2 = await call(fwapi.abort, host, str(op.id), token_for(op.id), "overdue: rollback requested again")
        if r2.get("status") == "ok" and (r2.get("operation") or {}).get("state") in FW_FINAL:
            await map_final(op, r2["operation"], op.message or "")


async def s_released(op, host):
    """Released without proof by an admin: no confirm, no new change; read the firewall's journal until it is final.
    Final and successful (rolled back / expired unapplied / confirmed) -> lock released, recorded as reconciled after
    the release. Final with conflict / failure -> normal conflict handling (lock kept, verified resolution needed)."""
    r = await call(fwapi.status, host, str(op.id))
    if r.get("status") != "ok":
        if r.get("code") == "unknown_operation":
            if op.fw_state != "unknown_operation":
                op.fw_state = "unknown_operation"
                event(op, "released_firewall_does_not_know_operation",
                      note="journal lost on the firewall: an admin can end the release once the firewall reports no open operation")
            return
        raise Unreachable(f"status: {r.get('code')}")
    fw = r["operation"]
    op.fw_status, op.fw_state = fw, fw.get("state")
    note_unknown_change(op, fw)
    if fw.get("state") in FW_FINAL and fw.get("final", True):
        event(op, "reconciled_after_release", firewall_state=fw.get("state"))
        op.resolution_detail = {**(op.resolution_detail or {}), "reconciled_firewall_state": fw.get("state"),
                                "reconciled_at": now().isoformat()}
        await map_final(op, fw, "Nach Freigabe ohne Nachweis mit dem Firewall-Journal abgeglichen.")
        return
    await abort_while_open(op, host, fw)


async def on_unreachable(op, detail):
    if op.unreachable_since is None:
        op.unreachable_since = now()
        event(op, "firewall_unreachable", phase=op.state, detail=detail[:300])
    if op.change_state == "not_applied" and op.state in ("queued", "preflight", "pretest", "pretest_wait"):
        if now() - op.unreachable_since > timedelta(seconds=60):
            finish(op, "failed", "not_applied", f"Firewall nicht erreichbar, bevor etwas geändert wurde: {detail[:200]}",
                   release=True)
        return
    if op.state not in ("reconciling", "overdue", "released"):
        # from here on the change may be live: never guess, read the firewall's journal when it answers again
        op.resume_state, op.state = op.state, "reconciling"
        event(op, "reconciling", reason="no usable answer", came_from=op.resume_state)
    left = _seconds_left(op)
    if left is not None and left < -300:
        op.message = ("Firewall seit {} nicht erreichbar. Laut Frist hätte sie die Änderung lokal zurückgerollt; "
                      "das ist NICHT nachgewiesen. Sperre bleibt, bis die Firewall antwortet oder ein Mensch quittiert."
                      ).format(op.unreachable_since.isoformat(timespec="seconds"))
        op.change_state = "unknown"


async def s_queued(op, host):
    cap = await call(fwapi.info, host)
    op.capability = cap
    problems = fwapi.capability_problems(cap)
    if not problems:
        problems += fwapi.scope_problems(cap, op.change or {}, op.profile or {})
    if op.level == "basic" and cap.get("status") == "ok" and not fwapi.basic_supported(cap):
        # never fall back silently: neither to a run with tests nor to an unguarded write
        problems.append("Das Plugin auf dieser Firewall kann noch keinen Basisschutz (Plugin aktualisieren)")
    others =[o for o in cap.get("open_operations") or [] if o.get("op_id") != str(op.id)]
    if others:
        problems.append(f"Auf der Firewall ist ein anderer Guarded-Change-Vorgang offen: {[o.get('op_id') for o in others]}")
    if problems:
        finish(op, "refused", "not_applied", "Firewall für Guarded Change nicht geeignet: " + "; ".join(problems), release=True)
        return
    event(op, "capability_ok", plugin=cap.get("plugin_version"), opnsense=cap.get("opnsense_version"))
    op.state = "preflight"


BASIC_BLOCKED = {
    "pf_disabled": "Der Paketfilter ist ausgeschaltet. Nichts wurde geändert.",
    "no_ruleset_loaded": "Die Firewall hat kein Regelwerk geladen. Nichts wurde geändert.",
}


async def s_preflight(op, host):
    basic = op.level == "basic"
    if basic:
        pf = await call(fwapi.preflight_basic, host)
    else:
        pf = await call(fwapi.preflight, host, op.profile["source_iface"], op.profile["test_ip"])
    op.preflight = pf
    if pf.get("status") not in (None, "ok") or not pf.get("supported"):
        if basic:
            codes = [b.get("code") for b in pf.get("blockers") or []]
            text = next((BASIC_BLOCKED[c] for c in codes if c in BASIC_BLOCKED), None) or \
                f"Basisschutz ist auf dieser Firewall gerade nicht möglich ({', '.join(map(str, codes or [pf.get('code')]))}). " \
                "Nichts wurde geändert."
            finish(op, "refused", "not_applied", text, release=True)
            return
        codes = sorted({b.get("code") for b in pf.get("blockers") or []})
        finish(op, "refused", "not_applied", "Vorabprüfung: Abdeckung nicht bestätigt (" + ", ".join(codes or [str(pf.get("code"))]) + ")",
               release=True)
        return
    event(op, "preflight_ok", coverage=pf.get("coverage_fingerprint", "")[:16], warnings=[w.get("code") for w in pf.get("warnings") or []])
    op.state = "arming" if basic else "pretest"


async def s_pretest(op, host):
    r = await call(fwapi.probe_start, host, probe_spec(op, "pre"))
    if r.get("status") != "ok":
        finish(op, "failed", "not_applied", f"Ausgangstest nicht startbar: {r.get('errors') or r.get('detail') or r}", release=True)
        return
    op.probe_job = r["job_id"]
    event(op, "pretest_started", job=r["job_id"])
    op.state = "pretest_wait"


async def wait_probe(op, host):
    r = await call(fwapi.probe_result, host, op.probe_job, PROBE_LONG_POLL)
    if r.get("state") == "done":
        return r["result"]
    if r.get("state") in ("lost", None) or r.get("status") == "not_found":
        return {"overall": "inconclusive", "reason": f"Testlauf auf der Firewall verloren ({r.get('state') or r.get('status')})"}
    started = next((e["t"] for e in reversed(op.events) if e["event"] in ("pretest_started", "posttest_started")), None)
    if started and now() - datetime.fromisoformat(started) > PROBE_WAIT_LIMIT:
        return {"overall": "inconclusive", "reason": "Testlauf hat das Zeitlimit überschritten"}
    return None


async def s_pretest_wait(op, host):
    res = await wait_probe(op, host)
    if res is None:
        return
    op.pretest = res
    if res.get("overall") != "passed":
        outcome = "inconclusive"
        reason = res.get("reason") or "nicht jede Prüfung hat einen schlüssigen Beleg"
        if res.get("overall") == "failed":
            reason = "Ausgangszustand entspricht nicht der angegebenen Ausgangserwartung"
        finish(op, outcome, "not_applied", f"Ausgangstest nicht schlüssig: {reason}. Nichts wurde geändert.", release=True)
        return
    bad = pretest_contradictions(op, res)
    if bad:
        # r7: a probe that must be ANSWERED after the change, while the destination already refuses the connection before it
        # (closed port, nothing listens): no firewall change can fix that, the post-test could only fail. Nothing is applied.
        event(op, "pretest_contradiction", probes=[b["id"] for b in bad])
        reason = "; ".join(
            f"Die Probe „{b['id']}“ erwartet nach der Änderung eine Antwort von {b['dst']}:{b['port']}, "
            "doch das Ziel lehnt die Verbindung schon vorher ab (Port geschlossen oder kein Dienst). Eine Firewall-Änderung "
            "kann das nicht beheben: Ziel oder Probe im Prüfprofil prüfen" for b in bad)
        finish(op, "inconclusive", "not_applied", f"Ausgangstest nicht schlüssig: {reason}. Nichts wurde geändert.", release=True)
        return
    event(op, "pretest_ok", observed={p["id"]: p.get("observed") or p.get("result") for p in res.get("probes", [])})
    op.state = "arming"


def pretest_contradictions(op, res: dict) -> list[dict]:
    """Profile probes with the expectation "answered" afterwards and no stated expectation before, whose baseline
    already shows the destination refusing the connection (a TCP RST / ICMP port unreachable from the destination)."""
    wanted = {p.get("id"): p for p in (op.profile or {}).get("probes", [])
              if p.get("expect") == "answered" and not p.get("expect_before")}
    return [{"id": r["id"], "dst": r.get("dst") or wanted[r["id"]].get("dst"), "port": r.get("port") or wanted[r["id"]].get("port")}
            for r in res.get("probes", []) if r.get("id") in wanted and r.get("result") == "refused"]


def shadow_rule_text(sh: dict) -> str:
    """Beta 1.3: the shadowing rule in German from the plugin's fields (plugin >= 0.1.15); older plugins send only an
    English `name`."""
    r = sh.get("rule") or {}
    if r.get("kind") == "rule":
        where = "Floating" if r.get("floating") else (r.get("interface") or "?")
        return f"die Regel „{r.get('description') or r.get('uuid')}“ (Sequenz {r.get('sequence')}, {where})"
    if r.get("kind") == "automatic_or_legacy":
        return f"eine automatische oder ältere Regel ({(r.get('line') or '')[:120]})"
    return sh.get("name") or "eine andere Regel"


FIRMWARE_BUSY = ("OPNsense installiert oder aktualisiert gerade Pakete auf dieser Firewall. Bitte danach erneut "
                 "starten.")


async def s_arming(op, host):
    from app.services.guarded_change import remote_lock
    change = {k: v for k, v in (op.change or {}).items() if k != "management_path"}
    change = vip_secrets.fill(op.id, change)          # review M5: the database holds "<set>", the secret store the password
    if vip_secrets.missing(change):
        finish(op, "failed", "not_applied", "Das CARP-Passwort dieses Vorgangs liegt nicht mehr vor: bitte neu starten. "
                                            "Nichts wurde geändert.", release=True)
        return
    perspective = {"level": "basic"} if op.level == "basic" else \
        {"iface": op.profile["source_iface"], "test_ip": op.profile["test_ip"]}
    spec = {"op_id": str(op.id), "token_sha256": token_sha256(op.id), "window_s": op.window_seconds,
            "change": change, **perspective,
            "coverage_fingerprint": (op.preflight or {}).get("coverage_fingerprint", ""), "requested_by": op.created_by,
            # Beta 1.5: which installation holds the operation (other installations refuse their writes meanwhile)
            "installation": {"id": await remote_lock.installation_id(), "label": remote_lock.installation_label()}}
    if (op.change or {}).get("management_path") == "ack":
        spec["management_path"] = "ack"          # Beta 2.4: acknowledged at start by the operator
    r = await call(fwapi.arm, host, spec)
    if r.get("code") == "firmware_busy":
        finish(op, "refused", "not_applied", FIRMWARE_BUSY + " Nichts wurde geändert.", release=True)
        return
    if r.get("code") == "management_unprovable":
        event(op, "management_unprovable", detail=r.get("detail"))
        finish(op, "refused", "not_applied", "Die Firewall sieht die Verbindung von OPNexus nicht. Nichts wurde geändert.",
               release=True)
        return
    if r.get("code") == "management_path":
        # plugin 0.1.23 (Beta 2.4): the change concerns the path OPNexus uses to reach the firewall
        event(op, "management_path_refused", problems=r.get("problems"))
        finish(op, "refused", "not_applied",
               "Diese Änderung betrifft den Weg, über den OPNexus die Firewall erreicht ("
               + "; ".join(r.get("problems") or [str(r.get("detail") or "")]) + "). Starte sie erneut mit "
               "„Management-Weg bestätigen“: dann bestätigt OPNexus erst, wenn es die Firewall danach über einen NEUEN "
               "Verbindungsaufbau erreicht – sonst rollt die Firewall an der Frist allein zurück. Nichts wurde geändert.",
               release=True)
        return
    if r.get("code") == "change_shadowed":
        # plugin 0.1.14 (Beta 1.2): another rule decides this traffic before the change could act - refused before
        # anything was applied, with the rule named (instead of applying, failing the post-test and rolling back)
        sh = r.get("shadow") or {}
        who = shadow_rule_text(sh)
        event(op, "change_shadowed", rule=who, position=sh.get("position"), line=sh.get("line"), detail=sh.get("rule"))
        finish(op, "refused", "not_applied",
               f"Die Änderung würde nicht wirken: {who} entscheidet diesen Verkehr "
               f"{'vorher' if sh.get('position') != 'later' else 'danach'}. Nichts wurde geändert.", release=True)
        return
    if r.get("status") != "ok":
        finish(op, "refused" if r.get("code") in ("preflight_stale", "coverage_not_confirmed", "unsupported_firewall",
                                                   "operation_open", "rule_not_found", "no_change",
                                                   "change_outside_scope", "effect_proof_not_possible",
                                                   "pending_changes") else "failed",
               "not_applied", f"Rückrollsicherung nicht aktiviert ({r.get('code')}): {r.get('detail')}. Nichts wurde geändert.",
               release=True)
        return
    fw = r["operation"]
    op.fw_status, op.fw_state = fw, fw.get("state")
    ready = (fw.get("readiness") or {}).get("ready")
    if fw.get("state") != "armed" or not ready:
        # never apply without proven readiness; the firewall marked it arm_failed or it is in an unexpected state
        finish(op, "failed", "not_applied", f"Rückrollsicherung nicht bereit: {(fw.get('readiness') or {}).get('problems')}",
               release=fw.get("state") in FW_FINAL)
        return
    op.deadline_at = datetime.fromtimestamp(fw["deadline_ts"], tz=timezone.utc)
    event(op, "guard_armed", deadline=op.deadline_at.isoformat(), readiness=fw.get("readiness"))
    # review B6R-09: the firewall keeps the CARP password for its rollback itself (0600 file) - OPNexus does not need it
    # any more once the guard is armed, so it does not stay in the database
    from app.services.guarded_change.service import redact_change
    scrubbed = redact_change(op.change or {})
    if scrubbed != (op.change or {}):
        op.change = scrubbed
    # live finding (CP1, 2026-12-10): in a LINKED rollout every firewall must have armed - and so done its own checks
    # of the segment - before ANY of them applies; otherwise the faster one's new CARP VIP already answers ARP while the
    # partner still checks that the address is free, and the partner refuses
    op.state = "linked_armed" if await linked_siblings(op) is not None else "applying"


ARMED_OR_LATER = ("linked_armed", "applying", "posttest", "posttest_wait", "linked_wait", "confirming")


async def s_linked_armed(op, host):
    """Wait until every partner of the linked rollout armed its guard, then apply. Gives up (abort: nothing applied here)
    when the window gets too short."""
    sibs = await linked_siblings(op) or []
    if all(s_["state"] in ARMED_OR_LATER or (s_["state"] == "done" and s_["outcome"] == "confirmed") for s_ in sibs):
        event(op, "linked_all_armed", partners=[s_["host"] for s_ in sibs])
        op.state = "applying"
        return
    left = (op.deadline_at - now()).total_seconds() if op.deadline_at else 0
    if left < LINKED_MIN_LEFT + RETEST_MIN_LEFT:
        event(op, "linked_gave_up", reason="partners did not arm in time")
        op.intended_outcome = "failed"
        op.message = "Verbundener Vorgang: nicht alle Partner wurden rechtzeitig scharf – nichts angewendet."
        op.resume_state, op.state = "linked_armed", "aborting"
        return
    if not any(e.get("event") == "linked_arm_waiting" for e in op.events or []):
        event(op, "linked_arm_waiting", partners=[s_["host"] for s_ in sibs if s_["state"] not in ARMED_OR_LATER])


EFFECT_REASONS = (            # the plugin's English proof reasons -> German sentence (translated again in the UI)
    ("rule not in the loaded ruleset", "Änderung nicht angewendet: Die Regel steht nicht im geladenen Regelwerk der Firewall."),
    ("rule still in the loaded ruleset", "Änderung nicht angewendet: Die gelöschte Regel steht noch im geladenen Regelwerk der Firewall."),
    ("rule still in the configuration", "Änderung nicht angewendet: Die gelöschte Regel steht noch in der Konfiguration der Firewall."),
    ("rule order in the active ruleset differs", "Änderung nicht angewendet: Die Reihenfolge im aktiven Regelwerk weicht von der Konfiguration ab."),
    ("active rule representation differs", "Änderung nicht angewendet: Die aktive Regel in der Firewall weicht von der gespeicherten ab."),
    ("active rule representation not recognised", "Änderung nicht angewendet: Die aktive Regel in der Firewall ließ sich nicht eindeutig lesen."),
    ("shadowed:", "Änderung nicht angewendet: Eine andere Regel entscheidet diesen Verkehr vor oder nach der geänderten Regel."),
)


def effect_refusal_text(proof: dict | None) -> str | None:
    """Readable German text for an apply that the firewall refused with effect_not_proven (r7: no raw code, no Python list,
    no English detail of the plugin in the message; the full proof stays in the event log)."""
    proof = proof or {}
    diffs = (proof.get("saved") or {}).get("differences") or {}
    if isinstance(diffs, dict) and diffs:
        names = sorted(diffs)
        if len(names) == 1 and isinstance(diffs[names[0]], dict):
            d = diffs[names[0]]
            return (f"Änderung nicht angewendet: Die Firewall hat nicht gespeichert, was angefordert war (Feld „{names[0]}“: angefordert „{d.get('requested')}“, gespeichert „{d.get('saved')}“).")
        return f"Änderung nicht angewendet: Die Firewall hat nicht gespeichert, was angefordert war (Felder: {', '.join(names)})."
    reason = str(proof.get("reason") or "")
    for key, text in EFFECT_REASONS:
        if reason.startswith(key):
            return text
    return "Änderung nicht angewendet: Die Wirkung der Änderung ließ sich nicht nachweisen."


async def s_applying(op, host):
    # Beta 2.4 (MP3): an answer after the deadline is worthless (the firewall rolls back by itself) - do not sit in
    # "applying" for the full apply timeout when the change cut the management path
    left = _seconds_left(op)
    timeout = max(45.0, min(180.0, (left or 180.0) + 15.0))
    if management_switch(op, host):
        timeout = min(timeout, 60.0)          # Beta 2.3: the answer leaves from the address the change removes
    r = await call(fwapi.apply, host, str(op.id), token_for(op.id), timeout)
    if r.get("status") != "ok":
        code = r.get("code")
        if code in ("preflight_stale", "window_too_short", "window_over", "guard_not_ready", "apply_failed", "bad_state",
                    "config_locked", "changed_since_arm", "effect_not_proven", "firmware_busy", "unsupported_firewall",
                    "ha_sync_unknown", "ha_sync_changed", "pending_changes"):
            if code == "effect_not_proven":
                event(op, "effect_not_proven", proof=r.get("proof"), firewall_state=r.get("state"))
                op.intended_outcome = "failed"
            st = await call(fwapi.status, host, str(op.id))
            text = effect_refusal_text(r.get("proof")) if code == "effect_not_proven" else \
                FIRMWARE_BUSY if code == "firmware_busy" else None
            outcome = "refused" if code in ("preflight_stale", "firmware_busy") else "failed"
            await map_final(op, st.get("operation") or {}, text or f"Änderung nicht angewendet ({code}): {r.get('detail')}",
                            default_outcome=outcome)
            if op.state != "done":          # still armed: end it without waiting for the deadline
                op.intended_outcome, op.message = outcome, text or op.message
                op.resume_state, op.state = "applying", "aborting"
            return
        raise Unreachable(f"apply: {code} {r.get('detail')}")
    fw = r["operation"]
    op.fw_status, op.fw_state = fw, fw.get("state")
    if fw.get("state") in FW_FINAL:
        await map_final(op, fw, "Frist endete während der Anwendung")
        return
    if fw.get("state") != "applied":
        op.resume_state, op.state = "applying", "reconciling"
        return
    op.change_state = "active_unconfirmed"
    proof = fw.get("effect_proof") or {}
    event(op, "effect_proof", ok=proof.get("ok"), saved=(proof.get("saved") or {}).get("ok"),
          active=(proof.get("active") or {}).get("ok"), reason=proof.get("reason"),
          checked=(proof.get("active") or {}).get("checked"))
    if not proof.get("ok"):
        # r6: never go on (and never confirm) without the firewall's effect proof - also against a plugin without it
        op.intended_outcome = "failed"
        op.message = "Wirksamkeit der Änderung nicht nachgewiesen" + (f": {proof.get('reason')}" if proof.get("reason")
                                                                       else " (Plugin ohne Wirksamkeitsnachweis?)")
        op.resume_state, op.state = "applying", "aborting"
        return
    event(op, "applied", uuid=fw.get("uuid"), pf_visible=fw.get("pf_visible"),
          pf_rules=[e.get("pf_rules") for e in fw.get("events", []) if e.get("event") == "pf_reloaded"][-1:])
    if not fw.get("pf_visible"):
        op.intended_outcome = "failed"
        op.message = "Änderung steht in der Konfiguration, ist im aktiven Regelwerk aber nicht nachweisbar"
        op.resume_state, op.state = "applying", "aborting"
        return
    if op.level == "basic":
        op.state = "confirming" if (op.profile or {}).get("auto_keep") else "awaiting_keep"
        return
    op.state = "posttest"


# ------------------------------------------------------------------ basic protection

async def s_awaiting_keep(op, host):
    """The change is live and unconfirmed until a person presses "keep" (service.request_keep). Only the firewall's journal
    is read: nothing is written from here and nothing is ever confirmed from here."""
    r = await call(fwapi.status, host, str(op.id))
    if r.get("status") != "ok":
        if r.get("code") == "unknown_operation":
            op.resume_state, op.state = "awaiting_keep", "reconciling"
            return
        raise Unreachable(f"status: {r.get('code')}")
    fw = r["operation"]
    op.fw_status, op.fw_state = fw, fw.get("state")
    if fw.get("state") in FW_FINAL:
        await map_final(op, fw, "")
    elif fw.get("state") != "applied":
        op.resume_state, op.state = "awaiting_keep", "reconciling"


def note_probe(op, ok: bool, probe: dict) -> None:
    """One "management_check" event per change of the answer, not one per attempt (the attempts repeat every few seconds)."""
    last = next((e for e in reversed(op.events or []) if e.get("event") == "management_check"), None)
    why = probe.get("why") or probe.get("error")
    if last is not None and last.get("ok") is ok and ((last.get("probe") or {}).get("why")
                                                      or (last.get("probe") or {}).get("error")) == why:
        return
    event(op, "management_check", phase="before confirm", ok=ok, probe=probe)


def kept_text(op) -> str:
    """Never "tests passed": basic protection has proven the access and nothing else."""
    if keep_request(op) is None and (op.profile or {}).get("auto_keep"):
        return "Übernommen. Nur Zugang geprüft."
    return "Übernommen. Zugang geprüft."


async def confirm_basic(op, host):
    """After "keep" (or auto_keep): prove over a NEW connection that OPNexus still reaches the firewall (mgmtprobe), then
    confirm exactly the ruleset that probe saw. Until that works nothing is confirmed and the firewall rolls back at its
    deadline."""
    if keep_request(op) is None and not (op.profile or {}).get("auto_keep"):
        op.state = "awaiting_keep"
        return
    r = await call(fwapi.mgmt_probe, host, str(op.id))
    if r.get("status") != "ok":
        if r.get("code") in ("deadline_passed", "bad_state", "unknown_operation"):
            op.resume_state, op.state = "confirming", "reconciling"
        else:
            note_probe(op, False, {"error": str(r.get("detail") or r.get("code"))[:200]})
        return
    p = r.get("probe") or {}
    proven = p.get("created_after_apply") is True and bool(p.get("ruleset_fp"))
    note_probe(op, proven, {"peer": p.get("peer"), "age_s": (p.get("state") or {}).get("age_s"),
                            "since_apply_s": p.get("since_apply_s"), "created_after_apply": p.get("created_after_apply"),
                            "why": p.get("why")})
    if not proven:
        return                      # e.g. less than one second since the change was loaded: a new connection next turn
    async with SessionLocal() as db:
        await ensure_current(db, op)          # "undo" may have been pressed while the probe was running
    r = await call(fwapi.confirm, host, str(op.id), token_for(op.id), p["ruleset_fp"])
    if r.get("status") == "ok":
        fw = r["operation"]
        op.fw_status, op.fw_state = fw, fw.get("state")
        if fw.get("state") == "confirmed":
            finish(op, "confirmed", "confirmed", kept_text(op), release=True)
            warn_sync_held(op, fw)
        else:
            op.resume_state, op.state = "confirming", "reconciling"
        return
    code = r.get("code")
    event(op, "confirm_refused", code=code, detail=r.get("detail"))
    if code in ("management_path_unproven", "ruleset_changed"):
        return                      # probe again (until the deadline)
    if code in ("deadline_passed", "bad_state", "unknown_operation"):
        op.resume_state, op.state = "confirming", "reconciling"
        return
    op.intended_outcome = "conflict" if code == "object_changed" else "failed" if code == "effect_not_proven" else "inconclusive"
    op.message = f"Bestätigung verweigert ({code}): {r.get('detail')}"
    op.resume_state, op.state = "confirming", "aborting"


def basic_after_apply(op, fw: dict) -> None:
    """The firewall says "applied" after the connection was lost: wait for "keep" again, go on confirming, or roll back."""
    proof = fw.get("effect_proof") or {}
    if op.resume_state == "aborting":
        op.state = "aborting"
        return
    if not proof.get("ok") or not fw.get("pf_visible"):
        op.intended_outcome = "failed"
        op.message = "Wirksamkeit der Änderung nicht nachgewiesen"
        op.state = "aborting"
        return
    if keep_request(op) is None and not (op.profile or {}).get("auto_keep"):
        op.state = "awaiting_keep"
    elif (_seconds_left(op) or 0) > 15:
        op.state = "confirming"
    else:
        op.intended_outcome = op.intended_outcome or "inconclusive"
        op.message = op.message or "Ausgang nach Verbindungsverlust nicht nachweisbar; Änderung wird zurückgerollt"
        op.state = "aborting"


async def management_ok(op, host, phase) -> bool:
    """Mandatory condition besides the tests: OPNexus reaches the firewall's API on a FRESH connection (every request
    of opnsense_client opens a new one) and the plugin answers. Beta 2.4 (plugin >= 0.1.23), before confirming: the
    management probe - the firewall shows that the pf state of the probe's own connection was created AFTER the
    change (admitted by the new ruleset over the new routes/tunnel); without that, no confirmation."""
    try:
        cap = await fwapi.info(host)
        ok = cap.get("status") == "ok"
    except client.OpnsenseAPIError as exc:
        ok, cap = False, {"error": str(exc)[:200]}
    extra = {}
    if ok and phase == "before confirm" and cap.get("management_probe"):
        try:
            r = await fwapi.mgmt_probe(host, str(op.id))
            p = r.get("probe") or {}
            ok = r.get("status") == "ok" and p.get("created_after_apply") is True
            extra = {"probe": {"peer": p.get("peer"), "age_s": (p.get("state") or {}).get("age_s"),
                               "since_apply_s": p.get("since_apply_s"), "created_after_apply": p.get("created_after_apply"),
                               "why": p.get("why") or r.get("detail")}}
        except client.OpnsenseAPIError as exc:
            ok, extra = False, {"probe": {"error": str(exc)[:200]}}
    event(op, "management_check", phase=phase, ok=ok, **extra)
    return ok


async def s_posttest(op, host):
    left = _seconds_left(op)
    if left is not None and left < POSTTEST_MIN_LEFT:
        # R6-01 (found by the r5 soak, cycle 11): after a backend outage the engine resumed in `posttest` with the window
        # already over and started a test client that outlived the operation. No test without time to use its result:
        # the firewall rolls back by itself; read its journal instead.
        event(op, "posttest_skipped", reason="window (almost) over", seconds_left=round(left, 1))
        op.intended_outcome = op.intended_outcome or "inconclusive"
        op.message = op.message or "Nachtest nicht mehr möglich: Frist (fast) abgelaufen"
        op.resume_state, op.state = "posttest", ("reconciling" if left <= 0 else "aborting")
        return
    if not await management_ok(op, host, "before post-tests"):
        raise Unreachable("management check failed")
    r = await call(fwapi.probe_start, host, probe_spec(op, "post"))
    if r.get("status") != "ok":
        op.intended_outcome = "failed"
        op.message = f"Nachtest nicht startbar: {r.get('errors') or r.get('detail')}"
        op.resume_state, op.state = "posttest", "aborting"
        return
    op.probe_job = r["job_id"]
    derived, why = behaviour_probe(op)
    explicit = any(p.get("expect_rule") == CHANGED_RULE for p in (op.profile or {}).get("probes") or [])
    event(op, "posttest_started", job=r["job_id"],
          behaviour_test="derived" if derived else ("profile" if explicit else "none"), behaviour_reason=why)
    op.state = "posttest_wait"


async def s_posttest_wait(op, host):
    res = await wait_probe(op, host)
    if res is None:
        return
    op.posttest = res
    overall = res.get("overall")
    if overall == "passed":
        event(op, "posttest_passed")
        op.state = "linked_wait" if await linked_siblings(op) is not None else "confirming"
        return
    op.intended_outcome = "failed" if overall == "failed" else "inconclusive"
    op.message = ("Nachtest fehlgeschlagen" if overall == "failed" else "Nachtest nicht schlüssig") + \
        (f": {res.get('reason')}" if res.get("reason") else "")
    event(op, "posttest_not_passed", overall=overall, reason=res.get("reason"))
    op.resume_state, op.state = "posttest_wait", "aborting"


async def linked_siblings(op) -> list[dict] | None:
    """B5.5: the other operations of a LINKED rollout (fresh read), None when the operation is not linked. One entry per
    partner STEP of the rollout: a partner without an operation row is "missing", never silently left out (review H2:
    all([]) was true, so an operation whose partner did not exist armed, applied and confirmed alone)."""
    if not op.rollout_id:
        return None
    async with SessionLocal() as db:
        ro = await db.get(GuardedChangeRollout, op.rollout_id)
        if ro is None or getattr(ro, "mode", "sequential") != "linked":
            return None
        rows = (await db.scalars(select(GuardedChangeOperation).where(GuardedChangeOperation.rollout_id == op.rollout_id,
                                                                   GuardedChangeOperation.id != op.id))).all()
        out = [{"id": str(r.id), "host": r.host_name, "host_id": r.host_id, "state": r.state, "outcome": r.outcome,
                "fw_status": r.fw_status or {}, "change": r.change or {}} for r in rows]
        have = {r.rollout_step for r in rows} | {op.rollout_step}
        out += [{"id": "", "host": f"(Schritt {i + 1})", "host_id": None, "state": "missing", "outcome": None,
                 "fw_status": {}, "change": {}} for i in range(len(ro.steps or [])) if i not in have]
        return out


def partner_failed(sibs: list[dict] | None) -> dict | None:
    for s_ in sibs or []:
        if s_["state"] == "aborting" or (s_["state"] == "done" and s_["outcome"] != "confirmed"):
            return s_
    return None


def _carp_dwell(change_list: list[dict]) -> float:
    """How long "exactly one MASTER" must hold before anybody confirms: two CARP master-down intervals (3 x advbase + 1 s
    each) of the slowest new VIP. A node that has just been applied starts as BACKUP and turns MASTER only when its
    master-down timer runs out - one look could catch that transient (found live: CP3, 2026-12-08)."""
    advbases = []
    for change in change_list:
        parts = change.get("parts") if change.get("type") == "changeset" else [change]
        for p in parts or []:
            if p.get("type") == "vip" and (p.get("vip") or {}).get("mode") == "carp":
                try:
                    advbases.append(int((p.get("vip") or {}).get("advbase") or 1))
                except ValueError:
                    advbases.append(1)
    return 2 * (3 * max(advbases or [1]) + 1)


async def _fresh_partner_status(sibs: list[dict]) -> list[dict]:
    """The partners' LIVE view (read-only status call to each partner firewall), not the copy stored with their row."""
    out = []
    async with SessionLocal() as db:
        for s_ in sibs:
            fresh = dict(s_, fw_status={})                       # unknown unless the partner answers now
            h = await db.get(OpnsenseHost, s_["host_id"]) if s_.get("host_id") else None
            if h is not None:
                try:
                    r = await fwapi.status(h, s_["id"])
                    if r.get("status") == "ok":
                        fresh["fw_status"] = r["operation"]
                except Exception:  # noqa: BLE001 - an unreachable partner is "not known", never "BACKUP"
                    pass
            out.append(fresh)
    return out


def _carp_vhids(change: dict) -> list[str]:
    parts = change.get("parts") if change.get("type") == "changeset" else [change]
    return [str(p["vip"]["vhid"]) for p in parts or [] if p.get("type") == "vip" and p.get("op") == "add"
            and (p.get("vip") or {}).get("mode") == "carp" and (p.get("vip") or {}).get("vhid")]


def _carp_states(fw_status: dict) -> dict:
    """{vhid: state} the firewall reported last (comparison of the open operation; parts of a change set included)."""
    cmp = fw_status.get("comparison") or {}
    out = {k: v["state"] for k, v in (cmp.get("carp") or {}).items() if (v or {}).get("state")}
    for part in cmp.get("parts") or []:
        out.update({k: v["state"] for k, v in (part.get("carp") or {}).items() if (v or {}).get("state")})
    return out


def _carp_pass_rule(fw_status: dict):
    """B5.5: the firewall's hint whether its loaded ruleset lets CARP advertisements in (None = unknown)."""
    cmp = fw_status.get("comparison") or {}
    vals = [cmp.get("carp_pass_rule")] + [p.get("carp_pass_rule") for p in cmp.get("parts") or []]
    vals = [v for v in vals if v is not None]
    return None if not vals else all(vals)


def carp_pair_problem(op, sibs: list[dict]) -> str | None:
    """B5.5: for every new CARP VHID of the linked operation exactly one firewall is MASTER, the others BACKUP."""
    members = [{"host": op.host_name, "change": op.change or {}, "fw_status": op.fw_status or {}}] + sibs
    vhids = sorted({v for m in members for v in _carp_vhids(m["change"])})
    for vhid in vhids:
        states = {m["host"]: _carp_states(m["fw_status"]).get(vhid) for m in members if vhid in _carp_vhids(m["change"])}
        if any(st is None for st in states.values()):
            return f"VHID {vhid}: CARP-Zustand noch nicht von allen Firewalls bekannt ({states})"
        masters = [h for h, st in states.items() if st == "MASTER"]
        if len(masters) != 1 or any(st not in ("MASTER", "BACKUP") for st in states.values()):
            blocked = sorted(m["host"] for m in members if _carp_pass_rule(m["fw_status"]) is False)
            hint = (f" – auf {', '.join(blocked)} lässt das Regelwerk keine CARP-Ankündigungen herein (pass-Regel für CARP "
                    "auf der Schnittstelle fehlt)") if blocked else ""
            return f"VHID {vhid}: nicht genau ein MASTER ({', '.join(f'{h}: {st}' for h, st in sorted(states.items()))}){hint}"
    return None


async def s_linked_wait(op, host):
    """B5.5: post-tests passed here - wait until every partner of the linked rollout got as far, then confirm all. CARP:
    exactly one MASTER per new VHID (the firewall's live view). Too little window left: roll back (all of them)."""
    sibs = await linked_siblings(op) or []
    left = _seconds_left(op)
    ready = all(s_["state"] in ("linked_wait", "confirming") or (s_["state"] == "done" and s_["outcome"] == "confirmed")
                for s_ in sibs)
    problem = None if ready else "nicht alle Partner sind so weit"
    carp = bool(_carp_vhids(op.change or {}))
    if ready and carp:
        r = await call(fwapi.status, host, str(op.id))          # live CARP state of this node (comparison of the open op)
        if r.get("status") == "ok":
            op.fw_status, op.fw_state = r["operation"], r["operation"].get("state")
        problem = carp_pair_problem(op, await _fresh_partner_status(sibs))
    if problem is None and carp:
        # one MASTER per VHID must HOLD for the dwell time (both nodes read live each time), not just be seen once
        last = next((e for e in reversed(op.events or []) if e.get("event") in ("linked_carp_ok", "linked_waiting")), None)
        dwell = _carp_dwell([op.change or {}] + [s_["change"] for s_ in sibs])
        if last is None or last.get("event") != "linked_carp_ok":
            event(op, "linked_carp_ok", dwell_s=dwell)
            return
        since = (now() - datetime.fromisoformat(last["t"])).total_seconds()
        if since < dwell:
            return
    if problem is None:
        event(op, "linked_ready", partners=[s_["host"] for s_ in sibs])
        op.state = "confirming"
        return
    if left is not None and left < LINKED_MIN_LEFT:
        op.intended_outcome = "failed"
        op.message = f"Verbundener Vorgang nicht bestätigt: {problem} – alle Firewalls werden zurückgebaut."
        event(op, "linked_gave_up", reason=problem)
        op.resume_state, op.state = "linked_wait", "aborting"
        return
    last = next((e for e in reversed(op.events or []) if e.get("event") in ("linked_carp_ok", "linked_waiting")), None)
    if last is None or last.get("event") != "linked_waiting" or last.get("reason") != problem:
        event(op, "linked_waiting", reason=problem)          # also resets a running CARP dwell


async def s_confirming(op, host):
    if not ((op.fw_status or {}).get("effect_proof") or {}).get("ok"):
        op.intended_outcome = "failed"
        op.message = "Keine Bestätigung ohne Wirksamkeitsnachweis"
        op.resume_state, op.state = "confirming", "aborting"
        return
    if op.level == "basic":
        await confirm_basic(op, host)
        return
    if not await management_ok(op, host, "before confirm"):
        raise Unreachable("management check failed before confirm")
    # B5.5 review: a linked partner may have failed after this operation left linked_wait - look again right before the
    # confirmation (the confirmations are separate calls; this keeps the "split" window to one call)
    sibs = await linked_siblings(op)
    if sibs is not None:
        bad = partner_failed(sibs) or next((s_ for s_ in sibs if s_["state"] == "missing"), None)
        if bad:
            event(op, "linked_partner_failed", partner=bad["host"], outcome=bad["outcome"], state=bad["state"], phase="before confirm")
            op.intended_outcome = "failed"
            op.message = (f"Verbundener Vorgang: Partner {bad['host']} endete mit „{bad['outcome'] or bad['state']}“ – "
                          "alle Firewalls werden zurückgebaut.")
            op.resume_state, op.state = "confirming", "aborting"
            return
    fp = (op.posttest or {}).get("ruleset_fingerprint_end")
    r = await call(fwapi.confirm, host, str(op.id), token_for(op.id), fp or "")
    if r.get("status") == "ok":
        fw = r["operation"]
        op.fw_status, op.fw_state = fw, fw.get("state")
        if fw.get("state") == "confirmed":
            finish(op, "confirmed", "confirmed", "Nachtests bestanden, Änderung auf der Firewall bestätigt.", release=True)
            warn_sync_held(op, fw)
        else:
            op.resume_state, op.state = "confirming", "reconciling"
        return
    code = r.get("code")
    event(op, "confirm_refused", code=code, detail=r.get("detail"))
    left = _seconds_left(op) or 0
    if code == "ruleset_changed" and op.retests < 1 and left > RETEST_MIN_LEFT:
        op.retests += 1
        event(op, "retest", reason="ruleset changed after the post-tests (foreign change?)")
        op.state = "posttest"
        return
    if code in ("deadline_passed", "bad_state", "unknown_operation"):
        op.resume_state, op.state = "confirming", "reconciling"
        return
    if code == "management_path_unproven":
        # Beta 2.4: the firewall has no management probe on a new connection yet - prove the path again (until the
        # deadline; without it the firewall rolls back by itself)
        raise Unreachable("management path not proven on a new connection")
    op.intended_outcome = "conflict" if code == "object_changed" else "failed" if code == "effect_not_proven" else "inconclusive"
    op.message = f"Bestätigung verweigert ({code}): {r.get('detail')}"
    op.resume_state, op.state = "confirming", "aborting"


async def s_aborting(op, host):
    r = await call(fwapi.abort, host, str(op.id), token_for(op.id), op.message or op.intended_outcome or "abort")
    if r.get("status") != "ok":
        if r.get("code") == "unknown_operation" and op.change_state == "not_applied":
            finish(op, op.intended_outcome or "failed", "not_applied", op.message or "abgebrochen", release=True)
            return
        raise Unreachable(f"abort: {r.get('code')} {r.get('detail')}")
    await map_final(op, r["operation"], op.message or "")


async def s_reconciling(op, host):
    r = await call(fwapi.status, host, str(op.id))
    if r.get("status") != "ok":
        if r.get("code") == "unknown_operation":
            if op.resume_state == "arming":         # the arm request never arrived: arm again (idempotent)
                op.state = "arming"
                return
            finish(op, "failed", "unknown", "Firewall kennt den Vorgang nicht (Journal verloren?). Manuell prüfen.",
                   release=False)
            return
        raise Unreachable(f"status: {r.get('code')}")
    fw = r["operation"]
    op.fw_status, op.fw_state = fw, fw.get("state")
    st = fw.get("state")
    event(op, "reconciled", firewall_state=st, came_from=op.resume_state)
    note_unknown_change(op, fw)
    if st in FW_FINAL:
        await map_final(op, fw, op.message or "")
        return
    if st == "armed":
        op.deadline_at = datetime.fromtimestamp(fw["deadline_ts"], tz=timezone.utc)
        if op.resume_state in ("arming", "linked_armed") and await linked_siblings(op) is not None:
            op.state = "linked_armed"       # review M4: a lost arm answer must not let one firewall of a pair apply alone
        else:
            op.state = "applying" if op.resume_state in ("arming", "applying") else "aborting"
        return
    if st == "applied":
        op.change_state = "active_unconfirmed"
        if op.level == "basic":
            basic_after_apply(op, fw)
            return
        if op.resume_state == "confirming" and (op.posttest or {}).get("overall") == "passed" and (_seconds_left(op) or 0) > 15:
            op.state = "confirming"               # confirm may not have arrived; the fingerprint check guards it
        elif op.resume_state == "linked_wait" and (op.posttest or {}).get("overall") == "passed" and (_seconds_left(op) or 0) > 15:
            # review M4: one lost answer while waiting for the partner is no reason to roll the pair back. The partner
            # and (CARP) the dwell time are checked again from the start before anybody confirms.
            event(op, "linked_waiting", reason="Verbindung zu dieser Firewall war unterbrochen: die Partner werden erneut geprüft")
            op.state = "linked_wait"
        elif op.resume_state in ("applying", "posttest", "posttest_wait") and (_seconds_left(op) or 0) > RETEST_MIN_LEFT:
            op.state = "posttest"                 # tests were interrupted: test again, never assume a result
        elif op.resume_state == "aborting":
            op.state = "aborting"
        else:
            op.intended_outcome = op.intended_outcome or "inconclusive"
            op.message = op.message or "Ausgang nach Verbindungsverlust nicht nachweisbar; Änderung wird zurückgerollt"
            op.state = "aborting"
        return
    # applying / rollback_failed: the firewall is still working on it; ask again next tick


MANUAL_DE = {
    "conflict": "Jemand hat die Regel während der Frist geändert. Guarded Change hat NICHTS zurückgenommen (alles oder nichts). "
                "Vergleiche die drei Spalten, entscheide in OPNsense (Firewall ▸ Regeln), welche Werte gelten, wende den "
                "Filter an und quittiere den Konflikt hier.",
    "neutralized": "Die neue Regel von Guarded Change wurde von jemand anderem bearbeitet. Sie wurde DEAKTIVIERT (nicht gelöscht), "
                   "damit die fremde Bearbeitung erhalten bleibt. Lösche oder aktiviere sie bewusst in OPNsense und quittiere hier.",
    "failed": "Der Rückbau konnte nicht abgeschlossen oder nicht nachgewiesen werden. Die unbestätigte Änderung kann noch aktiv "
              "sein. Stelle die Ausgangswerte (Vergleich) von Hand in OPNsense her, wende den Filter an, prüfe und quittiere hier.",
}


MANUAL_DE_ALIAS = {
    "conflict": "Jemand hat den Alias während der Frist geändert oder gelöscht. Guarded Change hat NICHTS zurückgenommen. "
                "Vergleiche den Inhalt (vorher / Guarded Change / jetzt), entscheide in OPNsense (Firewall ▸ Aliase), welcher "
                "Inhalt gilt, wende ihn an und löse den Konflikt hier auf.",
}


SYNC_HELD = (" ACHTUNG: Die HA-Synchronisation dieser Firewall ist noch ausgeschaltet (Guarded Change konnte sie nicht "
             "zurückstellen). Prüfe System ▸ Hochverfügbarkeit.")


def warn_sync_held(op, fw: dict) -> None:
    """Review M1: the plugin holds the HA sync back for the window; "confirmed" must not look all green while it is off."""
    if not fw.get("sync_hold_active") or SYNC_HELD in (op.message or ""):
        return
    op.message = (op.message or "") + SYNC_HELD
    event(op, "ha_sync_not_restored", target=(fw.get("sync_hold") or {}).get("target"))


def basic_undone_text(op, reason: str) -> str:
    if reason == "aborted":
        return "Gestoppt und zurückgenommen. Deine Firewall läuft wie vorher."
    if keep_request(op) is not None or (op.profile or {}).get("auto_keep"):
        return "Der Zugang ließ sich nach der Änderung nicht nachweisen: die Firewall hat sie selbst zurückgenommen."
    if any(e.get("event") == "phase" and e.get("to") == "awaiting_keep" for e in op.events or []):
        return "Nicht „Behalten“ gedrückt: die Firewall hat die Änderung selbst zurückgenommen."
    return "Die Änderung war nicht bestätigt: die Firewall hat sie selbst zurückgenommen."


async def map_final(op, fw: dict, message: str, default_outcome: str | None = None) -> None:
    """Classify the firewall's final journal state."""
    st = fw.get("state")
    op.fw_status, op.fw_state = fw or op.fw_status, st or op.fw_state
    if st not in FW_FINAL:
        return
    if not fw.get("final", True):
        # 0.1.6 (review F9): rolled back at boot, pf not verified yet -> not done, lock kept; ask again
        if not any(e["event"] == "waiting_pf_verification" for e in op.events[-5:]):
            event(op, "waiting_pf_verification", firewall_state=st)
        if op.state not in ("reconciling", "overdue", "released"):
            op.resume_state, op.state = op.state, "reconciling"
        return
    reason = fw.get("rollback_reason")
    if st == "confirmed":
        finish(op, "confirmed", "confirmed", kept_text(op) if op.level == "basic" else "Änderung auf der Firewall bestätigt.",
               release=True)
        warn_sync_held(op, fw)
    elif st in ("rolled_back", "rolled_back_merged"):
        why = {"reboot": "Firewall-Neustart während der Frist: Änderung beim Booten zurückgerollt, Vorgang beendet "
                         "(keine erneute Anwendung).",
               "deadline": "Frist ohne Bestätigung abgelaufen: Firewall hat lokal zurückgerollt.",
               "aborted": "Lokal zurückgerollt.",
               "package": "Guarded-Change-Paket wurde während der Frist aktualisiert oder entfernt: die Firewall hat vorher "
                          "zurückgerollt (keine erneute Anwendung).",
               "effect_not_proven": "Die Firewall hat sofort lokal zurückgerollt und den Rückbau geprüft."}.get(reason, "Zurückgerollt.")
        if op.level == "basic" and reason in ("deadline", "aborted"):
            why = basic_undone_text(op, reason)          # a rollback is the protection working, not a failure
        if st == "rolled_back_merged":
            why += " Fremde kosmetische/Audit-Änderungen an der Regel wurden beibehalten (siehe Vergleich)."
        intended = op.intended_outcome if op.intended_outcome in ("failed", "inconclusive", "conflict") else None
        outcome = intended if intended and reason in ("aborted", "effect_not_proven") else "rolled_back"
        if outcome == "conflict":
            outcome = "rolled_back"
        # two sentences, not one glued with a dash: each is also translated on its own
        finish(op, outcome, "rolled_back", " ".join(([message if message.endswith((".", "!", "?")) else message + "."] if message else []) + [why]),
               release=True)
    elif st == "expired_unapplied":
        finish(op, default_outcome or op.intended_outcome or "failed", "not_applied",
               (message or "Vorgang ohne Änderung beendet.") + " Nichts wurde geändert.", release=True)
    elif st in ("apply_failed", "arm_failed"):
        finish(op, default_outcome or "failed", "not_applied", message or f"Firewall: {st}. Nichts wurde geändert.", release=True)
    elif st in ("conflict", "neutralized"):
        cmp = fw.get("comparison") or {}
        active = str(cmp.get("change_active_in_config", ""))
        cs = "conflict_active" if active.startswith(("ACTIVE", "PARTIAL")) else "conflict_inactive"
        if (op.change or {}).get("type") == "changeset":     # B5.3
            finish(op, "conflict", cs, "Konflikt: Ein Objekt des Änderungspakets wurde während der Frist von anderer Stelle "
                   "geändert. Guarded Change hat alle anderen Teile zurückgebaut und fremde Änderungen nicht überschrieben. "
                   "Vergleiche die Teile, entscheide in OPNsense, welche Werte gelten, wende sie an und löse den Konflikt "
                   "hier auf.", release=False)
        elif (op.change or {}).get("type") == "vlan_interface":
            finish(op, "conflict", cs, "Konflikt: Das neue VLAN-Netz wurde während der Frist von anderer Stelle geändert (oder es "
                   "wurden Regeln darauf angelegt). Guarded Change hat nichts entfernt. Entscheide in OPNsense (Schnittstellen ▸ "
                   "Zuweisungen / Geräte ▸ VLAN), ob es bleibt, und löse den Konflikt hier auf.", release=False)
        elif (op.change or {}).get("type") == "vip":           # B5.5
            finish(op, "conflict", cs, "Konflikt: Die virtuelle IP wurde während der Frist von anderer Stelle geändert. "
                   "Guarded Change hat fremde Änderungen nicht überschrieben. Vergleiche die Spalten, entscheide in OPNsense "
                   "(Schnittstellen ▸ Virtuelle IPs), welche Werte gelten, wende sie an und löse den Konflikt hier auf.", release=False)
        elif (op.change or {}).get("type") == "gateway":       # B5.4
            finish(op, "conflict", cs, "Konflikt: Das Gateway wurde während der Frist von anderer Stelle geändert. "
                   "Guarded Change hat fremde Änderungen nicht überschrieben. Vergleiche die Spalten, entscheide in OPNsense "
                   "(System ▸ Gateways), welche Werte gelten, wende sie an und löse den Konflikt hier auf.", release=False)
        elif (op.change or {}).get("type") == "route":         # Beta 2.1
            finish(op, "conflict", cs, "Konflikt: Die statische Route wurde während der Frist von anderer Stelle geändert. "
                   "Guarded Change hat fremde Änderungen nicht überschrieben. Vergleiche die Spalten, entscheide in OPNsense "
                   "(System ▸ Routen), welche Werte gelten, wende sie an und löse den Konflikt hier auf.", release=False)
        elif (op.change or {}).get("type") == "interface_ip":   # Beta 2.3
            finish(op, "conflict", cs, "Konflikt: Die Adresse der Schnittstelle wurde während der Frist von anderer Stelle "
                   "geändert. Guarded Change hat fremde Änderungen nicht überschrieben. Vergleiche die Spalten, entscheide in "
                   "OPNsense (Schnittstellen), welche Adresse gilt, wende sie an und löse den Konflikt hier auf.", release=False)
        elif (op.change or {}).get("type") == "wireguard_peer":   # Beta 2.2
            finish(op, "conflict", cs, "Konflikt: Der WireGuard-Peer wurde während der Frist von anderer Stelle geändert. "
                   "Guarded Change hat fremde Änderungen nicht überschrieben. Vergleiche die Spalten, entscheide in OPNsense "
                   "(VPN ▸ WireGuard ▸ Peers), welche Werte gelten, wende sie an und löse den Konflikt hier auf.", release=False)
        elif (op.change or {}).get("type") == "alias":         # Beta 1.4: say what was changed
            finish(op, "conflict", cs, "Konflikt: Der Alias wurde während der Frist von anderer Stelle geändert. "
                   "Guarded Change hat fremde Änderungen nicht überschrieben. " + MANUAL_DE_ALIAS["conflict"], release=False)
        else:
            finish(op, "conflict", cs, "Konflikt: Die Regel wurde während der Frist von anderer Stelle geändert. "
                   "Guarded Change hat fremde Änderungen nicht überschrieben. " + MANUAL_DE["neutralized" if st == "neutralized" else "conflict"],
                   release=False)
    else:  # failed
        finish(op, "failed", "unknown", "Rückbau fehlgeschlagen oder nicht nachweisbar. " + MANUAL_DE["failed"], release=False)


async def firewall_resolve(db, op, actor, note) -> dict:
    host = await db.get(OpnsenseHost, op.host_id)
    if host is None:
        return {"verified": False, "reason": "Firewall nicht mehr in OPNexus"}
    try:
        r = await fwapi.resolve(host, str(op.id), token_for(op.id), f"{actor}: {note}")
    except client.OpnsenseAPIError as exc:
        return {"verified": False, "reason": f"Firewall nicht erreichbar: {str(exc)[:200]}"}
    if r.get("status") != "ok":
        return {"verified": False, "reason": f"{r.get('code')}: {r.get('detail')}"}
    if r.get("operation"):
        op.fw_status, op.fw_state = r["operation"], r["operation"].get("state")
    reason = r.get("reason")
    if not r.get("verified") and reason == "Guarded Change's unconfirmed values are still in the configuration":
        reason = "Unbestätigte Guarded-Change-Werte stehen noch in der Konfiguration (siehe Vergleich)."
    elif not r.get("verified") and reason:
        reason = "Das geladene Regelwerk entspricht nicht der Konfiguration."
    return {"verified": bool(r.get("verified")), "reason": reason, "comparison": r.get("comparison")}


async def firewall_ack(db, op, actor, note):
    host = await db.get(OpnsenseHost, op.host_id)
    if host is None:
        return
    try:
        await fwapi.ack(host, str(op.id), token_for(op.id), f"{actor}: {note}")
    except client.OpnsenseAPIError as exc:
        event(op, "firewall_ack_failed", detail=str(exc)[:200])


# ------------------------------------------------------------------ rollout

def end_rollout_secrets(ro: GuardedChangeRollout) -> None:
    vip_secrets.delete_rollout(ro.id, len(ro.steps or []))


async def advance_rollout(db, op: GuardedChangeOperation) -> None:
    if not op.rollout_id or op.state != "done":
        return
    ro = await db.get(GuardedChangeRollout, op.rollout_id, with_for_update=True, populate_existing=True)
    if ro is not None and ro.status == "running" and getattr(ro, "mode", "sequential") == "linked":
        rows = (await db.scalars(select(GuardedChangeOperation).where(GuardedChangeOperation.rollout_id == ro.id))).all()
        if rows and all(r.state == "done" for r in rows):      # a missing partner never appears later (one transaction)
            ok = [r for r in rows if r.outcome == "confirmed"]
            ro.finished_at = now()
            if len(ok) == len(ro.steps):
                ro.status = "completed"
            elif ok:
                # the confirmations are separate calls: one went through, another did not (e.g. its window ended in
                # between). The cluster is not in one state - say so, a person decides.
                ro.status = "split"
                ro.stop_reason = ("Verbundener Vorgang NICHT einheitlich: bestätigt auf "
                                  + ", ".join(r.host_name for r in ok) + "; nicht bestätigt auf "
                                  + ", ".join(f"{r.host_name} ({r.outcome})" for r in rows if r.outcome != "confirmed")
                                  + ". Prüfe die Firewalls und gleiche sie von Hand an.")
                # review B6R-12: a split cluster is an alarm on every firewall of it (shown and notified), not only a
                # rollout status somebody has to open
                from app.services.guarded_change import alerts
                for r in rows:
                    h = await db.get(OpnsenseHost, r.host_id)
                    if h is not None:
                        await alerts._store(db, h, alerts._synthetic(h, "linked_rollout_split", None, rollout_id=str(ro.id),
                                                                     confirmed=[x.host_name for x in ok],
                                                                     not_confirmed=[x.host_name for x in rows if x.outcome != "confirmed"]), False)
            else:
                ro.status = "stopped"
                ro.stop_reason = "Verbundener Vorgang zurückgebaut: " + ", ".join(f"{r.host_name} ({r.outcome})" for r in rows)
            await db.commit()
        return
    if ro is None or ro.status != "running" or ro.current != op.rollout_step:
        return
    if op.outcome != "confirmed":
        ro.status, ro.finished_at = "stopped", now()
        ro.stop_reason = f"Schritt {op.rollout_step + 1} ({op.host_name}) endete mit '{op.outcome}': weitere Schritte gestoppt."
        await db.commit()
        end_rollout_secrets(ro)
        return
    nxt = ro.current + 1
    if nxt >= len(ro.steps):
        ro.status, ro.finished_at = "completed", now()
        await db.commit()
        return
    # Starting the next step needs the global write lock and the next firewall's slot. Never wait for either here: this loop
    # also drives the deadlines of the operations on OTHER firewalls. While one is taken, the next tick tries again.
    if not await try_policy_lock(db):
        await db.rollback()
        return
    # review L6: the pointer and the next step's operation are committed TOGETHER (create_operation commits) - a crash in
    # between cannot leave the rollout "running" with nothing to run
    rollout_id, s = ro.id, ro.steps[nxt]
    ro.current = nxt
    try:
        prof = await step_profile(db, s)
        refusal = await step_refusal(db, ro, s, prof.host_id) if prof is not None else "das Prüfprofil gibt es nicht mehr"
        if refusal:
            raise StepRefused(refusal)
        await create_operation(db, profile=prof, change=vip_secrets.fill(f"rollout-{rollout_id}-{nxt}", s["change"]),
                               actor=ro.created_by, rollout=ro, step=nxt, request_key=f"rollout:{rollout_id}:{nxt}",
                               source=s.get("source"), wait=False)
        await db.commit()
        vip_secrets.delete(f"rollout-{rollout_id}-{nxt}")
    except NotNow:             # the next firewall is being written to or self-tested: the next tick tries again
        await db.rollback()
    except Exception as exc:  # noqa: BLE001 - a step that cannot start stops the rollout
        await db.rollback()
        ro = await db.get(GuardedChangeRollout, rollout_id, with_for_update=True, populate_existing=True)
        # the rollback gave up the locks: another process may have started this step (or stopped the rollout) meanwhile
        if ro is None or ro.status != "running" or ro.current != nxt - 1:
            return
        ro.current, ro.status, ro.finished_at = nxt, "stopped", now()
        ro.stop_reason = f"Schritt {nxt + 1} konnte nicht starten: {getattr(exc, 'detail', exc)}"
        await db.commit()
        end_rollout_secrets(ro)


# ------------------------------------------------------------------ loop

# review M3 (2026-12-27): the operations are processed side by side, not one after the other. A call to one firewall can
# take minutes (abort: up to 400 s when the change cut the path to it); it must not hold back the confirmation of another
# firewall whose window ends meanwhile. At most one step per operation at a time (the row lock and the lease as before).
MAX_PARALLEL = 8
_running: dict = {}                       # op_id -> the task of its current step
_limit: tuple | None = None               # (event loop, semaphore)

# 1.48 speed: in the loop, the next step of an operation does not wait for the next TICK. A step that moved the operation
# to another phase is followed at once, a waiting one after a short pause; failed contacts and everything else keep TICK.
# tick() (wait=True) steps every operation as before. Nothing here carries safety: deadlines live on the firewall.
PROBE_PAUSE = 0.3             # a test run is going on (the plugin long-polls; an older one answers at once)
PARTNER_PAUSE = 1.0           # waiting for the other firewalls of a linked rollout
SETTLE_NETWORK = 4.0          # after the apply of a network change: the running system needs a moment
PROBE_LONG_POLL = 5           # seconds the plugin may hold a probe_result call while the run is going on
SLOW_STATES = ("reconciling", "overdue", "released")
FILTER_ONLY = ("rule", "alias")
_not_before: dict = {}                    # op_id -> loop time before which the loop does not step it again


def next_delay(result: tuple[str, str, dict] | None) -> float:
    """Pause before the loop steps an operation again, from process()'s (phase before, phase after, change)."""
    if result is None:                    # somebody else holds the row, or it changed meanwhile
        return PROBE_PAUSE
    before, after, change = result
    if after in SLOW_STATES:
        return TICK
    if before == "applying" and after == "posttest":
        parts = change.get("parts") if change.get("type") == "changeset" else [change]
        if any((p.get("type") or "rule") not in FILTER_ONLY for p in parts or []):
            return SETTLE_NETWORK
    if before != after:
        return 0.0
    if after in ("pretest_wait", "posttest_wait"):
        return PROBE_PAUSE
    if after in ("linked_armed", "linked_wait"):
        return PARTNER_PAUSE
    return TICK


def _slots() -> asyncio.Semaphore:
    global _limit
    loop = asyncio.get_running_loop()
    if _limit is None or _limit[0] is not loop:
        _limit = (loop, asyncio.Semaphore(MAX_PARALLEL))
    return _limit[1]


async def _process_in_slot(op_id) -> None:
    write_lock_taken.set(False)    # a new step holds nothing: the loop task may have taken the write lock (rollout sweep),
    delay = TICK                   # and steps running side by side must not live on the lock holder's connections.
    try:                           # A step that failed is not repeated any faster than TICK.
        async with _slots():
            delay = next_delay(await process(op_id))
    finally:
        _not_before[op_id] = asyncio.get_running_loop().time() + delay


def _step_done(op_id, task: asyncio.Task) -> None:
    if _running.get(op_id) is task:
        del _running[op_id]
        service.notify_engine()
    if not task.cancelled() and task.exception() is not None:
        logger.error("Guarded Change processing of %s failed", op_id, exc_info=task.exception())


async def tick(wait: bool = True) -> int:
    """Start a step for every open operation that has none running. wait=False (the loop): do not wait for them - a slow
    firewall keeps its own step, the others get their next one with the next tick."""
    # r7 (review R6R-07): the alarm poll runs in its own loop (alerts.poll_loop), never inside the engine step
    async with SessionLocal() as db:
        ids = list((await db.scalars(select(GuardedChangeOperation.id).where(
            GuardedChangeOperation.state.in_(ACTIVE),
            or_(GuardedChangeOperation.lease_until.is_(None), GuardedChangeOperation.lease_until < now(),
                GuardedChangeOperation.lease_owner == OWNER))
            .order_by(GuardedChangeOperation.deadline_at.asc().nulls_last(), GuardedChangeOperation.created_at))).all())
    for key in [k for k in _not_before if k not in ids]:
        del _not_before[key]
    clock = asyncio.get_running_loop().time()
    tasks = []
    for op_id in ids:
        task = _running.get(op_id)
        if task is None or task.done() or task.get_loop() is not asyncio.get_running_loop():
            if not wait and clock < _not_before.get(op_id, 0.0):
                continue
            task = _running[op_id] = asyncio.create_task(_process_in_slot(op_id))
            task.add_done_callback(lambda t, key=op_id: _step_done(key, t))
        tasks.append(task)
    if wait and tasks:
        await asyncio.wait(tasks)
    global _advanced, _advancing
    if wait or clock - _advanced >= TICK:          # the loop now turns more often: this sweep keeps its old pace
        _advanced = clock
        if wait:
            await advance_finished_steps()
        # the loop does not wait: starting a later step reads every target of its rule, and an unreachable one must not hold back the others
        elif _advancing is None or _advancing.done() or _advancing.get_loop() is not asyncio.get_running_loop():
            _advancing = asyncio.create_task(advance_finished_steps())
            _advancing.add_done_callback(_advance_done)
    return len(ids)


_advanced = float("-inf")
_advancing: asyncio.Task | None = None


def _advance_done(task: asyncio.Task) -> None:
    if not task.cancelled() and task.exception() is not None:
        logger.error("Guarded Change rollout advance failed", exc_info=task.exception())


async def _pause(woken: asyncio.Event) -> None:
    """Until a step ends, a new operation is announced, or the next waiting one is due (at most TICK)."""
    clock = asyncio.get_running_loop().time()
    due = [t - clock for k, t in _not_before.items() if k not in _running]
    try:
        await asyncio.wait_for(woken.wait(), max(0.05, min([TICK, *due])))
    except asyncio.TimeoutError:
        pass
    woken.clear()


async def advance_finished_steps() -> None:
    """Finished rollout steps that have not advanced yet (e.g. the process ended right after the step's commit)."""
    async with SessionLocal() as db:
        ids = list((await db.scalars(select(GuardedChangeOperation.id).join(
            GuardedChangeRollout, GuardedChangeRollout.id == GuardedChangeOperation.rollout_id).where(
            GuardedChangeOperation.state == "done", GuardedChangeRollout.status == "running",
            GuardedChangeRollout.current == GuardedChangeOperation.rollout_step))).all())
    for op_id in ids:
        async with SessionLocal() as db:
            op = await db.get(GuardedChangeOperation, op_id)
            if op is not None:
                await advance_rollout(db, op)


async def cancel_running() -> None:
    """The loop ends (shutdown, leadership lost): no step of this process goes on. What a cancelled step had sent is read
    back from the firewall's journal by the next engine, as after a crash."""
    loop = asyncio.get_running_loop()
    tasks = [t for t in (*_running.values(), _advancing) if t is not None and t.get_loop() is loop and not t.done()]
    for t in tasks:
        t.cancel()
    if tasks:
        await asyncio.wait(tasks)


class StepRefused(Exception):
    """The next step of a rollout may not start any more."""


class Superseded(Exception):
    """The committed row changed while this step ran (user action or another process): discard the step."""


async def ensure_current(db, op) -> None:
    """Right before a remote write: the committed row must still be the version this step started from and must hold
    the write lock. Never arm, apply or confirm for an operation a person cancelled or that lost its lock (review F1)."""
    row = (await db.execute(select(GuardedChangeOperation.version, GuardedChangeOperation.holds_lock, GuardedChangeOperation.state)
                            .where(GuardedChangeOperation.id == op.id))).one_or_none()
    if row is None or row.version != op.version or not row.holds_lock or row.state != op.state:
        raise Superseded(f"row changed before the remote call (state {row.state if row else None}, "
                         f"holds_lock {row.holds_lock if row else None})")


async def _heartbeat(op_id, stop: asyncio.Event) -> None:
    """Renew the lease while a step runs (remote calls can take longer than the lease). A Core UPDATE: it does not
    touch the version column, so it never conflicts with the step's own commit."""
    while True:
        try:
            await asyncio.wait_for(stop.wait(), timeout=HEARTBEAT)
            return
        except asyncio.TimeoutError:
            pass
        try:
            async with SessionLocal() as hb:
                await hb.execute(update(GuardedChangeOperation.__table__).where(
                    GuardedChangeOperation.__table__.c.id == op_id,
                    GuardedChangeOperation.__table__.c.lease_owner == OWNER).values(lease_until=now() + LEASE))
                await hb.commit()
        except Exception:  # noqa: BLE001 - a missed renewal only shortens the lease
            logger.exception("Guarded Change lease renewal of %s failed", op_id)


def needs_password(op) -> bool:
    """Can this operation still send the arm request (again)?"""
    return op.state in ("queued", "preflight", "pretest", "pretest_wait", "arming") or \
        (op.state == "reconciling" and op.resume_state == "arming")


async def process(op_id) -> tuple[str, str, dict] | None:
    """ONE step of one operation. Returns (phase before, phase after, change) for the pacing, None if nothing was done."""
    async with SessionLocal() as db:
        op = await db.scalar(select(GuardedChangeOperation).where(GuardedChangeOperation.id == op_id).with_for_update(skip_locked=True))
        if op is None or op.state not in ACTIVE:
            return
        if op.lease_owner not in (None, OWNER) and op.lease_until and op.lease_until > now():
            return
        if op.lease_owner not in (None, OWNER):
            event(op, "lease_taken_over", previous=op.lease_owner, by=OWNER)
        op.lease_owner, op.lease_until = OWNER, now() + LEASE
        await db.commit()
        host = await db.get(OpnsenseHost, op.host_id) if op.host_id else None
        await db.commit()           # no database connection is held while the firewall is called (steps run in parallel)
        if host is None:
            # never release on our own (review F3): hosts.delete refuses while an operation is open or holds the lock
            finish(op, "failed", "unknown", "Firewall wurde aus OPNexus entfernt; Zustand auf der Firewall unbekannt",
                   release=False)
            await _commit(db, op)
            return
        before = op.state
        stop = asyncio.Event()
        hb = asyncio.create_task(_heartbeat(op.id, stop))
        try:
            if op.state in REMOTE_WRITES:
                await ensure_current(db, op)
                await db.commit()
            await step(db, op, host)
        except Superseded as exc:
            logger.info("Guarded Change step %s of %s discarded: %s", before, op.id, exc)
            await db.rollback()
            return
        except Exception as exc:  # noqa: BLE001 - a programming error must not lose the operation
            logger.exception("Guarded Change step %s of %s failed", before, op.id)
            event(op, "engine_error", phase=before, error=f"{type(exc).__name__}: {exc}"[:300])
            if op.change_state != "not_applied" and op.state != "reconciling":
                op.resume_state, op.state = op.state, "reconciling"
        finally:
            stop.set()
            await hb
        if op.state != before:
            event(op, "phase", **{"from": before, "to": op.state})
        op.lease_until = now() + LEASE if op.state in ACTIVE else None
        if op.state not in ACTIVE:
            op.lease_owner = None
        from app.services.guarded_change import rule_link
        with rule_link.audit_as(op):                                # the deployment entry is written by the flush of this commit
            if op.state == "done" and before != "done" and op.outcome == "confirmed":
                await rule_link.record_deployment(db, op)           # "deploy guarded": the rule is deployed, in this same commit
            committed = await _commit(db, op)
        if not committed:
            return
        if not needs_password(op):
            vip_secrets.delete(op.id)
        result = before, op.state, op.change or {}    # before advancing: a refused next step rolls the session back
        if op.state == "done" and op.rollout_id:
            await advance_rollout(db, op)
        return result


async def _commit(db, op) -> bool:
    """Version-checked commit. False: somebody else committed this row meanwhile; the step is discarded (the next tick
    re-reads the committed state). A remote call this step made is idempotent on the firewall (op_id, token)."""
    op_id = op.__dict__.get("id")              # read before the rollback expires the instance
    try:
        await db.commit()
        return True
    except StaleDataError:
        await db.rollback()
        logger.warning("Guarded Change step result of %s discarded: the row changed concurrently", op_id)
        return False


async def run_loop():
    global _advanced
    _not_before.clear()                   # loop times of an earlier event loop mean nothing here
    _advanced = float("-inf")
    woken = asyncio.Event()
    service.operation_listeners.append(woken.set)
    try:
        while True:
            await leader.checkpoint()
            try:
                await tick(wait=False)
            except Exception:
                logger.exception("Guarded Change loop failed")
                await asyncio.sleep(TICK)         # not _pause(): old due times would turn it into 20 attempts a second
                continue
            await _pause(woken)
    finally:
        service.operation_listeners.remove(woken.set)
        await cancel_running()
