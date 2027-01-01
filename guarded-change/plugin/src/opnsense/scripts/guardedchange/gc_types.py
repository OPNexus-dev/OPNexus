"""Guarded Change: the interface every CHANGE TYPE implements (Beta 1.1), the registry, and the primitives types share.

gc_guard.py owns the life cycle that is the same for every kind of change: journal, dead-men, deadline, runtime guard,
states, alarms, boot hooks, package life cycle. Everything that depends on WHAT is changed lives in a change type:

  validate        is the requested change well-formed (shape only, no firewall access)?
  arm             read the current state, check scope, decide the effect is provable - BEFORE anything is applied;
                  returns the journal fields of this type (e.g. pre state, object id, expected effect)
  before_write    snapshot taken under the journal lock immediately before the write (e.g. what pf shows)
  write           the one write; returns {"status": "ok", ...} with the fields to journal, or a refusal from OPNsense
  written         after an interrupted write (foreign config lock): was anything written? (never guessed)
  after_write     load the change into the running system and record what it looks like there
  effect_proof    saved + active proof of the change (the functional part is OPNexus' post-test)
  current         the object as it is configured now (None = absent)
  changed_since_apply   is `current` different from what Guarded Change applied?
  foreign_change  during the window: what did somebody else change on our object (for the alarm)?
  write_in_flight is a write of this type still running (an orphaned apply process)?
  rollback        restore the previous state, VERIFIED; sets the journal state (one attempt)
  verify_after_boot     second half of a boot rollback: does the running system match?
  operation_check read-only verification of one operation (for clearing an alarm)
  firewall_check  read-only, firewall-wide: leftovers of this type (e.g. marked objects without a confirmed journal)
  resolve_check   a person says it was resolved by hand: verify it
  compare         pre / Guarded Change / current, field by field (conflict view)
  object_ids      ids a write lock applies to (OPNexus asks "is this object locked?")
  manual          type-specific text for a state that needs a person (None = generic text)

A journal without "type" is a rule operation (every journal written before 0.1.13).
"""
import os
import subprocess
import json
import re
import fcntl

import gc_common as C

MAX_ATTEMPTS = 3                 # after this many failed rollbacks: alarm, then keep retrying with backoff (0.1.46)
PHP_TIMEOUT = int(os.environ.get("GC_PHP_TIMEOUT", "60"))
DEFAULT_TYPE = "rule"
TYPE_MODULES = ("gc_type_rule", "gc_type_alias", "gc_type_route", "gc_type_wireguard", "gc_type_interface",
                "gc_type_gateway", "gc_type_vip", "gc_type_vlan", "gc_type_changeset")   # every module registers its type(s) when imported


class ConfigLockBusy(Exception):
    """OPNsense's configuration lock (flock on config.xml) is held by another process: nothing was written. Never
    removed or broken by Guarded Change; the rollback waits and retries without using up an attempt."""


class DiskFull(ConfigLockBusy):
    """0.1.46 (review H3): not enough room to save config.xml safely: nothing was written; waited for like a foreign
    lock (no attempt is used up, retried until there is room)."""


class BudgetSpent(ConfigLockBusy):
    """0.1.48: the time budget of the early boot hook is used up. The next rollback step is not started (a running one is
    never cut off); the operation stays open and the start hook and the sweep continue after the boot. No attempt is
    used up."""


def check_budget():
    """Between rollback steps only: before an operation, and before each part of a change set."""
    if C.budget_spent():
        raise BudgetSpent("the time budget of the early boot hook is used up")


def check_room():
    """Raise before anything would save the configuration on a (nearly) full disk."""
    why = C.disk_short_for_write()
    if why:
        raise DiskFull(why)


def verification_failed(d, **details):
    """0.1.46 (review H5): a rollback whose result cannot be proven is retried - it never ends by itself. The guard
    raises the alarm and schedules the next attempt."""
    d["state"] = "rollback_failed"
    d["rollback_failure"] = {"code": "ROLLBACK_VERIFICATION_FAILED", **details}


class Refused(Exception):
    def __init__(self, code, detail=None, **kv):
        super().__init__(code)
        self.code, self.detail, self.kv = code, detail, kv


def management_gate(d, reasons):
    """0.1.23 (Beta 2.4): reasons that ONLY concern the path OPNexus uses to reach this firewall (an active management
    connection inside the changed network/tunnel). Without the operator's explicit acknowledgement at start
    (spec "management_path": "ack") the change is refused with its own code; with it, the operation is marked: the
    firewall then accepts a confirmation only after a management probe on a connection created AFTER the change
    (gc_mgmtprobe) - if OPNexus cannot come back that way, the deadline rolls the change back."""
    reasons = sorted(set(reasons))
    if not reasons:
        return {"management_path": None}
    if not d.get("management_path_ack"):
        raise Refused("management_path", "the change concerns the path OPNexus uses to reach this firewall: "
                      + "; ".join(reasons) + " - start it again with the management-path acknowledgement",
                      problems=reasons)
    return {"management_path": {"ack": True, "affected": reasons}}


def config_lock_free():
    """Non-destructive probe: try to take the same lock OPNsense uses and give it back at once."""
    try:
        fd = os.open(C.CONFIG_XML, os.O_RDONLY)
    except OSError:
        return True
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fcntl.flock(fd, fcntl.LOCK_UN)
        return True
    except BlockingIOError:
        return False
    finally:
        os.close(fd)


def run_php(script, *args):
    """One PHP helper of the package (they take OPNsense's config lock themselves); last stdout line is JSON."""
    try:
        r = C.run_limited([C.PHP, "-d", "include_path=" + C.PHP_INCLUDE_PATH, os.path.join(C.HERE, script), *args],
                          PHP_TIMEOUT)
    except subprocess.TimeoutExpired:
        if not config_lock_free():
            raise ConfigLockBusy(f"{script} {args[0]} waited {PHP_TIMEOUT} s for the configuration lock")
        raise
    try:
        return json.loads(r.stdout.strip().splitlines()[-1])
    except Exception:
        raise RuntimeError(f"{script} {args[0]} rc={r.returncode} out={r.stdout[-300:]!r} err={r.stderr[-300:]!r}")


def drop_marker(d, php, key):
    """0.1.53: after_confirm of a type whose new object carries the operation's marker in `descr` (route, gateway, virtual
    IP): like the rule's, the marker goes once the change is confirmed and the journal's post follows. Only an `add` has
    one; a description someone changed meanwhile without it stays. `php` is the type's local helper, `key` the object's
    name in its answer. Its `set` takes the expected current values, so a concurrent edit is refused, not overwritten."""
    if d["change"]["op"] != "add" or not d.get("uuid") or not d.get("marker"):
        return
    cur = php("get", d["uuid"])[key] or {}
    descr = cur.get("descr") or ""
    if d["marker"] not in descr:
        return
    clean = re.sub(r"\s*" + re.escape(d["marker"]), "", descr).strip()
    r = php("set", d["uuid"], json.dumps({"descr": clean}), json.dumps(cur))
    if r.get("status") != "ok":
        raise RuntimeError(f"marker not removed: {r.get('status')}")
    if isinstance(d.get("post"), dict):
        d["post"] = dict(d["post"], descr=clean)
    d["marker_removed"] = True


def logical_interfaces():
    """config.xml <interfaces><NAME><if>DEVICE</if>: logical name -> device (read-only parse)."""
    import xml.etree.ElementTree as ET
    out = {}
    root = ET.parse(C.CONFIG_XML).getroot()
    ifs = root.find("interfaces")
    for node in (list(ifs) if ifs is not None else []):
        dev = node.findtext("if")
        if dev:
            out[node.tag] = dev.strip()
    return out


class ChangeType:
    """Base class. `name` is what OPNexus sends as change["type"]; `version` is journalled with every operation so a
    later plugin knows which rules applied when the operation was armed."""
    name = None
    version = 1
    ops = ()

    def describe(self):
        return {"ops": list(self.ops), "version": self.version}

    def validate(self, change):
        raise NotImplementedError

    def arm(self, d, change, iface):
        raise NotImplementedError

    def before_write(self, d):
        return {}

    def write(self, d):
        raise NotImplementedError

    def written(self, d):
        raise NotImplementedError

    def after_write(self, d, result):
        raise NotImplementedError

    def effect_proof(self, d):
        raise NotImplementedError

    def current(self, d, object_id=None):
        raise NotImplementedError

    def changed_since_apply(self, d, cur):
        raise NotImplementedError

    def foreign_change(self, d):
        return None

    def write_in_flight(self):
        return False

    def untouched(self, d):
        """0.1.46 (review H6): False when the RUNNING system differs from how it was before the write, even though the
        configuration does not (yet)."""
        return True

    def rollback(self, j, boot=False):
        raise NotImplementedError

    def verify_after_boot(self, d):
        raise NotImplementedError

    def operation_check(self, d, final):
        """(problems, extra answer fields) for one operation."""
        raise NotImplementedError

    def firewall_check(self, journals, alerting_final):
        """{"problems": [...], <detail lists>} over this type's journals."""
        return {"problems": []}

    def lab_after_reload(self, d, faults):
        """LAB hook (only with LAB_MODE): simulate a foreign change right after the change was loaded."""

    def resolve_check(self, d):
        raise NotImplementedError

    def compare(self, d):
        return {}

    def object_ids(self, d):
        return []

    def manual(self, state):
        return None


TYPES = {}


def register(cls):
    """Class decorator: one instance per type name."""
    if not cls.name or cls.name in TYPES:
        raise ValueError(f"change type {cls.name!r} missing or registered twice")
    TYPES[cls.name] = cls()
    return cls


def load():
    for m in TYPE_MODULES:
        __import__(m)
    return TYPES


def type_name(change_or_journal):
    """The type of a change (from OPNexus) or of a journal (`change.type`, else `type`, else the default)."""
    x = change_or_journal or {}
    ch = x.get("change") if isinstance(x.get("change"), dict) else x
    return ch.get("type") or x.get("type") or DEFAULT_TYPE


def get(name):
    load()
    t = TYPES.get(name)
    if t is None:
        raise Refused("unsupported_change", f"change type {name!r} is not supported by this plugin "
                                            f"(supported: {', '.join(sorted(TYPES))})")
    return t


def of(change_or_journal):
    return get(type_name(change_or_journal))


def catalogue():
    """For the capability answer: which types, which operations, which version."""
    return {n: t.describe() for n, t in sorted(load().items())}



def pending_unapplied():
    """0.1.44 (review B6R-07): what somebody saved on the firewall but did not apply yet (OPNsense's markers: the pending
    interface list, the dirty flags of the legacy filter/interface pages). Guarded Change's apply would activate it with
    the change and its rollback would not take it back - so an operation is refused while any of it exists. Changes on
    the MVC pages leave no such marker and cannot be detected (documented limit)."""
    r = run_php("gc_interfaces.php", "pending")
    out = [f"interface {x} waits for 'Apply'" for x in r.get("interfaces_apply") or []]
    out += [f"the {x} configuration has unapplied changes" for x in r.get("dirty") or []]
    return out



def management_ports():
    """0.1.44 (review B6R-15): the firewall's own management ports - the web GUI port of the configuration (443/80 by
    protocol when empty) and the SSH port (22 when empty). They used to be fixed at 443/22, so a GUI on another port
    was never seen as a management connection."""
    import xml.etree.ElementTree as ET
    ports = {"443", "22"}
    try:
        root = ET.parse("/conf/config.xml").getroot()
        web = root.find("system/webgui")
        if web is not None:
            p = (web.findtext("port") or "").strip()
            ports.add(p if p.isdigit() else ("80" if (web.findtext("protocol") or "") == "http" else "443"))
        ssh = (root.findtext("system/ssh/port") or "").strip()
        if ssh.isdigit():
            ports.add(ssh)
    except (OSError, ET.ParseError):
        pass
    return sorted(ports, key=int)
