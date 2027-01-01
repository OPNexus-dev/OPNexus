"""Guarded Change 0.1.30 (B5.5): hold the HA configuration sync for the window of an operation - for EVERY change type.

The guard calls hold() right before the write (under the journal lock) and release() at the confirmation, after the
rollback, and when an operation ends without a change. The journal records {"held": bool, "target": ip} and
"sync_hold_active" while the target is emptied, so a crash, a reboot or the next rollback attempt puts it back.
"""
import gc_types as T


def status():
    return T.run_php("gc_hasync.php", "status")


def plan():
    """At arm: is there a sync target to hold?"""
    s = status()
    t = s.get("synchronizetoip") or ""
    return {"held": bool(t), "target": t or None, "cron": bool(s.get("cron"))}


def hold(d, save=lambda: None):
    """Empty the sync target. False: it changed since arming (the caller refuses the write - nothing written).
    0.1.46 (review M2): the intent is journalled (`save`) BEFORE the target is emptied - a crash in between must not
    lose the target."""
    sh = d.get("sync_hold") or {}
    if not sh.get("held") or d.get("sync_hold_active"):
        return True
    d["sync_hold_active"] = True
    save()
    r = T.run_php("gc_hasync.php", "set", sh["target"], "")      # raises: the flag stays, release() sorts it out
    if r.get("status") == "ok":
        return True
    d["sync_hold_active"] = False
    save()
    return False


def release(d):
    """Put the sync target back (only if WE emptied it and nobody set another one meanwhile). True when nothing is held."""
    sh = d.get("sync_hold") or {}
    if not d.get("sync_hold_active"):
        return True
    T.check_room()
    r = T.run_php("gc_hasync.php", "set", "", sh["target"])
    if r.get("status") == "ok":
        d["sync_hold_active"] = False
        return True
    if r.get("status") == "changed":          # the field is not empty
        d["sync_hold_active"] = False
        if r.get("synchronizetoip") != sh["target"]:  # == target: never emptied (crash after the intent) or put back
            d["sync_hold_note"] = f"sync target set by somebody else meanwhile ({r.get('synchronizetoip')}); kept"
        return True
    return False
