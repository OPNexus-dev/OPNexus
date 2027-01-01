"""Guarded Change change type "changeset" (0.1.26, Beta B5.3): SEVERAL changes in ONE operation.

change: {"type": "changeset", "op": "apply", "parts": [<change>, <change>, ...]}     2..MAX_PARTS parts

Every part is an ordinary change of another type (rule, alias, route, wireguard_peer, interface_ip) and is checked,
armed, written, proven and rolled back by THAT type - this module only composes them:

  arm        every part is armed against the CURRENT configuration, in order; one refusal refuses the whole set (nothing
             is applied). A part cannot refer to an object an earlier part creates (it is armed before anything is
             written). No two parts may touch the same object.
  write      part after part: write, then load it into the running system (the next part may depend on it). If a part
             is refused, the parts already written are rolled back in REVERSE order and verified before the set ends as
             apply_failed; if that undo is not proven, the write raises and the dead-men roll back what is left.
  proof      the set is proven only if every part is proven.
  rollback   in REVERSE order; a part that was never written is skipped; a part whose rollback is not proven stops the
             rollback (the next attempt continues there, parts already rolled back stay rolled back). A conflict in one
             part (somebody else changed that object) does not stop the others - nothing of the foreign edit is
             overwritten, the set ends in "conflict".
  confirm    the set is confirmed as a whole (no part alone).

Journal: the set's journal holds the common fields (op id, token, window, test client ...) and "parts": one dict per
part with that part's own journal fields (change, type, marker, state, pre/post ...). A part is handed to its type as a
VIEW: the common fields plus its own. Each part has its own marker [gc:<7 hex of the op id><part index>], so two
parts of one type never share a marker.
"""
import gc_common as C
import gc_types as T
from gc_types import Refused

MAX_PARTS = 6
# fields of the set's journal that are never handed to a part (the part has its own or they belong to the set)
SET_ONLY = {"parts", "events", "change", "type", "type_version", "marker", "state", "effect_proof", "effect_proof_at_confirm",
            "management_path", "management_address", "pf_visible", "comparison", "setlog", "finished_at", "uuid", "post",
            "pre", "effect_expected", "pf_verification_pending"}
# set states a part that was written takes over (the set is final as a whole)
FOLLOW = {"confirmed", "applied"}


def part_marker(op_id, i):
    return f"[gc:{op_id[:7]}{i:x}]"


def view(d, i):
    """The journal of part i as its change type sees it."""
    v = {k: val for k, val in d.items() if k not in SET_ONLY}
    v.update(d["parts"][i])
    v["set_part"] = i                                  # 0.1.44 (B6R-01): per-part secret files
    st = d["parts"][i].get("state")
    if d.get("state") in FOLLOW and st in ("applied", "confirmed"):
        v["state"] = d["state"]
    elif d.get("state") in ("arm_failed", "apply_failed", "expired_unapplied") and st in (None, "armed"):
        v["state"] = d["state"]
    elif d.get("state") in ("rollback_failed", "failed") and st in ("applied", "applying"):
        # 0.1.44 (review B6R-02): a part the broken rollback never reached is NOT "applied" any more - it carries the
        # set's failure, so the firewall-wide verify checks it (it used to skip it and could clear the alarms)
        v["state"] = d["state"]
    return v


def keep(d, i, v):
    """Write the part's own fields of view v back into the set's journal."""
    common = {k for k in d if k not in SET_ONLY}
    part = d["parts"][i]
    for k, val in v.items():
        if k in part or k not in common:
            part[k] = val


class PartJournal:
    """What a change type's rollback gets as `j`: .d is the part's view; .event writes the part back and logs in the set."""

    def __init__(self, j, i):
        self.j, self.i = j, i
        self.d = view(j.d, i)

    def event(self, what, **kv):
        keep(self.j.d, self.i, self.d)
        self.j.event(what, part=self.i, **kv)

    def save(self):
        keep(self.j.d, self.i, self.d)
        self.j.save()


def part_views(d):
    """[(type name, view)] of every part of a set journal (for the firewall-wide check)."""
    return [(p["type"], view(d, i)) for i, p in enumerate(d.get("parts") or [])]


def parts_of(d):
    return list(range(len(d.get("parts") or [])))


@T.register
class ChangeSetType(T.ChangeType):
    name = "changeset"
    version = 1
    ops = ("apply",)

    def describe(self):
        return {"ops": list(self.ops), "version": self.version, "max_parts": MAX_PARTS,
                "part_types": sorted(n for n in T.load() if n != self.name)}

    # ------------------------------------------------------------------ shape
    def validate(self, ch):
        if ch.get("op") != "apply":
            raise Refused("bad_request", "changeset: op must be 'apply'")
        parts = ch.get("parts")
        if not isinstance(parts, list) or not 2 <= len(parts) <= MAX_PARTS:
            raise Refused("bad_request", f"changeset: parts must be a list of 2..{MAX_PARTS} changes")
        n_if = 0
        for i, p in enumerate(parts):
            if not isinstance(p, dict) or not p:
                raise Refused("bad_request", f"changeset: part {i} is not a change")
            name = T.type_name(p)
            if name == self.name:
                raise Refused("bad_request", "changeset: a set cannot contain a set")
            if "management_path" in p:
                raise Refused("bad_request", "changeset: the management-path acknowledgement belongs to the set, not to a part")
            try:
                T.get(name).validate(p)
            except Refused as e:
                raise Refused(e.code, f"part {i} ({name}): {e.detail}", **{**e.kv, "part": i}) from e
            n_if += name == "interface_ip"
        if n_if > 1:
            raise Refused("bad_request", "changeset: at most one interface address change per set")

    # ------------------------------------------------------------------ arm
    def arm(self, d, ch, iface):
        d["parts"] = []
        mgmt, mgmt_addr, seen = [], None, {}
        for i, p in enumerate(ch["parts"]):
            typ = T.of(p)
            d["parts"].append({"change": p, "type": typ.name, "type_version": typ.version,
                               "marker": part_marker(d["op_id"], i), "state": "armed"})
            v = view(d, i)
            try:
                out = typ.arm(v, p, iface)
            except Refused as e:
                raise Refused(e.code, f"part {i} ({typ.name}): {e.detail}", **{**e.kv, "part": i}) from e
            v.update(out)
            keep(d, i, v)
            # 0.1.44 (found live by RV1): a part names its object twice (journal uuid + change uuid) - count it once
            for oid in dict.fromkeys(typ.object_ids(view(d, i))):
                if (typ.name, oid) in seen:
                    raise Refused("bad_request", f"changeset: parts {seen[(typ.name, oid)]} and {i} change the same object")
                seen[(typ.name, oid)] = i
            mgmt += (out.get("management_path") or {}).get("affected") or []
            if out.get("management_address"):
                mgmt_addr = out["management_address"]
        parts = d.pop("parts")
        return {"parts": parts, "management_path": {"ack": True, "affected": sorted(set(mgmt))} if mgmt else None,
                "management_address": mgmt_addr,
                "shadow_check": {"decided": True, "shadow": None, "note": "changeset: decided per part"},
                "effect_expected": {"parts": len(parts)}}

    # ------------------------------------------------------------------ write
    def before_write(self, d):
        for i in parts_of(d):
            v = view(d, i)
            v.update(T.get(d["parts"][i]["type"]).before_write(v))
            keep(d, i, v)
        return {}

    def write(self, d):
        raise RuntimeError("changeset: the guard calls write_j (the set needs its journal between the parts)")

    def write_j(self, j):
        """All parts in order, each loaded into the running system before the next. Returns like write()."""
        d = j.d
        after = []
        for i in parts_of(d):
            typ = T.get(d["parts"][i]["type"])
            left = d["deadline_ts"] - C.now()
            if left < 10:                                      # not enough window for this part: undo, end unapplied
                return self._undo_written(j, i, {"status": "window_too_short_for_part", "part": i, "seconds_left": round(left, 1)})
            d["parts"][i]["state"] = "applying"
            j.event("part_applying", part=i, type=typ.name, seconds_left=round(left, 1))
            v = view(d, i)
            r = typ.write(v)
            if r.get("status") != "ok":
                d["parts"][i]["state"] = "apply_failed"
                d["parts"][i]["apply_result"] = r.get("raw", r)
                return self._undo_written(j, i, {"status": r.get("status"), "part": i, "type": typ.name,
                                                 "fields": r.get("fields"), "raw": r.get("raw", r)})
            v.update(r["journal"], state="applied", applied_at=C.now())
            keep(d, i, v)
            aw = typ.after_write(view(d, i), r)
            v = view(d, i)
            v.update(aw["journal"])
            keep(d, i, v)
            after.append({"part": i, "visible": aw.get("journal", {}).get("pf_visible"), "alert": aw.get("alert")})
            j.event("part_applied", part=i, type=typ.name, object_id=r.get("object_id"),
                    pf_visible=aw.get("journal", {}).get("pf_visible"))
        d["setlog"] = after
        return {"status": "ok", "journal": {}, "object_id": None}

    def _undo_written(self, j, failed, result):
        """A part was refused: roll back the parts written before it (reverse order) and verify. Proven -> the set ends
        apply_failed with nothing left; not proven -> raise (state stays "applying"; the dead-men take over)."""
        d = j.d
        undone = []
        for i in reversed(range(failed)):
            if d["parts"][i].get("state") not in ("applied", "applying"):
                continue
            pj = PartJournal(j, i)
            pj.d["attempts"] = pj.d.get("attempts", 0) + 1
            T.get(d["parts"][i]["type"]).rollback(pj, boot=False)
            keep(d, i, pj.d)
            undone.append({"part": i, "state": d["parts"][i].get("state")})
            if d["parts"][i].get("state") != "rolled_back":
                j.event("part_undo_not_proven", part=i, state=d["parts"][i].get("state"), failed_part=failed)
                raise RuntimeError(f"changeset: part {failed} was refused and the undo of part {i} is not proven "
                                   f"({d['parts'][i].get('state')}); the guard rolls back the rest")
        j.event("parts_undone", failed_part=failed, undone=undone)
        if result.get("status") == "changed_since_arm":
            return {"status": "changed_since_arm", "fields": result.get("fields"), "raw": {**result, "undone": undone}}
        return {"status": "refused", "raw": {**result, "undone": undone}}

    def written(self, d):
        return any(d["parts"][i].get("state") in ("applied", "applying") and T.get(d["parts"][i]["type"]).written(view(d, i))
                   for i in parts_of(d))

    def write_in_flight(self):
        return any(t.write_in_flight() for n, t in T.load().items() if n != self.name)

    def after_write(self, d, result):
        log = d.get("setlog") or []
        ok = bool(log) and all(x.get("visible") for x in log) and len(log) == len(parts_of(d))
        first = next((x for x in log if x.get("alert")), None)
        alert = None
        if first:
            alert = (first["alert"][0], {**first["alert"][1], "part": first["part"]})
        return {"visible": ok, "journal": {"pf_visible": ok},
                "event": {"parts_visible": [x.get("visible") for x in log]}, "alert": alert}

    def after_confirm(self, d):
        for i in parts_of(d):
            typ = T.get(d["parts"][i]["type"])
            if hasattr(typ, "after_confirm"):
                v = view(d, i)
                typ.after_confirm(v)
                keep(d, i, v)

    # ------------------------------------------------------------------ proof
    def effect_proof(self, d):
        proofs = []
        for i in parts_of(d):
            p = T.get(d["parts"][i]["type"]).effect_proof(view(d, i))
            proofs.append({"part": i, "type": d["parts"][i]["type"], **p})
        bad = next((p for p in proofs if not p.get("ok")), None)
        saved = all(p["saved"]["ok"] for p in proofs)
        active = all(p["active"].get("ok") for p in proofs)
        return {"ok": bad is None, "saved": {"ok": saved, "differences": {f"part {p['part']}": p["saved"].get("differences")
                                                                         for p in proofs if not p["saved"]["ok"]}},
                "active": {"ok": active, "checked": "every part proves its effect"},
                "parts": proofs, "ruleset_fp": C.ruleset_fingerprint(), "t": round(C.now(), 3),
                "reason": None if bad is None else f"part {bad['part']} ({bad['type']}): {bad.get('reason')}"}

    # ------------------------------------------------------------------ during the window
    def current(self, d, object_id=None):
        return [T.get(d["parts"][i]["type"]).current(view(d, i)) for i in parts_of(d)]

    def changed_since_apply(self, d, cur):
        return any(T.get(d["parts"][i]["type"]).changed_since_apply(view(d, i), cur[i]) for i in parts_of(d))

    def foreign_change(self, d):
        for i in parts_of(d):
            fc = T.get(d["parts"][i]["type"]).foreign_change(view(d, i))
            if fc:
                return {**fc, "fields": [f"part {i}: {f}" for f in (fc.get("fields") or [])], "part": i}
        return None

    # ------------------------------------------------------------------ rollback
    def rollback(self, j, boot=False):
        d = j.d
        for i in reversed(parts_of(d)):
            st = d["parts"][i].get("state")
            if st in (None, "armed", "rolled_back", "conflict", "neutralized", "apply_failed", "failed"):
                continue                                       # never written / already ended
            T.check_budget()                                   # 0.1.48: between parts only, never within one
            pj = PartJournal(j, i)
            pj.d["state"] = st
            pj.d["attempts"] = d.get("attempts", 1)
            T.get(d["parts"][i]["type"]).rollback(pj, boot=boot)
            keep(d, i, pj.d)
            if d["parts"][i].get("state") == "rollback_failed":
                if pj.d.get("rollback_failure"):
                    d["rollback_failure"] = dict(pj.d["rollback_failure"], part=i)
                break                                          # the next attempt continues here
            if d["parts"][i].get("state") == "failed":
                break
        states = [p.get("state") for p in d["parts"]]
        if "rollback_failed" in states or (any(s in ("applied", "applying") for s in states) and "failed" not in states):
            d["state"] = "rollback_failed"                     # 0.1.46: retried, it never ends by itself
            d.setdefault("rollback_failure", {"code": "ROLLBACK_VERIFICATION_FAILED"})
        elif "failed" in states:
            d["state"] = "failed"                              # a part that can never be restored (e.g. lost password)
        elif "conflict" in states:
            d["state"] = "conflict"
        elif "neutralized" in states:
            d["state"] = "neutralized"
        else:
            d["state"] = "rolled_back"
        if d["state"] in ("rolled_back", "conflict", "neutralized", "failed"):
            d["finished_at"] = C.now()
        d["pf_verification_pending"] = any(p.get("pf_verification_pending") for p in d["parts"])
        j.event("set_rollback", states=states, state=d["state"])

    def verify_after_boot(self, d):
        oks, present = [], False
        for i in parts_of(d):
            if not d["parts"][i].get("pf_verification_pending"):
                continue
            res = T.get(d["parts"][i]["type"]).verify_after_boot(view(d, i))
            if res is None:
                return None
            oks.append(res[0])
            present = present or res[1]
        return all(oks), present

    # ------------------------------------------------------------------ verification
    def operation_check(self, d, final):
        problems, parts = [], []
        if d.get("state") not in final or d.get("pf_verification_pending"):
            problems.append(f"operation not final ({d.get('state')})")
        for i in parts_of(d):
            typ = T.get(d["parts"][i]["type"])
            v = view(d, i)
            if v.get("state") in ("armed", None):
                parts.append({"part": i, "type": typ.name, "written": False})
                continue
            more, fields = typ.operation_check(v, final | {v.get("state")})
            problems += [f"part {i} ({typ.name}): {p}" for p in more if not p.startswith("operation not final")]
            parts.append({"part": i, "type": typ.name, **fields})
        return problems, {"parts": parts}

    def firewall_check(self, journals, alerting_final):
        """The parts are checked by their own types: gc_guard.cmd_verify hands every type its plain journals AND the
        part views of every set (part_views), so e.g. the rule type sees all marked rules against all rule journals
        at once (a set's rule is no "orphan" for a check that only knows plain rule journals)."""
        return {"problems": []}

    def resolve_check(self, d):
        resolutions, events = [], []
        for i in parts_of(d):
            v = view(d, i)
            if v.get("state") in ("armed", None, "rolled_back"):
                continue
            res = T.get(d["parts"][i]["type"]).resolve_check(v)
            if not res["verified"]:
                out = {"verified": False, "reason": f"part {i} ({d['parts'][i]['type']}): {res['reason']}",
                       "refused_event": f"part {i}: {res['refused_event']}"}
                if "comparison" in res:
                    out["comparison"] = {"part": i, **res["comparison"]}
                return out
            resolutions.append({"part": i, **res["resolution"]})
            events.append({"part": i, **res["event"]})
        return {"verified": True, "resolution": {"parts": resolutions}, "event": {"parts": events}}

    def compare(self, d):
        parts = []
        for i in parts_of(d):
            v = view(d, i)
            try:
                c = T.get(d["parts"][i]["type"]).compare(v) if v.get("state") not in ("armed", None) else {}
            except Exception as e:  # noqa: BLE001
                c = {"error": str(e)}
            parts.append({"part": i, "type": d["parts"][i]["type"], "state": d["parts"][i].get("state"), **c})
        return {"parts": parts}

    def object_ids(self, d):
        ids = []
        for i in parts_of(d):
            ids += T.get(d["parts"][i]["type"]).object_ids(view(d, i))
        return ids

    def manual(self, state):
        return {"conflict": "Somebody else changed an object of this change set during the window. Guarded Change "
                            "reverted every other part and overwrote NOTHING of the foreign edit. Compare the parts, "
                            "decide in OPNsense which values are right, then resolve the conflict in OPNexus."}.get(state)
