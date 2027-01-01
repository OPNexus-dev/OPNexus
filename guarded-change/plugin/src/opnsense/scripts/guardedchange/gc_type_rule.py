"""Guarded Change change type "rule": exactly ONE MVC filter rule, add or set (the alpha scope, moved here in 0.1.13).

The code is the alpha's rule handling (0.1.6 - 0.1.12) unchanged in behaviour; only its place changed: gc_guard.py
keeps the life cycle, this module answers every question that depends on the object being a filter rule.
"""
import json
import re
import time

import gc_common as C
import gc_effect as E
import gc_shadow as SH
import gc_states as ST
import gc_types as T
from gc_types import ConfigLockBusy, Refused, logical_interfaces  # noqa: F401 - logical_interfaces patched in tests

META_FIELDS = {"audit"}
KEY_FIELDS = {"enabled", "action", "interface", "direction", "protocol", "source_net", "destination_net", "destination_port",
              "log", "statetype", "sequence", "gateway", "description"}
MANUAL = {
    "conflict": "Somebody else changed the rule during the window. Guarded Change reverted NOTHING (all-or-nothing). Compare "
                "the three columns, decide in OPNsense (Firewall > Rules) which values are right, apply the filter, "
                "then acknowledge the conflict in OPNexus.",
    "neutralized": "Guarded Change's new rule was edited by somebody else. It was DISABLED (not deleted) to keep their edit. "
                   "Delete or re-enable it deliberately in OPNsense, then acknowledge in OPNexus.",
    "failed": "The rollback could not be completed or verified. The unconfirmed change may still be active. Restore the "
              "previous values shown here by hand in OPNsense, apply the filter, verify, then acknowledge.",
    "unreadable": "The journal file of this operation cannot be read. Guarded Change keeps the runtime guard and refuses new "
                  "operations; check /conf/guardedchange/ops/<op_id>.json and the rule by hand on the firewall.",
    "apply_failed": "OPNsense refused the change; nothing was applied.",
}
LAST_RELOAD = {}


def semantic(rule):
    return None if rule is None else {k: v for k, v in rule.items() if k not in META_FIELDS}


def php(*args):
    return T.run_php("gc_rules.php", *args)


def classify_fields(fields):
    return {k: "cosmetic" if k in ("description", "categories") else "audit" if k == "log" else "policy" for k in fields}


def check_rule_scope(rule, iface, test_ip=None):
    """The changed rule must act in the tested perspective and inside the supported scope (0.1.6, review F6), checked
    on the RESULTING rule (for set: current rule + requested values):
      * interfaces: real logical interfaces (no groups, no inverted match); 0.1.41: one, several or none (floating
        rule on every interface);
      * an INBOUND rule must include the tested source interface (or be floating on every interface) - an inbound
        rule elsewhere never sees the test client's traffic, so the post-test could not show what it changes;
      * 0.1.41: an OUTBOUND rule or a rule for both directions may sit on any interface: the test flow leaves the
        firewall through some interface, and only the post-tests can tell whether it is this one (the preview says so);
      * one address family (IPv6 only with an IPv6 test client, 0.1.31), keep state, no route-to / reply-to override.
    0.1.49: iface None (level basic) - there is no test perspective, so an inbound rule may sit on any interface."""
    problems = []
    names = [x for x in (rule.get("interface") or "").split(",") if x]
    devs = logical_interfaces()
    unknown = [n for n in names if n not in devs]
    direction = rule.get("direction", "in") or "in"
    if unknown:
        problems.append(f"interface(s) {unknown} are not logical interfaces of this firewall (interface groups are "
                        f"not supported)")
    if direction not in ("in", "out", "any"):
        problems.append(f"direction {direction!r}: in, out or any")
    elif direction == "in" and names and iface is not None and iface not in [devs.get(n) for n in names]:
        problems.append(f"interface {rule.get('interface')!r} is not the tested source interface {iface} "
                        f"(an inbound rule outside the test perspective cannot be proven by the post-test)")
    if rule.get("interfacenot", "0") not in ("", "0"):
        problems.append("inverted interface match is not supported")
    af = rule.get("ipprotocol", "inet") or "inet"
    if af not in ("inet", "inet6"):
        problems.append(f"ipprotocol {af!r}: one address family per rule (inet or inet6)")
    elif test_ip and (":" in test_ip) != (af == "inet6"):        # B5.8 (0.1.31): the post-test must speak the rule's family
        problems.append(f"an {'IPv6' if af == 'inet6' else 'IPv4'} rule needs an {'IPv6' if af == 'inet6' else 'IPv4'} "
                        "test client (test IP of the profile)")
    if rule.get("statetype", "keep") != "keep":
        problems.append(f"statetype {rule.get('statetype')!r}: only keep state is supported")
    for k in ("gateway", "replyto", "divert-to"):
        if rule.get(k):
            problems.append(f"{k} is set: policy routing / divert is not supported")
    if problems:
        raise Refused("change_outside_scope", "; ".join(problems), problems=problems)


# ------------------------------------------------------------------ pf

def pf_label_lines(label):
    return [l for l in C.sh("/sbin/pfctl", "-P", "-sr").stdout.splitlines() if label and f'label "{label}"' in l]


_NAMED_PORT = re.compile(r"(?<= port )(= [A-Za-z]\S*|!= [A-Za-z]\S*)")


def _norm_pf(lines):
    """Comparable form of pf lines: no table counts, ports as numbers (a snapshot of 0.1.57 or older holds names)."""
    out = []
    for l in lines or []:
        p = re.search(r" proto (tcp|udp) ", l)
        out.append(_NAMED_PORT.sub(lambda m: m.group(1).split(" ")[0] + " " + str(
            E._service(m.group(1).split(" ")[1], p and p.group(1)) or m.group(1).split(" ")[1]),
            re.sub(r"<([A-Za-z0-9_]+):\d+>", r"<\1>", l.strip())))
    return out


def _same_pf(lines, snapshot):
    """Do the loaded lines equal the snapshot? None: they differ at most in a port name that stands for several ports."""
    a, b = _norm_pf(lines), _norm_pf(snapshot)
    if a == b:
        return True
    blur = lambda ls: [re.sub(r"(?<= port )(!?=) \S+", r"\1 ?", l) for l in ls]  # noqa: E731
    return None if any(_NAMED_PORT.search(l) for l in a + b) and blur(a) == blur(b) else False


def pf_reflects(d, uuid, cur):
    """0.1.10 (review R6R-06): does the LOADED ruleset hold the VALUES of the rule as it is configured now (not merely
    a line with its label)? A rule that is enabled before and after a `set` has its label in pf either way, so the
    label alone cannot tell a successful reload from a failed one. Returns (ok, detail)."""
    lines = pf_label_lines(uuid)
    want = cur is not None and cur.get("enabled") == "1"
    if not want:
        return not lines, {"method": "absence", "active_lines": lines[:4]}
    if not lines:
        return False, {"method": "presence", "reason": "rule not in the loaded ruleset"}
    devs = logical_interfaces()
    try:
        exp = E.expected(cur, devs.get(cur.get("interface"), cur.get("interface")), devs)
        parsed = [E.parse(l) for l in lines]
        if all(parsed):
            diffs = E.compare_lines(exp, parsed)
            return not any(diffs), {"method": "expected", "differences": diffs, "active_lines": lines[:4]}
    except E.NotProvable:
        pass
    if d.get("pre_pf") is not None and d.get("pre") is not None and semantic(cur) == semantic(d["pre"]):
        ok = _same_pf(lines, d["pre_pf"]) is True
        return ok, {"method": "snapshot_before_apply", "active_lines": lines[:4], "before_apply": d["pre_pf"][:4]}
    if d.get("post_pf") and semantic(cur) != semantic(d.get("post")) and _same_pf(lines, d["post_pf"]) is not False:
        return False, {"method": "snapshot_unconfirmed", "reason": "pf still shows the unconfirmed representation",
                       "active_lines": lines[:4]}
    return True, {"method": "presence_only", "note": "rule not expressible as an expected pf line and no snapshot "
                  "applies; only presence was verified", "active_lines": lines[:4]}


def pf_reload_and_wait(label, present, timeout=30, check=None):
    """Reload the filter and wait until the label's presence is as expected - and, with `check` (a callable returning
    (ok, detail)), until pf also holds the expected values. The configctl answer is kept in LAST_RELOAD."""
    def good():
        if (f'label "{label}"' in C.sh("/sbin/pfctl", "-P", "-sr").stdout) != present:
            return False
        return check()[0] if check else True
    f = C.lab_faults()
    if f.get("reload_error"):                                # LAB: configctl filter reload fails (nothing loaded)
        C.log("lab.reload_error")
        LAST_RELOAD.update(rc=1, out="LAB reload_error")
        return good()
    if f.get("skip_pf_reload"):
        return good()
    r = C.sh("/usr/local/sbin/configctl", "filter", "reload", timeout=120)
    LAST_RELOAD.update(rc=r.returncode, out=(r.stdout + r.stderr).strip()[-200:])
    t0 = C.now()
    while C.now() - t0 < timeout:
        if good():
            return True
        time.sleep(0.5)
    return False


def kill_states_since(label, since_ts, keep_ids=()):
    """Kill only states created by OUR rule (pf keeps the rule label on the state, `rlabel`, also after a reload)
    while the unconfirmed change was live. Older states of a changed rule (connections the previous version allowed)
    and every other connection stay untouched."""
    if not label:
        return {"killed": 0}
    keep_ids = frozenset(keep_ids)
    txt = C.sh("/sbin/pfctl", "-vvss").stdout
    killed, kept, cur = [], 0, None
    max_age = (C.now() - since_ts) + 2 if since_ts else None
    for line in txt.splitlines():
        if not line.startswith(" "):
            cur = {"head": line.strip()}
            continue
        if cur is None:
            continue
        a = re.search(r"age (\d+):(\d+):(\d+),.*rlabel ([^\s,]+)", line)
        if a:
            cur["age"] = int(a.group(1)) * 3600 + int(a.group(2)) * 60 + int(a.group(3))
            cur["rlabel"] = a.group(4)
        i = re.search(r"id: ([0-9a-f]+) creatorid: ([0-9a-f]+)", line)
        if i and cur.get("rlabel") == label:
            if (max_age is None or cur["age"] <= max_age) and i.group(1) not in keep_ids:
                C.sh("/sbin/pfctl", "-k", "id", "-k", i.group(1))
                killed.append({"id": i.group(1), "age": cur["age"], "head": cur["head"][:120]})
            else:
                kept += 1
    return {"killed": len(killed), "states": killed[:20], "older_states_kept": kept}


_STATE_HEAD = re.compile(r"^(\S+) (\S+) (\S+?)(?: \((\S+)\))? (<-|->) (\S+)\s")


def _hostport(tok):
    """'a.b.c.d:port' or (0.1.44, review B6R-05) pfctl's IPv6 form 'addr[port]' -> (host, port); no port -> (tok, None)."""
    m = re.fullmatch(r"(.+)\[(\d+)\]", tok)
    if m:
        return m.group(1), m.group(2)
    if tok.count(":") > 1:                                  # a bare IPv6 address (ICMPv6 without a port number)
        return tok, None
    host, _, port = tok.rpartition(":")
    return (host, port) if host and port.isdigit() else (tok, None)


def parse_states(txt):
    """`pfctl -vvss` -> list of {proto, src, sport, dst, dport, inbound, nat_src, age, id, origif}. A state bound to its
    interface starts with the interface instead of `all` (0.1.58: it was skipped and stayed open)."""
    out, cur = [], None
    for line in txt.splitlines():
        if not line.startswith(" "):
            m = _STATE_HEAD.match(line + " ")
            cur = None
            if m:
                bound, proto, left, orig, arrow, right = m.groups()
                if arrow == "<-":                              # inbound: right opened the connection to left
                    (src, sport), (dst, dport), nat = _hostport(right), _hostport(left), None
                else:                                          # outbound: left (or the original before NAT) to right
                    (src, sport), (dst, dport) = _hostport(orig or left), _hostport(right)
                    nat = _hostport(left) if orig else None
                cur = {"proto": proto, "src": src, "sport": sport, "dst": dst, "dport": dport, "inbound": arrow == "<-",
                       "nat_src": nat, "age": None, "id": None, "origif": None if bound == "all" else bound, "rlabel": None, "head": line.strip()[:120]}
                out.append(cur)
            continue
        if cur is None:
            continue
        a = re.search(r"age (\d+):(\d+):(\d+)", line)
        if a:
            cur["age"] = int(a.group(1)) * 3600 + int(a.group(2)) * 60 + int(a.group(3))
        rl = re.search(r"rlabel ([^\s,]+)", line)
        if rl:
            cur["rlabel"] = rl.group(1)
        i = re.search(r"id: ([0-9a-f]+) creatorid", line)
        if i:
            cur["id"] = i.group(1)
        o = re.search(r"origif: (\S+)", line)
        if o:
            cur["origif"] = o.group(1)
    return out


def open_states(op_id):
    """Every connection for a rollback that ends some of them. A line that cannot be read may hide one that has to be
    ended: alert, so that it is never silent."""
    txt = C.sh("/sbin/pfctl", "-vvss").stdout
    bad = [l.strip() for l in txt.splitlines() if l.strip() and not l.startswith(" ") and not _STATE_HEAD.match(l + " ")]
    if bad:
        C.alert(op_id, "states_unreadable_not_ended", count=len(bad), lines=[l[:120] for l in bad[:3]])
    return parse_states(txt)


def _flow(st):
    return st["proto"], st["src"], st["sport"], st["dst"], st["dport"]


def states_decided_by(rule_lines, states, since_ts, iface, ctx, now_ts, tables=None, keep_ids=()):
    """0.1.15: states opened after `since_ts` that a restored BLOCK rule now matches, plus the other half of the same
    connection. Inbound states on the tested source interface `iface` (the alpha scope); 0.1.41: with a restored
    outbound or floating rule also outbound states and inbound states on other interfaces - an outbound rule sees the
    packet after NAT, so it is compared with the translated source. 0.1.57: aliases are looked up in `tables`, and a
    connection is also ended when the rule text cannot decide (gc_states). Pure function for tests."""
    rules = ST.parsed(rule_lines, "block")
    # a single-interface inbound rule keeps the alpha scope (states on the tested interface only)
    wide = any(r["dir"] != "in" or r["iface"] is None for r in rules) or len({r["iface"] for r in rules}) > 1
    # 0.1.49/0.1.58 (level basic, no tested interface): the rule text alone decides, also for a group or `! interface`
    wide, keep_ids = wide or iface is None, frozenset(keep_ids)
    flows = {_flow(st) for st in states if ST.in_window(st, since_ts, now_ts, keep_ids)
             and (wide or (st["inbound"] and st["origif"] == iface)) and ST.may_match(rules, st, ctx, tables or {})}
    # both halves of every matched connection (inbound + the outbound/NAT half), each state once
    return [st for st in states if _flow(st) in flows]


def kill_states_decided_by(rule_lines, since_ts, iface, keep_ids=(), op_id=None):
    hits = states_decided_by(rule_lines, open_states(op_id), since_ts, iface,
                             ST.context(), C.now(), ST.load_tables(rule_lines), keep_ids)
    for st in hits:
        if st["id"]:
            C.sh("/sbin/pfctl", "-k", "id", "-k", st["id"])
    return {"killed": len(hits), "states": [st["head"] for st in hits[:20]]}


def young_states(uuid):
    """0.1.57: connections that exist right before the write and that the rollback of this rule could take for
    connections of the window: made by the rule itself, or matched by it as a block rule. Never stops the change."""
    try:
        lines = pf_label_lines(uuid)
        rules, ctx, tables = ST.parsed(lines, "block"), ST.context(), ST.load_tables(lines)
        return ST.before_write(C.sh("/sbin/pfctl", "-vvss").stdout, parse_states,
                               lambda st: st["rlabel"] == uuid or ST.may_match(rules, st, ctx, tables))
    except Exception as e:  # noqa: BLE001 - without the list a rollback ends a few connections more, nothing else
        C.log("states_before.failed", error=f"{type(e).__name__}: {e}"[:200])
        return []


# ------------------------------------------------------------------ the type

@T.register
class RuleType(T.ChangeType):
    name = "rule"
    version = 2                      # 0.1.15: + delete
    ops = ("add", "set", "delete")

    # ---- arm
    def validate(self, ch):
        if ch.get("op") not in self.ops:
            raise Refused("unsupported_change", "only one 'add', 'set' or 'delete' of one filter rule is supported")
        if ch["op"] in ("set", "delete") and not C.UUID_RE.match(ch.get("uuid", "")):
            raise Refused("bad_request", f"{ch['op']} needs the uuid of an existing rule")
        if ch["op"] == "delete":
            if ch.get("rule"):
                raise Refused("bad_request", "delete takes no rule fields")
            ch["rule"] = {}
            return
        if not isinstance(ch.get("rule"), dict) or not ch["rule"]:
            raise Refused("bad_request", "rule fields missing")
        for k, v in ch["rule"].items():
            if not re.match(r"^[a-z_]{1,40}$", k) or not isinstance(v, str) or len(v) > 4096:
                raise Refused("bad_request", f"rule field {k!r}")

    def arm(self, d, ch, iface):
        out = {}
        if ch["op"] == "delete":
            pre_rule = php("get", ch["uuid"])["rule"]
            if pre_rule is None:
                raise Refused("rule_not_found", "the rule to delete does not exist")
            # the rule must act in the tested perspective, so the post-test can show what its removal changes
            check_rule_scope(pre_rule, iface, d.get("test_ip"))
            out.update(uuid=ch["uuid"], pre=pre_rule, delta_keys=None)
            # what pf must show again after a rollback: derivable now, else the snapshot before the write is used
            try:
                restore_expected = E.expected(pre_rule, iface, logical_interfaces())
            except E.NotProvable as e:
                restore_expected = {"not_derivable": str(e)}
            out["effect_expected"] = {"present": False, "delete": True, "restore_expected": restore_expected}
            out["shadow_check"] = {"decided": True, "shadow": None, "note": "delete: not applicable"}
            return out
        if ch["op"] == "set":
            pre_rule = php("get", ch["uuid"])["rule"]
            if pre_rule is None:
                raise Refused("rule_not_found", "the rule to change does not exist")
            delta = sorted(k for k, v in ch["rule"].items() if k not in META_FIELDS and pre_rule.get(k) != v)
            if not delta:
                raise Refused("no_change", "the requested values equal the current rule")
            check_rule_scope(dict(pre_rule, **ch["rule"]), iface, d.get("test_ip"))
            out.update(uuid=ch["uuid"], pre=pre_rule, delta_keys=delta)
        else:
            check_rule_scope(ch["rule"], iface, d.get("test_ip"))
            ch["rule"]["description"] = (ch["rule"].get("description", "") + " " + d["marker"]).strip()
            out.update(uuid=None, pre=None, delta_keys=None)
        # 0.1.7: the effect of the change must be provable in the active ruleset - decided BEFORE anything is applied
        try:
            out["effect_expected"] = E.provable_change(ch["op"], out.get("pre"), ch["rule"], iface, logical_interfaces())
        except E.NotProvable as e:
            raise Refused("effect_proof_not_possible", f"the effect of this change cannot be proven in the active "
                                                       f"ruleset: {e}; nothing was applied")
        # 0.1.14 (Beta 1.2): a change another rule decides before it can act is refused here, naming that rule
        out["shadow_check"] = self._shadow_at_arm(ch, out)
        sh = out["shadow_check"].get("shadow")
        if sh:
            raise Refused("change_shadowed", f"the change would not take effect: {sh['name']} decides this traffic "
                                             f"{'before' if sh['position'] == 'earlier' else 'after'} it "
                                             f"({sh['decision']}{' quick' if sh['quick'] else ''}); nothing was applied",
                          shadow=sh)
        return out

    def _shadow_at_arm(self, ch, out):
        """Predicted position of the resulting rule in the loaded ruleset + shadow check. Never raises: a problem of
        the check itself is recorded and arming continues (the post-test stays the safety net)."""
        exp = out["effect_expected"]
        if not exp.get("present"):
            return {"decided": True, "shadow": None, "note": "rule disabled: nothing to shadow"}
        try:
            rule = dict(out.get("pre") or {}, **ch["rule"])
            lines = C.sh("/sbin/pfctl", "-P", "-sr").stdout.splitlines()
            earlier, later, pos = SH.predicted_position(rule.get("sequence"), php("list")["rules"], lines,
                                                        priority=200000 if E.is_floating(rule) else 400000,
                                                        exclude=out.get("uuid"))
            if earlier is None:
                return {"decided": False, "shadow": None, "position": pos}
            res = SH.find(SH.rule_from_expected(exp), lines, earlier, later, SH.context(), own_label=out.get("uuid"))
            if res["shadow"]:
                rules = php("dump").get("rules") or {}
                res["shadow"]["name"] = SH.describe(res["shadow"], rules)
                res["shadow"]["rule"] = SH.describe_parts(res["shadow"], rules)
            return {"decided": True, "position": pos, **res}
        except Exception as e:  # noqa: BLE001
            C.log("shadow.arm_check_error", error=f"{type(e).__name__}: {e}"[:300])
            return {"decided": False, "shadow": None, "error": f"{type(e).__name__}: {e}"[:300]}

    # ---- apply
    def before_write(self, d):
        # 0.1.10 (review R6R-06): what pf showed for the rule BEFORE the write - the reference for a rollback whose
        # restored rule cannot be expressed as an expected pf line (e.g. a port alias in the original rule)
        ch = d["change"]
        return {"pre_pf": pf_label_lines(ch["uuid"]) if ch["op"] in ("set", "delete") else []}

    def write(self, d):
        ch = d["change"]
        keep = young_states(ch["uuid"]) if ch["op"] in ("set", "delete") else []
        if ch["op"] == "add":
            r = php("add", json.dumps(ch["rule"]))
        elif ch["op"] == "delete":                              # refused if changed since arm, like set
            r = php("delete", ch["uuid"], json.dumps(semantic(d["pre"])))
        else:                                                   # 0.1.6 (review F7): refused if changed since arm
            r = php("set", ch["uuid"], json.dumps(ch["rule"]), json.dumps(semantic(d["pre"])))
        if r.get("status") == "changed_since_arm":
            return {"status": "changed_since_arm", "fields": r.get("fields"), "raw": r}
        if r.get("status") != "ok":
            return {"status": "refused", "raw": r}
        if ch["op"] == "delete":
            return {"status": "ok", "journal": {"uuid": ch["uuid"], "post": None, "states_before": keep}, "object_id": ch["uuid"]}
        return {"status": "ok", "journal": {"uuid": r["uuid"], "post": r["rule"], "states_before": keep}, "object_id": r["uuid"]}

    def written(self, d):
        ch = d["change"]
        if ch["op"] == "delete":
            return php("get", ch["uuid"])["rule"] is None
        return bool(php("find", d["marker"])["uuids"]) if ch["op"] == "add" else \
            semantic(php("get", ch["uuid"])["rule"]) != semantic(d["pre"])

    def write_in_flight(self):
        return C.sh("/bin/pgrep", "-f", "gc_rules.php (add|set|delete) ").returncode == 0

    def after_write(self, d, result):
        uuid, post = result["journal"]["uuid"], result["journal"]["post"]
        ok = pf_reload_and_wait(uuid, present=post is not None and post.get("enabled") == "1")
        pf_text = pf_label_lines(uuid)
        return {"visible": ok, "journal": {"pf_visible": ok, "post_pf": pf_text},   # 0.1.10: unconfirmed form in pf
                "event": {"label_visible": ok, "pf_rules": pf_text[:4]}, "alert": None if ok else
                ("applied_change_not_visible_in_pf", {"uuid": uuid})}

    def lab_after_reload(self, d, faults):
        if faults.get("foreign_set_after_reload"):             # LAB: somebody changes the rule right after our reload
            php("set", d["uuid"], json.dumps(faults["foreign_set_after_reload"]))
            C.sh("/usr/local/sbin/configctl", "filter", "reload", timeout=120)

    def effect_proof(self, d):
        """saved + active (gc_effect). The functional part (post-tests, behaviour test) is OPNexus' job."""
        ch, uuid_, post, iface = d["change"], d["uuid"], d["post"], d["iface"]
        if ch["op"] == "delete":                               # 0.1.15: gone from the configuration AND from pf
            saved_ok = php("get", uuid_)["rule"] is None
            lines = pf_label_lines(uuid_)
            return {"ok": saved_ok and not lines, "saved": {"ok": saved_ok, "differences": {} if saved_ok else
                                                            {"rule": "still in the configuration"}},
                    "active": {"ok": not lines, "checked": "deleted rule must be absent from the loaded ruleset",
                               "active_lines": lines[:4]},
                    "ruleset_fp": C.ruleset_fingerprint(), "t": round(C.now(), 3),
                    "reason": None if saved_ok and not lines else
                    ("rule still in the configuration" if not saved_ok else "rule still in the loaded ruleset")}
        saved_ok, saved_diff = E.saved_check(ch["op"], ch["rule"], semantic(post))
        try:
            exp = E.expected(post, iface, logical_interfaces())
            active = E.active_proof(uuid_, exp, php("list")["rules"], C.sh("/sbin/pfctl", "-P", "-sr").stdout,
                                    post.get("interface"))
        except E.NotProvable as e:
            active = {"ok": False, "reason": f"not provable: {e}"}
        reason = None if saved_ok else f"saved configuration differs from the request: {sorted(saved_diff)}"
        if saved_ok and not active.get("ok"):
            reason = active.get("reason") or ("active rule representation differs" if not active.get("fields_ok", True)
                                              else "rule order in the active ruleset differs from the configuration")
        shadow = self._shadow_after_apply(d) if saved_ok and active.get("ok") else None
        if shadow and shadow.get("shadow"):
            sh = shadow["shadow"]
            active = dict(active, ok=False, shadow=sh)
            reason = f"shadowed: {sh['name']} decides this traffic {'before' if sh['position'] == 'earlier' else 'after'} " \
                     f"the changed rule ({sh['decision']}{' quick' if sh['quick'] else ''})"
        return {"ok": saved_ok and bool(active.get("ok")), "saved": {"ok": saved_ok, "differences": saved_diff},
                "active": active, "shadow_check": shadow, "ruleset_fp": C.ruleset_fingerprint(), "t": round(C.now(), 3),
                "reason": reason}

    def _shadow_after_apply(self, d):
        """0.1.14 (Beta 1.2): the same check on the REAL position of the applied rule (catches what arm could not
        decide, e.g. the same sequence as another rule). Never raises."""
        try:
            post = d["post"]
            if post.get("enabled") != "1":
                return None
            lines = C.sh("/sbin/pfctl", "-P", "-sr").stdout.splitlines()
            earlier, later = SH.actual_position(d["uuid"], lines)
            if earlier is None:
                return {"decided": False, "shadow": None, "reason": "rule not in the loaded ruleset"}
            exp = E.expected(post, d["iface"], logical_interfaces())
            res = SH.find(SH.rule_from_expected(exp), lines, earlier, later, SH.context(), own_label=d["uuid"])
            if res["shadow"]:
                rules = php("dump").get("rules") or {}
                res["shadow"]["name"] = SH.describe(res["shadow"], rules)
                res["shadow"]["rule"] = SH.describe_parts(res["shadow"], rules)
            return {"decided": True, **res}
        except Exception as e:  # noqa: BLE001
            C.log("shadow.apply_check_error", error=f"{type(e).__name__}: {e}"[:300])
            return {"decided": False, "shadow": None, "error": f"{type(e).__name__}: {e}"[:300]}

    # ---- window
    def current(self, d, object_id=None):
        uuid = object_id or d.get("uuid")
        return semantic(php("get", uuid)["rule"]) if uuid else None

    def changed_since_apply(self, d, cur):
        if d["change"]["op"] == "delete":
            return cur is not None                              # somebody re-created the deleted rule
        return cur != semantic(d["post"])

    def foreign_change(self, d):
        if d.get("state") != "applied" or not d.get("uuid"):
            return None
        cur = self.current(d)
        if d["change"]["op"] == "delete":
            return None if cur is None else {"fields": ["(re-created)"], "present": True, "classes": {}}
        post = semantic(d["post"])
        if cur == post:
            return None
        diff = sorted(k for k in set(cur or {}) | set(post) if (cur or {}).get(k) != post.get(k))
        return {"fields": diff, "present": cur is not None, "classes": classify_fields(diff)}

    # ---- rollback
    def _locate(self, d):
        """uuid of the operation's rule; for an add whose journal never got the uuid (crash between write and journal)
        by its marker. Returns (uuid, hits)."""
        uuid = d.get("uuid")
        if uuid is None and d["change"]["op"] == "add":
            hits = php("find", d["marker"])["uuids"]
            return (hits[0] if len(hits) == 1 else None), hits
        return uuid, None

    def unconfirmed_active(self, d, cur):
        """Is any part of Guarded Change's UNCONFIRMED change still in the configuration?"""
        if d["change"]["op"] == "add":
            return cur is not None and cur.get("enabled") == "1"
        if d["change"]["op"] == "delete":
            return cur is None                                  # the unconfirmed deletion is still in effect
        if cur is None:
            return False
        post = semantic(d.get("post")) or dict(semantic(d["pre"]), **d["change"]["rule"])
        return any(cur.get(k) == post.get(k) for k in d.get("delta_keys") or [])

    def rollback(self, j, boot=False):
        d = j.d
        f = C.lab_faults()
        uuid = d.get("uuid")
        op = d["change"]["op"]
        if uuid is None and op == "add":                    # crash between write and journal: find it by marker
            hits = php("find", d["marker"])["uuids"]
            j.event("uuid_by_marker", hits=hits)
            if len(hits) > 1:
                d["state"] = "conflict"
                j.event("conflict_marker_ambiguous", hits=hits)
                C.alert(d["op_id"], "conflict_marker_ambiguous", hits=hits)
                return
            uuid = hits[0] if hits else None
            d["uuid"] = uuid
        pre, post = semantic(d.get("pre")), semantic(d.get("post"))
        if op == "delete":
            return self._rollback_delete(j, boot, f)
        if op == "set" and post is None:
            post = dict(pre, **{k: v for k, v in d["change"]["rule"].items() if k not in META_FIELDS})
            j.event("post_derived_from_pre_and_spec")
        if uuid is None and op == "add":
            result = {"outcome": "absent"}
        elif f.get("restore_noop"):
            result = {"outcome": "deleted"} if op == "add" else {"outcome": "restore3", "reverted": d["delta_keys"],
                                                                  "already": [], "conflicts": {}, "foreign_kept": []}
            j.event("LAB_FAULT_restore_noop_pretended_success")
        elif op == "add":
            # post unknown (crash between write and journal): compare the fields Guarded Change wrote (0.1.6, review F12)
            result = php("undo_add", uuid, json.dumps(post if post is not None else {"spec": d["change"]["rule"]}))
        else:
            result = php("restore3", uuid, json.dumps({"pre": pre, "post": post, "delta": d["delta_keys"]}))
        if result.get("status") not in (None, "ok"):
            raise RuntimeError(f"restore refused: {result}")
        j.event("restore", **{k: v for k, v in result.items() if k != "status"})
        oc = result["outcome"]
        if op == "add":
            target = {"deleted": "rolled_back", "absent": "rolled_back", "neutralized": "neutralized",
                      "already_disabled": "neutralized"}[oc]
            if oc == "absent" and d.get("uuid"):
                C.alert(d["op_id"], "info_rule_deleted_by_someone_else_during_window", uuid=uuid)
            if oc in ("neutralized", "already_disabled"):
                C.alert(d["op_id"], "neutralized_foreign_edit_kept_disabled", uuid=uuid, foreign_fields=result.get("foreign_fields"))
            expect_label_in_pf = False
        else:
            if oc == "absent":
                target = "conflict"
                C.alert(d["op_id"], "conflict_rule_deleted_by_someone_else", uuid=uuid)
            elif result["conflicts"]:
                target = "conflict"
                C.alert(d["op_id"], "conflict_field_changed_by_someone_else", uuid=uuid, conflicts=result["conflicts"],
                        foreign_policy_fields=result.get("foreign_policy_fields"))
            else:
                target = "rolled_back_merged" if result["foreign_kept"] else "rolled_back"
                if result.get("foreign_audit_fields"):
                    C.alert(d["op_id"], "foreign_audit_field_change_kept", uuid=uuid, fields=result["foreign_audit_fields"],
                            values=result.get("foreign_values"))
            expect_label_in_pf = pre is not None and pre.get("enabled") == "1" and oc != "absent"
        cur = semantic(php("get", uuid)["rule"]) if uuid else None
        if op == "add":
            cfg_ok = cur is None if target == "rolled_back" else (cur is not None and cur.get("enabled") == "0")
        elif oc == "absent" or target == "conflict":
            cfg_ok = True                                    # nothing was reverted on purpose; the conflict is the result
        else:
            cfg_ok = cur is not None and all(cur.get(k) == pre.get(k) for k in result.get("reverted", []) + result.get("already", []))
        if boot:
            pf_ok, kill = None, None
            d["pf_verification_pending"] = True
        elif target == "conflict":
            pf_ok = pf_reload_and_wait(uuid, present=True, check=lambda: pf_reflects(d, uuid, cur)) if uuid and oc != "absent" else True
            kill = None
        else:
            # 0.1.10 (R6R-06): for a `set` the values in pf are verified, not only the label (a failed reload left the
            # unconfirmed values active while the label was present)
            chk = (lambda: pf_reflects(d, uuid, cur)) if op == "set" else None
            pf_ok = pf_reload_and_wait(uuid, present=expect_label_in_pf, check=chk) if uuid else True
            kill = kill_states_since(uuid, d.get("applied_at"), d.get("states_before") or ())
            if op == "set" and uuid and expect_label_in_pf and pf_ok:
                # 0.1.44 (review B6R-06): a `set` that weakened a block rule (disabled, narrowed, block -> pass) let OTHER
                # rules open connections during the window; the restored block rule decides them differently - end them
                # like the rollback of a delete does (they do not carry this rule's label)
                more = kill_states_decided_by(pf_label_lines(uuid), d.get("applied_at"), d["iface"],
                                              d.get("states_before") or (), d.get("op_id"))
                kill = dict(kill, decided_by_restored_rule=more)
        d["expect_label_in_pf"] = expect_label_in_pf
        pf_detail = pf_reflects(d, uuid, cur)[1] if uuid and not boot and oc != "absent" else None
        j.event("verified", config_ok=cfg_ok, pf_ok=pf_ok, states=kill, pf_check=pf_detail, reload=dict(LAST_RELOAD))
        if not cfg_ok or pf_ok is False:
            T.verification_failed(d, config_ok=cfg_ok, pf_ok=pf_ok)
            return
        d["state"] = target
        d["finished_at"] = C.now()
        C.log("rollback.done", op_id=d["op_id"], state=target)

    def _rollback_delete(self, j, boot, f):
        """0.1.15: re-create the deleted rule with the same uuid and fields, verify config and pf, and end the
        connections that were opened during the window and that the restored rule decides differently (they were
        decided by OTHER rules while ours was gone, so they do not carry our label)."""
        d = j.d
        uuid, pre = d["uuid"], d["pre"]
        if f.get("restore_noop"):
            result = {"outcome": "restored"}
            j.event("LAB_FAULT_restore_noop_pretended_success")
        else:
            result = php("restore_deleted", uuid, json.dumps(pre))
        if result.get("status") not in (None, "ok"):
            raise RuntimeError(f"restore refused: {result}")
        j.event("restore", **{k: v for k, v in result.items() if k not in ("status", "rule")})
        oc = result["outcome"]
        if oc == "present_different":
            d["state"] = "conflict"
            C.alert(d["op_id"], "conflict_deleted_rule_recreated_differently", uuid=uuid)
            d["expect_label_in_pf"] = None
            j.event("verified", config_ok=True, pf_ok=None, states=None, note="nothing overwritten (conflict)")
            return
        cur = semantic(php("get", uuid)["rule"])
        skip = {"sort_order", "prio_group"}
        cfg_ok = cur is not None and {k: v for k, v in cur.items() if k not in skip} == \
            {k: v for k, v in semantic(pre).items() if k not in skip}
        expect = pre.get("enabled") == "1"
        d["expect_label_in_pf"] = expect
        if boot:
            pf_ok, kill = None, None
            d["pf_verification_pending"] = True
        else:
            pf_ok = pf_reload_and_wait(uuid, present=expect, check=lambda: pf_reflects(d, uuid, cur))
            kill = kill_states_decided_by(pf_label_lines(uuid), d.get("applied_at"), d["iface"],
                                          d.get("states_before") or (), d.get("op_id")) if expect else {"killed": 0}
        pf_detail = pf_reflects(d, uuid, cur)[1] if not boot else None
        j.event("verified", config_ok=cfg_ok, pf_ok=pf_ok, states=kill, pf_check=pf_detail, reload=dict(LAST_RELOAD))
        if not cfg_ok or pf_ok is False:
            T.verification_failed(d, config_ok=cfg_ok, pf_ok=pf_ok)
            return
        d["state"] = "rolled_back"
        d["finished_at"] = C.now()
        C.log("rollback.done", op_id=d["op_id"], state="rolled_back")

    def verify_after_boot(self, d):
        """(ok, label_present), or None when the values cannot be verified right now (stays pending; the sweep retries)."""
        present = bool(d.get("uuid")) and f'label "{d["uuid"]}"' in C.sh("/sbin/pfctl", "-P", "-sr").stdout
        ok = present == d.get("expect_label_in_pf", False)
        if ok and present and d["change"]["op"] in ("set", "delete"):   # 0.1.10 (R6R-06): the restored values, too
            try:
                ok = pf_reflects(d, d["uuid"], semantic(php("get", d["uuid"])["rule"]))[0]
            except Exception as e:  # noqa: BLE001
                C.log("boot.pf_values_unverifiable", error=str(e)[:200])
                return None
        return ok, present

    # ---- verification / resolution
    def operation_check(self, d, final):
        """Per-operation part of cmd_verify: (problems, fields for the answer)."""
        problems = []
        st = d.get("state")
        uuid = d.get("uuid")
        if uuid is None and d["change"]["op"] == "add":
            hits = php("find", d["marker"])["uuids"]
            uuid = hits[0] if len(hits) == 1 else None
            if len(hits) > 1:
                problems.append("marker ambiguous")
        cur = semantic(php("get", uuid)["rule"]) if uuid else None
        if st not in final or d.get("pf_verification_pending"):
            problems.append(f"operation not final ({st})")
        if st != "confirmed" and self.unconfirmed_active(d, cur):
            problems.append("an unconfirmed Guarded Change value is active in the configuration")
        pf_present = bool(uuid) and f'label "{uuid}"' in C.sh("/sbin/pfctl", "-P", "-sr").stdout
        cfg_present = cur is not None and cur.get("enabled") == "1"
        pf_ok, pf_detail = pf_reflects(d, uuid, cur) if uuid else (True, None)
        if uuid and (pf_present != cfg_present or not pf_ok):          # 0.1.10 (R6R-06): values, not only presence
            problems.append("the loaded ruleset does not agree with the configuration for this rule")
        return problems, {"pf_check": pf_detail, "rule_uuid": uuid, "rule_in_config": cfg_present,
                          "rule_in_pf": pf_present}

    def firewall_check(self, journals, alerting_final):
        """Firewall-wide part of cmd_verify for rules: marked rules without a confirmed journal (0.1.8, R6-02) and every
        rule operation that did not end cleanly and was not resolved with a verification (0.1.10, R6R-05)."""
        journals_by_marker = {d.get("marker"): d for d in journals if d.get("marker")}
        rules = {u: semantic(r) or {} for u, r in (php("dump").get("rules") or {}).items()}   # 0.1.10: one model load
        problems, orphans, unclean = [], [], []
        for u, rule in rules.items():
            m = re.search(r"\[gc:[0-9a-f]{8}\]", rule.get("description") or "")
            if not m or rule.get("enabled") != "1":
                continue
            d = journals_by_marker.get(m.group(0))
            if d is None or d.get("state") != "confirmed":
                orphans.append({"uuid": u, "marker": m.group(0), "journal_state": d.get("state") if d else None})
        if orphans:
            problems.append("active rule(s) with a Guarded Change marker but without a confirmed journal")
        for d in journals:
            if d.get("unreadable") or d.get("state") not in alerting_final or (d.get("resolution") or {}).get("verified_at"):
                continue
            uuid = d.get("uuid")
            if uuid is None and d["change"]["op"] == "add":
                hits = [u for u, r in rules.items() if d.get("marker") and d["marker"] in (r.get("description") or "")]
                uuid = hits[0] if len(hits) == 1 else None
            cur = rules.get(uuid) if uuid else None
            why = []
            if d.get("state") in ("arm_failed", "apply_failed") and not uuid:
                continue                                      # nothing was written (verified when it ended)
            try:
                if self.unconfirmed_active(d, cur):
                    why.append("an unconfirmed Guarded Change value is active in the configuration")
                if uuid and not pf_reflects(d, uuid, cur)[0]:
                    why.append("the loaded ruleset does not agree with the configuration for this rule")
            except Exception as e:  # noqa: BLE001 - not checkable counts as not verified (fail-closed)
                why.append(f"not checkable: {type(e).__name__}: {str(e)[:120]}")
            if why:
                unclean.append({"op_id": d["op_id"], "state": d.get("state"), "uuid": uuid, "problems": why})
        if unclean:
            problems.append("operation(s) that did not end cleanly still leave unconfirmed values active")
        return {"problems": problems, "marker_rules_unconfirmed": orphans, "operations_not_clean": unclean}

    def resolve_check(self, d):
        """A person says the conflict/failure was resolved by hand. Verified, not believed: Guarded Change's unconfirmed values
        must be gone, the filter is reloaded so pf reflects what the person configured, pf must agree, and states created
        by the unconfirmed rule are killed. Returns {"verified": bool, ...}."""
        uuid, _ = self._locate(d)
        cur = semantic(php("get", uuid)["rule"]) if uuid else None
        if self.unconfirmed_active(d, cur):
            return {"verified": False, "reason": "Guarded Change's unconfirmed values are still in the configuration",
                    "refused_event": "unconfirmed change still active", "comparison": self.compare(dict(d, uuid=uuid))}
        expect = cur is not None and cur.get("enabled") == "1"
        pf_ok = pf_reload_and_wait(uuid, present=expect, check=lambda: pf_reflects(d, uuid, cur)) if uuid else True
        kill = kill_states_since(uuid, d.get("applied_at"), d.get("states_before") or ()) if uuid else {"killed": 0}
        if not pf_ok:
            return {"verified": False, "reason": "the loaded ruleset does not reflect the configuration",
                    "refused_event": "pf does not reflect the configuration"}
        return {"verified": True, "resolution": {"final_rule": cur, "pf_ok": pf_ok, "states": kill},
                "event": {"rule_present": cur is not None, "states": kill}}

    # ---- views
    def compare(self, d):
        """Pre-change state, Guarded Change's change and the current state, field by field (for the conflict display)."""
        uuid = d.get("uuid")
        try:
            cur = semantic(php("get", uuid)["rule"]) if uuid else None
        except Exception as e:  # noqa: BLE001
            return {"error": str(e)}
        pre, post = semantic(d.get("pre")), semantic(d.get("post"))
        if d["change"]["op"] == "set" and post is None and pre is not None:
            post = dict(pre, **{k: v for k, v in d["change"]["rule"].items() if k not in META_FIELDS})
        keys = sorted(set(pre or {}) | set(post or {}) | set(cur or {}))
        fields = []
        for k in keys:
            a, b, c = (pre or {}).get(k), (post or {}).get(k), (cur or {}).get(k)
            if a == b == c:
                continue
            if pre is None and b == c and k not in KEY_FIELDS:
                continue                                  # a new rule: show what matters and what somebody else changed
            fields.append({"field": k, "pre": a, "guarded_change": b, "current": c, "class": classify_fields([k])[k],
                           "ours": k in (d.get("delta_keys") or ([] if pre else list((post or {}).keys())))})
        if d["change"]["op"] == "delete":
            active = "ACTIVE (rule deleted, deletion not confirmed)" if cur is None else "inactive (rule present again)"
        elif d["change"]["op"] == "add":
            if cur is None:
                active = "inactive (rule absent)"
            elif cur.get("enabled") == "0":
                active = "inactive (rule disabled)"
            elif post and cur == post:
                active = "ACTIVE (unconfirmed rule unchanged and enabled)"
            else:
                active = "ACTIVE, modified by somebody else"
        else:
            delta = d.get("delta_keys") or []
            if cur is None:
                active = "rule deleted by somebody else"
            elif all(cur.get(k) == (post or {}).get(k) for k in delta):
                active = "ACTIVE (all changed fields still hold Guarded Change's values)"
            elif all(cur.get(k) == (pre or {}).get(k) for k in delta):
                active = "inactive (changed fields are back at their previous values)"
            else:
                active = "PARTIAL / foreign values in the changed fields"
        label_in_pf = bool(uuid) and f'label "{uuid}"' in C.sh("/sbin/pfctl", "-P", "-sr").stdout
        return {"fields": fields, "change_active_in_config": active, "rule_label_in_loaded_ruleset": label_in_pf,
                "current_present": cur is not None}

    def object_ids(self, d):
        return [x for x in (d.get("uuid"), d["change"].get("uuid")) if x]

    def after_confirm(self, d):
        """0.1.40: the marker in the description is needed only during the window (to find the own rule after a crash, to
        tell an unconfirmed rule from a confirmed one). Once confirmed it goes, so the rule reads as the person wrote it
        (and as OPNexus deploys it: no difference between hosts deployed guarded and normally). Only the description
        changes - pf knows the rule by its UUID label, no filter reload. The journal's post follows."""
        if d["change"]["op"] != "add" or not d.get("uuid") or not d.get("marker"):
            return
        cur = php("get", d["uuid"])["rule"] or {}
        desc = cur.get("description") or ""
        if d["marker"] not in desc:
            return                                            # someone changed it meanwhile: theirs stays
        clean = re.sub(r"\s*" + re.escape(d["marker"]), "", desc).strip()
        r = php("set", d["uuid"], json.dumps({"description": clean}))
        if r.get("status") != "ok":
            raise RuntimeError(f"marker not removed: {r.get('status')}")
        if isinstance(d.get("post"), dict):
            d["post"] = dict(d["post"], description=clean)
        d["marker_removed"] = True

    def manual(self, state):
        return MANUAL.get(state)
