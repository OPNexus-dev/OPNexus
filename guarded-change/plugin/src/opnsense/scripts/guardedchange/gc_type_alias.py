"""Guarded Change change type "alias" (0.1.16, Beta 1.4): the CONTENT of one existing host/network alias.

Scope (everything else is refused at arm, nothing applied):
  * alias type host or network, enabled, IPv4 entries only (addresses / CIDR) - before AND after (a rollback must be
    verifiable in the pf table, FQDNs, ranges or nested aliases are not);
  * the alias is used by at least one filter rule on the TESTED interface (single interface, not floating) and by
    NOTHING else in the configuration (rules on other interfaces, floating rules, NAT, other aliases, ...): otherwise
    the change would act where the post-test cannot see it.
Effect proof: the configuration holds exactly the requested entries AND the loaded pf table (`pfctl -t NAME -T show`)
holds exactly them. Rollback: the previous content is written back only if the alias still holds Guarded Change's content
(else conflict, nothing overwritten), the table is reloaded and verified, and connections opened during the window
from/to the addresses that changed are ended if the restored rules would not allow them (they would survive the table
change in pf's state table). 0.1.57: protocol, port, direction and interface of the rules count (gc_states).
"""
import ipaddress
import json
import re
import time
import xml.etree.ElementTree as ET

import gc_common as C
import gc_states as ST
import gc_type_rule as R
import gc_types as T
from gc_types import Refused, logical_interfaces

NAME_RE = re.compile(r"^[A-Za-z0-9_]{1,31}$")
MAX_ENTRIES = 512
RULE_FIELDS = ("source_net", "destination_net", "source_port", "destination_port")
LAST_APPLY = {}


def php(*args):
    return T.run_php("gc_aliases.php", *args)


def norm_entry(e):
    """'10.0.0.1' / '10.0.0.1/32' -> '10.0.0.1'; '10.0.0.0/24' -> '10.0.0.0/24'; None if not an IPv4 address/network."""
    try:
        n = ipaddress.ip_network(e.strip(), strict=False)
    except (ValueError, AttributeError):
        return None
    if n.version != 4:
        return None
    return str(n.network_address) if n.prefixlen == 32 else n.with_prefixlen


def entries(content):
    """Alias content (newline separated) -> sorted list of normalised entries; None if any entry is not provable."""
    raw = [x.strip() for x in re.split(r"[\r\n,]+", content or "") if x.strip()]
    out = [norm_entry(x) for x in raw]
    return None if any(x is None for x in out) else sorted(set(out))


def table(name):
    """Entries of the loaded pf table, normalised; None if the table does not exist."""
    r = C.sh("/sbin/pfctl", "-t", name, "-T", "show")
    if r.returncode != 0:
        return None
    return sorted({norm_entry(l) or l.strip() for l in r.stdout.splitlines() if l.strip()})


def apply_aliases():
    """What OPNsense's own "Apply" of the alias page runs (AliasController::reconfigureAction)."""
    f = C.lab_faults()
    if f.get("reload_error") or f.get("skip_pf_reload"):                 # LAB: nothing is loaded
        LAST_APPLY.update(rc=1, out="LAB reload_error/skip_pf_reload")
        return
    res = []
    for args in (("filter", "reload", "skip_alias"), ("template", "reload", "OPNsense/Filter"),
                 ("filter", "refresh_aliases")):
        r = C.sh("/usr/local/sbin/configctl", *args, timeout=120)
        res.append({"cmd": " ".join(args), "rc": r.returncode, "out": (r.stdout + r.stderr).strip()[-120:]})
    LAST_APPLY.clear()
    LAST_APPLY.update(steps=res)


def apply_and_wait(name, want, timeout=30):
    apply_aliases()
    t0 = C.now()
    while C.now() - t0 < timeout:
        if table(name) == want:
            return True
        time.sleep(0.5)
    return False


def references(name, iface_dev):
    """Where the configuration uses the alias: (rules on the tested interface, everything else). Read-only parse of
    config.xml; descriptions do not count. 0.1.49: iface_dev None (level basic) - (every filter rule, everything that
    is not a filter rule)."""
    devs = logical_interfaces()
    word = re.compile(rf"(^|[\s,]){re.escape(name)}($|[\s,])")
    inside, outside, actions, disabled = [], [], {}, set()

    def walk(el, path, ctx):
        p = path + [el.tag]
        if el.tag == "rule" and p[-4:-1] == ["Firewall", "Filter", "rules"]:
            ctx = {"rule": el.get("uuid"), "iface": (el.findtext("interface") or "").strip(),
                   "action": (el.findtext("action") or "pass").strip(), "off": (el.findtext("enabled") or "").strip() == "0"}
        elif el.tag == "alias" and p[-4:-1] == ["Firewall", "Alias", "aliases"]:
            ctx = {"alias": (el.findtext("name") or "").strip()}
        text = (el.text or "").strip()
        if text and el.tag not in ("description", "descr") and word.search(text):
            if ctx.get("alias") == name and el.tag == "name":
                pass                                                         # the definition itself
            elif ctx.get("rule") and el.tag in RULE_FIELDS and (iface_dev is None or "," not in ctx["iface"]
                    and ctx["iface"] and devs.get(ctx["iface"]) == iface_dev):
                inside.append(ctx["rule"])
                if ctx["off"]:
                    disabled.add(ctx["rule"])
                actions[ctx["rule"]] = ctx["action"]
            else:
                outside.append("/".join(p[1:])[:160])
        for ch in el:
            walk(ch, p, ctx)
    walk(ET.parse(C.CONFIG_XML).getroot(), [], {})
    references.actions, references.disabled = actions, disabled
    return sorted(set(inside)), outside


def _touches(st, nets):
    for ip in (st["src"], st["dst"], (st.get("nat_src") or (None,))[0]):
        a = ST._ip(ip)
        if a is not None and any(a in n for n in nets):
            return True
    return False


def states_from_changed(states, changed, used_by, block_lines, since_ts, ctx, now_ts, tables, pass_lines=(),
                        block_unknown=False, keep_ids=()):
    """0.1.16, rewritten 0.1.57: states opened during the window from/to an address whose membership in the alias changed
    that the restored ruleset would not allow, both halves of each connection:
      * a block rule that uses the alias matches it again (or that cannot be decided; `block_unknown`: such a rule is
        switched on but not found in pf, then every connection of these addresses counts as blocked);
      * it was created by a pass rule that uses the alias (pf keeps the creating rule as `rlabel`) and that rule does
        not certainly match it any more.
    Everything else stays: an ICMP rule does not cost a TCP connection. Pure function for tests."""
    nets = [ipaddress.ip_network(c, strict=False) for c in changed]
    blocks, passes = ST.parsed(block_lines, "block"), {}
    for r in ST.parsed(pass_lines, "pass"):
        passes.setdefault(r["label"], []).append(r)
    flows, keep_ids = set(), frozenset(keep_ids)
    for st in states:
        if not ST.in_window(st, since_ts, now_ts, keep_ids) or not _touches(st, nets):
            continue
        if block_unknown or ST.may_match(blocks, st, ctx, tables) or (st["rlabel"] in used_by and not any(
                ST.matches(r, st, ctx, tables) is True for r in passes.get(st["rlabel"]) or [])):
            flows.add(R._flow(st))
    return [st for st in states if R._flow(st) in flows]


def _changed(d):
    return sorted(set(d["effect_expected"]["entries"]) ^ set(d["pre_entries"]))


def young_states(d):
    """0.1.57: connections of the changed addresses that exist right before the write. Never stops the change."""
    try:
        nets = [ipaddress.ip_network(c, strict=False) for c in _changed(d)]
        return ST.before_write(C.sh("/sbin/pfctl", "-vvss").stdout, R.parse_states, lambda st: _touches(st, nets))
    except Exception as e:  # noqa: BLE001 - without the list a rollback ends a few connections more, nothing else
        C.log("states_before.failed", error=f"{type(e).__name__}: {e}"[:200])
        return []


def kill_states_for_rollback(d):
    new, old = set(d["effect_expected"]["entries"]), set(d["pre_entries"])
    lines = {u: R.pf_label_lines(u) for u in d.get("used_by") or []}
    actions = d.get("used_by_actions") or {}
    blocks = [u for u in lines if actions.get(u) in ("block", "reject")]
    missing = [u for u in blocks if not lines[u]]
    if missing:                                                # a rule that is switched off blocks nothing
        references(d["alias_name"], d["iface"])
        missing = [u for u in missing if u not in references.disabled]
    every = [l for ls in lines.values() for l in ls]
    hits = states_from_changed(R.open_states(d.get("op_id")), _changed(d), set(lines),
                               [l for u in blocks for l in lines[u]], d.get("applied_at"), ST.context(), C.now(),
                               ST.load_tables(every), every, bool(missing), d.get("states_before") or ())
    for st in hits:
        if st["id"]:
            C.sh("/sbin/pfctl", "-k", "id", "-k", st["id"])
    return {"killed": len(hits), "states": [st["head"] for st in hits[:20]], "added": sorted(new - old),
            "removed": sorted(old - new), "block_rule_uses_alias": bool(blocks), "block_rules_not_in_pf": missing}


def _cur(d):
    r = php("get", d["alias_name"])
    return r.get("alias"), r.get("uuid")


@T.register
class AliasType(T.ChangeType):
    name = "alias"
    version = 1
    ops = ("set",)

    def validate(self, ch):
        if ch.get("op") != "set":
            raise Refused("unsupported_change", "alias: only 'set' (new content of one existing alias) is supported")
        if not NAME_RE.match(str(ch.get("name") or "")):
            raise Refused("bad_request", "alias name missing or invalid")
        content = ch.get("content")
        if not isinstance(content, list) or not 1 <= len(content) <= MAX_ENTRIES or \
                not all(isinstance(x, str) and len(x) <= 64 for x in content):
            raise Refused("bad_request", f"content must be a list of 1..{MAX_ENTRIES} entries")
        if any(norm_entry(x) is None for x in content):
            raise Refused("change_outside_scope", "only IPv4 addresses and networks are supported in the content",
                          problems=[x for x in content if norm_entry(x) is None][:10])

    def arm(self, d, ch, iface):
        r = php("get", ch["name"])
        a = r.get("alias")
        if a is None:
            raise Refused("rule_not_found", f"alias {ch['name']!r} does not exist")
        problems = []
        if a.get("type") not in ("host", "network"):
            problems.append(f"alias type {a.get('type')!r}: only host and network aliases are supported")
        if a.get("enabled") != "1":
            problems.append("alias is disabled")
        pre_entries = entries(a.get("content"))
        if pre_entries is None:
            problems.append("the current content holds entries that are not IPv4 addresses/networks (a rollback "
                            "could not be verified)")
        inside, outside = references(ch["name"], iface)
        if not inside and iface is not None:
            problems.append("the alias is not used by a filter rule on the tested interface (the post-test could not "
                            "see the change)")
        if outside:
            # basic: a use outside the filter rules (nested alias, NAT, ...) would leave the rollback unable to tell
            # which connections of the window to end
            problems.append(f"the alias is used {'outside the tested perspective' if iface is not None else 'outside the filter rules'}: "
                            f"{outside[:5]}")
        if problems:
            raise Refused("change_outside_scope", "; ".join(problems), problems=problems)
        new = sorted({norm_entry(x) for x in ch["content"]})
        if new == pre_entries:
            raise Refused("no_change", "the requested content equals the current content")
        loaded = table(ch["name"])
        if loaded != pre_entries:
            raise Refused("effect_proof_not_possible", f"the loaded pf table of {ch['name']} does not match the "
                                                       f"configuration (table {loaded}); nothing was applied")
        return {"uuid": r["uuid"], "alias_name": ch["name"], "pre": a, "delta_keys": ["content"], "used_by": inside,
                "used_by_actions": dict(getattr(references, "actions", {})),
                "effect_expected": {"present": True, "table": ch["name"], "entries": new},
                "pre_entries": pre_entries, "changed_entries": sorted(set(new) ^ set(pre_entries)),
                "shadow_check": {"decided": True, "shadow": None, "note": "alias: not applicable"}}

    def before_write(self, d):
        return {"pre_table": table(d["alias_name"])}

    def write(self, d):
        new = "\n".join(d["effect_expected"]["entries"])
        keep = young_states(d)
        r = php("set", d["uuid"], json.dumps({"content": new}), json.dumps(d["pre"]))
        if r.get("status") == "changed_since_arm":
            return {"status": "changed_since_arm", "fields": r.get("fields"), "raw": r}
        if r.get("status") != "ok":
            return {"status": "refused", "raw": r}
        return {"status": "ok", "journal": {"post": r["alias"], "states_before": keep}, "object_id": d["uuid"]}

    def written(self, d):
        a, _ = _cur(d)
        return a is not None and entries(a.get("content")) != d["pre_entries"]

    def write_in_flight(self):
        return C.sh("/bin/pgrep", "-f", "gc_aliases.php (set|restore_content) ").returncode == 0

    def after_write(self, d, result):
        want = d["effect_expected"]["entries"]
        ok = apply_and_wait(d["alias_name"], want)
        got = table(d["alias_name"])
        # "pf_visible" is the generic contract OPNexus reads after apply (Beta 1.4 acceptance, ALS1): the change is
        # visible in the running system - for an alias: the loaded table holds exactly the new entries
        return {"visible": ok, "journal": {"pf_visible": ok, "post_table": got, "apply": dict(LAST_APPLY)},
                "event": {"table_matches": ok, "table_entries": (got or [])[:20]},
                "alert": None if ok else ("applied_change_not_visible_in_pf", {"alias": d["alias_name"]})}

    def effect_proof(self, d):
        want = d["effect_expected"]["entries"]
        a, _ = _cur(d)
        saved = entries((a or {}).get("content")) == want
        got = table(d["alias_name"])
        active = got == want
        return {"ok": saved and active, "saved": {"ok": saved, "differences": {} if saved else {"content": "differs"}},
                "active": {"ok": active, "checked": "loaded pf table equals the requested entries", "table": got,
                           "expected": want},
                "ruleset_fp": C.ruleset_fingerprint(), "t": round(C.now(), 3),
                "reason": None if saved and active else ("saved content differs from the request" if not saved else
                                                         "the loaded pf table differs from the requested entries")}

    def current(self, d, object_id=None):
        a, _ = _cur(d)
        return a

    def changed_since_apply(self, d, cur):
        post = d.get("post") or {}
        return cur is None or entries(cur.get("content")) != entries(post.get("content")) or \
            cur.get("type") != post.get("type") or cur.get("enabled") != post.get("enabled")

    def foreign_change(self, d):
        if d.get("state") != "applied":
            return None
        cur, post = self.current(d), d.get("post") or {}
        if cur is None:
            return {"fields": ["(alias deleted)"], "present": False, "classes": {}}
        diff = sorted(k for k in set(cur) | set(post) if cur.get(k) != post.get(k))
        return {"fields": diff, "present": True, "classes": {k: "policy" for k in diff}} if diff else None

    def unconfirmed_active(self, d, cur):
        return cur is not None and entries(cur.get("content")) == d["effect_expected"]["entries"]

    def rollback(self, j, boot=False):
        d = j.d
        name, pre = d["alias_name"], d["pre"]
        post_content = "\n".join(d["effect_expected"]["entries"])
        if C.lab_faults().get("restore_noop"):
            result = {"outcome": "restored"}
            j.event("LAB_FAULT_restore_noop_pretended_success")
        else:
            result = php("restore_content", d["uuid"], json.dumps({"pre": pre.get("content", ""), "post": post_content}))
        if result.get("status") not in (None, "ok"):
            raise RuntimeError(f"restore refused: {result}")
        j.event("restore", **{k: v for k, v in result.items() if k != "status"})
        oc = result["outcome"]
        if oc in ("conflict", "absent"):
            d["state"] = "conflict"
            C.alert(d["op_id"], "conflict_alias_changed_by_someone_else" if oc == "conflict" else
                    "conflict_alias_deleted_by_someone_else", alias=name, current=result.get("current"))
            d["expect_label_in_pf"] = None
            j.event("verified", config_ok=True, pf_ok=None, states=None, note="nothing overwritten (conflict)")
            return
        a, _ = _cur(d)
        cfg_ok = a is not None and entries(a.get("content")) == d["pre_entries"]
        d["expect_label_in_pf"] = True
        if boot:
            pf_ok, kill = None, None
            d["pf_verification_pending"] = True
        else:
            pf_ok = apply_and_wait(name, d["pre_entries"])
            kill = kill_states_for_rollback(d)
        j.event("verified", config_ok=cfg_ok, pf_ok=pf_ok, states=kill, table=table(name), apply=dict(LAST_APPLY))
        if not cfg_ok or pf_ok is False:
            T.verification_failed(d, config_ok=cfg_ok, pf_ok=pf_ok)
            return
        d["state"] = "rolled_back"
        d["finished_at"] = C.now()
        C.log("rollback.done", op_id=d["op_id"], state="rolled_back")

    def verify_after_boot(self, d):
        a, _ = _cur(d)
        want = entries((a or {}).get("content"))
        return table(d["alias_name"]) == want, True

    def operation_check(self, d, final):
        problems = []
        st = d.get("state")
        cur = self.current(d)
        if st not in final or d.get("pf_verification_pending"):
            problems.append(f"operation not final ({st})")
        if st != "confirmed" and self.unconfirmed_active(d, cur):
            problems.append("an unconfirmed Guarded Change value is active in the configuration")
        got, want = table(d["alias_name"]), entries((cur or {}).get("content"))
        if cur is not None and got != want:
            problems.append("the loaded pf table does not agree with the configuration for this alias")
        return problems, {"alias": d["alias_name"], "table": got, "config_entries": want}

    def firewall_check(self, journals, alerting_final):
        unclean = []
        for d in journals:
            if d.get("unreadable") or d.get("state") not in alerting_final or (d.get("resolution") or {}).get("verified_at"):
                continue
            if d.get("state") in ("arm_failed", "apply_failed"):
                continue
            try:
                problems, _ = self.operation_check(d, {d.get("state")})
            except Exception as e:  # noqa: BLE001 - fail-closed
                problems = [f"not checkable: {type(e).__name__}: {str(e)[:120]}"]
            if problems:
                unclean.append({"op_id": d["op_id"], "state": d.get("state"), "alias": d.get("alias_name"),
                                "problems": problems})
        return {"problems": ["alias operation(s) that did not end cleanly still leave unconfirmed values active"]
                if unclean else [], "operations_not_clean": unclean}

    def resolve_check(self, d):
        cur = self.current(d)
        if self.unconfirmed_active(d, cur):
            return {"verified": False, "reason": "Guarded Change's unconfirmed content is still in the alias",
                    "refused_event": "unconfirmed change still active", "comparison": self.compare(d)}
        want = entries((cur or {}).get("content"))
        ok = apply_and_wait(d["alias_name"], want) if cur is not None else True
        if not ok:
            return {"verified": False, "reason": "the loaded pf table does not reflect the configuration",
                    "refused_event": "pf table does not reflect the configuration"}
        return {"verified": True, "resolution": {"final_content": (cur or {}).get("content"), "pf_ok": ok},
                "event": {"alias_present": cur is not None}}

    def compare(self, d):
        try:
            cur = self.current(d)
        except Exception as e:  # noqa: BLE001
            return {"error": str(e)}
        pre, post = d.get("pre") or {}, d.get("post") or {}
        fields = [{"field": "content", "pre": pre.get("content"), "guarded_change": "\n".join(d["effect_expected"]["entries"]),
                   "current": (cur or {}).get("content"), "class": "policy", "ours": True}]
        for k in sorted(set(cur or {}) | set(post)):
            if k != "content" and (cur or {}).get(k) != post.get(k):
                fields.append({"field": k, "pre": pre.get(k), "guarded_change": post.get(k), "current": (cur or {}).get(k),
                               "class": "policy", "ours": False})
        active = "alias deleted by somebody else" if cur is None else \
            "ACTIVE (alias holds Guarded Change's content)" if self.unconfirmed_active(d, cur) else \
            "inactive (previous content back)" if entries(cur.get("content")) == d["pre_entries"] else \
            "PARTIAL / foreign content"
        return {"fields": fields, "change_active_in_config": active, "table": table(d["alias_name"]),
                "current_present": cur is not None}

    def object_ids(self, d):
        return [x for x in (d.get("uuid"), d.get("alias_name"), (d.get("change") or {}).get("name")) if x]

    def manual(self, state):
        return {"conflict": "Somebody else changed or deleted the alias during the window. Guarded Change reverted NOTHING. "
                            "Compare the content columns, decide in OPNsense (Firewall > Aliases) which content is "
                            "right, apply, then acknowledge the conflict in OPNexus."}.get(state)
