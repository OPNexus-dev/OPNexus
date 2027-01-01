#!/usr/local/bin/python3
"""Guarded Change alpha: one test run from the perspective of a client on the source interface (injected, no agent).

  gc_probe.py run --job ID          foreground worker (started detached by `start`), writes the result file
  gc_probe.py start <spec.json>     validate, write the job, start the worker detached, print {"job_id"}
  gc_probe.py result --job ID       print the job state / result

Spec: {"op_id"?, "phase": "pre"|"post"|"manual", "iface", "test_ip",
       "probes": [{"id", "kind": "tcp"|"dns"|"icmp"|"udp", "dst", "port"?, "mode"?, "name"?, "qtype"?, "dns_tcp"?,
                   "expect": "answered"|"drop"|"reject"|"blocked"|"passed", "expect_rule"?: uuid, "timeout"?}]}
  "passed" (0.1.7, behaviour test of a pass rule): the expected rule created the state of this flow and the packet
           left the firewall - an answer from the destination is not required (expect_rule is mandatory)

Per probe verdict (never "pass" on a timeout alone):
  PASS          expectation met AND the evidence the expectation needs exists
  FAIL          the functional result contradicts the expectation
  INCONCLUSIVE  result as expected but evidence missing/ambiguous, or coverage violated at run time
Run result: passed (all PASS, coverage ok, cleanup ok) | failed (any FAIL) | inconclusive (anything else).
"""
import argparse
import ipaddress
import json
import os
import re
import shutil
import signal
import struct
import subprocess
import sys
import time
import uuid

sys.dont_write_bytecode = True       # no __pycache__ next to the package files (pkg delete must leave nothing)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gc_common as C  # noqa: E402
import gc_preflight  # noqa: E402

JOBS = os.path.join(C.RUNDIR, "jobs")
PROBE_LOCK = os.path.join(C.RUNDIR, "probe.lock")
MAX_PROBES = 12
# 0.1.46 (review H4): a capture is only evidence about OUR packets - short frames, a packet limit per capture and a
# total budget, so a busy destination can never fill the disk; the files are deleted as soon as they are classified
SNAPLEN = 256                       # pflog header + IPv6 + TCP with options
CAPTURE_BUDGET = 16 * 1024 * 1024   # all captures of one run together (and never more than a quarter of the free space)
CAPTURE_MAX_PACKETS = 20000         # per capture; a capture that reaches its limit makes the run inconclusive (0.1.47)
CAPTURE_MIN_FREE = 1024 * 1024      # less left after a run: the capture files may be cut off
JOB_KEEP_S, JOB_KEEP_N = 86400, 40  # finished job files
RESULT_WAIT_MAX = 8               # longest long-poll of probe_result (seconds)
CAPTURE_START_LIMIT = 10          # seconds a capture may take to report "listening on" before the run is given up
LAN_FRAMES_MAX = 5                # 0.1.51: frames on the source LAN quoted in the result (the captures are not kept)
TEARDOWN_ERRORS_MAX = 10          # 0.1.52: errors of the test client's teardown kept in the result
SKIP_CAPTURE = re.compile(r"^(lo\d+|pflog\d+|pfsync\d+|enc\d+|gcc\w+|gcr\w+|ovpn\w*|tun\d+|gif\d+|gre\d+)$")


def jpath(job_id, ext):
    return os.path.join(JOBS, f"{job_id}.{ext}")


def validate(spec):
    errs = []
    if spec.get("phase") not in ("pre", "post", "manual"):
        errs.append("phase")
    if not re.match(r"^[a-z][a-z0-9_.]{1,30}$", spec.get("iface", "")):
        errs.append("iface")
    try:
        tip_v = ipaddress.ip_address(spec.get("test_ip", "")).version       # B5.8 (0.1.31): IPv6 test client
    except ValueError:
        tip_v = None
        errs.append("test_ip")
    probes = spec.get("probes") or []
    if not probes or len(probes) > MAX_PROBES:
        errs.append(f"probes (1..{MAX_PROBES})")
    for p in probes:
        if p.get("kind") not in ("tcp", "dns", "icmp", "udp") or p.get("expect") not in ("answered", "drop", "reject", "blocked", "observe",
                                                                         "passed"):
            errs.append(f"probe {p.get('id')}: kind/expect")
        if p.get("expect") == "passed" and not p.get("expect_rule"):
            errs.append(f"probe {p.get('id')}: expect passed needs expect_rule")
        try:
            if tip_v and ipaddress.ip_address(p.get("dst", "")).version != tip_v:
                errs.append(f"probe {p.get('id')}: dst must be IPv{tip_v} like the test ip")
        except ValueError:
            errs.append(f"probe {p.get('id')}: dst")
        if p.get("kind") in ("tcp", "udp") and not (1 <= int(p.get("port") or 0) <= 65535):
            errs.append(f"probe {p.get('id')}: port")
        if p.get("kind") == "udp" and p.get("mode", "gc_echo") not in ("gc_echo", "any"):     # 0.1.28 (B5.7)
            errs.append(f"probe {p.get('id')}: mode")
        if p.get("kind") == "icmp" and p.get("port"):
            errs.append(f"probe {p.get('id')}: icmp takes no port")
        if p.get("kind") == "tcp" and p.get("mode", "connect") not in ("connect", "http", "gc_echo"):
            errs.append(f"probe {p.get('id')}: mode")
        if p.get("kind") == "dns" and not re.match(r"^[A-Za-z0-9.-]{1,200}$", p.get("name", "")):
            errs.append(f"probe {p.get('id')}: name")
        if p.get("expect_rule") and not C.UUID_RE.match(p["expect_rule"]):
            errs.append(f"probe {p.get('id')}: expect_rule")
        if not re.match(r"^[A-Za-z0-9_-]{1,40}$", str(p.get("id", ""))):
            errs.append("probe id")
    if spec.get("op_id") and not C.OP_ID_RE.match(spec["op_id"]):
        errs.append("op_id")
    return errs


def cmd_start(spec_path):
    C.ensure_dirs()
    os.makedirs(JOBS, mode=0o700, exist_ok=True)
    spec = json.load(open(spec_path))
    errs = validate(spec)
    if errs:
        return {"status": "refused", "errors": errs}
    job_id = uuid.uuid4().hex[:12]
    spec["job_id"] = job_id
    C.write_json_atomic(jpath(job_id, "spec.json"), spec)
    C.write_json_atomic(jpath(job_id, "state.json"), {"job_id": job_id, "state": "queued", "t": C.now()})
    r = C.sh("/usr/sbin/daemon", "-f", "-o", os.path.join(C.LOGDIR, f"probe-{job_id}.log"),
             C.PYTHON, os.path.abspath(__file__), "run", "--job", job_id)
    if r.returncode:
        return {"status": "failed", "error": r.stderr[-300:]}
    C.log("probe.start", job_id=job_id, op_id=spec.get("op_id"), phase=spec["phase"])
    return {"status": "ok", "job_id": job_id}


def cmd_result(job_id, wait=0):
    """`wait` (0.1.46): hold the answer up to that many seconds while the run is still going (long-poll), so the caller
    learns of the result when it exists instead of at its next poll."""
    if not re.match(r"^[0-9a-f]{12}$", job_id or ""):
        return {"status": "refused", "error": "bad job id"}
    try:
        wait = min(max(float(wait or 0), 0.0), RESULT_WAIT_MAX)
    except (TypeError, ValueError):
        wait = 0.0
    until = time.monotonic() + wait
    while time.monotonic() < until and not os.path.exists(jpath(job_id, "result.json")):
        try:
            with open(jpath(job_id, "state.json")) as f:
                st = json.load(f)
        except (OSError, ValueError):
            break                                     # unknown job: answer at once
        if st.get("state") == "running" and st.get("pid") and not _alive(st["pid"]):
            break
        time.sleep(0.1)
    if os.path.exists(jpath(job_id, "result.json")):
        return {"status": "ok", "state": "done", "result": json.load(open(jpath(job_id, "result.json")))}
    if os.path.exists(jpath(job_id, "state.json")):
        st = json.load(open(jpath(job_id, "state.json")))
        if st.get("state") == "running" and st.get("pid") and not _alive(st["pid"]):
            return {"status": "ok", "state": "lost", "detail": "worker died without a result (cleanup runs at next start)"}
        return {"status": "ok", "state": st.get("state"), "detail": st}
    return {"status": "not_found"}


def _alive(pid):
    try:
        os.kill(int(pid), 0)
        return True
    except OSError:
        return False


# ------------------------------------------------------------------ pf helpers

STATE_RE = re.compile(r"^(\S+) (\S+) (\S+)(?: \((\S+)\))? (<-|->) (\S+)(?: \((\S+)\))?\s+(\S+)$")


def states_for(ip, sport):
    txt = C.sh("/sbin/pfctl", "-vvss").stdout
    blocks, cur = [], None
    for line in txt.splitlines():
        m = STATE_RE.match(line.strip()) if not line.startswith(" ") else None
        if m:
            cur = {"if": m.group(1), "proto": m.group(2), "left": m.group(3) + (f" ({m.group(4)})" if m.group(4) else ""),
                   "arrow": m.group(5), "right": m.group(6) + (f" ({m.group(7)})" if m.group(7) else ""), "st": m.group(8)}
            blocks.append(cur)
            continue
        if cur is None:
            continue
        r = re.search(r"rule (\d+)(?:, rlabel (\S+?))?(?:,|$)", line)
        if r:
            cur["rule"] = int(r.group(1))
            cur["rlabel"] = r.group(2)
        o = re.search(r"origif: (\S+)", line)
        if o:
            cur["origif"] = o.group(1)
    keys = [f"{ip}:{sport}", f"{ip}[{sport}]"]                # IPv4 a.b.c.d:port, IPv6 addr[port] (pfctl)
    return [b for b in blocks if any(re.search(rf"(^|[ (]){re.escape(k)}([ )]|$)", b["left"] + " " + b["right"]) for k in keys)]


def rules_snapshot():
    """rule number -> {label, action, packets}"""
    txt = C.sh("/sbin/pfctl", "-P", "-vvsr").stdout
    out, cur = {}, None
    for line in txt.splitlines():
        m = re.match(r"^@(\d+)\s+(\S+)(.*)$", line)
        if m:
            lab = re.search(r'label "([^"]+)"', line)
            cur = int(m.group(1))
            out[cur] = {"label": lab.group(1) if lab else None, "action": m.group(2), "text": (m.group(2) + m.group(3))[:200],
                        "packets": 0}
            continue
        c = re.search(r"Packets: (\d+)", line)
        if c and cur is not None:
            out[cur]["packets"] = int(c.group(1))
    return out


def local_addresses():
    out = C.sh("/sbin/ifconfig", "-a").stdout
    return set(re.findall(r"inet (\d+\.\d+\.\d+\.\d+)", out)) | {a.split("%")[0] for a in re.findall(r"inet6 (\S+)", out)}


def capture_ifaces(source):
    """Every up interface that can carry forwarded traffic, except the source interface and its VLAN parent."""
    parent = None
    m = re.search(r"parent interface: (\S+)", C.sh("/sbin/ifconfig", source).stdout)
    if m:
        parent = m.group(1)
    out = []
    for i in C.sh("/sbin/ifconfig", "-l", "-u").stdout.split():
        if i in (source, parent) or SKIP_CAPTURE.match(i):
            continue
        out.append(i)
    return out


# ------------------------------------------------------------------ captures

def own_macs(iface):
    """MAC addresses the firewall itself sends with on the interface (its own and the CARP ones)."""
    txt = C.sh("/sbin/ifconfig", iface).stdout
    macs = {m.lower() for m in re.findall(r"^\s+ether ([0-9a-fA-F:]{17})", txt, re.M)}
    return macs | {"00:00:5e:00:01:%02x" % int(v) for v in re.findall(r"carp: \S+ vhid (\d+)", txt)}


def lan_filter(tip):
    """What breaks the isolation of the source LAN: frames from or to the test address, and whoever resolves it there.
    0.1.52: IPv6 resolves by multicast (a solicitation goes to the solicited-node group), so neither end of the frame
    names the address - it is the TARGET inside the message: neighbor solicitation (135) and advertisement (136),
    bytes 48..63 of the packet. Other neighbor discovery on the LAN does not match."""
    flt = f"host {tip} or (arp and host {tip})"
    if ":" in tip:
        words = struct.unpack("!4I", ipaddress.ip_address(tip).packed)
        target = " and ".join(f"ip6[{48 + 4 * n}:4] == {w:#x}" for n, w in enumerate(words))
        flt += f" or (icmp6 and (ip6[40] == 135 or ip6[40] == 136) and {target})"
    return flt


def teardown_errors(text):
    """0.1.52: what the test client (gc_shim.py, its stderr) could not do while going away. The job directory is
    removed after the run, so this is the only place it survives."""
    out, other = [], []
    for line in text.splitlines():
        try:
            rec = json.loads(line)
            msg = rec["msg"]
        except (ValueError, KeyError, TypeError):
            if line.strip():
                other.append(line.strip())            # e.g. a traceback
            continue
        if msg == "teardown.step_failed":
            out.append(f"{rec.get('step')}: {rec.get('error')}"[:300])
        elif msg == "cleanup.done":
            out += [str(a)[:300] for a in rec.get("actions", []) if "failed" in str(a)]
    if other and any(x.startswith("Traceback") for x in other):     # a plain refusal at setup is the run's reason
        out.append(("test client: " + " / ".join(other[-3:]))[:400])
    return out


def shim_note(rdir, error):
    with open(os.path.join(rdir, "shim.err"), "a") as f:
        f.write(json.dumps({"msg": "teardown.step_failed", "step": "test_client", "error": error}) + "\n")


def describe_lan_frames(frames, macs):
    """0.1.51: what the lines of the LAN capture are (`tcpdump -e -n -tt`), to say WHY the isolation was violated.
    It never changes the verdict: any frame still makes the run inconclusive."""
    out = []
    for line in frames:
        m = re.match(r"^\S+ ([0-9a-f]{2}(?::[0-9a-f]{2}){5}) > ", line)
        own = bool(m) and m.group(1) in macs
        if re.search(r"ethertype ARP \(|neighbor (solicitation|advertisement)", line):
            kind = "firewall_arp" if own else "foreign_arp"
        else:
            kind = "test_ip_packet"
        out.append({"kind": kind, "from_firewall": own, "frame": line[:240]})
    return out


def lan_reason(seen):
    def n(kind, own=None):
        return sum(1 for f in seen if f["kind"] == kind and (own is None or f["from_firewall"] == own))
    parts = [(n("firewall_arp"), "ARP/NDP frame(s) of the firewall itself asking for or naming the test ip (typically "
                                 "an answer that arrived after the test client was gone)"),
             (n("foreign_arp"), "ARP/NDP frame(s) of another device (is the test ip really free?)"),
             (n("test_ip_packet", True), "packet(s) with the test ip sent by the firewall onto the LAN"),
             (n("test_ip_packet", False), "packet(s) with the test ip from another device (is the test ip really free?)")]
    return "frames with the test ip appeared on the source LAN (isolation violated): " + \
        "; ".join(f"{count} {text}" for count, text in parts if count)


def egress_filter(probes, v6):
    """Only what the classification reads: our protocol and destination port towards the destination, TCP only the
    SYN (never the bulk traffic of a busy server), and ARP requests for the destination."""
    parts = set()
    for p in probes:
        d, kind = p["dst"], p["kind"]
        if kind == "icmp":
            parts.add(f"(icmp6 and dst host {d} and ip6[40] == 128)" if v6 else
                      f"(icmp and dst host {d} and icmp[icmptype] == icmp-echo)")
        else:
            port = 53 if kind == "dns" else int(p["port"])
            if kind == "tcp" or (kind == "dns" and p.get("dns_tcp")):
                syn = "ip6[53] & 2 != 0" if v6 else "tcp[tcpflags] & tcp-syn != 0"
                parts.add(f"(tcp and dst host {d} and dst port {port} and {syn})")
            else:
                parts.add(f"(udp and dst host {d} and dst port {port})")
        if not v6:
            parts.add(f"(arp and dst host {d})")
    return " or ".join(sorted(parts))


def packet_limit(captures, free=None):
    budget = CAPTURE_BUDGET if free is None else min(CAPTURE_BUDGET, free // 4)
    return max(200, min(CAPTURE_MAX_PACKETS, budget // ((SNAPLEN + 16) * max(1, captures))))


def _err_tail(f):
    try:
        with open(f + ".err", errors="replace") as fh:
            return fh.read()[-2000:]
    except OSError:
        return ""


def _why(f):
    """The last thing tcpdump said, without its counters."""
    said = [x.strip() for x in _err_tail(f).splitlines()
            if x.strip() and not re.search(r"packets? (captured|received|dropped)|listening on", x)]
    return said[-1][:200] if said else "no message"


def ended_early(caps, limit):
    """Before the captures are stopped: each must still run. One that ended by itself (packet limit: a busy destination;
    write error; crash) saw only a part of the test - its silence proves nothing (0.1.47, review 2, N2)."""
    out = []
    for name, ifc, f, pr in caps:
        if pr.poll() is not None:
            hint = f"its limit of {limit} packets was reached - choose a probe destination with less traffic" \
                if pr.returncode == 0 else f"tcpdump failed: {_why(f)}"
            out.append(f"{name} (interface {ifc}): ended early, {hint}")
    return out


def lost_packets(caps):
    """After the captures were stopped: a bad exit status or packets the kernel dropped also mean an incomplete capture."""
    out = []
    for name, ifc, f, pr in caps:
        drop = re.search(r"(\d+) packets? dropped by (kernel|interface)", _err_tail(f))
        if pr.returncode != 0:
            out.append(f"{name} (interface {ifc}): tcpdump ended with status {pr.returncode}: {_why(f)}")
        elif drop and int(drop.group(1)):
            out.append(f"{name} (interface {ifc}): {drop.group(1)} packets dropped by the {drop.group(2)} - too much traffic "
                       f"to the probe destination")
    return out


def stop_captures(caps):
    for _, _, _, pr in caps:
        try:
            pr.send_signal(signal.SIGINT)
        except OSError:
            pass
    for _, _, _, pr in caps:
        try:
            pr.wait(10)
        except subprocess.TimeoutExpired:
            pr.kill()


def kill_orphans(rdir):
    """Captures of a worker that died: exactly the recorded processes that still write into its directory."""
    try:
        with open(os.path.join(rdir, "captures.pids")) as f:
            pids = [int(x) for x in f.read().split()]
    except (OSError, ValueError):
        return
    for pid in pids:
        if rdir in C.sh("/bin/ps", "-p", str(pid), "-o", "args=").stdout:
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass


def prune_jobs():
    """Retention of the probe job files (also called by the guard's sweep): nothing of a running job is touched."""
    if not os.path.isdir(JOBS):
        return
    jobs = {}
    for name in os.listdir(JOBS):
        path = os.path.join(JOBS, name)
        try:
            mtime = os.path.getmtime(path)
            if name.startswith("."):                  # temp file of write_json_atomic: a write in progress, not a job -
                if C.now() - mtime > 600:             # its "job id" would be "" and name the whole directory
                    os.remove(path)
                continue
            jobs.setdefault(name.split(".")[0], []).append((path, mtime))
        except OSError:
            pass
    finished = []
    for job, files in jobs.items():
        newest = max(t for _, t in files)
        try:
            with open(jpath(job, "state.json")) as f:
                st = json.load(f)
        except (OSError, ValueError):
            st = {}
        if st.get("state") in ("queued", "running") and C.now() - newest < 600 and \
                (not st.get("pid") or _alive(st["pid"])):
            continue
        rdir = os.path.join(JOBS, job)
        if os.path.isdir(rdir):                       # captures outlived their run
            kill_orphans(rdir)
            shutil.rmtree(rdir, ignore_errors=True)
        finished.append((newest, job, files))
    finished.sort(reverse=True)
    for n, (newest, _, files) in enumerate(finished):
        if n >= JOB_KEEP_N or C.now() - newest > JOB_KEEP_S:
            for path, _ in files:
                if os.path.isfile(path):
                    try:
                        os.remove(path)
                    except OSError:
                        pass


# ------------------------------------------------------------------ worker

def cmd_run(job_id):
    spec = json.load(open(jpath(job_id, "spec.json")))
    state = {"job_id": job_id, "state": "running", "pid": os.getpid(), "t": C.now()}
    C.write_json_atomic(jpath(job_id, "state.json"), state)
    try:
        with C.FileLock(PROBE_LOCK, timeout=90):
            result = run_probes(spec)
    except TimeoutError:
        result = {"overall": "inconclusive", "error": "another probe run holds the probe lock"}
    except Exception as e:  # noqa: BLE001 - never silent
        import traceback
        result = {"overall": "inconclusive", "error": f"{type(e).__name__}: {e}", "trace": traceback.format_exc()[-1500:]}
    try:
        with open(os.path.join(JOBS, job_id, "shim.err"), errors="replace") as f:
            errors = teardown_errors(f.read()[-20000:])
    except OSError:
        errors = []
    errors += (result.get("cleanup") or {}).pop("errors", [])
    if errors:                                        # 0.1.52: part of the stored result, the verdict is not touched
        result["teardown_errors"] = errors[:TEARDOWN_ERRORS_MAX]
        C.log("probe.teardown_errors", job_id=job_id, errors=result["teardown_errors"])
    shutil.rmtree(os.path.join(JOBS, job_id), ignore_errors=True)    # 0.1.46: captures are not kept
    result.update(job_id=job_id, op_id=spec.get("op_id"), phase=spec.get("phase"), finished_at=round(C.now(), 3))
    C.write_json_atomic(jpath(job_id, "result.json"), result)
    C.log("probe.done", job_id=job_id, op_id=spec.get("op_id"), phase=spec.get("phase"), overall=result.get("overall"))


def capture_ready(errpath, proc, deadline):
    """True once tcpdump says it is capturing ("listening on": device open, filter installed); False if it ended or did
    not get there in time."""
    while True:
        try:
            with open(errpath, errors="replace") as f:
                if "listening on" in f.read():
                    return True
        except OSError:
            pass
        if proc.poll() is not None or time.monotonic() > deadline:
            return False
        time.sleep(0.02)


def run_probes(spec):
    iface, tip = spec["iface"], spec["test_ip"]
    t_start = C.now()
    prune_jobs()
    short = C.disk_short_for_write()
    if short:
        return {"overall": "inconclusive", "reason": "no test on a full disk: " + short, "probes": []}
    stale = os.path.join(C.RUNDIR, "shim")
    for f in (os.listdir(stale) if os.path.isdir(stale) else []):
        if f.endswith(".json"):                       # a worker that died earlier: remove exactly its resources
            C.sh(C.PYTHON, os.path.join(C.HERE, "gc_shim.py"), "cleanup", "--run", f[:-5], timeout=60)
            C.log("probe.stale_shim_cleaned", run=f[:-5])
    v6 = ":" in tip
    pre = gc_preflight.run(iface, tip, "inet6" if v6 else "inet")
    res = {"started_at": round(t_start, 3), "preflight": pre, "probes": [], "cleanup": None,
           "test_perspective": {"source_iface": iface, "test_ip": tip, "method": "VNET jail + divert(4) inbound on "
                                f"{iface} (sin_port=0), replies via tun P2P return path"}}
    if not pre["supported"]:
        res["overall"] = "inconclusive"
        res["reason"] = "coverage not confirmed by the preflight: " + ", ".join(sorted({b["code"] for b in pre["blockers"]}))
        return res
    run = "p" + uuid.uuid4().hex[:5]
    rdir = os.path.join(JOBS, spec["job_id"])
    os.makedirs(rdir, mode=0o700, exist_ok=True)
    caps, recs = [], []
    shim, ready = None, False
    egress = capture_ifaces(iface)
    limit = packet_limit(2 + len(egress), C.free_bytes(rdir))
    early = []

    def tcpdump(name, ifc, flt):
        f = os.path.join(rdir, f"{name}.pcap")
        with open(f + ".err", "w") as err:
            caps.append((name, ifc, f, subprocess.Popen(["/usr/sbin/tcpdump", "-n", "-s", str(SNAPLEN), "-c", str(limit),
                                                         "-i", ifc, "-w", f, "-U", flt],
                                                        stdout=subprocess.DEVNULL, stderr=err)))
    try:
        tcpdump("pflog", "pflog0", f"host {tip}")
        tcpdump("lan", iface, lan_filter(tip))
        for ifc in egress:
            tcpdump(f"egress-{ifc}", ifc, egress_filter(spec["probes"], v6))
        with open(os.path.join(rdir, "captures.pids"), "w") as fh:
            fh.write(" ".join(str(c[3].pid) for c in caps))
        # every capture must run before the first test packet: a missing capture would look like "nothing left the
        # firewall", which is part of the evidence of a block
        cap_deadline = time.monotonic() + CAPTURE_START_LIMIT
        missing = [f"{name} (interface {ifc}: {_why(f)})" for name, ifc, f, pr in caps
                   if not capture_ready(f + ".err", pr, cap_deadline)]
        if missing:
            res["overall"] = "inconclusive"
            res["reason"] = "packet capture did not start: " + ", ".join(missing) + \
                " - without it nothing is proven; disable the interface or fix it, then test again"
            return res                                    # the captures are stopped below, no test client yet
        shim_args = ["--iface-cidr", pre["iface_cidr6"], "--divert-addr", pre["iface_cidr"].split("/")[0]] if v6 else \
            ["--iface-cidr", pre["iface_cidr"]]
        shim = subprocess.Popen([C.PYTHON, os.path.join(C.HERE, "gc_shim.py"), "up", "--run", run, "--iface", iface,
                                 *shim_args, "--test-ip", tip, "--trace", os.path.join(rdir, "shim.trace")],
                                stdout=subprocess.PIPE, stderr=open(os.path.join(rdir, "shim.err"), "w"), text=True)
        t0 = C.now()
        while C.now() - t0 < 20:
            line = shim.stdout.readline()
            if "READY" in line:
                ready = True
                break
            if shim.poll() is not None:
                break
        locals_ = local_addresses()
        if not ready:
            res["overall"] = "inconclusive"
            res["reason"] = "test client could not be set up: " + open(os.path.join(rdir, "shim.err")).read()[-400:]
        else:
            for p in spec["probes"]:
                before = rules_snapshot()
                ts = C.now()
                out = run_client(run, tip, p)
                te = C.now()
                after = rules_snapshot()
                sts = states_for(tip, out.get("sport")) if out.get("sport") else []
                recs.append({"probe": p, "client": out, "t0": ts, "t1": te, "states": sts,
                             "counter_delta": {n: after[n]["packets"] - before.get(n, {"packets": 0})["packets"]
                                               for n in after if after[n]["packets"] != before.get(n, {"packets": 0})["packets"]},
                             "rules": after})
    finally:
        if shim is not None:
            if shim.poll() is None:
                shim.send_signal(signal.SIGTERM)
                try:
                    shim.wait(30)
                except subprocess.TimeoutExpired:
                    shim.kill()
                    shim.wait()
                    shim_note(rdir, "did not stop within 30 s, killed")
            if shim.returncode and (ready or shim.returncode < 0):     # also: killed while it was still setting up
                shim_note(rdir, f"ended with status {shim.returncode}")
        time.sleep(1.0)
        early = ended_early(caps, limit)
        stop_captures(caps)
    res["cleanup"] = verify_cleanup(run, tip)
    gone = [name for name, _, f, _ in caps if not os.path.exists(f)]
    if gone:                                          # a lost capture reads like "no packets": never judge on that
        res["overall"] = "inconclusive"
        res["reason"] = "packet capture of this run is gone: " + ", ".join(gone)
        return res
    incomplete = early or lost_packets(caps)
    if not incomplete and C.free_bytes(rdir) < CAPTURE_MIN_FREE:
        incomplete = ["no room left for the capture files"]
    lines = {}
    for name, ifc, f, _ in caps:
        rd = C.sh("/usr/sbin/tcpdump", "-n", "-e", "-tt", "-r", f)
        if rd.returncode and not incomplete:
            incomplete = [f"{name} (interface {ifc}): the capture cannot be read: {rd.stderr.strip()[-200:]}"]
        lines[name] = rd.stdout.splitlines()
    if incomplete:                                    # never judge on a part of the traffic
        res["overall"] = "inconclusive"
        res["reason"] = "packet capture incomplete: " + "; ".join(incomplete)
        return res
    trace = []
    try:
        trace = [json.loads(l) for l in open(os.path.join(rdir, "shim.trace"))]
    except OSError:
        pass
    end_fp = C.ruleset_fingerprint()
    res["ruleset_fingerprint_start"] = pre["ruleset_fingerprint"]
    res["ruleset_fingerprint_end"] = end_fp
    res["lan_frames_with_test_ip"] = len(lines.get("lan", []))
    seen = describe_lan_frames(lines["lan"], own_macs(iface)) if lines.get("lan") else []
    if seen:
        res["lan_frames"] = seen[:LAN_FRAMES_MAX]
    res["egress_interfaces"] = egress
    # positive control: at least one probe of THIS run got a full answer through the injected path; without it a
    # silent client would make every "blocked" result look like a block
    any_control = any(r["client"].get("result") == "answered" for r in recs)
    for r in recs:
        res["probes"].append(classify(r, lines, trace, iface, locals_, any_control))
    if res.get("overall") == "inconclusive":
        return res
    verdicts = [p["verdict"] for p in res["probes"]]
    if end_fp != pre["ruleset_fingerprint"]:
        res["overall"] = "inconclusive"
        res["reason"] = "the loaded ruleset changed during the test run"
    elif res["lan_frames_with_test_ip"]:
        res["overall"] = "inconclusive"
        res["reason"] = lan_reason(seen)
    elif not res["cleanup"]["ok"]:
        res["overall"] = "inconclusive"
        res["reason"] = "cleanup of the test client incomplete: " + ", ".join(res["cleanup"]["left"])
    elif "FAIL" in verdicts:
        res["overall"] = "failed"
    elif all(v == "PASS" for v in verdicts):
        res["overall"] = "passed"
    else:
        res["overall"] = "inconclusive"
        res["reason"] = "not every probe has the required evidence"
    return res


def run_client(run, tip, p):
    args = ["/usr/sbin/jexec", f"gc{run}", C.PYTHON, os.path.join(C.HERE, "gc_client.py")]
    timeout = str(float(p.get("timeout", 3.0)))
    if p["kind"] == "tcp":
        args += ["tcp", "--src", tip, "--dst", p["dst"], "--port", str(int(p["port"])), "--mode", p.get("mode", "connect"),
                 "--timeout", timeout]
    elif p["kind"] == "icmp":                                       # 0.1.28 (B5.7)
        args += ["icmp", "--src", tip, "--dst", p["dst"], "--timeout", timeout]
    elif p["kind"] == "udp":
        args += ["udp", "--src", tip, "--dst", p["dst"], "--port", str(int(p["port"])), "--mode", p.get("mode", "gc_echo"),
                 "--timeout", timeout]
    else:
        args += ["dns", "--src", tip, "--dst", p["dst"], "--name", p["name"], "--qtype", p.get("qtype", "A"),
                 "--timeout", timeout] + (["--tcp"] if p.get("dns_tcp") else [])
    r = C.sh(*args, timeout=float(timeout) + 15)
    try:
        return json.loads(r.stdout.strip().splitlines()[-1])
    except Exception:  # noqa: BLE001
        return {"result": "error", "error": f"no client output: {r.stdout[-200:]!r} {r.stderr[-200:]!r}"}


def classify(r, lines, trace, iface, locals_, any_control):
    p, out, sts = r["probe"], r["client"], r["states"]
    exp, got = p["expect"], out.get("result")
    sport = out.get("sport")
    icmp = p["kind"] == "icmp"
    dport = 0 if icmp else int(p.get("port") or 53)
    tip = out.get("src")
    # 0.1.28 (B5.7): an ICMP echo has no ports - tcpdump names it by its id ("ICMP echo request, id N,"); pf keys the
    # state by the id like a port. Behind NAT pf rewrites the id, so the egress match is by destination and time window.
    echo = "ICMP6, echo request" if ":" in p["dst"] else "ICMP echo request"      # B5.8: tcpdump's IPv6 wording
    tup = f"{tip} > {p['dst']}: {echo}, id {sport}," if icmp else f"{tip}.{sport} > {p['dst']}.{dport}"
    out_match = f"> {p['dst']}: {echo}" if icmp else f"> {p['dst']}.{dport}:"
    pflog = [l for l in lines.get("pflog", []) if tup in l]
    egress, arp_ask = [], []
    for name, ls in lines.items():
        if not name.startswith("egress-"):
            continue
        for l in ls:
            try:
                ts = float(l.split()[0])
            except (ValueError, IndexError):
                continue
            if r["t0"] - 0.05 <= ts <= r["t1"] + 0.5 and out_match in l:
                egress.append(name[7:] + " " + l[:160])
            elif r["t0"] - 0.05 <= ts <= r["t1"] + 0.5 and f"Request who-has {p['dst']} " in l:
                arp_ask.append(name[7:] + " " + l[:160])
    injected = sum(1 for t in trace if t.get("sport") == sport and t.get("dir", "").startswith("out_of_jail"))
    inbound = [s for s in sts if s["arrow"] == "<-"]
    runtime = ("floating" if inbound and all(s["if"] == "all" for s in inbound)
               else "interface_bound" if inbound else "no_inbound_state")
    rules = r["rules"]
    exp_rule = p.get("expect_rule")
    ev = {"pflog": pflog[:6], "egress": egress[:6], "arp_requests": arp_ask[:3], "states": sts, "runtime_state": runtime,
          "injected_packets": injected, "counter_delta": {str(n): d for n, d in r["counter_delta"].items()}}
    reasons = []
    local_dst = p["dst"] in locals_
    v = "INCONCLUSIVE"
    observed = None
    forwarded_only = False
    if exp == "observe":                 # baseline: record what happens, but only with the same evidence rules
        exp = "answered" if got == "answered" else "blocked"
        observed = exp
        if exp == "blocked" and got in ("timeout", "refused") and inbound and egress and injected and \
                not any(" block " in l for l in pflog):     # 0.1.21: a logged "pass out" on the egress is fine
            # 0.1.20 (Beta 2.1): the firewall passed the flow (a state) and forwarded it (egress on another
            # interface), but nothing answered behind it - e.g. a target that is only reachable once a route
            # exists. That is a conclusive baseline ("forwarded, unanswered"), not a block and not an answer.
            forwarded_only = True
        elif exp == "blocked" and got == "timeout" and inbound and not egress and arp_ask and injected and \
                not any(" block " in l for l in pflog):
            # 0.1.29 (B5.5): the destination is in a connected network and nothing is there yet (a VIP or interface
            # address that does not exist): the firewall passed the flow and asked for the destination by ARP on the
            # egress interface - unanswered. Also a conclusive "forwarded, unanswered" baseline.
            forwarded_only = True
            egress = arp_ask
    # 0.1.42 (live finding RG2, IPv6 route on test-fw-6): the firewall itself answers "no route" - the flow was passed
    # (an inbound state), nothing left the firewall, and the ICMP(v6) unreachable came from one of ITS addresses with the
    # no-route code (ICMPv6 type 1 code 0, ICMP type 3 code 0 net / 1 host unreachable). A conclusive baseline "no_route".
    no_route = False
    unr = out.get("icmp_unreach") or {}
    if observed == "blocked" and got == "unreachable" and inbound and not egress and injected and \
            unr.get("from") in locals_ and unr.get("code") in ((0,) if ":" in p["dst"] else (0, 1)) and \
            not any(" block " in l for l in pflog):
        no_route = True
    if no_route:
        v, observed = "PASS", "no_route"
        reasons.append(f"result=unreachable from the firewall itself ({unr.get('from')}, code {unr.get('code')}): passed "
                       f"(inbound states={len(inbound)}) but no route - nothing left the firewall")
    elif forwarded_only:
        outs = sorted({e.split()[0] for e in egress})
        v, observed = "PASS", "forwarded"
        how = "ARP request for the destination unanswered" if arp_ask and egress is arp_ask else "no answer behind it"
        reasons.append(f"result={got}; passed by the firewall (inbound states={len(inbound)}) and forwarded via "
                       f"{','.join(outs)} (egress={len(egress)}), {how}")
    elif exp == "passed":
        labs = {s.get("rlabel") for s in sts}          # 0.1.41: an outbound rule creates the outbound (NAT) state
        reasons.append(f"result={got}; inbound states={len(inbound)} rlabels={sorted(l for l in labs if l)}; egress={len(egress)}")
        if exp_rule in labs and (local_dst or egress):
            v = "PASS"
            reasons.append("the expected rule created the state and the packet was forwarded")
        elif inbound and exp_rule not in labs:
            v = "FAIL"
            reasons.append(f"the flow was passed by another rule, not by {exp_rule}")
        elif not inbound and got in ("timeout", "refused"):
            v = "FAIL"
            reasons.append("no state at all: the flow was not passed")
        else:
            reasons.append("evidence incomplete")
    elif exp == "answered":
        if got != "answered":
            v = "FAIL"
            reasons.append(f"expected answered, got {got} {out.get('error', '')}".strip())
        else:
            ok = True
            if runtime != "floating":
                ok = False
                reasons.append(f"runtime state check: {runtime} (only floating states are covered)")
            if exp_rule:
                labs = {s.get("rlabel") for s in sts}  # 0.1.41: inbound or outbound state
                if exp_rule not in labs:
                    ok = False
                    reasons.append(f"state not created by the expected rule {exp_rule} (rlabels {sorted(l for l in labs if l)})")
            if not local_dst and not egress:
                ok = False
                reasons.append("no egress packet seen for the flow")
            v = "PASS" if ok else "INCONCLUSIVE"
            reasons.append(f"answered; states={len(inbound)} {runtime}; egress={len(egress)}")
    else:
        want = {"drop": ("timeout",), "reject": ("refused",), "blocked": ("timeout", "refused")}[exp]
        if got == "answered":
            v = "FAIL"
            reasons.append(f"expected {exp}, got answered")
        elif got not in want:
            v = "FAIL" if got in ("timeout", "refused") else "INCONCLUSIVE"
            reasons.append(f"expected {exp}, got {got}")
        else:
            # 0.1.41: an outbound rule blocks on the egress interface (pflog shows the translated source behind NAT,
            # so the rule counter is the evidence there)
            blocks = [l for l in pflog if f"block in on {iface}" in l or " block out on " in l]
            rule_nums = {int(m.group(1)) for l in blocks for m in [re.search(r"rule (\d+)/", l)] if m}
            if exp_rule:
                blocks_exp = [n for n in rule_nums if rules.get(n, {}).get("label") == exp_rule]
            else:
                blocks_exp = list(rule_nums)
            counter_ev = []
            if exp_rule:
                counter_ev = [n for n, d in r["counter_delta"].items()
                              if rules.get(n, {}).get("label") == exp_rule and rules[n]["action"] in ("block", "match")
                              and injected and d == injected]    # 0.1.6 (review F17): exactly our packets; any
                                                                 # other traffic on the rule -> no counter evidence
            no_state, no_egress = not inbound, not egress
            # 0.1.41: blocked OUTBOUND by the expected rule - the inbound rule of the source interface passed the flow
            # (an inbound state exists), the expected outbound rule stopped it on the way out: no outbound state, no
            # egress packet, and the evidence is from the expected rule itself
            out_rule = bool(exp_rule) and any(rules.get(n, {}).get("label") == exp_rule and
                                              re.match(r"^block( drop| return)? out\b", rules[n].get("text") or "")
                                              for n in rules)
            if out_rule and not no_state:
                outbound_states = [s_ for s_ in sts if s_["arrow"] == "->"]
                no_state = not outbound_states and all(s_.get("rlabel") != exp_rule for s_ in sts)
                reasons.append(f"outbound rule: inbound states={len(inbound)} allowed, outbound states={len(outbound_states)}")
            reasons += [f"result={got}", f"pflog block in on {iface} by expected rule: {blocks_exp}",
                        f"rule counter evidence: {counter_ev}", f"no {'outbound' if out_rule else 'inbound'} state={no_state}",
                        f"no egress={no_egress}",
                        f"positive control in this run={any_control}", f"injected packets={injected}"]
            if (blocks_exp or counter_ev) and no_state and no_egress and any_control and injected:
                v = "PASS"
            else:
                v = "INCONCLUSIVE"
                reasons.append("a timeout/refusal alone is not evidence of a block")
    return {"id": p["id"], "kind": p["kind"], "dst": p["dst"], "port": dport, "expect": p["expect"], "result": got,
            "observed": observed if v == "PASS" else None, "verdict": v, "reasons": reasons, "evidence": ev, "client": out}


def verify_cleanup(run, tip):
    """Exactly the test client's resources must be gone; foreign connections are never touched (states are killed
    only for the test ip)."""
    left, errors = [], []
    if os.path.exists(os.path.join(C.RUNDIR, "shim", f"{run}.json")):
        r = C.sh(C.PYTHON, os.path.join(C.HERE, "gc_shim.py"), "cleanup", "--run", run)
        errors = teardown_errors(r.stderr)
        left_state = os.path.exists(os.path.join(C.RUNDIR, "shim", f"{run}.json"))
        if left_state:
            left.append("shim state file")
    if C.sh("/usr/sbin/jls", "-j", f"gc{run}", "jid").returncode == 0:
        left.append("jail")
    for t in (f"gcc{run}", f"gcr{run}"):
        if C.sh("/sbin/ifconfig", t).returncode == 0:
            left.append(t)
    # 0.1.52: route(8) needs -inet6 for an IPv6 address, and pfctl prints IPv6 as addr[port] (compressed), not addr:port
    v6 = ":" in tip
    if f"interface: gcr{run}" in C.sh("/sbin/route", "-n", "get", *(["-inet6"] if v6 else []), tip).stdout:
        left.append("return route")
    addr = ipaddress.ip_address(tip).compressed + "[" if v6 else tip + ":"
    states = [l for l in C.sh("/sbin/pfctl", "-ss").stdout.splitlines() if f" {addr}" in l or f"({addr}" in l]
    if states:
        left.append(f"{len(states)} pf state(s) of the test ip")
    out = {"ok": not left, "left": left, "ipdivert_loaded": C.sh("/sbin/kldstat", "-q", "-m", "ipdivert").returncode == 0}
    if errors:
        out["errors"] = errors
    return out


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--job", required=True)
    s = sub.add_parser("start")
    s.add_argument("spec")
    g = sub.add_parser("result")
    g.add_argument("--job", required=True)
    g.add_argument("--wait", type=float, default=0)
    a = ap.parse_args()
    if a.cmd == "run":
        cmd_run(a.job)
    elif a.cmd == "start":
        print(json.dumps(cmd_start(a.spec)))
    else:
        print(json.dumps(cmd_result(a.job, a.wait)))


if __name__ == "__main__":
    main()
