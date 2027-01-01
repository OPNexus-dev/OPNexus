#!/usr/local/bin/python3
"""Guarded Change alpha shim (FreeBSD 15.1 / OPNsense 26.7.10).

Gives a VNET jail ("test client") a reserved source address of a firewall
interface's network and makes its packets enter the host stack as if they had
been received on that interface:

  jail stack --(tun "gcc<run>", moved into the jail)--> shim
  shim --(divert(4) socket, sin_addr = interface address, sin_port = 0)--> ip_input() on <iface>
  ... pf "in" on <iface>, routing, NAT, pf "out" on egress ...
  reply --(host route <test-ip>/32 -> tun "gcr<run>")--> shim --(write to gcc)--> jail stack

Every resource it creates is written to a state file BEFORE it is created, so
`cleanup` can remove exactly those resources after a crash, and nothing else.

Subcommands:
  up       create resources, then relay packets until SIGTERM/SIGINT (foreground)
  cleanup  remove the resources recorded in a state file (idempotent)
  status   print the state file and which recorded resources still exist
"""
import argparse
import ctypes
import ipaddress
import json
import os
import select
import signal
import socket
import struct
import subprocess
import sys
import time

AF_DIVERT = 44          # sys/sys/socket.h (FreeBSD >= 14): own protocol family
TUNSIFHEAD = 0x80047460  # _IOW('t', 96, int): tun prefixes every packet with its address family (needed for IPv6)
AF_INET6_BSD = 28       # FreeBSD's AF_INET6 in the tun header (network byte order)
SOCK_RAW = 3
STATE_DIR = "/var/run/guardedchange/shim"
RUN_PREFIX = "gc"       # jail gc<run>, tun gcc<run> (client) / gcr<run> (return)

libc = ctypes.CDLL("libc.so.7", use_errno=True)
LAB = os.path.exists("/conf/guardedchange/LAB_MODE")      # crash points (GC_KILL_AT) only in lab mode


def log(msg, **kv):
    rec = {"t": round(time.time(), 6), "msg": msg, **kv}
    print(json.dumps(rec), file=sys.stderr, flush=True)


def sh(*cmd, check=True, timeout=None):
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if check and r.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)} -> {r.returncode}: {r.stderr.strip()}")
    return r


def must(step, *cmd, timeout=None, gone=None):
    """0.1.52: a command of the teardown. A failure is reported (it ends up in the run's result), never raised.
    `gone`: what the command says when there was nothing left to do."""
    r = sh(*cmd, check=False, timeout=timeout)
    if r.returncode != 0 and not (gone and gone in r.stderr):
        log("teardown.step_failed", step=step, error=f"{' '.join(cmd)} -> {r.returncode}: {r.stderr.strip()[-200:]}")
    return r


# ---------------------------------------------------------------- state file

def state_path(run):
    return os.path.join(STATE_DIR, f"{run}.json")


def save_state(st):
    os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
    tmp = state_path(st["run"]) + ".tmp"
    with open(tmp, "w") as f:
        json.dump(st, f, indent=1)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, state_path(st["run"]))


def load_state(run):
    with open(state_path(run)) as f:
        return json.load(f)


# ---------------------------------------------------------------- packets

def pkt_summary6(p):
    """B5.8 (0.1.31): the IPv6 counterpart (no extension headers: the test client sends none)."""
    if len(p) < 40:
        return {"len": len(p), "v": 6}
    nh = p[6]
    d = {"len": len(p), "proto": nh, "src": socket.inet_ntop(socket.AF_INET6, p[8:24]),
         "dst": socket.inet_ntop(socket.AF_INET6, p[24:40]), "hlim": p[7], "v": 6}
    if nh in (6, 17) and len(p) >= 44:
        d["sport"], d["dport"] = struct.unpack("!HH", p[40:44])
    elif nh == 58 and len(p) >= 42:
        d["icmp_type"], d["icmp_code"] = p[40], p[41]
        if p[40] in (128, 129) and len(p) >= 46:                # echo id = what pf keys the state by
            d["sport"] = struct.unpack("!H", p[44:46])[0]
    return d


def pkt_summary(p):
    """Small dict for the trace: enough to correlate with pflog/tcpdump."""
    if p and p[0] >> 4 == 6:
        return pkt_summary6(p)
    if len(p) < 20 or p[0] >> 4 != 4:
        return {"len": len(p), "v": p[0] >> 4 if p else None}
    ihl = (p[0] & 15) * 4
    proto = p[9]
    d = {"len": len(p), "proto": proto, "src": socket.inet_ntoa(p[12:16]),
         "dst": socket.inet_ntoa(p[16:20]), "ttl": p[8], "id": struct.unpack("!H", p[4:6])[0]}
    if proto in (6, 17) and len(p) >= ihl + 4:
        d["sport"], d["dport"] = struct.unpack("!HH", p[ihl:ihl + 4])
        if proto == 6 and len(p) >= ihl + 14:
            fl = p[ihl + 13]
            d["flags"] = "".join(c for b, c in ((2, "S"), (16, "A"), (1, "F"), (4, "R"), (8, "P")) if fl & b)
            d["seq"] = struct.unpack("!I", p[ihl + 4:ihl + 8])[0]
    elif proto == 1 and len(p) >= ihl + 2:
        d["icmp_type"], d["icmp_code"] = p[ihl], p[ihl + 1]
        if p[ihl] in (0, 8) and len(p) >= ihl + 6:          # 0.1.28 (B5.7): echo id = what pf keys the state by
            d["sport"] = struct.unpack("!H", p[ihl + 4:ihl + 6])[0]
    return d


class Divert:
    """Write-only divert(4) socket used for inbound reinjection."""

    def __init__(self):
        self.fd = libc.socket(AF_DIVERT, SOCK_RAW, 0)
        if self.fd < 0:
            e = ctypes.get_errno()
            raise OSError(e, f"socket(AF_DIVERT): {os.strerror(e)} (is ipdivert.ko loaded?)")

    def inject_inbound(self, pkt, iface_addr, sin_port_raw=b"\x00\x00"):
        # struct sockaddr_in { uint8 sin_len; uint8 sin_family; uint16 sin_port; in_addr sin_addr; char sin_zero[8]; }
        # sin_addr != 0  -> div_output_inbound(): rcvif = interface owning that address, netisr -> ip_input()
        # sin_port is copied (as raw value) into the pf divert tag's `idir`; it MUST be 0, otherwise pf
        # flags the packet PF_MTAG_FLAG_PACKET_LOOPED and passes state matches unchecked (pf.c).
        # sin_zero stays empty: an interface name there is limited to 7 characters.
        sa = struct.pack("BB2s4s8s", 16, socket.AF_INET, sin_port_raw, socket.inet_aton(iface_addr), b"\0" * 8)
        buf = ctypes.create_string_buffer(pkt, len(pkt))
        sab = ctypes.create_string_buffer(sa, len(sa))
        n = libc.sendto(self.fd, buf, len(pkt), 0, sab, len(sa))
        if n < 0:
            e = ctypes.get_errno()
            raise OSError(e, os.strerror(e))
        return n

    def close(self):
        if self.fd >= 0:
            os.close(self.fd)
            self.fd = -1


# ---------------------------------------------------------------- setup / teardown

def kld_loaded(name):
    return sh("kldstat", "-q", "-m", name, check=False).returncode == 0


def iface_exists(name, jail=None):
    cmd = ["ifconfig", name] if jail is None else ["jexec", jail, "ifconfig", name]
    return sh(*cmd, check=False).returncode == 0


def jail_exists(name):
    return sh("jls", "-j", name, "jid", check=False).returncode == 0


def local_addresses():
    out = sh("ifconfig", "-a", "inet").stdout
    return {l.split()[1] for l in out.splitlines() if l.strip().startswith("inet ")}


def tun_ifhead(fd):
    """Packets on this tun carry a 4-byte address family header (IPv6 needs it: without it tun assumes IPv4)."""
    import fcntl
    fcntl.ioctl(fd, TUNSIFHEAD, struct.pack("i", 1))


def create_tun(newname):
    name = sh("ifconfig", "tun", "create").stdout.strip()        # e.g. tun3, device /dev/tun3
    dev = "/dev/" + name
    sh("ifconfig", name, "name", newname)
    return dev


def preflight6(args):
    """B5.8: the same checks for an IPv6 test address (NDP instead of ARP)."""
    net = ipaddress.ip_interface(args.iface_cidr).network
    tip = ipaddress.ip_address(args.test_ip)
    if tip not in net:
        raise SystemExit(f"test ip {tip} is not in {net}")
    if args.test_ip in sh("ifconfig", "-a", "inet6").stdout.split():
        raise SystemExit(f"test ip {tip} is a local address of this firewall")
    nd = sh("ndp", "-n", args.test_ip, check=False).stdout
    if args.test_ip in nd and "no entry" not in nd:
        raise SystemExit(f"test ip {tip} has an NDP entry: {nd.strip()}")
    rt = sh("route", "-n", "get", "-inet6", args.test_ip, check=False).stdout
    if "interface: " + args.iface not in rt:
        raise SystemExit(f"route to {tip} does not point to {args.iface} before setup:\n{rt}")
    states = sh("pfctl", "-ss", check=False).stdout
    hits = [l for l in states.splitlines() if f" {args.test_ip}[" in l]
    if hits:
        raise SystemExit(f"pf already has {len(hits)} state(s) for {tip}; refusing (fresh connections required)")


def preflight(args):
    """Refuse to run on an address that is obviously in use. NOT proof that it is free:
    the reservation itself must come from the lab address plan (see docs)."""
    if args.v6:
        return preflight6(args)
    net = ipaddress.ip_interface(args.iface_cidr).network
    tip = ipaddress.ip_address(args.test_ip)
    if tip not in net:
        raise SystemExit(f"test ip {tip} is not in {net}")
    if args.test_ip in local_addresses():
        raise SystemExit(f"test ip {tip} is a local address of this firewall")
    arp = sh("arp", "-n", args.test_ip, check=False).stdout
    if "no entry" not in arp and args.test_ip in arp:
        raise SystemExit(f"test ip {tip} has an ARP entry: {arp.strip()}")
    rt = sh("route", "-n", "get", args.test_ip, check=False).stdout
    if "interface: " + args.iface not in rt:
        raise SystemExit(f"route to {tip} does not point to {args.iface} before setup:\n{rt}")
    states = sh("pfctl", "-ss", check=False).stdout
    hits = [l for l in states.splitlines() if f" {args.test_ip}:" in l or f"({args.test_ip}:" in l]
    if hits:
        raise SystemExit(f"pf already has {len(hits)} state(s) for {tip}; refusing (fresh connections required)")


def setup(args):
    run = args.run
    if os.path.exists(state_path(run)):
        raise SystemExit(f"state file for run {run} exists; run cleanup first")
    preflight(args)
    jail = f"{RUN_PREFIX}{run}"
    st = {"run": run, "pid": os.getpid(), "created": time.time(), "iface": args.iface,
          "iface_addr": args.iface_addr, "test_ip": args.test_ip, "jail": jail,
          "tun_client": f"gcc{run}", "tun_return": f"gcr{run}", "steps": []}

    def step(step_name, **kv):       # record intent BEFORE acting
        if LAB and os.environ.get("GC_KILL_AT") == "before_" + step_name:     # LAB ONLY: provoke a crash here
            os.kill(os.getpid(), signal.SIGKILL)
        st["steps"].append({"step": step_name, **kv})
        save_state(st)

    if not kld_loaded("ipdivert"):
        step("kldload_ipdivert")
        sh("kldload", "ipdivert")
    step("tun_client", name=st["tun_client"])
    st["dev_client"] = create_tun(st["tun_client"])
    step("tun_return", name=st["tun_return"])
    st["dev_return"] = create_tun(st["tun_return"])
    save_state(st)
    fdc = os.open(st["dev_client"], os.O_RDWR | os.O_NONBLOCK)
    fdr = os.open(st["dev_return"], os.O_RDWR | os.O_NONBLOCK)

    step("jail", name=jail)
    sh("jail", "-c", f"name={jail}", "path=/", "vnet", "persist", f"host.hostname={jail}.guardedchange")
    sh("ifconfig", st["tun_client"], "vnet", jail)
    sh("jexec", jail, "ifconfig", "lo0", "inet", "127.0.0.1/8", "up")
    if args.v6:
        return setup6(args, st, fdc, fdr, jail, step)
    # Client side: the reserved address lives ONLY inside the jail's own network stack.
    sh("jexec", jail, "ifconfig", st["tun_client"], "inet", args.test_ip, args.iface_addr,
       "netmask", "255.255.255.255", "mtu", str(args.mtu), "up")
    sh("jexec", jail, "route", "add", "default", "-interface", st["tun_client"])

    st["return_mode"] = args.return_mode
    if args.return_mode == "p2p":
        # The kernel installs the host route <test-ip> -> scr itself (point-to-point destination) and
        # removes it together with the address when the device is closed (tundtor -> if_purgeaddrs),
        # i.e. also when this process is killed: no stale path survives a crash. The local side reuses
        # the interface's existing address, so no new local address appears on the firewall.
        step("p2p_addr", local=args.iface_addr, dst=args.test_ip, iface=st["tun_return"])
        sh("ifconfig", st["tun_return"], "inet", args.iface_addr, args.test_ip, "netmask", "255.255.255.255",
           "mtu", str(args.mtu), "up")
    else:
        # Plain static host route: survives a crash of this process (observed), kept for comparison only.
        sh("ifconfig", st["tun_return"], "mtu", str(args.mtu), "up")
        step("route", dst=args.test_ip, iface=st["tun_return"])
        sh("route", "add", "-host", args.test_ip, "-interface", st["tun_return"])
    if LAB and os.environ.get("GC_KILL_AT") == "after_return_path":
        os.kill(os.getpid(), signal.SIGKILL)
    rt = sh("route", "-n", "get", args.test_ip).stdout
    if "interface: " + st["tun_return"] not in rt:
        raise RuntimeError("return route to the test ip is not on " + st["tun_return"] + ":\n" + rt)
    return st, fdc, fdr


def setup6(args, st, fdc, fdr, jail, step):
    """B5.8: IPv6 test client. Both tun devices carry the address family header; the jail gets the test address as a
    /128 with the interface address as point-to-point peer, no DAD (it is reserved and probed by the preflight); the
    return path is a host route to the test address on the return tun (an IPv6 address may not appear twice)."""
    st["v6"] = True
    tun_ifhead(fdc)
    tun_ifhead(fdr)
    sh("jexec", jail, "sysctl", "net.inet6.ip6.dad_count=0")
    sh("jexec", jail, "ifconfig", st["tun_client"], "inet6", "-ifdisabled", "mtu", str(args.mtu), "up")
    sh("jexec", jail, "ifconfig", st["tun_client"], "inet6", args.test_ip, args.iface_addr, "prefixlen", "128")
    sh("jexec", jail, "route", "add", "-inet6", "default", "-interface", st["tun_client"])
    st["return_mode"] = "route"
    sh("ifconfig", st["tun_return"], "inet6", "-ifdisabled", "mtu", str(args.mtu), "up")
    step("route6", dst=args.test_ip, iface=st["tun_return"])
    sh("route", "add", "-inet6", "-host", args.test_ip, "-interface", st["tun_return"])
    rt = sh("route", "-n", "get", "-inet6", args.test_ip).stdout
    if "interface: " + st["tun_return"] not in rt:
        raise RuntimeError("return route to the test ip is not on " + st["tun_return"] + ":\n" + rt)
    save_state(st)
    return st, fdc, fdr


def kill_test_states(test_ip):
    """Only states whose source or destination is the reserved test address. With outbound NAT the wire key holds the
    translated address, so `-k <ip>` misses the state; `-k nat -k <ip>` matches the pre-NAT (stack) address
    (0.1.6, R5-01: found on a firewall with outbound NAT of the source network)."""
    a = must("states", "pfctl", "-k", test_ip, timeout=10)
    b = must("states", "pfctl", "-k", "::/0" if ":" in test_ip else "0.0.0.0/0", "-k", test_ip, timeout=10)
    c = must("states", "pfctl", "-k", "nat", "-k", test_ip, timeout=10)
    return (a.stderr + b.stderr + c.stderr).strip()


def test_connections(listing, test_ip):
    """0.1.51: of `tcpdrop -l -a` the connections of this firewall whose far end is exactly the test address (also as
    an IPv4-mapped address of a dual-stack listener). Everything else is never touched."""
    want = ipaddress.ip_address(test_ip)
    found = []
    for line in listing.splitlines():
        w = line.split()                             # tcpdrop <local> <port> <foreign> <port>
        if len(w) != 5 or w[0] != "tcpdrop":
            continue
        try:
            far = ipaddress.ip_address(w[3].split("%")[0])
        except ValueError:
            continue
        if (getattr(far, "ipv4_mapped", None) or far) == want:
            found.append(w[1:])
    return found


def drop_local_connections(test_ip):
    """0.1.51: a probe aimed at the firewall itself leaves a connection in the firewall's own TCP stack. It keeps
    retransmitting after the test client is gone - outbound from the firewall, which no killed state stops - and the
    firewall then asks the source LAN for the test ip."""
    for conn in test_connections(must("local_connections", "tcpdrop", "-l", "-a", timeout=10).stdout, test_ip):
        try:
            # "No such process": closed meanwhile, or dropped by the pass before while its owner still holds the
            # socket - `tcpdrop -l` goes on listing it (seen on 26.7.10)
            must("local_connection", "tcpdrop", *conn, timeout=10, gone="No such process")
        except Exception as e:  # noqa: BLE001 - the next connection is dropped anyway
            log("teardown.step_failed", step="local_connection", error=f"{type(e).__name__}: {e}")


def end_test_traffic(test_ip):
    """0.1.51: ends what could still send to the test address while the return path still leads to the test client:
    the firewall's own connections, then the pf states. Without this a late answer of the destination follows the
    routing table back to the source LAN (ARP/NDP for the test ip there). Each step on its own: a failing one stops
    neither the other nor the cleanup that follows."""
    for name, step in (("local_connections", drop_local_connections), ("states", kill_test_states)):
        try:
            step(test_ip)
        except Exception as e:  # noqa: BLE001 - logged, the teardown goes on
            log("teardown.step_failed", step=name, error=f"{type(e).__name__}: {e}")


def cleanup(run, unload=True):
    try:
        st = load_state(run)
    except FileNotFoundError:
        log("cleanup.no_state", run=run)
        return 0
    done = []
    names = {s["step"]: s for s in st["steps"]}
    end_test_traffic(st["test_ip"])       # 0.1.51: first, also after a crash (the IPv6 return route outlives it)
    if "route6" in names:
        r = sh("route", "-n", "get", "-inet6", st["test_ip"], check=False).stdout
        if "interface: " + st["tun_return"] in r:
            must("return_route", "route", "delete", "-inet6", "-host", st["test_ip"])
            done.append("route6_deleted")
        else:
            done.append("route6_absent")
    if "route" in names:
        r = sh("route", "-n", "get", st["test_ip"], check=False).stdout
        if "interface: " + st["tun_return"] in r:
            must("return_route", "route", "delete", "-host", st["test_ip"])
            done.append("route_deleted")
        else:
            done.append("route_absent")
    if "jail" in names and jail_exists(st["jail"]):
        # Reclaim the client tun synchronously first: on `jail -r` the vnet teardown hands moved
        # interfaces back to the host asynchronously, so an existence check right after it misses
        # them (observed: sccm0/scct1 left behind in the first runs).
        if "tun_client" in names and iface_exists(st["tun_client"], jail=st["jail"]):
            r = sh("ifconfig", st["tun_client"], "-vnet", st["jail"], check=False)
            done.append("tun_client_reclaimed" if r.returncode == 0 else "tun_client_reclaim_failed:" + r.stderr.strip())
        must("jail", "jail", "-r", st["jail"])
        done.append("jail_removed")
    for key in ("tun_client", "tun_return"):
        if key not in names:
            continue
        for _ in range(50):                            # up to 5 s for a late return from a dying vnet
            if iface_exists(st[key]):
                break
            time.sleep(0.1)
        if iface_exists(st[key]):
            must("tun", "ifconfig", st[key], "destroy")
            done.append(f"{key}_destroyed")
        else:
            done.append(f"{key}_absent")
    try:                                  # again: whatever appeared while the client was being removed
        done.append("states:" + kill_test_states(st["test_ip"]).replace("\n", " | "))
    except Exception as e:  # noqa: BLE001 - the rest of the cleanup still has to run
        done.append(f"states_kill_failed:{type(e).__name__}: {e}")
    # After a crash in p2p mode, replies of orphaned test flows follow the normal path again and make
    # the firewall ARP for the test ip on the LAN. Remove only an UNRESOLVED entry for exactly that ip;
    # a resolved entry means a real device answers - it is reported, never deleted.
    if st.get("v6"):
        nd = sh("ndp", "-n", st["test_ip"], check=False).stdout
        if "(incomplete)" in nd or " INCOMPLETE" in nd.upper():
            sh("ndp", "-d", st["test_ip"], check=False)
            done.append("ndp_incomplete_deleted")
        arp = "no entry"
    else:
        arp = sh("arp", "-n", st["test_ip"], check=False).stdout
    if "(incomplete)" in arp:
        sh("arp", "-d", st["test_ip"], check=False)
        done.append("arp_incomplete_deleted")
    elif "no entry" not in arp and st["test_ip"] in arp:
        done.append("ARP_RESOLVED_ENTRY_PRESENT(address in use?):" + arp.strip())
    if "kldload_ipdivert" in names and kld_loaded("ipdivert"):
        # ipdivert refuses a normal unload by design (div_modevent MOD_QUIESCE -> EPERM, ip_divert.c);
        # only `kldunload -f` works and the source calls that racy. It stays loaded until reboot and is
        # reported as a residue, never force-unloaded here.
        done.append("ipdivert_left_loaded(unload refused by module)" if unload else "ipdivert_left_loaded")
    os.remove(state_path(run))
    log("cleanup.done", run=run, actions=done)
    return 0


# ---------------------------------------------------------------- relay

def relay(args, st, fdc, fdr):
    div = Divert()
    sin_port_raw = bytes.fromhex(args.sin_port_hex)
    trace = open(args.trace, "a") if args.trace else None
    stop = {"flag": False}

    def on_signal(signum, _):
        stop["flag"] = True
    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)
    stats = {"jail_to_divert": 0, "return_to_jail": 0, "dropped_foreign": 0, "errors": 0}
    log("relay.ready", run=st["run"], jail=st["jail"], sin_port_hex=args.sin_port_hex)
    print("READY", flush=True)
    while not stop["flag"]:
        try:
            rl, _, _ = select.select([fdc, fdr], [], [], 0.05)   # also how quickly SIGTERM (end of run) is seen
        except InterruptedError:
            continue
        for fd in rl:
            try:
                p = os.read(fd, 65535)
            except BlockingIOError:
                continue
            if st.get("v6"):
                p = p[4:]                              # B5.8: tun address family header
            s = pkt_summary(p)
            if fd == fdc:
                # Only the reserved address may leave the jail: no spoofing of other hosts.
                if s.get("src") != st["test_ip"]:
                    stats["dropped_foreign"] += 1
                    continue
                try:
                    div.inject_inbound(p, st.get("divert_addr") or st["iface_addr"], sin_port_raw)
                    stats["jail_to_divert"] += 1
                    dirn = "out_of_jail->divert_in:" + st["iface"]
                except OSError as e:
                    stats["errors"] += 1
                    dirn = f"inject_error:{e}"
            else:
                if s.get("dst") != st["test_ip"]:
                    stats["dropped_foreign"] += 1
                    continue
                os.write(fdc, (struct.pack("!I", AF_INET6_BSD if p[0] >> 4 == 6 else 2) + p) if st.get("v6") else p)
                stats["return_to_jail"] += 1
                dirn = "route->" + st["tun_return"] + "->jail"
            if trace:
                trace.write(json.dumps({"t": round(time.time(), 6), "dir": dirn, **s}) + "\n")
                trace.flush()
    div.close()
    log("relay.stop", **stats)
    return stats


def teardown(run, test_ip, fdc, fdr):
    """0.1.51: the order matters. Closing the return tun removes the host route to the test ip at once, so whatever
    may still send to it is ended BEFORE."""
    end_test_traffic(test_ip)
    for fd in (fdc, fdr):
        try:
            os.close(fd)
        except OSError as e:
            log("teardown.step_failed", step="close_tun", error=str(e))
    cleanup(run)


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    u = sub.add_parser("up")
    u.add_argument("--run", required=True, help="short id, [a-z0-9]{1,6}")
    u.add_argument("--iface", required=True)
    u.add_argument("--iface-cidr", required=True, help="address/prefix of the source interface, e.g. 198.18.102.4/24")
    u.add_argument("--test-ip", required=True)
    u.add_argument("--mtu", type=int, default=1500)
    u.add_argument("--trace", default=None)
    u.add_argument("--sin-port-hex", default="0000", help="raw sin_port bytes; ONLY for the loop-flag experiment")
    u.add_argument("--keep-on-exit", action="store_true", help="do not clean up on SIGTERM (crash/restart tests)")
    u.add_argument("--return-mode", choices=["p2p", "route"], default="p2p")
    u.add_argument("--divert-addr", default=None, help="B5.8: an IPv4 address of the interface (marks it for divert(4) "
                                                        "reinjection of IPv6 packets)")
    c = sub.add_parser("cleanup")
    c.add_argument("--run", required=True)
    c.add_argument("--keep-ipdivert", action="store_true")
    s = sub.add_parser("status")
    s.add_argument("--run", required=True)
    args = ap.parse_args()

    if args.cmd == "cleanup":
        return cleanup(args.run, unload=not args.keep_ipdivert)
    if args.cmd == "status":
        try:
            st = load_state(args.run)
        except FileNotFoundError:
            print(json.dumps({"run": args.run, "state": None}))
            return 0
        st["exists"] = {"jail": jail_exists(st["jail"]),
                        "tun_client_host": iface_exists(st["tun_client"]),
                        "tun_return": iface_exists(st["tun_return"]),
                        "route": "interface: " + st["tun_return"] in sh("route", "-n", "get", st["test_ip"], check=False).stdout,
                        "ipdivert": kld_loaded("ipdivert")}
        print(json.dumps(st, indent=1))
        return 0

    if not args.run.isalnum() or len(args.run) > 6:
        raise SystemExit("--run must be 1-6 alphanumeric characters")
    args.iface_addr = args.iface_cidr.split("/")[0]
    args.v6 = ":" in args.test_ip
    if args.v6 and not args.divert_addr:
        raise SystemExit("an IPv6 test needs --divert-addr (an IPv4 address of the interface)")
    st, fdc, fdr = setup(args)
    try:
        if args.v6:
            st["divert_addr"] = args.divert_addr
            save_state(st)
        relay(args, st, fdc, fdr)
    finally:
        if not args.keep_on_exit:
            teardown(args.run, args.test_ip, fdc, fdr)


if __name__ == "__main__":
    sys.exit(main())
