#!/usr/local/bin/python3
"""Guarded Change alpha test client: one fresh TCP or DNS exchange, result as one JSON line.

Runs unchanged inside the injection jail (fw-3) and on the lab reference client (fw-2, FIB 1).
Every call opens a NEW socket on a kernel-chosen ephemeral source port (fresh connection).

  gc_client.py tcp --src IP --dst IP --port N [--mode gc_echo|connect|http] [--timeout S]
  gc_client.py dns --src IP --dst IP --name NAME [--qtype A|TXT] [--tcp] [--timeout S]
  gc_client.py icmp --src IP --dst IP [--timeout S]                     0.1.28 (B5.7): one ICMP echo request
  gc_client.py udp --src IP --dst IP --port N [--mode gc_echo|any] [--timeout S]    0.1.28 (B5.7): one datagram

result values:
  answered     full request/response exchange completed and validated
  refused      TCP RST (ECONNREFUSED) or, for UDP, ICMP port unreachable; for ICMP an ICMP unreachable other than
               net/host (e.g. administratively prohibited, port unreachable - what pf "block return" sends)
  unreachable  ICMP host/net unreachable (EHOSTUNREACH/ENETUNREACH)
  timeout      nothing usable within the timeout (NOT evidence of a firewall block by itself)
  bad_answer   something answered, but not what the protocol/test expects
  error        local error (details in "error")
"""
import argparse
import errno
import json
import os
import socket
import struct
import sys
import time


def fam(addr):
    """B5.8 (0.1.31): AF_INET6 for an IPv6 destination, else AF_INET."""
    return socket.AF_INET6 if ":" in addr else socket.AF_INET


def out(rec):
    print(json.dumps(rec), flush=True)


def classify_oserror(e):
    if e.errno == errno.ECONNREFUSED:
        return "refused"
    if e.errno in (errno.EHOSTUNREACH, errno.ENETUNREACH, errno.EHOSTDOWN):
        return "unreachable"
    if isinstance(e, socket.timeout) or e.errno in (errno.ETIMEDOUT, errno.EAGAIN):
        return "timeout"
    return "error"


def tcp(a):
    """Modes: gc_echo (lab target: banner + nonce echo), connect (three-way handshake completed),
    http (send HEAD / HTTP/1.0, expect an HTTP status line)."""
    nonce = os.urandom(6).hex()
    rec = {"kind": "tcp", "mode": a.mode, "src": a.src, "dst": a.dst, "dport": a.port, "nonce": nonce, "t0": time.time()}
    s = socket.socket(fam(a.dst), socket.SOCK_STREAM)
    s.settimeout(a.timeout)
    s.bind((a.src, 0))
    rec["sport"] = s.getsockname()[1]
    t = time.monotonic()
    try:
        s.connect((a.dst, a.port))
        rec["connect_ms"] = round((time.monotonic() - t) * 1000, 2)
        if a.mode == "connect":
            rec["result"] = "answered"
        elif a.mode == "http":
            s.sendall(f"HEAD / HTTP/1.0\r\nHost: {a.dst}\r\nUser-Agent: guardedchange-probe/{nonce}\r\n\r\n".encode())
            line = s.makefile("rb").readline(200).decode(errors="replace").strip()
            rec["status_line"] = line
            rec["result"] = "answered" if line.startswith("HTTP/") else "bad_answer"
        else:
            f = s.makefile("rwb")
            banner = f.readline().decode(errors="replace").strip()
            f.write(f"SC-REQ {nonce}\n".encode())
            f.flush()
            echo = f.readline().decode(errors="replace").strip()
            rec.update(banner=banner, echo=echo)
            ok = banner.startswith(f"SC-TCP port={a.port} ") and echo == f"ECHO SC-REQ {nonce}"
            rec["result"] = "answered" if ok else "bad_answer"
            if banner.startswith("SC-TCP"):
                rec["peer_seen_by_target"] = banner.split("peer=")[1]
    except OSError as e:
        rec["result"] = classify_oserror(e)
        rec["error"] = f"{type(e).__name__}: {e}"
    finally:
        rec["elapsed_ms"] = round((time.monotonic() - t) * 1000, 2)
        s.close()
    out(rec)


def dns_query(name, qtype):
    qid = struct.unpack("!H", os.urandom(2))[0]
    hdr = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0)          # RD
    qn = b"".join(bytes([len(p)]) + p.encode() for p in name.rstrip(".").split(".")) + b"\0"
    return qid, hdr + qn + struct.pack("!HH", {"A": 1, "TXT": 16}[qtype], 1)


def dns_parse(resp, qid):
    rid, flags, qd, an, _, _ = struct.unpack("!HHHHHH", resp[:12])
    if rid != qid or not flags & 0x8000:
        return {"valid": False}
    i = 12
    for _ in range(qd):                                              # skip question
        while resp[i]:
            i += resp[i] + 1
        i += 5
    answers = []
    for _ in range(an):
        if resp[i] & 0xC0 == 0xC0:
            i += 2
        else:
            while resp[i]:
                i += resp[i] + 1
            i += 1
        typ, _, _, rdlen = struct.unpack("!HHIH", resp[i:i + 10])
        rd = resp[i + 10:i + 10 + rdlen]
        i += 10 + rdlen
        if typ == 1:
            answers.append(socket.inet_ntoa(rd))
        elif typ == 16:
            answers.append(rd[1:1 + rd[0]].decode(errors="replace"))
    return {"valid": True, "rcode": flags & 15, "answers": answers}


def dns(a):
    qid, q = dns_query(a.name, a.qtype)
    rec = {"kind": "dns", "proto": "tcp" if a.tcp else "udp", "src": a.src, "dst": a.dst, "dport": 53,
           "qname": a.name, "qtype": a.qtype, "t0": time.time()}
    s = socket.socket(fam(a.dst), socket.SOCK_STREAM if a.tcp else socket.SOCK_DGRAM)
    s.settimeout(a.timeout)
    s.bind((a.src, 0))
    rec["sport"] = s.getsockname()[1]
    t = time.monotonic()
    try:
        s.connect((a.dst, 53))          # connected UDP socket: ICMP port unreachable -> ECONNREFUSED
        if a.tcp:
            s.sendall(struct.pack("!H", len(q)) + q)
            ln = struct.unpack("!H", s.recv(2))[0]
            resp = b""
            while len(resp) < ln:
                chunk = s.recv(ln - len(resp))
                if not chunk:
                    break
                resp += chunk
        else:
            s.send(q)
            resp = s.recv(4096)
        p = dns_parse(resp, qid)
        rec.update(p)
        rec["result"] = "answered" if p.get("valid") and p.get("rcode") == 0 and p.get("answers") else "bad_answer"
    except OSError as e:
        rec["result"] = classify_oserror(e)
        rec["error"] = f"{type(e).__name__}: {e}"
    finally:
        rec["elapsed_ms"] = round((time.monotonic() - t) * 1000, 2)
        s.close()
    out(rec)


def _csum(b):
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack(f"!{len(b) // 2}H", b))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return ~s & 0xFFFF


def icmp6(a):
    """B5.8: one ICMPv6 echo request (type 128); the kernel fills the checksum of a raw ICMPv6 socket. Answered only by an
    echo reply (129) with the same id and payload; destination unreachable (1) -> refused, codes 0/3 -> unreachable."""
    ident = struct.unpack("!H", os.urandom(2))[0] or 1
    nonce = os.urandom(6)
    rec = {"kind": "icmp", "src": a.src, "dst": a.dst, "dport": 0, "sport": ident, "nonce": nonce.hex(), "t0": time.time(), "af": 6}
    s = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
    s.bind((a.src, 0))
    payload = b"SC-ICMP " + nonce
    pkt = struct.pack("!BBHHH", 128, 0, 0, ident, 1) + payload
    t = time.monotonic()
    deadline = t + a.timeout
    try:
        s.sendto(pkt, (a.dst, 0))
        rec["result"] = "timeout"
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                break
            s.settimeout(left)
            try:
                data, peer = s.recvfrom(2048)                # raw ICMPv6: no IPv6 header in what is received
            except socket.timeout:
                break
            typ, code = data[0], data[1]
            if typ == 129 and peer[0].split("%")[0] == a.dst and struct.unpack("!H", data[4:6])[0] == ident:
                rec["result"] = "answered" if data[8:] == payload else "bad_answer"
                break
            if typ == 1 and len(data) >= 8 + 40 + 8 and data[8 + 6] == 58 and \
                    socket.inet_ntop(socket.AF_INET6, data[8 + 24:8 + 40]) == a.dst and struct.unpack("!H", data[8 + 44:8 + 46])[0] == ident:
                rec["icmp_unreach"] = {"code": code, "from": peer[0]}
                rec["result"] = "unreachable" if code in (0, 3) else "refused"
                break
    except OSError as e:
        rec["result"] = classify_oserror(e)
        rec["error"] = f"{type(e).__name__}: {e}"
    finally:
        rec["elapsed_ms"] = round((time.monotonic() - t) * 1000, 2)
        s.close()
    out(rec)


def icmp(a):
    """One echo request with a random id (pf keys the ICMP state by it, reported as "sport") and a nonce payload;
    answered only by an echo reply with the same id and payload."""
    ident = struct.unpack("!H", os.urandom(2))[0] or 1
    nonce = os.urandom(6)
    rec = {"kind": "icmp", "src": a.src, "dst": a.dst, "dport": 0, "sport": ident, "nonce": nonce.hex(), "t0": time.time()}
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    s.bind((a.src, 0))
    payload = b"SC-ICMP " + nonce
    hdr = struct.pack("!BBHHH", 8, 0, 0, ident, 1)
    pkt = struct.pack("!BBHHH", 8, 0, _csum(hdr + payload), ident, 1) + payload
    t = time.monotonic()
    deadline = t + a.timeout
    try:
        s.sendto(pkt, (a.dst, 0))
        rec["result"] = "timeout"
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                break
            s.settimeout(left)
            try:
                data, peer = s.recvfrom(2048)
            except socket.timeout:
                break
            ihl = (data[0] & 15) * 4
            typ, code = data[ihl], data[ihl + 1]
            if typ == 0 and peer[0] == a.dst and struct.unpack("!H", data[ihl + 4:ihl + 6])[0] == ident:
                rec["result"] = "answered" if data[ihl + 8:] == payload else "bad_answer"
                break
            if typ == 3 and len(data) >= ihl + 8 + 28:
                inner = data[ihl + 8:]
                iihl = (inner[0] & 15) * 4
                if inner[9] == 1 and socket.inet_ntoa(inner[16:20]) == a.dst and \
                        struct.unpack("!H", inner[iihl + 4:iihl + 6])[0] == ident:
                    rec["icmp_unreach"] = {"code": code, "from": peer[0]}
                    rec["result"] = "unreachable" if code in (0, 1) else "refused"
                    break
    except OSError as e:
        rec["result"] = classify_oserror(e)
        rec["error"] = f"{type(e).__name__}: {e}"
    finally:
        rec["elapsed_ms"] = round((time.monotonic() - t) * 1000, 2)
        s.close()
    out(rec)


def udp(a):
    """One datagram from a fresh ephemeral port. gc_echo (lab UDP target): the reply must be "ECHO SC-UDP <nonce>";
    any: any reply from the destination counts as answered. ICMP port unreachable -> refused (connected socket)."""
    nonce = os.urandom(6).hex()
    rec = {"kind": "udp", "mode": a.mode, "src": a.src, "dst": a.dst, "dport": a.port, "nonce": nonce, "t0": time.time()}
    s = socket.socket(fam(a.dst), socket.SOCK_DGRAM)
    s.settimeout(a.timeout)
    s.bind((a.src, 0))
    rec["sport"] = s.getsockname()[1]
    t = time.monotonic()
    try:
        s.connect((a.dst, a.port))
        s.send(f"SC-UDP {nonce}\n".encode())
        data = s.recv(2048)
        rec["reply"] = data[:80].decode(errors="replace").strip()
        ok = a.mode == "any" or rec["reply"] == f"ECHO SC-UDP {nonce}"
        rec["result"] = "answered" if ok else "bad_answer"
    except OSError as e:
        rec["result"] = classify_oserror(e)
        rec["error"] = f"{type(e).__name__}: {e}"
    finally:
        rec["elapsed_ms"] = round((time.monotonic() - t) * 1000, 2)
        s.close()
    out(rec)


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    t = sub.add_parser("tcp")
    t.add_argument("--src", required=True)
    t.add_argument("--dst", required=True)
    t.add_argument("--port", type=int, required=True)
    t.add_argument("--timeout", type=float, default=3.0)
    t.add_argument("--mode", default="gc_echo", choices=["gc_echo", "connect", "http"])
    d = sub.add_parser("dns")
    d.add_argument("--src", required=True)
    d.add_argument("--dst", required=True)
    d.add_argument("--name", required=True)
    d.add_argument("--qtype", default="A", choices=["A", "TXT"])
    d.add_argument("--tcp", action="store_true")
    d.add_argument("--timeout", type=float, default=3.0)
    i = sub.add_parser("icmp")
    i.add_argument("--src", required=True)
    i.add_argument("--dst", required=True)
    i.add_argument("--timeout", type=float, default=3.0)
    u = sub.add_parser("udp")
    u.add_argument("--src", required=True)
    u.add_argument("--dst", required=True)
    u.add_argument("--port", type=int, required=True)
    u.add_argument("--mode", default="gc_echo", choices=["gc_echo", "any"])
    u.add_argument("--timeout", type=float, default=3.0)
    a = ap.parse_args()
    if a.cmd == "icmp" and ":" in a.dst:
        return icmp6(a)
    {"tcp": tcp, "dns": dns, "icmp": icmp, "udp": udp}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
