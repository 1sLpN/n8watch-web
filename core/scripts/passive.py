"""Passive listening for name resolution queries (like "Responder -A", but without its servers).

Listens exclusively on
  UDP 137  (NBT-NS, Broadcast)
  UDP 5355 (LLMNR, Multicast 224.0.0.252)
  UDP 5353 (mDNS,  Multicast 224.0.0.251)
Not a single packet is sent and nothing is answered. Only the sender IP, protocol and requested
name are stored – no further packet content.
Only what reaches the network card anyway is visible: broadcasts/multicasts in the own segment.
"""
from __future__ import annotations

import re
import select
import socket
import struct
import threading
import time

LISTEN = (("NBT-NS", 137, None), ("LLMNR", 5355, "224.0.0.252"), ("mDNS", 5353, "224.0.0.251"))


MAX_SENDERS = 5000        # per protocol; the source address of a broadcast can be forged at will
_ODD = re.compile(r"[^\x21-\x7e]")


def _clean(name: str) -> str:
    """A name from the network goes into findings, logs and the terminal: printable ASCII only, DNS length."""
    return _ODD.sub("?", name)[:255]


def _qname(pkt: bytes, off: int = 12) -> str:
    labels = []
    while off < len(pkt) and pkt[off] and len(labels) < 40:
        n = pkt[off]
        if n & 0xC0:  # compression – unusual in queries
            break
        labels.append(pkt[off + 1:off + 1 + n].decode("ascii", "replace"))
        off += 1 + n
    return ".".join(labels)


def _netbios_name(enc: str) -> str:
    """NetBIOS first-level encoding (32 characters A–P) -> name."""
    enc = enc.split(".")[0]
    if not re.fullmatch(r"[A-P]{32}", enc):
        return enc
    raw = bytes(((ord(enc[i]) - 65) << 4) | (ord(enc[i + 1]) - 65) for i in range(0, 32, 2))
    return raw[:15].decode("ascii", "replace").strip()


def parse(proto: str, pkt: bytes) -> dict | None:
    """Returns {'name','kind'} for a query, otherwise None."""
    if len(pkt) < 12:
        return None
    flags, qd = struct.unpack("!HH", pkt[2:6])
    if flags & 0x8000 or qd == 0:  # answer or no question
        return None
    opcode = (flags >> 11) & 0xF
    name = _qname(pkt)
    if proto == "NBT-NS":
        kind = {0: "query", 5: "registration", 8: "refresh", 9: "refresh", 6: "release"}.get(opcode)
        if not kind:
            return None
        return {"name": _clean(_netbios_name(name)), "kind": kind}
    return {"name": _clean(name), "kind": "query"} if opcode == 0 else None


class Listener(threading.Thread):
    def __init__(self, own_ips: set[str], log=print):
        super().__init__(daemon=True)
        self.own = own_ips
        self.log = log
        self.stop_ev = threading.Event()
        self.seen: dict = {}       # (proto, ip) -> {"names": set, "count": n, "kinds": set}
        self.bound: list[str] = []
        self.errors: list[str] = []
        self.dropped: dict = {}    # proto -> packets of further senders after MAX_SENDERS
        self.senders: dict = {}    # proto -> number of senders kept
        self.started_at = time.time()
        self.socks = []
        for proto, port, group in LISTEN:
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                if hasattr(socket, "SO_REUSEPORT"):
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
                s.bind(("", port))
                if group:
                    mreq = struct.pack("4s4s", socket.inet_aton(group), socket.inet_aton("0.0.0.0"))
                    s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
                s.setblocking(False)
                self.socks.append((proto, s))
                self.bound.append(f"{proto} udp/{port}")
            except OSError as e:
                self.errors.append(f"{proto} udp/{port}: {e}")

    def run(self):
        while not self.stop_ev.is_set() and self.socks:
            r, _, _ = select.select([s for _, s in self.socks], [], [], 0.5)
            for proto, s in self.socks:
                if s not in r:
                    continue
                try:
                    pkt, (src, _) = s.recvfrom(2048)
                except OSError:
                    continue
                if src in self.own:
                    continue
                try:
                    q = parse(proto, pkt)
                except (ValueError, IndexError, struct.error):     # a broken packet never ends the listening
                    continue
                if not q:
                    continue
                e = self.seen.get((proto, src))
                if e is None:
                    if self.senders.get(proto, 0) >= MAX_SENDERS:
                        self.dropped[proto] = self.dropped.get(proto, 0) + 1
                        continue
                    self.senders[proto] = self.senders.get(proto, 0) + 1
                    e = self.seen[(proto, src)] = {"names": set(), "count": 0, "kinds": set()}
                e["count"] += 1
                e["kinds"].add(q["kind"])
                if len(e["names"]) < 10 and q["name"]:
                    e["names"].add(q["name"])

    def finish(self, min_seconds: int = 0) -> dict:
        rest = min_seconds - (time.time() - self.started_at)
        if rest > 0:
            self.log(f"   passive listening continues for {int(rest)} s (minimum {min_seconds} s)")
            self.stop_ev.wait(rest)
        ended = bool(self.socks) and not self.is_alive()          # before we asked it to stop
        self.stop_ev.set()
        self.join(timeout=3)
        if ended:                                                 # not heard to the end: no result for any protocol
            self.errors += [f"{b.rsplit(' ', 1)[0]}: listening ended early" for b in self.bound]
            self.bound = []
        for proto, n in sorted(self.dropped.items()):
            self.log(f"  ! {proto}: more than {MAX_SENDERS} senders – {n} further packets not recorded")
        for _, s in self.socks:
            s.close()
        out: dict = {"seconds": int(time.time() - self.started_at), "bound": self.bound, "errors": self.errors,
                     "sources": {}}
        for (proto, ip), e in sorted(self.seen.items()):
            out["sources"].setdefault(proto, {})[ip] = {"count": e["count"], "names": sorted(e["names"]),
                                                        "kinds": sorted(e["kinds"])}
        return out
