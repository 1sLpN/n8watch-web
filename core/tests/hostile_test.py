#!/usr/bin/env python3
"""Hostile input: answers of devices, names from broadcasts and AD attributes that nobody should trust. No network access.

  python3 tests/hostile_test.py      (also run by tests/selftest.py)
"""
import shlex
import socket
import struct
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if __name__ == "__main__":
    sys.path.insert(0, str(ROOT / "scripts"))


def run_all() -> int:
    import changes
    import checks
    import collectors as C
    import passive as P
    import report
    import siem
    import ui
    import webversions as W
    fails = 0

    def check(ok, text):
        nonlocal fails
        fails += not ok
        print(f"[{'ok ' if ok else 'FAIL'}] {text}")

    def quick(fn, limit=1.0):
        t = time.monotonic()
        r = fn()
        return r, time.monotonic() - t < limit

    # ---- secrets in logs ---------------------------------------------------------------------------------------
    pw = "it's {host} \"x\" $1"
    with tempfile.TemporaryDirectory() as td:
        r = C.Runner(Path(td), log=lambda *_: None)
        shown = r._show(["nxc", "smb", "-p", pw, f"--x={pw}"], [pw])
    check(pw not in shown and "it" not in shown.replace("nxc smb", "") and shlex.quote(pw) not in shown,
          "a password with quotes is masked in the command shown in log and terminal")

    # ---- broadcasts --------------------------------------------------------------------------------------------
    def nb(name: bytes) -> bytes:
        return struct.pack(">HHHHHH", 1, 0x0110, 1, 0, 0, 0) + bytes([len(name)]) + name + b"\0" + struct.pack(">HH", 32, 1)
    bad = [nb(b"\xff" * 32), nb(b"z" * 32), nb(b"AA"), b"", b"\0" * 12, b"\xc0" * 40]
    try:
        for p in ("NBT-NS", "LLMNR", "mDNS"):
            for x in bad:
                P.parse(p, x)
        ok = True
    except (ValueError, IndexError, struct.error):
        ok = False                       # caught in run(), but these forms are parsed
    enc = "".join(chr(65 + (b >> 4)) + chr(65 + (b & 15)) for b in b"A\x1b[2J\n".ljust(15) + b"\0").encode()
    q = P.parse("NBT-NS", nb(enc))
    check(ok and q and q["name"].isprintable() and "\x1b" not in q["name"], "broken NBT-NS, LLMNR and mDNS packets; names without control characters")

    out = ui.UI._mask(type("U", (), {"secrets": [], "_CTRL": ui.UI._CTRL})(), "x\x1b]0;t\x07 \x1b[31mred\x1b[0m \x1b[2J\r")
    check("\x1b[31mred\x1b[0m" in out and "\x1b]" not in out and "\x1b[2J" not in out and "\r" not in out and "\x07" not in out,
          "terminal and log: only colours, no other control sequences")

    # ---- nmap --------------------------------------------------------------------------------------------------
    def host(ip, extra=""):
        return (f'<host><status state="up"/><address addr="{ip}" addrtype="ipv4"/><ports><port protocol="tcp" portid="80"><state state="open"/>'
                f'<service name="http"/><script id="http-title" output="{extra}"/></port></ports></host>')
    with tempfile.TemporaryDirectory() as td:
        f = Path(td) / "a.xml"
        f.write_bytes(("<nmaprun>" + host("10.0.0.1", "a&#x1;b&#0;") + host("10.0.0.2", "x" * 50000) + "</nmaprun>").encode() + b"")
        a = C.parse_nmap_xml(f)
        n0 = len(C.PARSE_ERRORS)
        f.write_text("<nmaprun>" + host("10.0.0.1") + host("10.0.0.2", '"<<&') + host("10.0.0.3") + "</nmaprun>")
        b = C.parse_nmap_xml(f)
        said = len(C.PARSE_ERRORS) > n0
        del C.PARSE_ERRORS[n0:]
    check(set(a) == {"10.0.0.1", "10.0.0.2"} and len(a["10.0.0.2"]["ports"]["80/tcp"]["scripts"]["http-title"]) == C.MAX_SCRIPT
          and set(b) == {"10.0.0.1", "10.0.0.3"} and said, "nmap output one device spoiled: the other devices stay, the gap is reported")

    # ---- times: patterns on text a device chose ------------------------------------------------------------------
    sp = " " * 60000
    _r, t1 = quick(lambda: W.ASPNET_BUILD.search("ASP.NET Version:" + sp + "x") )
    _r, t2 = quick(lambda: W.parse_vcenter("<about" * 20000))
    _r, t3 = quick(lambda: changes._key("AD: PC (" + "(" * 60000, {}))
    _r, t4 = quick(lambda: changes._key("AD: PC" + sp + "x", {}))
    big = {"hostname": "a.corp", "ports": {"443/tcp": {"scripts": {"ssl-cert": ", ".join(f"DNS:h{i}.corp" for i in range(60000))}}}}
    names, t5 = quick(lambda: W.host_names(big))
    check(all((t1, t2, t3, t4, t5)) and len(names) <= W.MAX_NAMES, "long texts from devices and AD do not slow down the evaluation")

    # ---- AD text is no address, SNMP names, addresses in NetExec output --------------------------------------------
    import ipaddress
    net = [ipaddress.ip_network("10.8.0.0/24")]
    e = "AD: PC-1 (10.9.9.9 Windows 7)"
    check(changes._key(e, {}).startswith("x:") and report._entry_in(e, net) == report._entry_in("AD: PC-1 (Windows 7)", net),
          "an address inside an AD attribute does not make the entry one of that host")
    check(checks.snmp_name("Public") == "Public" and "s3cr3t" not in checks.snmp_name("s3cr3t"), "own SNMP community names stay out of findings and report")
    check(C.parse_nxc_success("SMB 10.0.0.5 445 H [+] d\\u\nSMB 999.1.1.1 445 H [+] d\\u", "SMB") == ["10.0.0.5"], "NetExec lines with an impossible address are left out")
    check("\n" not in C._short_text("a\nb") and len(C._short_text("x" * 9999)) == 120, "AD attributes: one line, limited length")
    m = C.mssql_instances({"ldap": {"mssql_spns": ["MSSQLSvc/a..b:1433", "MSSQLSvc/" + "x" * 70 + ".corp:1433"]}}, {"scope": {"include": ["10.0.0.0/8"]}})
    check(isinstance(m, dict), "SQL server names that cannot exist are only not resolved")

    # ---- one slow host -------------------------------------------------------------------------------------------
    t = time.monotonic()
    res = C._each_limited(lambda x: time.sleep(5) if x == 2 else x, [1, 2, 3], 2, 0.4, lambda x: f"late {x}")
    check(res == [1, "late 2", 3] and time.monotonic() - t < 2, "a host that never finishes its answer is given up, the others stay in order")

    # ---- SIEM: long backlog in parts, one delivery thread, no links ------------------------------------------------
    srv = socket.create_server(("127.0.0.1", 0))
    got: list = []

    def serve():
        while True:
            try:
                c, _a = srv.accept()
            except OSError:
                return
            with c:
                n = b"".join(iter(lambda: c.recv(65536), b""))
                got.append(n.count(b"\n"))
    import threading
    threading.Thread(target=serve, daemon=True).start()
    with tempfile.TemporaryDirectory() as td:
        sp_ = Path(td) / "spool.jsonl"
        fw = siem.Forwarder({"host": "127.0.0.1", "port": srv.getsockname()[1]}, sp_)
        old, siem.CHUNK = siem.CHUNK, 1000
        try:
            for i in range(40):
                fw.send({"n": i, "x": "y" * 60}, deliver=False)
            queued = sum(1 for _ in open(sp_))
            done = fw.flush()
        finally:
            siem.CHUNK = old
        end = time.monotonic() + 10
        while time.monotonic() < end and sum(got) < 40:     # the receiver counts a moment later
            time.sleep(0.02)
        parts, total, rest = len(got), sum(got), sp_.read_text()
        now, most, flush = [0], [0], fw.flush

        def counted(force=False):                           # how many deliveries run at the same time
            now[0] += 1
            most[0] = max(most[0], now[0])
            try:
                return flush(force)
            finally:
                now[0] -= 1
        fw.flush = counted
        for i in range(200):
            fw.send({"n": i}, background=True)
        end = time.monotonic() + 10
        while time.monotonic() < end and (siem._RUNNING or sp_.read_text() or sum(got) < 240):
            time.sleep(0.05)
        few = most[0] == 1
        all_ = sum(got) == 240 and not sp_.read_text()
        st = siem._status_path(sp_)
        st.unlink()
        (Path(td) / "other").write_text('{"backlog": 7}')
        st.symlink_to(Path(td) / "other")
        link = siem.status(sp_) == {}
    srv.close()
    check(queued == 40 and done and parts > 1 and total == 40 and not rest and few and all_ and link,
          "SIEM: backlog in parts, nothing lost or sent twice, one delivery thread, no links followed")
    return fails


if __name__ == "__main__":
    n = run_all()
    print("Result:", "PASSED" if not n else f"{n} failures")
    sys.exit(1 if n else 0)
