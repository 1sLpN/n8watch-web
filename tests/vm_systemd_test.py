#!/usr/bin/env python3
"""AUD-003 / AP-06 on the target VM (needs root and systemd as PID 1). Sends nothing over the network.

  sudo python3 -I /opt/n8watch-web/tests/vm_systemd_test.py                    # as root, unrestricted
  sudo python3 -I /opt/n8watch-web/tests/vm_systemd_test.py --worker-sandbox   # inside the worker unit's limits

Checks:
  1. a job scope gets its own cgroup; the path comes from systemd (ControlGroup) and holds the job's processes,
     also a grandchild in its own session (what a cancel must reach)
  2. stop_unit() ends every process, confirms the empty cgroup, the scope disappears
  3. a scope whose cgroup is not readable is reported as "unknown", never as stopped
  4. (--worker-sandbox) the same inside the restrictions of n8web-worker.service; raw sockets can be opened
     (nmap needs them) – opened and closed only, nothing is sent
Exit code 0 = all passed."""
from __future__ import annotations

import os
import shlex
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))
from n8web import jobs as J  # noqa: E402

UNIT_FILE = Path("/etc/systemd/system/n8web-worker.service")
SANDBOX_KEYS = ("CapabilityBoundingSet", "AmbientCapabilities", "NoNewPrivileges", "PrivateDevices", "PrivateTmp",
                "ProtectSystem", "ProtectHome", "ProtectKernelTunables", "ProtectKernelModules", "ProtectKernelLogs",
                "ProtectControlGroups", "ProtectClock", "ProtectHostname", "RestrictNamespaces",
                "RestrictAddressFamilies", "RestrictRealtime", "RestrictSUIDSGID", "LockPersonality",
                "SystemCallArchitectures", "SystemCallFilter", "SystemCallErrorNumber", "UMask", "ReadWritePaths")
fails = 0


def check(ok, text):
    global fails
    print(f"[{'ok ' if ok else 'FAIL'}] {text}", flush=True)
    fails += not ok


def sandbox_props() -> list[str]:
    props = []
    for ln in UNIT_FILE.read_text().splitlines():
        ln = ln.strip()
        if "=" in ln and not ln.startswith("#") and ln.split("=", 1)[0] in SANDBOX_KEYS:
            props.append("--property=" + ln)
    return props


def main() -> int:
    if os.geteuid() != 0 or not os.path.isdir("/run/systemd/system"):
        print("Result: NOT RUN (needs root and systemd)")
        return 2
    if "--worker-sandbox" in sys.argv and not os.environ.get("N8W_IN_SANDBOX"):
        if not UNIT_FILE.exists():
            print(f"Result: NOT RUN ({UNIT_FILE} missing)")
            return 2
        cmd = ["systemd-run", "--wait", "--pipe", "--collect", "--quiet", "--setenv=N8W_IN_SANDBOX=1",
               *sandbox_props(), sys.executable, "-I", str(Path(__file__).resolve())]
        print("$ " + " ".join(shlex.quote(c) for c in cmd[:6]) + " … (worker limits)", flush=True)
        return subprocess.run(cmd).returncode
    J._SYSTEMD.pop("ok", None)
    check(J.systemd_ok({}), "systemd-run and systemctl usable")
    if os.environ.get("N8W_IN_SANDBOX"):
        import socket
        for fam, typ, proto, name in ((socket.AF_PACKET, socket.SOCK_RAW, 0, "AF_PACKET raw (libpcap)"),
                                      (socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP, "raw ICMP")):
            try:
                socket.socket(fam, typ, proto).close()
                check(True, f"inside the worker limits: {name} socket can be opened (nothing sent)")
            except OSError as ex:
                check(False, f"inside the worker limits: {name} socket refused: {ex}")

    pidf = Path("/run/n8w-vmtest.pid")
    pidf.unlink(missing_ok=True)
    child = ("import subprocess,sys,time,pathlib;"
             "c=subprocess.Popen([sys.executable,'-c','import time;time.sleep(600)'],start_new_session=True);"
             f"pathlib.Path('{pidf}').write_text(str(c.pid));time.sleep(600)")
    unit, cmd = J.scope_cmd(990000 + os.getpid() % 9999, [sys.executable, "-I", "-c", child])
    p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, start_new_session=True)
    for _ in range(50):
        if pidf.exists():
            break
        time.sleep(0.2)
    gpid = int(pidf.read_text()) if pidf.exists() else 0
    st, cg = J.unit_cgroup(unit)
    pids = J._cg_pids(cg) or []
    check(st == "active" and cg.endswith(f"/{unit}.scope"), f"scope active, cgroup from systemd: {cg or '?'}")
    check(p.pid in pids and gpid in pids, f"cgroup holds the job and its grandchild in another session ({len(pids)} processes)")
    check(J.unit_state(unit)[0] is False, "while running: state = processes left")
    t0 = time.time()
    ok, detail = J.stop_unit(unit, wait=5)
    p.wait(10)
    check(ok and not J._alive(gpid) and p.poll() is not None,
          f"stop_unit: every process ended, empty cgroup confirmed in {time.time() - t0:.1f}s ({detail})")
    st2, _ = J.unit_cgroup(unit)
    check(st2 in ("gone", "inactive"), f"scope gone afterwards ({st2})")
    orig = J._cg_pids
    J._cg_pids = lambda cg: None
    try:
        unit2, cmd2 = J.scope_cmd(990000 + (os.getpid() + 1) % 9999, [sys.executable, "-I", "-c", "import time;time.sleep(60)"])
        p2 = subprocess.Popen(cmd2, stdin=subprocess.DEVNULL, start_new_session=True)
        time.sleep(1.5)
        e, d = J.unit_state(unit2)
        check(e is False or e is None, f"unreadable cgroup: never reported as stopped ({e}, {d})")
    finally:
        J._cg_pids = orig
        J.stop_unit(unit2, wait=3)
        p2.wait(10)
    pidf.unlink(missing_ok=True)
    print("Result:", "PASSED" if not fails else f"{fails} failures")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
