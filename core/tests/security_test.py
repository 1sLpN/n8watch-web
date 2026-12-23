#!/usr/bin/env python3
"""Security regression tests for the scanner core (no network, no real tools; run as root for the ownership cases).

  sudo python3 tests/security_test.py

Covers the audit test cases ST-001, ST-007/008, ST-010, ST-012 and the logon scope (SEC-023)."""
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import yaml  # noqa: E402

import collectors as C  # noqa: E402
import trust  # noqa: E402

fails = 0
not_run: list = []          # mandatory checks that could not run -> exit 2 (precondition), never 0
RESULTS: list = []          # machine-readable: --json FILE


def _tid(text):
    import re
    m = re.match(r"((?:SEC|ST|IT|AP)-\d+(?:/\d+)*)", text)
    return m.group(1) if m else ""


def skip(text):
    not_run.append(text)
    RESULTS.append({"id": _tid(text), "test": text, "status": "not_run"})
    print(f"[NOT RUN] {text}")


def _raises(fn, *a):
    try:
        fn(*a)
        return False
    except ValueError:
        return True


def check(ok, text):
    global fails
    fails += not ok
    RESULTS.append({"id": _tid(text), "test": text, "status": "passed" if ok else "failed"})
    print(f"[{'ok ' if ok else 'FAIL'}] {text}")


def write_results(path, tester, code, started):
    """Who ran the tests where – so developer runs and independent retests stay distinguishable."""
    import getpass
    import platform
    from datetime import datetime, timezone
    commit = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    container = Path("/.dockerenv").exists() or "container" in os.environ or \
        any(x in Path("/proc/1/cgroup").read_text(errors="ignore") for x in ("docker", "kubepods", "lxc")) \
        if Path("/proc/1/cgroup").exists() else False
    doc = {"suite": "n8watch core security tests", "started": started,
           "finished": datetime.now(timezone.utc).isoformat(timespec="seconds"),
           "executor": {"tester": tester, "user": getpass.getuser(), "uid": os.geteuid(), "host": platform.node(),
                        "os": platform.platform(), "python": sys.version.split()[0], "container": bool(container),
                        "n8watch_commit": commit or "unknown"},
           "exit_code": code, "summary": {k: sum(1 for r in RESULTS if r["status"] == k) for k in ("passed", "failed", "not_run")},
           "results": RESULTS}
    Path(path).write_text(json.dumps(doc, indent=2))
    print(f"results: {path}")


def main() -> int:
    import argparse
    from datetime import datetime, timezone
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", metavar="FILE", help="write machine-readable results")
    ap.add_argument("--tester", default="unspecified",
                    help="who runs this: developer | independent | <name> – recorded in the results")
    args = ap.parse_args()
    started = datetime.now(timezone.utc).isoformat(timespec="seconds")
    code = _main()
    if args.json:
        write_results(args.json, args.tester, code, started)
    return code


def _main() -> int:
    # hook for the integration test IT-019/IT-020: prove that the release gate stops on a failed / not-run test
    force = os.environ.get("N8WATCH_SECTEST_FORCE")
    if force == "fail":
        check(False, "forced failure (N8WATCH_SECTEST_FORCE=fail)")
    elif force == "notrun":
        skip("forced not-run (N8WATCH_SECTEST_FORCE=notrun)")
    tmp = Path(tempfile.mkdtemp(prefix="n8watch-sec-"))
    os.chmod(tmp, 0o755)
    root = os.geteuid() == 0
    if not root:
        skip("ownership, ST-001, ST-002, strict-start tests – need root (sudo)")
    base = yaml.safe_load(open(ROOT / "config" / "scope.example.yaml"))
    base["scope"] = {"include": ["10.70.0.0/24", "10.30.0.0/24"], "exclude": ["10.70.0.99"]}

    def cfgfile(**ad):
        c = json.loads(json.dumps(base))
        c["ad"].update(ad)
        c["output_dir"] = str(tmp / "out")
        p = tmp / "scope.yaml"
        p.write_text(yaml.safe_dump(c))
        return p

    def n8w(*a, env=None):
        return subprocess.run([sys.executable, str(ROOT / "scripts" / "n8watch.py"), *a], capture_output=True, text=True,
                              env={**os.environ, **(env or {})}, timeout=60)

    # ST-008 / SEC-022: a configured DC outside the scope or excluded is refused
    r = n8w("--config", str(cfgfile(dc_ip="10.70.0.99")), "status")
    check(r.returncode != 0 and "outside the scope" in (r.stdout + r.stderr), "ST-008 excluded DC: config refused")
    r = n8w("--config", str(cfgfile(dc_ip="192.168.1.10")), "status")
    check(r.returncode != 0 and "outside the scope" in (r.stdout + r.stderr), "ST-008 DC outside the scope: config refused")

    # ST-012 / SEC-021: credentials file
    sys.path.insert(0, str(ROOT / "scripts"))
    import n8watch as N
    cf = tmp / "creds.env"
    cf.write_text("AUDIT_USER=svc\nAUDIT_PASS=S3cret!pw\n")
    os.chmod(cf, 0o644)
    c = {"ad": {"credentials_file": str(cf)}}
    try:
        N.load_creds(c)
        check(False, "ST-012 credentials file 0644 refused")
    except SystemExit as e:
        check("permissions" in str(e), "ST-012 credentials file 0644 refused")
    os.chmod(cf, 0o600)
    check(N.load_creds(c).get("AUDIT_USER") == "svc", "credentials file 0600 accepted")
    ln = tmp / "creds-link.env"
    ln.symlink_to(cf)
    try:
        N.load_creds({"ad": {"credentials_file": str(ln)}})
        check(False, "credentials file as symlink refused")
    except SystemExit:
        check(True, "credentials file as symlink refused")
    if root:
        os.chown(cf, 65534, 65534)
        try:
            N.load_creds(c)
            check(False, "credentials file of another user refused")
        except SystemExit as e:
            check("owned by uid" in str(e), "credentials file of another user refused")
        os.chown(cf, 0, 0)

    # ST-001 / SEC-014: code that others can change -> strict mode (systemd units) refuses to start
    if root:
        cp = tmp / "n8w-copy"
        shutil.copytree(ROOT, cp, ignore=shutil.ignore_patterns(".git", "__pycache__"))
        os.chown(cp / "scripts" / "checks.py", 65534, 65534)
        cfg = cfgfile(dc_ip="10.70.0.10")
        os.chown(cfg, 0, 0)
        r = subprocess.run([sys.executable, str(cp / "scripts" / "n8watch.py"), "--config", str(cfg), "preflight"],
                           capture_output=True, text=True, env={**os.environ, "N8WATCH_STRICT": "1"}, timeout=60)
        check(r.returncode == 3 and "checks.py" in r.stdout, "ST-001 changeable code: strict start refused")
        check(trust.problems(cp, tree=True) and not trust.problems("/usr/bin/env"), "trust: user-owned file found, system path trusted")
        os.chmod(cp / "scripts", 0o777)
        check(any("writable by everyone" in x for x in trust.problems(cp, tree=True)), "trust: world-writable folder found")
        r = subprocess.run([sys.executable, str(cp / "scripts" / "n8watch.py"), "--config", str(cfg), "install-schedule"],
                           capture_output=True, text=True, timeout=60)
        check(r.returncode == 1 and "not protected" in r.stdout, "install-schedule refuses unprotected code")

    # ST-002 / SEC-024: output folder that another user controls -> the run stops before writing anything
    if root:
        od = tmp / "evil-out"
        od.mkdir()
        os.chown(od, 65534, 65534)
        cfg = cfgfile(dc_ip="10.70.0.10")
        c2 = yaml.safe_load(cfg.read_text())
        c2["output_dir"] = str(od)
        cfg.write_text(yaml.safe_dump(c2))
        r = n8w("--config", str(cfg), "run", "--only", "wpad", "--target", "10.70.0.10", "--force")
        check(r.returncode == 3 and "output folder not protected" in r.stdout and not any(od.iterdir()),
              "ST-002 manipulated output folder: run stopped, nothing written")

    # SEC-035/038: strict configuration schema and scope size limits
    import config_schema as CS
    good = yaml.safe_load(open(ROOT / "config" / "scope.example.yaml"))
    check(CS.validate(good) == [], "SEC-035 example configuration passes the schema")
    def errs_with(**patch):
        c = json.loads(json.dumps(good))
        for k, v in patch.items():
            sect, key = k.split("__") if "__" in k else (None, k)
            (c[sect] if sect else c)[key] = v
        return CS.validate(c)
    check(any("unknown key" in e for e in errs_with(scan__max_rat=300)), "SEC-035 unknown key (typo) refused")
    check(any("whole number" in e for e in errs_with(scan__max_rate="fast")), "SEC-035 wrong type refused")
    check(any("1..100000" in e for e in errs_with(scan__max_rate=10**9)), "SEC-035 value out of range refused")
    check(any("network" in e for e in errs_with(ad__auth_scope=["10.0.0.0/33"])), "SEC-035 invalid network refused")
    check(any("larger than /16" in e for e in errs_with(scope__include=["10.0.0.0/8"])), "SEC-038 network larger than /16 refused")
    check(any("addresses in total" in e for e in errs_with(scope__include=[f"10.{i}.0.0/16" for i in range(3)])),
          "SEC-038 total address limit (65 536) enforced")
    check(not errs_with(scope__include=["10.0.0.0/8"], scope__allow_large=True), "SEC-038 large scope only with allow_large")
    r = n8w("--config", str(cfgfile(dc_ip="10.70.0.10")), "run", "--target", "10.0.0.0/8", "--force")
    check(r.returncode != 0 and ("larger than" in r.stdout or "outside the scope" in r.stdout), "SEC-038 oversized --target refused")
    p_ = tmp / "typo.yaml"
    c_ = yaml.safe_load(cfgfile(dc_ip="10.70.0.10").read_text())
    c_["scan"]["max_rat"] = 1
    p_.write_text(yaml.safe_dump(c_))
    r = n8w("--config", str(p_), "status")
    check(r.returncode != 0 and "unknown key" in (r.stdout + r.stderr), "SEC-035 n8watch refuses to start with an invalid configuration")

    # SEC-040: calendar values are validated, the unit carries the hardening
    check(N.valid_calendar("Sun *-*-* 01:00:00") and not N.valid_calendar("Sun 01:00\nExecStartPre=/bin/sh"),
          "schedule: calendar with a line break refused")
    check(all(x in N.UNIT for x in ("N8WATCH_STRICT=1", "UMask=0077", "NoNewPrivileges=yes", " -I ", "ProtectSystem=strict",
                                    "RuntimeDirectory=n8watch/{name}", "CapabilityBoundingSet=CAP_NET_RAW", "ProtectHome=yes")),
          "systemd unit hardened (strict FS, tmpfs runtime, capability set)")
    bad_vals = ["/opt/n8 watch", "/etc/x\nExecStartPre=/bin/sh", "/etc/%h", "/etc/$X", "relative/path", "/etc/a;b", "/opt/../etc"]
    ok_vals = all(_raises(N.unit_value, v) for v in bad_vals) and N.unit_value("/opt/n8watch/scripts/n8watch.py")
    unit = N.render_unit("full", "run --profile full", "/etc/nightwatch/scope.yaml", {"output_dir": "/var/lib/nightwatch"})
    check(ok_vals and "ReadWritePaths=/var/lib/nightwatch" in unit and _raises(N.render_unit, "full", "run; rm", "/etc/x", {"output_dir": "/x"}),
          "SEC-040 every value interpolated into a unit is validated")

    # systemd removes a unit's RuntimeDirectory whenever that unit ends: no two units may share one (or nest them)
    jobsU = {"discovery": "run --profile discovery", "full": "run --profile full", "report": "report --days 7"}
    unitsU = {n: N.render_unit(n, a, "/etc/n8watch/scope.yaml", {"output_dir": "/var/lib/n8watch"}) for n, a in jobsU.items()}
    rtdirs = [ln.split("=", 1)[1] for u in unitsU.values() for ln in u.splitlines() if ln.startswith("RuntimeDirectory=")]
    check(sorted(rtdirs) == sorted(f"n8watch/{n}" for n in C.UNIT_RUNTIMES) and set(jobsU) == set(C.UNIT_RUNTIMES),
          "every timer unit has its own runtime folder (one that ends cannot remove another run's files)")
    if root:
        sysd = tmp / "systemd"
        sysd.mkdir()
        for fn in ("n8watch-full.service", "n8watch-full.timer"):
            (sysd / fn).write_text("old\n")
        keep, callsU = (N.SYSTEMD_DIR, N.trusted_problems, N.subprocess.run), []
        N.SYSTEMD_DIR, N.trusted_problems = sysd, lambda *_: []
        N.subprocess.run = lambda cmd, **_: callsU.append(cmd)
        try:
            rcU = N.cmd_install_schedule({"output_dir": "/var/lib/n8watch", "schedule": {}},
                                         type("A", (), {"config": "/etc/n8watch/scope.yaml", "refresh": True}))
        finally:
            N.SYSTEMD_DIR, N.trusted_problems, N.subprocess.run = keep
        check(rcU == 0 and (sysd / "n8watch-full.service").read_text() == unitsU["full"]
              and (sysd / "n8watch-full.timer").read_text() == "old\n" and len(list(sysd.iterdir())) == 2
              and callsU == [["systemctl", "daemon-reload"]],
              "install-schedule --refresh: installed services rewritten, timers untouched, nothing new enabled")
    else:
        skip("install-schedule --refresh – needs root")

    # SEC-027: secret files have random names, owner-only, never the same name for the same password
    a, b = C.secret_file(tmp / "s", "pw1"), C.secret_file(tmp / "s", "pw1")
    check(a != b and "pw1" not in a.name and stat.S_IMODE(a.stat().st_mode) == 0o600, "secret file: random name, 0600")

    # SEC-023 + ST-010: logons only to domain members in scope / auth_scope; no password on any command line
    fake = tmp / "nxc"
    log = tmp / "argv.log"
    fake.write_text(f"""#!{sys.executable}
import sys, json
open({str(log)!r}, "a").write(json.dumps(sys.argv[1:]) + "\\n")
a = sys.argv[1:]
if "--help" in a:
    print("--no-write-check --sessions --reg-sessions --timeout"); sys.exit(0)
if a[:1] == ["smb"] and "-u" not in a:
    for ip, dom in (("10.30.0.5", "corp.local"), ("10.30.0.6", "WORKGROUP"), ("10.30.0.7", "corp"), ("10.70.0.20", "corp.local")):
        print(f"SMB {{ip}} 445 H [*] Windows 10 (name:H) (domain:{{dom}}) (signing:False) (SMBv1:False)")
""")
    fake.chmod(0o755)
    os.environ["N8WATCH_TOOL_PATH"] = str(tmp)
    cfg = json.loads(json.dumps(base))
    cfg["ad"].update(dc_ip="10.70.0.10", domain="corp.local")
    cfg["checks"] = {"ntlm_reflection": True, "ssh_domain_creds": True}
    raw = tmp / "run" / "raw"
    raw.mkdir(parents=True)
    smbl = raw / "smb.txt"
    smbl.write_text("10.30.0.5\n10.30.0.6\n10.30.0.7\n10.70.0.20\n")
    dcl = raw / "dc.txt"
    dcl.write_text("10.70.0.10\n")
    sshl = raw / "ssh.txt"
    sshl.write_text("10.30.0.8\n")
    r = C.Runner(raw, log=lambda *_: None)
    pw = "S3cret!pw"
    d = C.nxc_collect(r, cfg, smbl, dcl, sshl, {"AUDIT_USER": "svc", "AUDIT_PASS": pw})
    calls = [json.loads(x) for x in log.read_text().splitlines()]
    authed = {x[1] for x in calls if "-u" in x and x[x.index("-u") + 1] == "svc" and x[1] != "@"}
    check(not any(pw in " ".join(x) for x in calls), "ST-010 no password on any NetExec command line")
    check(authed <= {"10.70.0.10"} and set(d.get("auth_skipped", [])) >= {"10.30.0.5", "10.30.0.6", "10.30.0.7", "10.70.0.20"},
          "SEC-023 without an allowlist: only the DC gets a logon (banner alone is not enough)")
    check(d.get("ssh_domain_skipped") and not any(x[0] == "ssh" for x in calls), "SSH password check needs ad.auth_scope")
    log.write_text("")
    cfg["ad"]["auth_scope"] = ["10.30.0.0/24"]
    C.nxc_collect(r, cfg, smbl, dcl, sshl, {"AUDIT_USER": "svc", "AUDIT_PASS": pw})
    calls = [json.loads(x) for x in log.read_text().splitlines()]
    authed = {x[1] for x in calls if "-u" in x and x[x.index("-u") + 1] == "svc"}
    check("10.30.0.5" in authed and "10.30.0.7" in authed and "10.30.0.6" not in authed and "10.70.0.20" not in authed,
          "SEC-023 allowlist + banner filter: 10.30.0.6 (WORKGROUP) and 10.70.0.20 (not listed) skipped")
    check(any(x[0] == "ssh" for x in calls), "SSH check runs with ad.auth_scope set")
    cfg["ad"]["auth_members_only"] = False
    check(C.auth_allowed("10.30.0.6", cfg, {}) and not C.auth_allowed("10.70.0.20", cfg, {}),
          "allowlist alone decides when the banner filter is off")
    af = tmp / "allow.txt"
    af.write_text("# servers\n10.30.0.5\n10.71.0.0/24  # file servers\n")
    os.chmod(af, 0o644)
    r2 = n8w("--config", str(cfgfile(dc_ip="10.70.0.10", auth_scope_file=str(af))), "status")
    check(r2.returncode == 0, "allowlist file (root-owned) accepted")
    if root:
        os.chown(af, 65534, 65534)
        r2 = n8w("--config", str(cfgfile(dc_ip="10.70.0.10", auth_scope_file=str(af))), "status")
        check(r2.returncode != 0 and "must belong to root" in (r2.stdout + r2.stderr), "allowlist file of another user refused")
    check(C.auth_allowed("10.70.0.99", {**cfg, "ad": {**cfg["ad"], "auth_scope": []}}, {"10.70.0.99": {"domain": "corp.local"}}) is False,
          "excluded host never gets a logon")

    # credential gate: one logon at the DC first; a rejected account stops every further logon of the run
    gdir = tmp / "gate"
    gdir.mkdir()
    gmode = gdir / "mode"
    (gdir / "nxc").write_text(f"""#!{sys.executable}
import sys
m = open({str(gmode)!r}).read().strip()
if m == "ok":
    print("SMB 10.70.0.10 445 DC01 [+] corp.local\\\\svc:***")
elif m in ("STATUS_LOGON_FAILURE", "STATUS_ACCOUNT_LOCKED_OUT"):
    print(f"SMB 10.70.0.10 445 DC01 [-] corp.local\\\\svc:*** {{m}}")
""")
    (gdir / "nxc").chmod(0o755)
    old_tp = os.environ.get("N8WATCH_TOOL_PATH", "")
    os.environ["N8WATCH_TOOL_PATH"] = str(gdir)
    rawG = tmp / "gate-run" / "raw"
    rawG.mkdir(parents=True)
    cfgG = {"ad": {"dc_ip": "10.70.0.10", "domain": "corp.local"}, "scope": {"include": ["10.70.0.0/16"]}}
    got = {}
    for mode in ("ok", "STATUS_LOGON_FAILURE", "STATUS_ACCOUNT_LOCKED_OUT", "silent"):
        gmode.write_text(mode)
        got[mode] = C.creds_gate(C.Runner(rawG, log=lambda *_: None), cfgG, {"AUDIT_USER": "svc", "AUDIT_PASS": "pw123456"})
    os.environ["N8WATCH_TOOL_PATH"] = old_tp
    check(got["ok"]["ok"] and not got["STATUS_LOGON_FAILURE"]["ok"] and got["STATUS_LOGON_FAILURE"].get("status") == "STATUS_LOGON_FAILURE"
          and not got["STATUS_ACCOUNT_LOCKED_OUT"]["ok"] and not got["silent"]["ok"],
          "credential gate: wrong password, locked account or no answer at the DC -> no further logons in the run")
    src = (ROOT / "scripts" / "n8watch.py").read_text()
    check("C.creds_gate(r, cfg, creds)" in src and "creds = {}" in src.split("C.creds_gate(r, cfg, creds)")[1][:400],
          "credential gate runs before the first authenticated step and drops the credentials when rejected")

    # SEC-019/020 / AP-02: LDAP transport matrix of the ldap3 path
    check(C.ldap_transport({"ad": {}})[0] == "refused" and C.ldap_transport({"ad": {"ldap_insecure": True}})[0] == "insecure"
          and C.ldap_transport({"ad": {"ldaps_ca": "x"}})[0] == "refused"
          and C.ldap_transport({"ad": {"ldaps_ca": "x", "dc_name": "dc"}})[0] == "ldaps"
          and C.ldap_transport({"ad": {"ldaps_ca": "x", "dc_name": "dc", "ldap_starttls": True}})[0] == "starttls",
          "LDAP matrix: unprotected refused, CA without DC name refused, LDAPS/StartTLS only with CA + name")
    cfgN = {"ad": {"dc_ip": "10.70.0.10", "domain": "corp.local", "ldap_client": "nxc"}}
    rawN = tmp / "nxcldap" / "raw"
    rawN.mkdir(parents=True)
    resN = C.ldap_collect(C.Runner(rawN, log=lambda *_: None), cfgN, {"AUDIT_USER": "svc", "AUDIT_PASS": "pw123456"})
    check(resN.get("not_checked") and "unverified_ldap_tools" in resN.get("error", ""),
          "NetExec LDAP (transport not verified) is off unless explicitly allowed")
    # AP-01: certipy and RelayInformer get the password on stdin only (fake tools log argv, stdin and their cmdline)
    fb = tmp / "fakebin"
    fb.mkdir()
    tlog = tmp / "tools.log"
    fake = f"""#!{sys.executable}
import json, os, sys
pw = sys.stdin.readline().rstrip("\\n") if not sys.stdin.isatty() else ""
cmdline = open(f"/proc/{{os.getpid()}}/cmdline", "rb").read().replace(b"\\0", b" ").decode()
open({str(tlog)!r}, "a").write(json.dumps({{"tool": os.path.basename(sys.argv[0]), "argv": sys.argv[1:], "stdin": pw,
                                            "cmdline": cmdline}}) + "\\n")
if os.path.basename(sys.argv[0]).startswith("certipy"):
    json.dump({{"Certificate Templates": {{"0": {{"Template Name": "T1", "[!] Vulnerabilities": {{"ESC1": "x"}}}}}}}},
              open("certipy_Certipy.json", "w"))
else:
    print("EPA setting - Required")
"""
    (fb / "certipy").write_text(fake)
    (fb / "certipy").chmod(0o755)
    rid = tmp / "ri" / ".venv" / "bin"
    rid.mkdir(parents=True)
    (rid / "relayinformer").write_text(fake)
    (rid / "relayinformer").chmod(0o755)
    os.environ["N8WATCH_TOOL_PATH"] = f"{fb}:{tmp}"
    pwx = "Sup3r$ecret-PW"
    adx = {"dc_ip": "10.70.0.10", "domain": "corp.local", "auth_scope": ["10.30.0.0/24"], "auth_members_only": False}
    rawC = tmp / "certipy-run" / "raw"
    rawC.mkdir(parents=True)
    resC = C.certipy_collect(C.Runner(rawC, log=lambda *_: None), {"ad": {**adx, "unverified_ldap_tools": []}},
                             {"AUDIT_USER": "svc", "AUDIT_PASS": pwx})
    check(resC.get("not_checked") and "unverified_ldap_tools" in resC.get("error", "") and not tlog.exists()
          and C.unverified_tool_allowed({"ad": {}}, "certipy")[0] and not C.unverified_tool_allowed({"ad": {}}, "nxc")[0],
          "certipy on by default, off with ad.unverified_ldap_tools: []; NetExec LDAP off by default")
    resC = C.certipy_collect(C.Runner(rawC, log=lambda *_: None), {"ad": {**adx, "unverified_ldap_tools": ["certipy"]}},
                             {"AUDIT_USER": "svc", "AUDIT_PASS": pwx})
    cfgR = {"ad": dict(adx), "scope": {"include": ["10.30.0.0/24"], "exclude": []},
            "mssql_epa": {"relayinformer_dir": str(tmp / "ri")}}
    rawR = tmp / "ri-run" / "raw"
    rawR.mkdir(parents=True)
    rR = C.Runner(rawR, log=lambda *_: None)
    resR = C.mssql_epa(rR, cfgR, {"AUDIT_USER": "svc", "AUDIT_PASS": pwx},
                       {"targets": [{"ip": "10.30.0.20", "port": 1433, "source": "port"}], "out_of_scope": []})
    sk = C.mssql_epa(C.Runner(rawR, log=lambda *_: None), {**cfgR, "mssql_epa": {**cfgR["mssql_epa"], "only_allowlist": True},
                     "ad": {**adx, "auth_scope": ["10.99.0.0/24"]}}, {"AUDIT_USER": "svc", "AUDIT_PASS": pwx},
                     {"targets": [{"ip": "10.30.0.20", "port": 1433, "source": "port"}], "out_of_scope": []})
    check("10.30.0.20" in (sk or {}).get("auth_skipped", []),
          "MSSQL EPA: every instance in scope by default; mssql_epa.only_allowlist restricts it to the allowlist")
    calls = [json.loads(x) for x in tlog.read_text().splitlines()]
    # time budget: a used-up budget starts no further logon; every host gets its first instance tested first
    mono, tick = C.time.monotonic, iter([0, 0, 30, 3600] + [3600] * 50)
    tg = [{"ip": "10.30.0.20", "port": p_} for p_ in (1433, 1434, 1435)] + [{"ip": "10.30.0.21", "port": 1433}]

    class _RB:
        def run(self, name, *a_, **k_):
            ran.append(name)
            return "EPA setting"

        def log(self, *_):
            pass
    ran: list = []
    old_rb = C.relayinformer_broken
    C.time.monotonic, C.relayinformer_broken = (lambda: next(tick)), (lambda _t: None)
    try:
        bud = C.mssql_epa(_RB(), cfgR, {"AUDIT_USER": "svc", "AUDIT_PASS": pwx}, {"targets": tg, "out_of_scope": []})
    finally:
        C.time.monotonic, C.relayinformer_broken = mono, old_rb
    check(ran == ["relayinformer_10.30.0.20_1433", "relayinformer_10.30.0.21_1433"] and len(bud["results"]) == 2
          and bud["budget_hit"] == {"done": 2, "total": 4}, "MSSQL EPA: time budget stops the step, first instance of every host first")
    import socket as _so
    import threading as _th
    udp_ = _so.socket(_so.AF_INET, _so.SOCK_DGRAM)
    udp_.bind(("127.0.0.1", 0))
    real_so, port_ = C.socket.socket, udp_.getsockname()[1]

    def _answer():
        _q, who_ = udp_.recvfrom(16)
        body = ";;".join(f"ServerName;X;InstanceName;{n_};IsClustered;No;Version;15.0;tcp;{p_}" for n_, p_ in
                         (("A", "99999"), ("B", "\u00b2"), ("C", "9" * 5000), ("D", "50001"))).encode("latin-1") + b";;"
        udp_.sendto(b"\x05" + len(body).to_bytes(2, "little") + body, who_)
    _th.Thread(target=_answer, daemon=True).start()

    class _S(real_so):
        def sendto(self, d_, a_):
            return super().sendto(d_, (a_[0], port_))

        def connect(self, a_):
            return super().connect((a_[0], port_))
    C.socket.socket = _S
    try:
        sb = C.sql_browser(C.Runner(rawR, log=lambda *_: None), ["127.0.0.1"], tries=1)
    finally:
        C.socket.socket = real_so
        udp_.close()
    check([i_["port"] for i_ in sb.get("127.0.0.1", [])] == [50001],
          "SQL Browser: invalid ports in an answer are skipped, valid instances stay")
    check(len(calls) == 2 and all(pwx not in c["cmdline"] and pwx not in " ".join(c["argv"]) for c in calls)
          and all("-p" not in c["argv"] and "--password" not in c["argv"] for c in calls),
          "SEC-016/017 certipy and RelayInformer: no password in /proc/<pid>/cmdline or argv")
    check(all(c["stdin"] == pwx for c in calls) and resC.get("vulns", {}).get("ESC1") and resR.get("results"),
          "SEC-016/017 password reaches the tools via stdin; results parsed")
    leaked = [p_ for p_ in (tmp / "certipy-run").rglob("*") if p_.is_file() and pwx in p_.read_text(errors="ignore")]
    leaked += [p_ for p_ in (tmp / "ri-run").rglob("*") if p_.is_file() and pwx in p_.read_text(errors="ignore")]
    check(not leaked, f"no credential in raw output files ({leaked[:2]})")
    try:
        import ldap3  # noqa: F401
        from cryptography import x509  # noqa: F401
        have = True
    except ImportError:
        have = False
    if have:
        import socket
        import ssl
        import threading
        sys.path.insert(0, str(ROOT / "tests"))
        import certs as _certs
        cd = tmp / "certs"
        cd.mkdir()
        _certs.make(cd, "dc01.corp.local")

        def tls_server(name):
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(cd / f"{name}.pem", cd / f"{name}.key")
            srv = socket.socket()
            srv.bind(("127.0.0.1", 0))
            srv.listen(1)
            st = {"handshake": False, "rx": 0}

            def serve():
                try:
                    cn, _ = srv.accept()
                    cn.settimeout(5)
                    sc = ctx.wrap_socket(cn, server_side=True)
                    st["handshake"] = True
                    st["rx"] = len(sc.recv(4096))
                    sc.close()
                except Exception:  # noqa: BLE001
                    pass
            th = threading.Thread(target=serve, daemon=True)
            th.start()
            return srv.getsockname()[1], st, th

        orig = ldap3.Server

        def ldap_try(certname, ca="domain-ca", dc_name="dc01.corp.local", port=None):
            p_, st, th = tls_server(certname) if port is None else (port, {"handshake": False, "rx": 0}, None)
            ldap3.Server = lambda host, port=636, **kw: orig("127.0.0.1", port=p_, **kw)  # noqa: E731
            rawL = tmp / f"ldap-{certname}-{p_}" / "raw"
            rawL.mkdir(parents=True)
            cfgL = {"ad": {"dc_ip": "10.70.0.10", "domain": "corp.local", "ldaps_ca": str(cd / f"{ca}.pem"),
                           "dc_name": dc_name, "ldap_client": "ldap3"}}
            try:
                res = C.ldap_collect(C.Runner(rawL, log=lambda *_: None), cfgL, {"AUDIT_USER": "svc", "AUDIT_PASS": "pw123456"})
            finally:
                ldap3.Server = orig
            if th:
                th.join(6)
            return res or {}, st
        res, st = ldap_try("valid")
        check(st["handshake"] and st["rx"] > 0, "AP-02 valid DC certificate (CA + name): connection established, bind sent")
        for cert, label in (("selfsigned", "untrusted / self-signed CA"), ("expired", "expired certificate"),
                            ("wrongname", "wrong certificate name")):
            res, st = ldap_try(cert)
            check(st["rx"] == 0 and "error" in res and res.get("transport") == "ldaps",
                  f"AP-02 {label}: refused, nothing sent to the server")
        res, st = ldap_try("valid", port=1)          # nothing listens on port 1
        check("error" in res and res.get("transport") == "ldaps", "AP-02 LDAPS not reachable: error, no fallback to 389")
        rawX = tmp / "ldap-noca" / "raw"
        rawX.mkdir(parents=True)
        res = C.ldap_collect(C.Runner(rawX, log=lambda *_: None), {"ad": {"dc_ip": "10.70.0.10", "domain": "corp.local",
                             "ldap_client": "ldap3"}}, {"AUDIT_USER": "svc", "AUDIT_PASS": "pw123456"})
        check(res.get("transport") == "refused", "AP-02 no CA configured: authenticated LDAP refused")
        # LDAP channel binding (DCs that enforce it answer 80090346 without the token)
        import hashlib
        import struct
        from cryptography import x509 as _x509
        from cryptography.hazmat.primitives.serialization import Encoding as _Enc
        der = _x509.load_pem_x509_certificate((cd / "valid.pem").read_bytes()).public_bytes(_Enc.DER)
        app = b"tls-server-end-point:" + hashlib.sha256(der).digest()
        want = hashlib.md5(bytes(16) + struct.pack("<I", len(app)) + app).digest()
        check(C.tls_channel_binding(der) == want, "channel binding: tls-server-end-point token of the DC certificate (RFC 5929)")
        ti = struct.pack("<HH", 2, 4) + b"C\0O\0" + struct.pack("<HH", 10, 16) + bytes(16) + struct.pack("<HH", 0, 0)
        new = C.add_channel_binding(ti, want)
        check(new == struct.pack("<HH", 2, 4) + b"C\0O\0" + struct.pack("<HH", 10, 16) + want + struct.pack("<HH", 0, 0),
              "channel binding: AV pair set once, server pairs kept, list ends with MsvAvEOL")
        from ldap3.utils import ntlm as _nt
        seen = {}

        class _Conn:
            def bind(self):
                cl = _nt.NtlmClient(domain="CORP", user_name="svc", password="0" * 32 + ":" + "1" * 32)  # LM:NT form, no MD4 needed
                cl.server_target_info_raw, cl.server_challenge = ti, bytes(8)
                seen["blob"] = cl.compute_nt_response()
                return True
        orig_cls = _nt.NtlmClient
        C.ntlm_bind_with_cbt(_Conn(), der)
        check(struct.pack("<HH", 10, 16) + want in seen.get("blob", b"") and _nt.NtlmClient is orig_cls,
              "channel binding: token inside the NTLMv2 response, ldap3 restored afterwards")
        # ldap3 results -> same evaluation as NetExec (values as raw text; pwdLastSet 0 -> replication metadata)
        def ent(dn, **attrs):
            return {"type": "searchResEntry", "dn": dn,
                    "raw_attributes": {k: [x.encode() for x in (v if isinstance(v, list) else [v])] for k, v in attrs.items()}}
        meta_xml = ("<DS_REPL_ATTR_META_DATA><pszAttributeName>unicodePwd</pszAttributeName>"
                    "<ftimeLastOriginatingChange>2024-03-01T10:00:00Z</ftimeLastOriginatingChange></DS_REPL_ATTR_META_DATA>")
        res3 = {
            "domain": C.ldap3_objects([ent("DC=corp,DC=local", **{"ms-DS-MachineAccountQuota": "0"}),
                                       {"type": "searchResRef", "uri": ["ldap://x"]}]),
            "krbtgt": C.ldap3_objects([ent("CN=krbtgt", pwdLastSet="0")]),
            "spn": C.ldap3_objects([ent("CN=svc", sAMAccountName="svc_sql", servicePrincipalName=["MSSQLSvc/a:1433", "x/b"])]),
            "unconstrained": [], "mssql": C.ldap3_objects([ent("CN=s", servicePrincipalName=["MSSQLSvc/sql1.corp.local:1433"])]),
            "computers": C.ldap3_objects([ent("CN=PC1,DC=corp", dNSHostName="pc1.corp.local", operatingSystem="Windows 10 Pro",
                                              operatingSystemVersion="10.0 (19045)", lastLogonTimestamp="133500000000000000")]),
        }
        rawS = tmp / "ldap-shape" / "raw"
        rawS.mkdir(parents=True)
        shaped = C.ldap_shape(C.Runner(rawS, log=lambda *_: None), {"ad": {}}, {}, res3,
                              lambda: "msDS-KeyVersionNumber 7\n" + meta_xml, via="ldap3")
        import checks as _ck
        fids = {f["id"]: f for f in _ck.evaluate({"ldap": shaped, "hosts": {}, "live": []},
                                                {"ad": {"krbtgt_max_age_days": 180}, "scope": {}})}
        check(shaped.get("maq") == 0 and shaped["krbtgt_pwdlastset"].startswith("2024-03-01")
              and shaped.get("krbtgt_kvno") == 7 and shaped["kerberoastable"][0]["user"] == "svc_sql"
              and shaped["computers"][0]["os"] == "Windows 10 Pro" and shaped["mssql_spns"]
              and fids["NWATCH-012"]["status"] == "RESOLVED" and fids["NWATCH-011"]["status"] == "OPEN",
              "ldap3 results: same evaluation as NetExec (MAQ, krbtgt via metadata at pwdLastSet 0, computers, SPNs)")
    else:
        skip("AP-02 certificate matrix – python3-ldap3 or python3-cryptography missing")

    # SEC-026: runtime folder for secrets (tmpfs /run/nightwatch as root), removed on every way out
    rtb = tmp / "run-base"
    cfgRT = {"paths": {"runtime": str(rtb)}}
    if root:
        rt = C.make_runtime(cfgRT)
        sf = C.secret_file(rt, "x-secret")
        check(rt.parent == rtb and stat.S_IMODE(rtb.stat().st_mode) == 0o700 and rtb.stat().st_uid == 0
              and stat.S_IMODE(sf.stat().st_mode) == 0o600, "SEC-026 secrets only in the root-only runtime folder (0700/0600)")
        os.symlink("/etc", tmp / "evil-run")
        try:
            C.make_runtime({"paths": {"runtime": str(tmp / "evil-run")}})
            check(False, "runtime base as symlink refused")
        except SystemExit:
            check(True, "runtime base as symlink refused")
        shutil.rmtree(rt)
        # timer unit: its own RuntimeDirectory; leftovers of every kind of run are purged at the next start
        ud = rtb / "full"
        ud.mkdir(mode=0o700)
        os.environ["RUNTIME_DIRECTORY"] = str(ud)
        try:
            ru = C.make_runtime(cfgRT)
            os.environ["RUNTIME_DIRECTORY"] = "/run/something-else"
            rm_ = C.make_runtime(cfgRT)
        finally:
            del os.environ["RUNTIME_DIRECTORY"]
        check(ru.parent == ud and rm_.parent == rtb, "SEC-026 a timer run keeps its secrets in the folder of its own unit")
        check(set(C.purge_runtime(cfgRT)) == {str(ru), str(rm_)} and not ru.exists() and not rm_.exists() and ud.is_dir(),
              "SEC-026 leftovers of killed runs purged, in the base and in the unit folders")
    else:
        skip("SEC-026 runtime folder below /run/nightwatch – needs root")
    probe = tmp / "sigterm.py"
    probe.write_text(f"""import os, signal, sys, time
sys.path.insert(0, {str(ROOT / 'scripts')!r})
import collectors as C
signal.signal(signal.SIGTERM, lambda n, f: sys.exit(128 + n))     # as n8watch run does
r = C.Runner(__import__("pathlib").Path({str(tmp)!r}), log=lambda *_: None, runtime=C.make_runtime({cfgRT!r}))
C.secret_file(r.runtime, "pw")
print(r.runtime, flush=True)
time.sleep(60)
""")
    pr = subprocess.Popen([sys.executable, str(probe)], stdout=subprocess.PIPE, text=True)
    rtp = Path(pr.stdout.readline().strip())
    existed = rtp.is_dir()
    pr.terminate()
    pr.wait(10)
    check(existed and not rtp.exists(), "SEC-026 / IT-017 run stopped with SIGTERM: runtime folder with secrets removed")

    # SEC-033 / IT-014: a hanging tool and its children are stopped as a group; SEC-029: output is capped
    rawP = tmp / "proc" / "raw"
    rawP.mkdir(parents=True)
    rP = C.Runner(rawP, log=lambda *_: None)
    marker = tmp / "child.pid"
    t0 = time.time()
    rP.run("hang", ["/bin/sh", "-c", f"sleep 300 & echo $! > {marker}; sleep 300"], timeout=2)
    time.sleep(0.5)
    child = int(marker.read_text())
    alive = Path(f"/proc/{child}").exists() and "zombie" not in Path(f"/proc/{child}/status").read_text().lower()
    check(rP.status["hang"].get("timeout") and not alive and time.time() - t0 < 30,
          "SEC-033 timeout stops the tool and its child processes")
    rP.max_output = 100_000
    rP.run("flood", ["/bin/sh", "-c", "yes AAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"], timeout=30)
    check(rP.status["flood"].get("truncated") and (rawP / "flood.txt").stat().st_size < 200_000,
          "SEC-029 endless output: capped, tool stopped")
    rP.run("fails", ["/bin/sh", "-c", "exit 3"])
    check(rP.status["fails"].get("rc") == 3 and rP.status["fails"].get("error") == "exit code 3",
          "SEC-028 exit code of every tool recorded")

    # SEC-039: secrets masked in logs, raw output and every run file
    logged = []
    rS = C.Runner(rawP, log=logged.append)
    rS.add_secret(pwx)
    rS.log(f"bind failed for svc:{pwx}")
    rS.run("echo", ["/bin/sh", "-c", f"echo leaked {pwx}"], redact=[pwx])
    check(pwx not in logged[0] and pwx not in (rawP / "echo.txt").read_text(), "SEC-039 secret masked in log and raw output")
    import n8watch as N2
    (rawP / "tool-own.json").write_text(json.dumps({"cmd": f"x -p {pwx}"}))
    hits = N2.scrub_secrets(tmp / "proc", [pwx])
    check(hits and pwx not in (rawP / "tool-own.json").read_text(), "SEC-039 final sweep masks secrets in files tools wrote")

    # SEC-030/031: hostile XML/JSON from the network
    bomb = b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;">]><x>&b;</x>'
    ext = b'<?xml version="1.0"?><!DOCTYPE x SYSTEM "file:///etc/shadow"><x/>'
    deep = b"<a>" * 200 + b"</a>" * 200
    okx = b'<?xml version="1.0"?><!DOCTYPE nmaprun><nmaprun><host/></nmaprun>'
    res_ = []
    for blob in (bomb, ext, deep):
        try:
            C.parse_xml_limited(blob)
            res_.append(False)
        except C.UntrustedDataError:
            res_.append(True)
    check(all(res_) and C.parse_xml_limited(okx).tag == "nmaprun", "SEC-030 XML: entities, external DTD, deep nesting refused; nmap XML ok")
    jd = tmp / "deep.json"
    jd.write_text("[" * 5000 + "]" * 5000)
    jb = tmp / "big.json"
    jb.write_text('{"a": "' + "x" * 2000 + '"}')
    check(C.load_json_limited(jd) is None and C.load_json_limited(jb, max_bytes=1000) is None
          and C.load_json_limited(jb) == {"a": "x" * 2000}, "SEC-031 JSON: too deep / too large refused")

    # AP-06: tools by absolute, protected path only – the caller's PATH is ignored
    ev = tmp / "evilbin"
    ev.mkdir()
    (ev / "nmap").write_text("#!/bin/sh\necho evil\n")
    (ev / "nmap").chmod(0o755)
    oldp = os.environ["PATH"]
    os.environ["PATH"] = f"{ev}:{oldp}"
    tp = C.tool_path("nmap")
    os.environ["PATH"] = oldp
    check(tp is None or not tp.startswith(str(ev)), "a tool in the caller's PATH is never used")
    if root:
        os.chown(ev / "nmap", 65534, 65534)
        os.environ["N8WATCH_TOOL_PATH"] = str(ev)
        check(C.tool_path("nmap") is None or not C.tool_path("nmap").startswith(str(ev)),
              "a tool binary that another user owns is not run as root")
        os.environ["N8WATCH_TOOL_PATH"] = f"{fb}:{tmp}"

    # SEC-015/037: inventory detects a tool that differs from its pin
    import supplychain as SC
    if shutil.which("git"):
        rg = tmp / "RelayInformer"
        (rg / "Python").mkdir(parents=True)
        (rg / "Python" / "uv.lock").write_text("lock\n")
        genv = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t",
                "GIT_COMMITTER_EMAIL": "t@t"}
        for c_ in (["init", "-q"], ["add", "."], ["commit", "-qm", "x"]):
            subprocess.run(["git", "-C", str(rg), *c_], check=True, env=genv, capture_output=True)
        head = subprocess.run(["git", "-C", str(rg), "rev-parse", "HEAD", "HEAD^{tree}"], capture_output=True, text=True).stdout.split()
        import hashlib
        pin = {"commit": head[0], "tree": head[1], "files": {"Python/uv.lock": hashlib.sha256(b"lock\n").hexdigest()}}
        cfgI = {"mssql_epa": {"relayinformer_dir": str(rg / "Python")}}
        okI = SC.relayinformer(cfgI, pin)["integrity"].startswith("verified")
        (rg / "Python" / "uv.lock").write_text("tampered\n")
        badI = SC.relayinformer(cfgI, pin)["integrity"].startswith("MISMATCH")
        check(okI and badI and SC.verdict([{"name": "x", "status": "installed", "integrity": "MISMATCH"}]) == 1,
              "SEC-037 inventory: pinned tool verified, a changed file is reported")
    else:
        skip("SEC-037 inventory test – git missing")
    sb = SC.cyclonedx([{"name": "nmap", "version": "7.95", "source": "apt", "purl": "pkg:deb/debian/nmap@7.95", "status": "installed"}])
    check(sb["specVersion"] == "1.6" and sb["components"][0]["purl"].startswith("pkg:deb"), "SEC-037 inventory as CycloneDX 1.6 SBOM")

    # SEC-036: tools never inherit PYTHONPATH / LD_PRELOAD
    os.environ["PYTHONPATH"], os.environ["LD_PRELOAD"] = "/tmp/evil", "/tmp/evil.so"
    e = C.tool_env({"HOME": "/x"})
    check("PYTHONPATH" not in e and "LD_PRELOAD" not in e and e["HOME"] == "/x", "tool environment is an allowlist")
    del os.environ["PYTHONPATH"], os.environ["LD_PRELOAD"]
    r = n8w("--config", str(cfgfile(dc_ip="10.70.0.10")), "preflight", env={"N8WATCH_STRICT": "1", "PYTHONPATH": "/tmp"})
    check(r.returncode == 3 and "PYTHONPATH" in r.stdout, "strict start refused with PYTHONPATH set") if root else None

    shutil.rmtree(tmp, ignore_errors=True)
    # exit codes for the release gate: 0 = every mandatory check ran and passed, 1 = a check failed,
    # 2 = a mandatory check could not run (missing precondition) – a stable release must stop on 1 and on 2
    if fails:
        print(f"Result: {fails} failures" + (f", {len(not_run)} not run" if not_run else ""))
        return 1
    if not_run:
        print(f"Result: NOT COMPLETE – {len(not_run)} mandatory check(s) not run (precondition)")
        return 2
    print("Result: PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
