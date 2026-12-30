"""Selection of the checks (scripts/selection.py): what is switched off does not run, and is never reported as fixed.
Called by selftest.py; also runs alone. The tools are replaced by a recorder – nothing is sent."""
from __future__ import annotations

import argparse
import copy
import json
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import yaml  # noqa: E402

import checks  # noqa: E402
import collectors as C  # noqa: E402
import n8watch as N  # noqa: E402
import selection as S  # noqa: E402

XML = """<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="10.70.0.{n}" addrtype="ipv4"/><ports>
{p}</ports></host>{more}<runstats><finished exit="success"/></runstats></nmaprun>"""


def _port(num, name, product=""):
    return (f'<port protocol="tcp" portid="{num}"><state state="open"/><service name="{name}" product="{product}"/></port>')


def _scan(tmp: Path, cfg: dict, *argv, creds=True, smb="(signing:False) (SMBv1:False)") -> tuple[int, dict | None, dict]:
    """One `run` with recorded tools -> (exit code, result, {name: command line or arguments})."""
    calls: dict = {}
    host = XML.format(n=20, p=_port(445, "microsoft-ds") + _port(22, "ssh", "OpenSSH") + _port(21, "ftp", "x"), more="")

    def run(self, name, cmd, **kw):
        calls[name] = " ".join(map(str, cmd))
        if "-oX" in cmd:
            Path(cmd[cmd.index("-oX") + 1]).write_text(host)
        if name == "nmap_smb":
            Path(cmd[cmd.index("-oX") + 1]).write_text(host.replace("</ports>", '</ports><hostscript><script id="smb-protocols" output="&#xa;  dialects: '
                '&#xa;    3:1:1"/><script id="smb2-security-mode" output="&#xa;  3:1:1: &#xa;    Message signing enabled but not required"/></hostscript>'))
        if name == "nxc_smb_banner":
            return "SMB 10.70.0.20 445 FS01 [*] Windows Server 2022 Build 20348 (name:FS01) (domain:corp.local) " + smb
        return ""

    def note(name, ret):
        def f(*a, **k):
            calls[name] = a
            return ret
        return f
    p = argparse.ArgumentParser()
    p.add_argument("--profile", default="full")
    for x in ("--only", "--target", "--checks"):
        p.add_argument(x, nargs="+")
    p.add_argument("--label")
    a = p.parse_args(list(argv))
    a.force, a.max_rate, a.timing, a.verbose = True, None, None, False
    patch = {(C.Runner, "run"): run, (C, "tool_path"): lambda n: f"/usr/bin/{n}", (C, "nxc_bin"): lambda: "/usr/bin/nxc",
             (C, "nxc_supports"): lambda *x: True, (C, "sql_browser"): note("sql_browser", {}),
             (C.Runner, "run_each"): lambda self, name, cmd, hosts, **kw: calls.setdefault(name, " ".join(cmd)) and "",
             (C, "wpad_lookup"): note("wpad", {}), (C, "egress_smb"): note("egress", None),
             (C, "creds_gate"): note("creds_gate", {"ok": True}), (C, "ldap_collect"): note("ldap", {"via": "x"}), (C, "sysvol_passwords"): note("sysvol", None),
             (C, "certipy_collect"): note("certipy", {"vulns": {}}), (C, "mssql_epa"): note("mssql_epa", {"targets": [], "results": []}),
             (C, "web_versions"): note("web", {"asked": 0, "vcenter": [], "exchange": [], "iis": [], "failed": {}, "not_asked": [], "hidden": 0}),
             (C, "wsl_nat_mode"): lambda *x: "test", (N, "output_unprotected"): lambda c: False,
             (N, "load_creds"): lambda c: calls.setdefault("creds", True) and ({"AUDIT_USER": "svc", "AUDIT_PASS": "pw-12345678"} if creds else {}),
             (N, "auth_plan"): lambda *x: (True, "", []), (N, "central_log"): lambda *x: None}
    old = {k: getattr(*k) for k in patch}
    out, sys.stdout = sys.stdout, open(os.devnull, "w")
    try:
        for (o, n), v in patch.items():
            setattr(o, n, v)
        rc = N.cmd_run(copy.deepcopy(cfg), a)
    finally:
        sys.stdout = out
        for (o, n), v in old.items():
            setattr(o, n, v)
    runs = sorted((Path(cfg["output_dir"]) / "runs").glob("*/result.json"), key=lambda x: x.stat().st_mtime_ns)
    return rc, json.loads(runs[-1].read_text()) if runs and rc == 0 else None, calls


def run_all() -> int:
    fails = 0

    def ok(cond, text):
        nonlocal fails
        fails += not cond
        print(f"[{'ok ' if cond else 'FAIL'}] {text}")

    cat = yaml.safe_load((ROOT / "catalog" / "findings.yaml").read_text(encoding="utf-8"))["findings"]
    known = [f["id"] for f in cat]
    ids = set(known)
    ok(set(S.NEEDS) | S.MANUAL == ids and not set(S.NEEDS) & S.MANUAL
       and sorted(x for _k, _n, t in S.TOPICS for x in t) == sorted(ids),
       "selection: every check of the catalogue has its steps and exactly one topic")
    allon = [f for f in known if f not in S.MANUAL]
    ok(S.steps(allon, full=True) == list(S.ORDER) == N.STEPS, "selection: all checks on – a full scan runs every step as before")
    noad = S._ids("008 009 010 011 012 013 014 027 029 041 042 049 050 051 055 056 057 058 059 060 061 062 063")
    st = S.steps([f for f in allon if f not in noad], full=True)
    ok("ldap" not in st and "certipy" not in st and "smb" in st,
       "selection: without the Active Directory checks ldap and certipy are not needed (NWATCH-038 works without them)")
    ok(S.steps(["NWATCH-052"], hosts=True) == ["tcp", "smb"], "selection: a check per device also reads the SMB banner (device name)")

    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        cfg = yaml.safe_load((ROOT / "config" / "scope.example.yaml").read_text(encoding="utf-8"))
        cfg.update(output_dir=str(tmp / "out"), catalog=str(ROOT / "catalog" / "findings.yaml"))
        (tmp / "out").mkdir(mode=0o700)
        cfg["scope"] = {"include": ["10.70.0.0/24"], "exclude": []}
        cfg["ad"].update(dc_ip="10.70.0.10", domain="corp.local")
        cfg.setdefault("checks", {})["disabled"] = []
        cfg["scan"]["dns_discovery"] = False

        rc, d, c = _scan(tmp, cfg)
        ok(rc == 0 and {"ldap", "certipy", "mssql_epa", "web", "nxc_smb_auth_dc", "nxc_smb_null_shares", "nmap_udp"} <= set(c)
           and "nxc_smb_ntlm_reflection" not in c and "nxc_ssh_domain" not in c
           and {f["id"] for f in d["findings"] if f.get("off")} == set(S.CARE),
           "selection: without a selection file everything runs, only the two checks that need care are off")

        off = {x: {"reason": "not here", "by": "op", "at": "2026-12-28T10:00:00+00:00"} for x in
               noad | S._ids("018 019 047 048 052 053 054 016 023 040")}
        S.write(cfg, S.check_doc({"off": off, "on": []}, ids))
        rc, d, c = _scan(tmp, cfg)
        F = {f["id"]: f for f in d["findings"]}
        ok(rc == 0 and not {"creds", "creds_gate", "ldap", "certipy", "mssql_epa", "web", "onesixtyone", "nxc_ldap_banner",
                            "nxc_smb_null_shares", "nxc_smb_null_users", "nxc_smb_auth_dc", "nxc_smb_sessions"} & set(c),
           "selection: switched-off checks send nothing – no logon at all when no check needs one")
        ok("ftp-anon" not in c["nmap_tcp"] and "ssh-auth-methods" not in c["nmap_tcp"] and "ssl-cert" in c["nmap_tcp"]
           and "dns-recursion" not in c["nmap_udp"] and "53," not in c["nmap_udp"] and "sql_browser" in c,
           "selection: scripts and ports of switched-off checks are left out of the port scan")
        ok(all(F[x]["status"] == "NOT_CHECKED" and F[x].get("off") for x in off if x not in S.MANUAL)
           and "not here" in F["NWATCH-019"]["note"] and F["NWATCH-001"]["status"] == "OPEN" and not F["NWATCH-001"].get("off")
           and len(d["selection"]["active"]) == len(ids) - 5 - 2 - len(off - S.MANUAL if isinstance(off, set) else set(off) - S.MANUAL),
           "selection: a switched-off check is not checked with its reason, never fixed")

        rc, d, c = _scan(tmp, cfg, "--checks", "NWATCH-001", "NWATCH-019", "NWATCH-035", "--label", "Quick")
        F = {f["id"]: f for f in d["findings"]}
        ok(rc == 0 and d["steps"] == ["discovery", "tcp", "smb"] and d["selection"]["name"] == "Quick"
           and d["profile"] == "test" and d["selection"]["skipped"] == ["NWATCH-019"] and "ftp-anon" not in c["nmap_tcp"]
           and F["NWATCH-001"]["status"] == "OPEN" and F["NWATCH-020"]["status"] == "NOT_CHECKED"
           and "scan profile" in F["NWATCH-020"]["note"] and F["NWATCH-019"].get("off"),
           "scan profile: only its checks run, a check switched off in the base selection stays off there too")
        rc, d, c = _scan(tmp, cfg, "--checks", "NWATCH-001", "--target", "10.70.0.20")
        ok(rc == 0 and d["steps"] == ["tcp", "smb"] and d["targets"] == ["10.70.0.20"] and "nmap_discovery" not in c,
           "scan profile: single hosts as targets")
        ok(_scan(tmp, cfg, "--checks", "NWATCH-019")[0] == 2, "scan profile: nothing left to check – no scan")
        try:
            _scan(tmp, cfg, "--checks", "NWATCH-999")
            bad = False
        except SystemExit as ex:
            bad = "unknown" in str(ex)
        ok(bad, "scan profile: unknown check refused")

        S.write(cfg, S.check_doc({"off": {"NWATCH-047": {"reason": "x"}}, "on": ["NWATCH-043"]}, ids))
        locked = copy.deepcopy(cfg)
        locked["checks"]["disabled"] = ["NWATCH-043"]
        ok("nxc_smb_ntlm_reflection" in _scan(tmp, {**cfg, "ad": {**cfg["ad"], "auth_scope": ["10.70.0.0/24"], "auth_members_only": False}})[2]
           and "nxc_smb_ntlm_reflection" not in _scan(tmp, locked)[2]
           and S.for_run(locked, known)["off"]["NWATCH-043"]["src"] == "config",
           "selection: a check that needs care runs when switched on – unless scope.yaml forbids it")

        import report
        full = lambda st, **kw: {"profile": "full", "started": "2026-12-28T10:00:00", "live": [], "hosts": {}, "findings": [  # noqa: E731
            {"id": f, "status": "RESOLVED", "affected": [], "note": "", "v": 1} for f in known if f not in ("NWATCH-015", "NWATCH-001")]
            + [{"id": "NWATCH-015", "status": st, "affected": ["10.70.0.5:23"] if st == "OPEN" else [], "note": "", "v": 1, **kw},
               {"id": "NWATCH-001", "status": "OPEN", "affected": ["10.70.0.6 (A)"], "note": "", "v": 1}]}
        o = {"src": "console", "reason": "<b>only legacy", "by": "op", "at": "2026-12-28T09:00:00"}
        before, after = full("OPEN"), full("NOT_CHECKED", off=o)
        h = report.render(after, {"findings": cat}, before, [after], cfg)
        ok("Off, was open" in h and f"{len(ids) - 6} of {len(ids)} checks active" in h and "1 open finding belongs to a switched-off check" in h
           and "&lt;b&gt;only legacy" in h and "<b>only legacy" not in h and "−015" in h and "unchanged vs. previous run" in h,
           "report: active checks and reasons next to the score, switched off is neither fixed nor an improvement")

        srv = __import__("socket").create_server(("127.0.0.1", 0))
        port = srv.getsockname()[1]
        r = C.Runner(tmp, log=lambda *_: None)
        op = C.mssql_open(r, {"targets": [{"ip": "127.0.0.1", "port": port}, {"ip": "127.0.0.1", "port": 1}]})
        srv.close()
        ev = {f["id"]: f for f in checks.evaluate({"profile": "full", "tcp_scanned": True, "hosts": {}, "live": [], "mssql_open": op}, cfg)}
        ok(op == [f"127.0.0.1:{port}"] and ev["NWATCH-021"]["affected"] == op,
           "selection: MSSQL instances on other ports stay visible when the EPA test is switched off")

        p = S.path(cfg)

        def refused(text=None, mode=0o600, link=False):
            p.unlink(missing_ok=True)
            if link:
                p.symlink_to(tmp / "x.json")
                (tmp / "x.json").write_text('{"off": {}, "on": []}')
            else:
                p.write_text(text)
                os.chmod(p, mode)
            try:
                S.read(cfg, ids)
                return False
            except SystemExit as ex:
                return "scan stopped" in str(ex)
        rc, d, c = _scan(tmp, cfg, "--target", "10.70.0.20", "--checks", "NWATCH-001", "NWATCH-002", smb="(signing:True) (SMBv1:None)")
        f = {x["id"]: x for x in d["findings"]}
        ok(rc == 0 and "-p 445 --script smb2-security-mode,smb-protocols" in c["nmap_smb"] and d["smb_asked"] == ["10.70.0.20"]
           and f["NWATCH-001"]["affected"] == ["10.70.0.20 (FS01)"] and f["NWATCH-002"]["status"] == "RESOLVED",
           "SMB: hosts whose banner settles nothing are asked by nmap, which finds the missing signing and rules out SMBv1")
        rc, d, c = _scan(tmp, cfg, "--target", "10.70.0.20", "--checks", "NWATCH-001", "NWATCH-002")
        ok(rc == 0 and "nmap_smb" not in c and "smb_asked" not in d, "SMB: a clear banner needs no second question")
        good = '{"off": {}, "on": []}'
        ok(refused("{") and refused("[]") and refused('{"off": {"../x": {}}, "on": []}') and refused(good, 0o666)
           and refused(link=True) and not refused(good),
           "selection file: broken, writable by others or a link – the scan stops instead of running everything")
        dc = S.check_doc({"off": {"NWATCH-001": {"reason": "a\nb\x1b" + "x" * 900}, "NWATCH-010": {}, "NWATCH-998": {}},
                          "on": ["NWATCH-001", "NWATCH-044"]}, ids)
        ok(set(dc["off"]) == {"NWATCH-001"} and dc["on"] == ["NWATCH-044"] and len(dc["off"]["NWATCH-001"]["reason"]) == 300
           and "\n" not in dc["off"]["NWATCH-001"]["reason"], "selection file: unknown and manual checks are dropped, reasons cleaned and limited")
    return fails


if __name__ == "__main__":
    n = run_all()
    print("Result:", "PASSED" if not n else f"{n} failures")
    sys.exit(1 if n else 0)
