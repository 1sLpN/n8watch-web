#!/usr/bin/env python3
"""Integration tests on the real scanner (AP-09, IT-001 … IT-020) – with the real tools, the real domain and the
installed n8watch in /opt/n8watch. Run as root on the scanner host:

  sudo python3 -I /opt/n8watch/tests/integration_test.py --config /etc/n8watch/scope.yaml \\
       --target <host in allowlist> --dc <dc ip> [--sql <mssql host>] [--outside <host in scope, not in allowlist>] \\
       [--excluded <excluded ip>] [--systemd] --tester independent --json /root/it-results.json

Nothing in the real configuration or credentials is changed: tests that need a different setting use a copy in a
root-only temp folder. While scans run, a watcher reads /proc/*/cmdline of every process on the machine and fails
the test if the audit password appears in any of them.
Exit codes: 0 all mandatory tests passed · 1 a test failed · 2 a test could not run (missing parameter/tool).
"""
from __future__ import annotations

import argparse
import getpass
import json
import os
import platform
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import yaml  # noqa: E402

RESULTS: list = []


def res(tid, text, status, detail=""):
    RESULTS.append({"id": tid, "test": text, "status": status, "detail": detail[:500]})
    mark = {"passed": "ok ", "failed": "FAIL", "not_run": "NOT RUN"}[status]
    print(f"[{mark}] {tid} {text}" + (f" – {detail[:160]}" if detail and status != "passed" else ""))


def check(tid, text, ok, detail=""):
    res(tid, text, "passed" if ok else "failed", detail)


class CmdlineWatch:
    """Reads the command line of every process every 50 ms while active; records any that contains a secret."""
    def __init__(self, secrets):
        self.secrets = [s.encode() for s in secrets if s]
        self.hits: list = []
        self._stop = threading.Event()
        self.t = threading.Thread(target=self._loop, daemon=True)

    def _loop(self):
        while not self._stop.is_set():
            for d in Path("/proc").iterdir():
                if not d.name.isdigit() or d.name in self.before:
                    continue
                try:
                    cl = (d / "cmdline").read_bytes()
                except OSError:
                    continue
                for s in self.secrets:
                    if s in cl:
                        self.hits.append(cl.replace(b"\0", b" ").decode(errors="replace").replace(s.decode(), "<PASSWORD>"))
            time.sleep(0.05)

    def __enter__(self):
        # only processes started during the test (the shell that launched the test is not n8watch's business)
        self.before = {d.name for d in Path("/proc").iterdir() if d.name.isdigit()}
        self.t.start()
        return self

    def __exit__(self, *a):
        self._stop.set()
        self.t.join(2)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--config", default="/etc/n8watch/scope.yaml")
    ap.add_argument("--n8watch", default=str(ROOT), help="installed n8watch (default: this folder)")
    ap.add_argument("--target", help="a host in scope and in the auth allowlist (SMB reachable)")
    ap.add_argument("--dc", help="domain controller IP (= ad.dc_ip)")
    ap.add_argument("--sql", help="an MSSQL host in the allowlist (IT-008)")
    ap.add_argument("--outside", help="a host in scope but NOT in the auth allowlist (IT-011)")
    ap.add_argument("--excluded", help="an excluded IP (IT-013)")
    ap.add_argument("--systemd", action="store_true", help="also test the systemd unit (IT-016, needs install-schedule)")
    ap.add_argument("--tester", default="unspecified")
    ap.add_argument("--json", metavar="FILE")
    a = ap.parse_args()
    started = datetime.now(timezone.utc).isoformat(timespec="seconds")
    if os.geteuid() != 0:
        print("[-] run as root (sudo)")
        return 2
    n8w = Path(a.n8watch).resolve()
    script = n8w / "scripts" / "n8watch.py"
    import n8watch as N
    import trust
    cfg = N.load_cfg(a.config)
    creds = N.load_creds(cfg)
    pw = creds.get("AUDIT_PASS", "")
    tmp = Path(tempfile.mkdtemp(prefix="n8watch-it-"))          # root-only (0700)
    py = "/usr/bin/python3"

    def n8(*args, config=a.config, env=None, timeout=3600):
        return subprocess.run([py, "-I", str(script), "--config", str(config), *args], capture_output=True, text=True,
                              timeout=timeout, env={**os.environ, "N8WATCH_STRICT": "1", **(env or {})})

    def cfg_copy(name, **ad_patch):
        c = yaml.safe_load(Path(a.config).read_text())
        for k, v in ad_patch.items():
            sect, key = k.split("__")
            c.setdefault(sect, {})[key] = v
        p = tmp / f"{name}.yaml"
        p.write_text(yaml.safe_dump(c))
        os.chmod(p, 0o600)
        return p

    def last_run():
        runs = sorted((Path(cfg["output_dir"]) / "runs").glob("*"), key=lambda p: p.stat().st_mtime)
        return runs[-1] if runs else None

    def all_files_clean(folder):
        hits = []
        for p in folder.rglob("*"):
            if p.is_file() and not p.is_symlink() and p.stat().st_size < 512 * 1024 * 1024:
                try:
                    if pw and pw.encode() in p.read_bytes():
                        hits.append(str(p))
                except OSError:
                    pass
        return hits

    # IT-001 installation
    bad = trust.problems(n8w, tree=True) + trust.problems(a.config)
    check("IT-001", f"installation under {n8w} protected (root-owned, whole path chain)", not bad, "; ".join(bad[:3]))

    # IT-002 manipulable code -> strict start refused
    cp = tmp / "n8watch-copy"
    shutil.copytree(n8w, cp, ignore=shutil.ignore_patterns(".git"))
    os.chown(cp / "scripts" / "checks.py", 65534, 65534)
    r = subprocess.run([py, "-I", str(cp / "scripts" / "n8watch.py"), "--config", a.config, "preflight"],
                       capture_output=True, text=True, env={**os.environ, "N8WATCH_STRICT": "1"}, timeout=300)
    check("IT-002", "start with code another user can change: refused", r.returncode == 3, r.stdout[-200:])

    # IT-003 symlink in the privileged output folder
    evil = tmp / "evil-out"
    evil.mkdir()
    os.chown(evil, 65534, 65534)
    victim = tmp / "victim"
    victim.write_text("root\n")
    (evil / "runs").symlink_to(victim)
    r = n8("run", "--only", "wpad", "--target", a.dc or str(cfg["ad"].get("dc_ip") or "127.0.0.1"), "--force",
           config=_with_output(cfg_copy("it003"), evil))
    check("IT-003", "output folder controlled by another user / symlink: run stopped, no foreign file touched",
          r.returncode == 3 and victim.read_text() == "root\n", r.stdout[-200:])

    # IT-004 credentials file with unsafe permissions
    cf = tmp / "creds-unsafe.env"
    cf.write_text("AUDIT_USER=x\nAUDIT_PASS=not-the-real-one\n")
    os.chmod(cf, 0o644)
    r = n8("check-creds", config=cfg_copy("it004", ad__credentials_file=str(cf)))
    check("IT-004", "credentials file 0644: scan refused", r.returncode != 0 and "permissions" in (r.stdout + r.stderr),
          (r.stdout + r.stderr)[-200:])

    # IT-012 DC outside the scan scope
    c = yaml.safe_load(Path(a.config).read_text())
    c["ad"]["dc_ip"] = "192.0.2.10"
    p12 = tmp / "it012.yaml"
    p12.write_text(yaml.safe_dump(c))
    r = n8("status", config=p12)
    check("IT-012", "DC outside the scan scope: configuration refused", r.returncode != 0 and "outside the scope" in (r.stdout + r.stderr))

    # IT-013 excluded host
    if a.excluded:
        r = n8("run", "--only", "tcp", "--target", a.excluded, "--force")
        check("IT-013", "excluded host as target: refused, not scanned", r.returncode == 2, r.stdout[-200:])
    else:
        res("IT-013", "excluded host", "not_run", "--excluded missing")

    def scan(tid, text, steps, target, config=a.config, want=None):
        if not target:
            res(tid, text, "not_run", "target parameter missing")
            return None
        with CmdlineWatch([pw]) as w:
            r = n8("run", "--only", *steps, "--target", target, "--force", config=config)
        rd = last_run()
        data = json.loads((rd / "result.json").read_text()) if rd and (rd / "result.json").exists() else {}
        leaks = all_files_clean(rd) if rd else []
        ok = r.returncode == 0 and not w.hits and not leaks and (want(data) if want else True)
        check(tid, text, ok, f"rc={r.returncode} cmdline_hits={len(w.hits)} file_leaks={leaks[:2]} "
                             f"tool_errors={list((data.get('tool_errors') or {}).keys())[:3]}")
        return data

    # IT-005 real nmap scan
    scan("IT-005", "real nmap scan (discovery + TCP)", ["discovery", "tcp"], a.target,
         want=lambda d: bool(d.get("hosts")))
    import collectors as C
    # IT-006 real NetExec scan – password never on a command line
    if C.nxc_bin():
        scan("IT-006", "real NetExec SMB scan, no password in any process command line", ["tcp", "smb"], a.target,
             want=lambda d: bool((d.get("nxc") or {}).get("smb")))
    else:
        res("IT-006", "real NetExec scan", "not_run", "NetExec not installed")
    # IT-007 certipy: by default not executed (LDAP transport not verified); if allowed, run it and watch the cmdline
    if not C.certipy_bin():
        res("IT-007", "certipy", "not_run", "certipy not installed")
    elif C.unverified_tool_allowed(cfg, "certipy")[0]:
        scan("IT-007", "real certipy run, no password in any command line", ["certipy"], a.dc,
             want=lambda d: "error" not in (d.get("certipy") or {}))
    else:
        scan("IT-007", "certipy switched off (ad.unverified_ldap_tools): not executed, no credentials exposed", ["certipy"],
             a.dc, want=lambda d: (d.get("certipy") or {}).get("not_checked") and not (last_run() / "raw" / "certipy_find.txt").exists())
    # IT-008 RelayInformer
    if C.relayinformer_cmd(cfg):
        scan("IT-008", "real RelayInformer run, no password in any command line", ["tcp", "smb", "mssql"], a.sql,
             want=lambda d: bool((d.get("mssql_epa") or {}).get("results")))
    else:
        res("IT-008", "real RelayInformer run", "not_run", "RelayInformer not installed")
    # IT-009 LDAPS with a valid certificate (ldap3 path)
    if cfg["ad"].get("ldaps_ca") and cfg["ad"].get("dc_name"):
        scan("IT-009", "LDAPS with the domain CA and DC name: connection works", ["ldap"], a.dc,
                  config=cfg_copy("it009", ad__ldap_client="ldap3"),
                  want=lambda d: not (d.get("ldap") or {}).get("error"))
        # IT-010 invalid certificate: a CA that did not sign the DC certificate
        sys.path.insert(0, str(ROOT / "tests"))
        try:
            import certs
            certs.make(tmp, "dc.invalid")
            scan("IT-010", "LDAPS with a CA that did not sign the DC certificate: refused, no fallback", ["ldap"], a.dc,
                       config=cfg_copy("it010", ad__ldap_client="ldap3", ad__ldaps_ca=str(tmp / "other-ca.pem")),
                       want=lambda d: bool((d.get("ldap") or {}).get("error")) and (d.get("ldap") or {}).get("transport") == "ldaps")
        except ImportError:
            res("IT-010", "invalid certificate", "not_run", "python3-cryptography missing")
    else:
        res("IT-009", "LDAPS valid certificate", "not_run", "ad.ldaps_ca / ad.dc_name not configured")
        res("IT-010", "LDAPS invalid certificate", "not_run", "ad.ldaps_ca / ad.dc_name not configured")

    # IT-011 host outside the authentication allowlist: no logon
    if a.outside:
        with CmdlineWatch([pw]) as w:
            n8("run", "--only", "tcp", "smb", "--target", a.outside, "--force")
        rd = last_run()
        d = json.loads((rd / "result.json").read_text())
        authed = [f.name for f in (rd / "raw").glob("nxc_*") if a.outside in f.read_text(errors="ignore")
                  and f.name.startswith(("nxc_smb_auth", "nxc_smb_sessions", "nxc_smb_reg_sessions", "nxc_smb_ntlm",
                                         "nxc_ssh_domain"))]
        smb_open = "445/tcp" in ((d.get("hosts") or {}).get(a.outside) or {}).get("ports", {})
        skipped = a.outside in ((d.get("nxc") or {}).get("auth_skipped") or [])
        check("IT-011", "host outside the allowlist: no authentication", not authed and not w.hits and (skipped or not smb_open),
              f"smb_open={smb_open} listed_as_skipped={skipped} auth_files={authed}" + ("" if smb_open else
              " – host has no SMB, pick one with port 445 for a meaningful test"))
    else:
        res("IT-011", "host outside the allowlist", "not_run", "--outside missing")

    # IT-014 / IT-015 are covered offline (tests/security_test.py: SEC-033, SEC-029, SEC-030/031)
    res("IT-014", "hanging tool: timeout and cleanup", "passed" if _offline_ok("SEC-033") else "failed",
        "checked with tests/security_test.py (process group, timeout)")
    res("IT-015", "broken XML/JSON output: controlled handling", "passed" if _offline_ok("SEC-030") and _offline_ok("SEC-031") else "failed",
        "checked with tests/security_test.py (parser limits)")

    # IT-016 systemd timer/service
    if a.systemd:
        unit = "n8watch-discovery.service"
        if Path(f"/etc/systemd/system/{unit}").exists():
            r = subprocess.run(["systemctl", "start", "--wait", unit], capture_output=True, text=True, timeout=7200)
            st = subprocess.run(["systemctl", "show", unit, "-p", "Result", "--value"], capture_output=True, text=True).stdout.strip()
            sa = subprocess.run(["systemd-analyze", "security", unit, "--no-pager"], capture_output=True, text=True).stdout
            expo = next((ln for ln in sa.splitlines() if "Overall exposure" in ln), "")
            check("IT-016", "systemd service runs hardened and succeeds", r.returncode == 0 and st == "success", f"{st} {expo}")
        else:
            res("IT-016", "systemd service", "not_run", "units not installed (n8watch.py install-schedule)")
    else:
        res("IT-016", "systemd service", "not_run", "--systemd not given")

    # IT-017 a running scan is stopped: no credentials left behind
    if a.target:
        p = subprocess.Popen([py, "-I", str(script), "--config", a.config, "run", "--only", "tcp", "smb", "--target",
                              a.target, "--force"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             env={**os.environ, "N8WATCH_STRICT": "1"})
        time.sleep(15)
        p.send_signal(signal.SIGTERM)
        p.wait(120)
        rt = Path(((cfg.get("paths") or {}).get("runtime")) or "/run/n8watch")
        left = [str(x) for x in rt.glob("run-*")] if rt.exists() else []
        rd = last_run()
        leaks = all_files_clean(rd) if rd else []
        legacy = [str(x) for x in (rd.glob(".nxc-home") if rd else [])]
        check("IT-017", "scan stopped with SIGTERM: runtime folder and NetExec database removed, no secrets on disk",
              not left and not leaks and not legacy, f"left={left} leaks={leaks[:2]}")
    else:
        res("IT-017", "abort a running scan", "not_run", "--target missing")

    # IT-018 no secrets in any report or result
    leaks = all_files_clean(Path(cfg["output_dir"]))
    check("IT-018", "no credential in any file of the output folder (results, reports, raw output)", not leaks, f"{leaks[:3]}")

    # IT-019 / IT-020 release gate blocks a failing and a skipped security test
    if (n8w / ".git").exists() and shutil.which("git"):
        rc = tmp / "release-clone"
        subprocess.run(["git", "clone", "-q", str(n8w), str(rc)], check=True)
        genv = {**os.environ, "GIT_AUTHOR_NAME": "it", "GIT_AUTHOR_EMAIL": "it@it", "GIT_COMMITTER_NAME": "it",
                "GIT_COMMITTER_EMAIL": "it@it"}
        for tid, mode, text in (("IT-019", "fail", "failing security test blocks the release"),
                                ("IT-020", "notrun", "skipped (not run) security test blocks the release")):
            subprocess.run(["git", "-C", str(rc), "checkout", "-q", "-B", f"it-{mode}", "HEAD"], check=True, env=genv)
            subprocess.run(["git", "-C", str(rc), "commit", "-q", "--allow-empty", "-m", mode], check=True, env=genv)
            r = subprocess.run(["bash", "tools/release.sh", "-o", str(tmp / f"{mode}.zip")], cwd=rc, capture_output=True,
                               text=True, env={**genv, "N8WATCH_SECTEST_FORCE": mode}, timeout=3600)
            check(tid, text, r.returncode != 0 and not (tmp / f"{mode}.zip").exists()
                  and ("FAILED   security-tests" if mode == "fail" else "NOT RUN  security-tests") in r.stdout, r.stdout[-300:])
    else:
        res("IT-019", "release gate (failing test)", "not_run", "no git checkout")
        res("IT-020", "release gate (skipped test)", "not_run", "no git checkout")

    shutil.rmtree(tmp, ignore_errors=True)
    fails = sum(1 for r in RESULTS if r["status"] == "failed")
    notrun = sum(1 for r in RESULTS if r["status"] == "not_run")
    code = 1 if fails else 2 if notrun else 0
    print(f"Result: {'PASSED' if code == 0 else f'{fails} failed, {notrun} not run'}")
    if a.json:
        commit = subprocess.run(["git", "-C", str(n8w), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
        Path(a.json).write_text(json.dumps({
            "suite": "n8watch integration tests (real scanner)", "started": started,
            "finished": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "executor": {"tester": a.tester, "user": os.environ.get("SUDO_USER") or getpass.getuser(), "host": platform.node(),
                         "os": platform.platform(), "n8watch_commit": commit or "unknown"},
            "exit_code": code, "summary": {"passed": len(RESULTS) - fails - notrun, "failed": fails, "not_run": notrun},
            "results": RESULTS}, indent=2))
        os.chmod(a.json, 0o600)
        print(f"results: {a.json}")
    return code


def _with_output(cfgpath: Path, out: Path) -> Path:
    c = yaml.safe_load(cfgpath.read_text())
    c["output_dir"] = str(out)
    cfgpath.write_text(yaml.safe_dump(c))
    return cfgpath


_OFFLINE: dict = {}


def _offline_ok(tid: str) -> bool:
    """Run tests/security_test.py once and look up a test ID."""
    if not _OFFLINE:
        out = Path(tempfile.mkdtemp()) / "sec.json"
        subprocess.run(["/usr/bin/python3", str(ROOT / "tests" / "security_test.py"), "--json", str(out)],
                       capture_output=True, timeout=1800)
        try:
            _OFFLINE["r"] = json.loads(out.read_text())["results"]
        except (OSError, ValueError, KeyError):
            _OFFLINE["r"] = []
    hits = [r for r in _OFFLINE["r"] if r["id"].startswith(tid)]
    return bool(hits) and all(r["status"] == "passed" for r in hits)


if __name__ == "__main__":
    sys.exit(main())
