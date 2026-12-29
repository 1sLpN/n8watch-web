#!/usr/bin/env python3
"""Security regression tests for the root parts of n8watch-web (run as root: sudo python3 -I tests/security_test.py).

ST-001 changeable code -> worker refuses · n8watch_cmd refused as root · ST-003 symlink in the database folder ->
root writes nothing outside, every file stays with the folder's owner · serve refuses root."""
import argparse
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NOBODY = 65534
fails = 0


def check(ok, text):
    global fails
    fails += not ok
    print(f"[{'ok ' if ok else 'FAIL'}] {text}")


def as_nobody():
    os.setgroups([])
    os.setgid(NOBODY)
    os.setuid(NOBODY)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--n8watch", default="/opt/n8watch")
    a = ap.parse_args()
    if os.geteuid() != 0:
        print("[-] run as root (sudo) – these tests are about the root worker")
        return 2
    n8w = Path(a.n8watch).expanduser()
    if not n8w.is_absolute():   # "--n8watch core" works from any folder
        n8w = next((c for c in (Path.cwd() / n8w, ROOT / n8w) if (c / "scripts" / "report.py").is_file()), Path.cwd() / n8w)
    n8w = n8w.resolve()
    sys.path.insert(0, str(ROOT))
    from n8web import privs
    pre = privs.problems(sys.executable) + privs.problems(ROOT, tree=True) + privs.problems(n8w, tree=True)
    pre += [x for p in sys.path if p and Path(p).exists() and p != str(ROOT) for x in privs.problems(p)]
    if pre:
        print("PRECONDITION NOT MET – the root worker (correctly) refuses to start in this environment, so the")
        print("worker tests cannot run. Needed: a root-owned Python interpreter with the dependencies (system python3 +")
        print("apt packages), and root-owned copies of n8watch-web and n8watch. Found:")
        print("\n".join("    " + x for x in pre[:10]))
        print("Result: NOT RUN (precondition)")
        return 2
    tmp = Path(tempfile.mkdtemp(prefix="n8web-sec-"))
    os.chmod(tmp, 0o755)
    # runs folder (root) with one demo run, n8watch config (root), database folder of an unprivileged user
    r = subprocess.run([sys.executable, str(ROOT / "tools" / "make-demo.py"), "--n8watch", str(n8w), "--out", str(tmp / "out")],
                       capture_output=True, text=True)
    check(r.returncode == 0, "demo runs")
    os.chmod(tmp / "out", 0o700)
    scope = tmp / "scope.yaml"
    scope.write_text(f"project: t\nscope:\n  include: [10.0.0.0/8]\n  exclude: []\n  allow_large: true\nad:\n  domain: corp.local\n"
                     f"output_dir: {tmp / 'out'}\n")
    dbdir = tmp / "home" / "db"
    dbdir.mkdir(parents=True)
    os.chown(tmp / "home", NOBODY, NOBODY)
    os.chown(dbdir, NOBODY, NOBODY)
    os.chmod(dbdir, 0o700)

    def wcfg(name="worker.yaml", **extra):
        p = tmp / name
        lines = [f"n8watch_dir: {n8w}", f"n8watch_config: {scope}", f"db: {dbdir / 'n8web.db'}",
                 f"audit_log: {dbdir / 'audit.jsonl'}", "archive: false"] + [f"{k}: {v}" for k, v in extra.items()]
        p.write_text("\n".join(lines) + "\n")
        return p

    def web(*args, user=None, env=None):
        return subprocess.run([sys.executable, "-I", str(ROOT / "n8web.py"), *args], capture_output=True, text=True, timeout=120,
                              preexec_fn=as_nobody if user == "nobody" else None, env={**os.environ, **(env or {})})

    def queue(target, step):
        code = ("import sqlite3, sys, json; c = sqlite3.connect(sys.argv[1]); c.execute(\"INSERT INTO jobs (kind, targets, "
                "steps, created_by, created_at) VALUES ('recheck', ?, ?, 'nobody', datetime('now'))\", "
                "(json.dumps([sys.argv[2]]), json.dumps([sys.argv[3]]))); c.commit()")
        subprocess.run([sys.executable, "-c", code, str(dbdir / "n8web.db"), target, step], preexec_fn=as_nobody, check=True)

    cfg = wcfg()
    # the database is created by its owner (as the web app would): import as root drops to the folder owner
    r = web("-c", str(cfg), "import")
    owners = {os.lstat(p).st_uid for p in dbdir.rglob("*")} | {os.lstat(dbdir).st_uid}
    check(r.returncode == 0 and owners == {NOBODY}, f"import as root: database written as the folder owner ({owners})")

    # ST-003: a symlink planted by the folder owner must not make root write elsewhere
    victim = tmp / "victim"
    victim.write_text("root-only\n")
    os.chmod(victim, 0o600)
    jobs = dbdir / "jobs"
    subprocess.run(["true"], preexec_fn=lambda: (as_nobody(), jobs.mkdir(mode=0o700), (jobs / "1.log").symlink_to(victim)))
    queue("10.30.0.124", "smb")
    r = web("-c", str(cfg), "worker", "--once")
    con = sqlite3.connect(dbdir / "n8web.db")
    j = con.execute("SELECT status, error FROM jobs WHERE id=1").fetchone()
    check(victim.read_text() == "root-only\n" and os.lstat(victim).st_uid == 0,
          "ST-003 symlinked job log: the target file is untouched and still root's")
    check(j and j[0] == "failed" and "symlink" in (j[1] or ""), f"ST-003 job not started: {j}")
    owners = {os.lstat(p).st_uid for p in dbdir.rglob("*")}
    check(owners == {NOBODY}, f"every file in the database folder belongs to its owner ({owners})")
    check("privileges: files as nobody" in r.stdout, "worker reports the privilege split")

    # active checks: chosen by the unprivileged console, written by the worker as root – only known IDs, plain text
    code = ("import sqlite3, sys; c = sqlite3.connect(sys.argv[1]); [c.execute(\"INSERT INTO check_selection (fid, active, reason, "
            "created_by, created_at) VALUES (?, 0, ?, 'nobody', '2026-12-28')\", x) for x in "
            "(('NWATCH-053', 'no vCenter\\nhere'), ('../../etc/x', 'planted'))]; c.commit()")
    subprocess.run([sys.executable, "-c", code, str(dbdir / "n8web.db")], preexec_fn=as_nobody, check=True)
    r = web("-c", str(cfg), "worker", "--once")
    sel = tmp / "out" / "checks.json"
    st = os.lstat(sel) if sel.exists() else None
    txt = sel.read_text() if st else ""
    check(st is not None and st.st_uid == 0 and st.st_mode & 0o777 == 0o600 and "NWATCH-053" in txt and "planted" not in txt
          and "\\n" not in txt.split("NWATCH-053")[1].split("}")[0].replace("\\n ", ""),
          f"active checks: checks.json belongs to root (0600), unknown IDs are left out ({r.returncode})")
    os.chown(sel, NOBODY, NOBODY)
    r = subprocess.run([sys.executable, "-I", "-c", "import sys; sys.path.insert(0, sys.argv[1]); import selection; "
                        "selection.for_run({'output_dir': sys.argv[2]}, ['NWATCH-053'])", str(n8w / "scripts"), str(tmp / "out")],
                       capture_output=True, text=True, timeout=60)
    check(r.returncode != 0 and "checks.json" in r.stdout + r.stderr, "active checks: a checks.json of another user stops the scan")
    os.chown(sel, 0, 0)

    # a normal job: n8watch runs as root, its log and the import are written as the folder owner
    queue("10.30.0.125", "wpad")
    r = web("-c", str(cfg), "worker", "--once")
    j = con.execute("SELECT status, log FROM jobs WHERE id=2").fetchone()
    lg = Path(j[1]).read_text() if j and j[1] else ""
    owners = {os.lstat(p).st_uid for p in dbdir.rglob("*")}
    check(j and j[0] in ("done", "failed") and "-I" in lg and "--force" in lg and owners == {NOBODY},
          f"job ran via n8watch (python -I, strict), log and DB stay with the owner ({j[0] if j else None})")

    # n8watch_cmd (self-test hook) is refused when running as root
    r = web("-c", str(wcfg("w2.yaml", n8watch_cmd="[/bin/sh, -c, id]")), "worker", "--once")
    check(r.returncode == 2 and "refused as root" in r.stdout, "n8watch_cmd refused as root")

    # worker unit: NoNewPrivileges stays, but no explicit User= (that combination drops CAP_SETUID -> seteuid EPERM)
    unit = (ROOT / "deploy" / "n8web-worker.service").read_text()
    check("NoNewPrivileges=yes" in unit and not re.search(r"^User=", unit, re.M),
          "worker unit: NoNewPrivileges=yes without an explicit User= line (keeps CAP_SETUID for the privilege switch)")

    # ST-001: code another user can change -> the worker refuses to start (and the lab flag is not allowed under systemd)
    cp = tmp / "n8watch-copy"
    shutil.copytree(n8w, cp, ignore=shutil.ignore_patterns(".git"))
    os.chown(cp / "scripts" / "checks.py", NOBODY, NOBODY)
    r = web("-c", str(wcfg("w3.yaml", n8watch_dir=cp)), "worker", "--once")
    check(r.returncode == 3 and "checks.py" in r.stdout, "ST-001 changeable n8watch code: worker refuses")
    os.chown(cfg, NOBODY, NOBODY)
    r = web("-c", str(cfg), "worker", "--once")
    check(r.returncode == 3 and "worker.yaml" in r.stdout, "ST-001 config writable by a user: worker refuses")
    os.chown(cfg, 0, 0)
    r = web("-c", str(cfg), "worker", "--once", "--allow-unprotected-paths", env={"INVOCATION_ID": "x"})
    check(r.returncode == 2, "lab flag refused under systemd")

    # import paths and environment: no PYTHONPATH/LD_PRELOAD, -I required, before anything from n8watch is loaded
    r = web("-c", str(cfg), "worker", "--once", env={"PYTHONPATH": "/tmp"})
    check(r.returncode == 3 and "PYTHONPATH" in r.stdout, "worker refuses PYTHONPATH")
    r = subprocess.run([sys.executable, str(ROOT / "n8web.py"), "-c", str(cfg), "worker", "--once"], capture_output=True,
                       text=True, timeout=120)
    check(r.returncode == 3 and "-I" in r.stdout, "worker refuses to start without python -I")
    evil = n8w / "scripts" / "zz_probe.py"
    bad = tmp / "evil-n8watch"
    shutil.copytree(n8w, bad, ignore=shutil.ignore_patterns(".git"))
    (bad / "scripts" / "trust.py").write_text("open(%r, 'w').write('imported')\n" % str(tmp / "imported"))
    os.chown(bad / "scripts" / "trust.py", NOBODY, NOBODY)
    r = web("-c", str(wcfg("w4.yaml", n8watch_dir=bad)), "worker", "--once")
    check(r.returncode == 3 and not (tmp / "imported").exists(),
          "SEC-001 nothing from an untrusted n8watch folder is imported before the check")
    del evil

    r = web("-c", str(cfg), "serve")
    check(r.returncode == 2 and "never runs as root" in r.stdout, "serve refuses root")

    # AP-06: hardening of the units and of Apache stays in place
    wu = (ROOT / "deploy" / "n8web-worker.service").read_text()
    caps = set(re.search(r"^CapabilityBoundingSet=(.*)$", wu, re.M).group(1).split())
    check(caps and not caps & {"CAP_SYS_ADMIN", "CAP_SYS_PTRACE", "CAP_SYS_MODULE", "CAP_SYS_RAWIO", "CAP_SETPCAP",
                               "CAP_SETFCAP", "CAP_SYS_BOOT", "CAP_BPF", "CAP_MKNOD"} and "CAP_NET_RAW" in caps
          and "SystemCallFilter=@system-service" in wu and "SystemCallFilter=~@mount" in wu and "PrivateDevices=yes" in wu,
          "AP-06 worker: bounded capabilities (no SYS_ADMIN/PTRACE/MODULE …), system-call filter")
    wb = (ROOT / "deploy" / "sso" / "n8web-web.service.in").read_text()
    check(re.search(r"^CapabilityBoundingSet=$", wb, re.M) and "MemoryDenyWriteExecute=yes" in wb
          and "SystemCallFilter=~@privileged" in wb and "ProtectProc=invisible" in wb and "User=@USER@" in wb,
          "AP-06 console: no capabilities, no privileged system calls, W^X, own processes only, not root")
    inst = (ROOT / "deploy" / "install-sso.sh").read_text()
    check(all(m in inst for m in ("autoindex", "status", "deflate", "auth_basic")) and "a2dismod" in inst
          and "re-enabled" in inst and "sudo -l -U" in inst,
          "AP-06 Apache: unneeded modules disabled (undone if the config breaks); warning for a web user with sudo")

    # SBOM covers console and scanner core; conflicting versions are refused
    la, lb = tmp / "a.lock", tmp / "b.lock"
    la.write_text("markupsafe==3.0.3 \\\n    --hash=sha256:00\n"); lb.write_text("markupsafe==3.0.4 \\\n    --hash=sha256:11\n")
    conflict = subprocess.run([sys.executable, "-I", str(ROOT / "tools" / "merge-locks.py"), str(la), str(lb)],
                              capture_output=True, text=True)
    full = subprocess.run([sys.executable, "-I", str(ROOT / "tools" / "merge-locks.py"), str(ROOT / "requirements.lock"),
                           str(ROOT / "core" / "requirements.lock")], capture_output=True, text=True)
    names = set(re.findall(r"^([a-z0-9_.-]+)==", full.stdout, re.M))
    check(conflict.returncode == 1 and "markupsafe" in conflict.stderr and full.returncode == 0
          and {"impacket", "ldap3", "ldapdomaindump", "pyopenssl", "pycryptodomex", "dnspython", "fastapi"} <= names,
          f"SBOM input: console + core lock merged ({len(names)} packages), conflicting versions refused")

    # the installer's template rendering works on the real templates (systemd's @system-service is no placeholder)
    src = (ROOT / "deploy" / "install-sso.sh").read_text()
    fn = src[src.index("sub() {"):src.index("' \"$1\"; }") + len("' \"$1\"; }")]
    rendered = {}
    for tpl in ("n8web-web.service.in", "apache-n8watch.conf.in"):
        for entra in ("1", "0"):
            r_ = subprocess.run(["bash", "-c", fn + "\nsub \"$0\"", str(ROOT / "deploy" / "sso" / tpl)], capture_output=True, text=True,
                                env={**os.environ, "HOST": "scanner.corp.example", "TENANT": "11111111-2222-3333-4444-555555555555",
                                     "CLIENT": "66666666-7777-8888-9999-000000000000", "WUSER": "n8web", "DBDIR": "/var/lib/n8web/db",
                                     "ENTRA": entra})
            rendered[(tpl, entra)] = (r_.returncode, r_.stdout, r_.stderr)
    okr = all(rc == 0 and out and not re.search(r"@[A-Z_]+@", out) for rc, out, _ in rendered.values()) \
        and "SystemCallFilter=@system-service" in rendered[("n8web-web.service.in", "1")][1] \
        and "User=n8web" in rendered[("n8web-web.service.in", "1")][1]
    # the real calls in install-sso.sh also work from a folder with a space in its path
    import shutil as _sh, tempfile as _tf
    with _tf.TemporaryDirectory() as td_:
        sp_ = Path(td_) / "New Folder" / "sso"; _sh.copytree(ROOT / "deploy" / "sso", sp_)
        calls_ = [ln.split(" > ")[0] for ln in src.splitlines() if ln.startswith("sub ")]
        res_ = [subprocess.run(["bash", "-c", fn + "\n" + c_ + " >/dev/null"], capture_output=True, text=True,
                               env={**os.environ, "SRC": str(sp_), "HOST": "scanner.corp.example", "TENANT": "", "CLIENT": "",
                                    "WUSER": "n8web", "DBDIR": "/var/lib/n8web/db", "ENTRA": "0"}) for c_ in calls_]
    oks_ = len(calls_) == 2 and all(r_.returncode == 0 for r_ in res_)
    check(oks_, "install-sso.sh works from a folder with spaces (template paths quoted)"
          + ("" if oks_ else " – " + " | ".join(r_.stderr[-160:] for r_ in res_)))
    check(okr, "install-sso.sh renders both templates (with and without Entra), systemd @-sets kept, no placeholder left"
          + ("" if okr else " – " + " | ".join(e_[-200:] for _, _, e_ in rendered.values() if e_)))

    mig = (ROOT / "deploy" / "migrate-service-account.sh").read_text()
    check("--shell /usr/sbin/nologin" in mig and "--system" in mig and "sudo -l -U" in mig and "rm -" not in mig
          and "cp -a" in mig, "AP-06 service account: migration creates a nologin system account, refuses one with sudo, deletes nothing")

    shutil.rmtree(tmp, ignore_errors=True)
    print("Result:", "PASSED" if not fails else f"{fails} failures")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
