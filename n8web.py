#!/usr/bin/env python3
"""n8watch-web – web console for n8watch runs (delivery 1: import + read-only UI).

  sudo ./n8web.py import            import new/changed runs from the n8watch runs folder (root: runs are root-only)
  ./n8web.py serve                  web UI on http://127.0.0.1:8088 (read-only, as normal user)
  ./n8web.py status                 database summary
  ./n8web.py backup <file>          consistent copy of the database (VACUUM INTO)
  sudo ./n8web.py worker            run queued scans, import new runs automatically (or the systemd unit)

Options: -c config/web.yaml (default), import --runs-dir DIR --force
"""
from __future__ import annotations

import argparse
import ipaddress
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from n8web import config, db  # noqa: E402


def _privs(cfg):
    """Root commands: database folder only with its owner's rights, root only to read the n8watch side."""
    from n8web import importer, jobs, marks, privs
    if os.geteuid() != 0:
        return None
    marks.QUEUE_ONLY = True                 # events for the SIEM are queued, the worker sends them
    pv = privs.enter(cfg)
    importer.fs = jobs.RootFS(pv)
    return pv


def cmd_import(cfg, a) -> int:
    from contextlib import nullcontext
    from n8web import importer
    pv = _privs(cfg)
    ncfg = {}
    try:
        with (pv.root() if pv else nullcontext()):
            ncfg = config.n8watch_cfg(cfg)
    except PermissionError:
        print("[!] n8watch config not readable – scoring defaults are used (run with sudo)")
    rdir = Path(a.runs_dir).expanduser() if a.runs_dir else config.runs_dir(cfg, ncfg)
    cat = config.catalog(cfg)
    con = db.connect(cfg["db"])
    print(f"[*] import {rdir} -> {cfg['db']}")
    c = importer.run_import(con, rdir, cat, ncfg, force=a.force)
    from n8web import retired
    for k in retired.lift_seen(con, cfg):
        print(f"[+] {k} seen again – no longer retired")
    con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    con.close()
    print("[+] " + ", ".join(f"{k}: {v}" for k, v in c.items()))
    return 0


def cmd_serve(cfg, a) -> int:
    import uvicorn
    from n8web.web import create_app
    host = a.host or cfg["listen"]
    port = int(a.port or cfg["port"])
    if not ipaddress.ip_address(host).is_loopback and not a.allow_remote:
        print(f"[-] {host} is not a loopback address. Delivery 1 has no login – bind to 127.0.0.1 and use an SSH "
              "tunnel, or pass --allow-remote if a reverse proxy with SSO is in front.")
        return 2
    if os.geteuid() == 0:
        print("[-] the web app never runs as root – start it as your normal user")
        return 2
    print(f"[*] n8watch-web on http://{host}:{port}  (read-only, db {cfg['db']})")
    uvicorn.run(create_app(cfg), host=host, port=port, log_level="warning", proxy_headers=False, server_header=False)
    return 0


def cmd_worker(cfg, a) -> int:
    from n8web import jobs
    if a.allow_unprotected_paths and os.environ.get("INVOCATION_ID"):
        print("[-] --allow-unprotected-paths is for manual lab runs only, not for the systemd service")
        return 2
    try:
        return jobs.worker(cfg, once=a.once, unsafe_ok=a.allow_unprotected_paths)
    except KeyboardInterrupt:
        return 0


def cmd_mail(cfg, a) -> int:
    """Test the mail setup (setup.sh → Optional setup → mail setup)."""
    from n8web import jobs, reports
    if os.geteuid() == 0:
        bad = jobs.trust_problems(cfg)
        if bad:
            print("[-] refusing to run as root: code or configuration can be changed by other users\n    " + "\n    ".join(bad[:20]))
            return 3
        config.add_n8watch_path(cfg)
    try:
        res = reports.check(cfg, a.to, a.other or "")
    except Exception as ex:  # noqa: BLE001 – shown as text, the settings are the administrator's own
        res = [("fail", str(ex) if isinstance(ex, reports.ReportError) else f"{type(ex).__name__}: {ex}")]
    for st, text in res:
        print({"ok": "[+] ", "fail": "[-] ", "note": "[!] "}[st] + text)
    return 1 if any(st == "fail" for st, _t in res) else 0


def cmd_archive(cfg, a) -> int:
    """Write the HTML archive now: missing run reports + this week's snapshot of the current state."""
    from n8web import jobs
    _privs(cfg)
    out = jobs.archive(cfg, force=True)
    print("\n".join(f"[+] {p}" for p in out) or "[*] archive is complete – nothing to write")
    return 0


def cmd_status(cfg, a) -> int:
    con = db.connect(cfg["db"], readonly=True)
    n = {t: con.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0] for t in ("runs", "devices", "findings", "affected")}
    last = con.execute("SELECT id, started, exposure, band FROM runs ORDER BY started DESC LIMIT 1").fetchone()
    imp = con.execute("SELECT value FROM meta WHERE key='last_import'").fetchone()
    print(f"database:    {cfg['db']}  (schema v{db.version(con)}, {cfg['db'].stat().st_size // 1024} KiB)")
    print("rows:        " + ", ".join(f"{k} {v}" for k, v in n.items()))
    if last:
        print(f"latest run:  {last['id']}  exposure {last['exposure']} ({last['band']})")
    if imp:
        print(f"last import: {imp['value'].strip(chr(34))}")
    return 0


def cmd_backup(cfg, a) -> int:
    con = db.connect(cfg["db"], readonly=True)
    print(f"[+] {db.backup(con, Path(a.dest).expanduser())}")
    return 0


def cmd_user(cfg, a) -> int:
    """Local accounts for the sign-in page (password + TOTP) – managed only here on the server."""
    import getpass
    import shutil
    import subprocess
    from n8web import accounts as AC
    path = AC.store_path(cfg)
    owner = path.parent.stat().st_uid if path.parent.exists() else None
    if os.geteuid() == 0 and not owner:
        print(f"[-] never as root: {path.parent} must belong to the web user – run this command as that user (sudo -u <web-user> …)")
        return 1
    if owner is not None and os.geteuid() != owner:
        import pwd
        print(f"[-] run as the owner of the database: sudo -u {pwd.getpwuid(owner).pw_name} python3 -I {' '.join(sys.argv)}")
        return 1
    if a.action == "list":
        users = AC.list_users(path)

        def plain(s) -> str:               # the file belongs to the web user, the terminal often to root
            return "".join(c if c.isprintable() else "?" for c in str(s))[:40]
        for u in users:
            print(f"{plain(u['name']):<20} {plain(u['role']):<9} sessions {u['sessions']}  failed {u['fails']}"
                  f"{'  LOCKED' if u['locked'] else ''}")
        if not users:
            print("no local accounts")
        return 0
    if not a.name:
        print("[-] name missing")
        return 2
    if a.action == "remove":
        print("[+] removed, sessions ended" if AC.remove_user(path, a.name) else "[-] no such account")
        return 0
    if a.action == "unlock":
        print("[+] unlocked" if AC.unlock_user(path, a.name) else "[-] no such account")
        return 0
    if a.action == "role":
        if not a.role:
            print(f"[-] --role {'|'.join(AC.ROLES)}")
            return 2
        print(f"[+] {a.name} is now {a.role}" if AC.set_role(path, a.name, a.role) else "[-] no such account")
        return 0
    # add (or reset): new password and new authenticator; ends the account's sessions
    role = a.role or "viewer"
    if not AC.NAME_RE.fullmatch(a.name) or role not in AC.ROLES:
        print(f"[-] name: lower case letters, digits, . _ - (2-32); role: {', '.join(AC.ROLES)}")
        return 2
    new = a.name not in {u["name"] for u in AC.list_users(path)}
    if not new and input(f"{a.name} exists – new password and authenticator? [y/N] ").lower() != "y":
        return 1
    pw = getpass.getpass(f"Password for {a.name} (at least {AC.MIN_PW} characters): ")
    if AC.password_problem(pw):
        print(f"[-] password: {AC.password_problem(pw)}")
        return 2
    if getpass.getpass("Repeat: ") != pw:
        print("[-] passwords differ")
        return 2
    secret = AC.new_totp_secret()
    uri = AC.otpauth_uri(f"{a.name}@{os.uname().nodename}", secret)
    print("\nAdd this to the authenticator app (QR code or key):\n")
    shown = False
    if shutil.which("qrencode"):
        # through stdin: arguments are visible to every user of the machine
        shown = subprocess.run(["qrencode", "-t", "ansiutf8"], input=uri.encode()).returncode == 0
    if not shown:
        try:
            import qrcode
            q = qrcode.QRCode(border=2)
            q.add_data(uri)
            q.print_ascii(invert=True)
        except ImportError:
            print("  (no QR code here: sudo apt install qrencode)")
    print(f"  key:  {' '.join(secret[i:i + 4] for i in range(0, len(secret), 4))}")
    print("  type: time-based, SHA1, 6 digits, 30 seconds\n")
    for _ in range(3):
        if AC.totp_step(secret, input("Current code from the app (to confirm): "), 0):
            if new and Path(cfg["db"]).exists():
                from n8web import views
                con = db.connect(cfg["db"])
                views.retire_private(con, f"local:{a.name}")
                con.close()
            AC.add_user(path, a.name, pw, secret, role)
            print(f"[+] local account {a.name} ready, role {role}")
            return 0
        print("[-] code does not match – check the clock on the phone")
    print("[-] not saved")
    return 1


def main() -> int:
    ap = argparse.ArgumentParser(description="n8watch-web")
    ap.add_argument("-c", "--config", help="config file (default: config/web.yaml)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("import", help="import runs into the database")
    p.add_argument("--runs-dir", help="runs folder (overrides the config)")
    p.add_argument("--force", action="store_true", help="re-import unchanged runs too")
    p = sub.add_parser("serve", help="start the web UI")
    p.add_argument("--host")
    p.add_argument("--port")
    p.add_argument("--allow-remote", action="store_true", help="allow a non-loopback address (only behind SSO)")
    p = sub.add_parser("worker", help="run queued scans and auto-import new runs (root)")
    p.add_argument("--once", action="store_true", help="process the queue once and exit")
    p.add_argument("--allow-unprotected-paths", action="store_true",
                   help="lab only: start even if code/config can be changed by other users (never in the service)")
    sub.add_parser("archive", help="write the HTML archive now (run reports + this week's current state)")
    sub.add_parser("status", help="database summary")
    p = sub.add_parser("mail", help="test the mail setup: send a test e-mail (root, with -c /etc/n8watch-web/worker.yaml)")
    p.add_argument("--to", action="append", required=True, help="recipient, only in the allowed domains")
    p.add_argument("--other", help="Microsoft 365: a second mailbox – shows that the app cannot send as it")
    p = sub.add_parser("backup", help="copy the database")
    p.add_argument("dest")
    p = sub.add_parser("user", help="local accounts for the sign-in page (password + authenticator app)")
    p.add_argument("action", choices=["add", "list", "role", "remove", "unlock"])
    p.add_argument("name", nargs="?")
    p.add_argument("--role", choices=["viewer", "analyst", "operator"])
    a = ap.parse_args()
    # the root worker checks the n8watch folder before anything from it may be imported (privs.root_problems)
    cfg = config.load(a.config, n8watch_path=not (a.cmd in ("worker", "mail") and os.geteuid() == 0))
    return {"import": cmd_import, "serve": cmd_serve, "status": cmd_status, "backup": cmd_backup,
            "worker": cmd_worker, "mail": cmd_mail, "archive": cmd_archive, "user": cmd_user}[a.cmd](cfg, a)


if __name__ == "__main__":
    sys.exit(main())
