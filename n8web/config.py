"""Settings of n8watch-web (config/web.yaml) and the link to the n8watch checkout.

n8watch stays the single source for checks, catalogue and scoring: its modules are imported from the
checkout (scripts/), nothing is copied. The interface is result.json in <output_dir>/runs/.
"""
from __future__ import annotations

import os
import pwd
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_FILE = ROOT / "config" / "web.yaml"
DEFAULTS = {
    "n8watch_dir": "",             # empty: /opt/n8watch (installed core) if present, else core/ of this repo
    "n8watch_config": "",          # empty: /etc/n8watch/scope.yaml, else /etc/nightwatch/scope.yaml
    "runs_dir": "",                # empty: <output_dir>/runs from the n8watch config
    "db": "~/.local/share/n8watch-web/n8web.db",   # outside the repo: holds hosts and findings
    "listen": "127.0.0.1",
    "port": 8088,
    "profiles": ["full"],          # which runs count for overview/trend; test runs are imported but kept apart
    "user": "",                    # auth local: name in marks and audit log; empty = the Linux user running serve
    "auth": "local",               # local (SSH tunnel, no sign-in) | signin (sign-in page; entra = signin with Entra ID only)
    "signin": {"entra": False, "accounts": False},   # auth signin: Microsoft button (Entra ID) and/or local accounts
    "entra": {"tenant_id": "", "client_id": ""},   # auth entra: the app registration (GUIDs)
    "trusted_proxies": ["loopback"],               # auth entra: who may hand in ID tokens (the local Apache)
    "audit_log": "~/.local/share/n8watch-web/audit.jsonl",   # copy of every audit entry, one JSON per line (for the SIEM)
    "siem": {},                    # AUD-008: {host, port, transport tcp|tls, ca} – every audit entry as syslog to the SIEM
    "mail": {},                    # worker.yaml only: mail server for the weekly reports (n8web/reports.py); empty = never sends
    "max_accept_days": 365,        # longest allowed risk acceptance
    "long_unseen_days": 30,        # hosts: "not seen for long" after this many days (they still count until retired)
    "archive": True,               # worker: weekly HTML snapshot of the current state + one HTML report per full run
    "archive_weekday": 0,          # 0 = Monday
    "archive_hour": 6,
    "scan_any_time": True,         # on-demand scans ignore the n8watch scan windows (n8watch run --force)
    "scan_steps": ["discovery", "tcp", "smb", "snmp", "ldap", "certipy", "mssql", "wpad", "egress"],
    "scan_max_addresses": 1024,    # most IP addresses per on-demand job
    "scan_timeout_min": {"recheck": 90, "full": 360},
    "allow_full_scan": True,       # "whole scope" button on the Scans page
    "web_config": "",              # worker: the console's web.yaml (default /etc/n8watch-web/web.yaml) – its scan limits apply too
    "source_url": "https://github.com/1sLpN/n8watch-web",   # AGPL-3.0 §13: where users get the source – set yours if you change the code
    "allowed_hosts": ["127.0.0.1", "localhost", "::1"],   # Host headers the app answers (add the SSO proxy name later)
    "max_body_kb": 256,            # larger requests: 413
    "max_queue": 10,               # active scan jobs at most
    "max_jobs_per_hour": 20,       # scan requests per user and hour
    "n8watch_cmd": [],             # tests only: replaces [python3, <n8watch>/scripts/n8watch.py]
}


def version() -> str:
    """Version of this release (file VERSION in the main folder, installed with the code); empty if it is missing."""
    try:
        v = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
    except (OSError, UnicodeDecodeError):
        return ""
    return v if re.fullmatch(r"\d+\.\d+\.\d+", v) else ""


def build() -> str:
    """Commit id this release was built from (file BUILD, written into the archive by tools/release.sh); empty for a git clone."""
    try:
        b = (ROOT / "BUILD").read_text(encoding="utf-8").strip()
    except (OSError, UnicodeDecodeError):
        return ""
    return b if re.fullmatch(r"[0-9a-f]{7,40}(-dev)?", b) else ""


def home() -> Path:
    """Home of the real user – also under sudo, so that ~ in the config does not become /root."""
    u = os.environ.get("SUDO_USER")
    if u and os.geteuid() == 0:
        try:
            return Path(pwd.getpwnam(u).pw_dir)
        except KeyError:
            pass
    return Path.home()


def _path(v: str, base: Path = ROOT) -> Path:
    v = str(v)
    if v.startswith("~"):
        v = str(home()) + v[1:]
    p = Path(v)
    return p if p.is_absolute() else (base / p)


def add_n8watch_path(cfg: dict) -> None:
    """Make the n8watch modules importable – appended, so they can never shadow a standard module. The root worker
    calls this only after the n8watch folder has passed the trust check."""
    scripts = str(cfg["n8watch_dir"] / "scripts")
    if scripts not in sys.path:
        sys.path.append(scripts)


def load(path: str | None = None, n8watch_path: bool = True) -> dict:
    p = Path(path) if path else DEFAULT_FILE
    cfg = dict(DEFAULTS)
    if p.exists():
        cfg.update(yaml.safe_load(p.read_text(encoding="utf-8")) or {})
        cfg["_file"] = str(p.resolve())
    elif path:
        raise SystemExit(f"[-] config not found: {p}")
    else:
        cfg["_file"] = ""
    if not cfg["n8watch_dir"]:
        cfg["n8watch_dir"] = "/opt/n8watch" if Path("/opt/n8watch/scripts/scoring.py").exists() else str(ROOT / "core")
    cfg["n8watch_dir"] = _path(cfg["n8watch_dir"]).resolve()
    cfg["db"] = _path(cfg["db"])
    cfg["audit_log"] = _path(cfg["audit_log"]) if cfg.get("audit_log") else None
    if not (cfg["n8watch_dir"] / "scripts" / "scoring.py").exists():
        raise SystemExit(f"[-] no n8watch checkout in {cfg['n8watch_dir']} (n8watch_dir in {p.name})")
    if n8watch_path:
        add_n8watch_path(cfg)
    return cfg


def user(cfg: dict) -> str:
    """Who is acting – until SSO (delivery 4) the configured name or the Linux user."""
    import getpass
    return str(cfg.get("user") or os.environ.get("SUDO_USER") or getpass.getuser())


def n8watch_cfg(cfg: dict) -> dict:
    """The n8watch config (scope.yaml) – for runs_dir, scoring overrides and the mitigation status.
    Only the importer needs it (usually root); the web app works from the database."""
    import n8watch  # noqa: E402  (n8watch/scripts)
    cand = [cfg["n8watch_config"]] if cfg.get("n8watch_config") else [n8watch.DEFAULT_CFG, n8watch.LEGACY_CFG]
    for c in cand:
        if c and Path(c).exists():
            return n8watch.load_cfg(str(c))
    return {}


def runs_dir(cfg: dict, ncfg: dict) -> Path:
    if cfg.get("runs_dir"):
        return _path(cfg["runs_dir"])
    if ncfg.get("output_dir"):
        return Path(ncfg["output_dir"]) / "runs"
    raise SystemExit("[-] runs folder unknown: set runs_dir in config/web.yaml or n8watch_config")


def catalog(cfg: dict) -> dict:
    """Finding catalogue, finding descriptions and mitigation catalogue from the n8watch checkout."""
    d = cfg["n8watch_dir"] / "catalog"
    import report  # noqa: E402  (n8watch – normalises old German keys)

    def y(name):
        try:
            return yaml.safe_load((d / name).read_text(encoding="utf-8")) or {}
        except OSError:
            return {}
    miti, _st = report._load_mitigations({})
    return {"findings": y("findings.yaml").get("findings", []), "info": report._load_info(), "mitigations": miti}
