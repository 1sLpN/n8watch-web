"""SQLite: one file, WAL, owner-only permissions. Schema changes go through MIGRATIONS (append only)."""
from __future__ import annotations

import os
import sqlite3
from pathlib import Path

MIGRATIONS = [
    # 1 – delivery 1: imported runs, devices, findings
    """
    CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
    CREATE TABLE runs (
        id TEXT PRIMARY KEY,            -- folder name, e.g. 20261214-010000_full
        profile TEXT, started TEXT, finished TEXT, scanner TEXT,
        sha256 TEXT NOT NULL, imported_at TEXT NOT NULL,
        n_hosts INTEGER, exposure INTEGER, band TEXT, cov_checked INTEGER, cov_total INTEGER,
        n_open INTEGER, n_review INTEGER,
        score TEXT,                     -- scoring.score() as JSON (groups, model)
        blob BLOB NOT NULL              -- result.json, zlib – comparison/history need the full run
    );
    CREATE INDEX runs_started ON runs(profile, started);
    CREATE TABLE run_hosts (
        run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
        ip TEXT NOT NULL, device TEXT NOT NULL, name TEXT, source TEXT, os TEXT, ports TEXT,
        PRIMARY KEY (run_id, ip)
    );
    CREATE INDEX run_hosts_device ON run_hosts(device);
    CREATE TABLE findings (
        run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
        fid TEXT NOT NULL, status TEXT, note TEXT, method TEXT, v INTEGER,
        n_affected INTEGER, points INTEGER, calc TEXT, grp TEXT, severity TEXT,
        PRIMARY KEY (run_id, fid)
    );
    CREATE TABLE affected (
        run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
        fid TEXT NOT NULL, entry TEXT NOT NULL, ip TEXT, device TEXT NOT NULL
    );
    CREATE INDEX affected_run ON affected(run_id, fid);
    CREATE INDEX affected_device ON affected(device);
    CREATE TABLE devices (
        key TEXT PRIMARY KEY,           -- n:NAME (self-reported name) or ip:10.0.0.5 – same rule as n8watch
        name TEXT, source TEXT, os TEXT, last_ip TEXT, ips TEXT,
        first_seen TEXT, first_run TEXT, last_seen TEXT, last_run TEXT
    );
    """,
    # 2 – delivery 2: marks (reviewed / accepted risk) and the audit log
    """
    CREATE TABLE marks (
        id INTEGER PRIMARY KEY,
        fid TEXT NOT NULL,              -- finding ID or '*' (all findings of the device)
        device TEXT NOT NULL,           -- device key (n:NAME / ip:…) or '*' (all devices)
        kind TEXT NOT NULL CHECK (kind IN ('reviewed', 'accepted')),
        reason TEXT NOT NULL,
        owner TEXT,
        expires TEXT,                   -- YYYY-MM-DD, required for 'accepted'
        created_by TEXT NOT NULL, created_at TEXT NOT NULL,
        revoked_by TEXT, revoked_at TEXT, revoke_reason TEXT,
        CHECK (fid <> '*' OR device <> '*')
    );
    CREATE INDEX marks_fd ON marks(fid, device);
    CREATE TABLE audit (
        id INTEGER PRIMARY KEY, ts TEXT NOT NULL, user TEXT NOT NULL,
        action TEXT NOT NULL, object TEXT, details TEXT
    );
    CREATE INDEX audit_ts ON audit(ts);
    """,
    # 3 – delivery 3: scan jobs (web app queues, root worker runs n8watch)
    """
    CREATE TABLE jobs (
        id INTEGER PRIMARY KEY,
        kind TEXT NOT NULL,             -- recheck (targets + steps) | full (whole scope, all steps)
        targets TEXT NOT NULL,          -- JSON list of IPs/networks
        steps TEXT NOT NULL,            -- JSON list of n8watch steps
        note TEXT,
        created_by TEXT NOT NULL, created_at TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'queued',   -- queued | running | done | failed | cancelled | rejected
        started_at TEXT, finished_at TEXT, exit_code INTEGER,
        run_id TEXT, error TEXT, cancel INTEGER NOT NULL DEFAULT 0, pid INTEGER, log TEXT
    );
    CREATE INDEX jobs_status ON jobs(status, id);
    """,
    # 4 – retired devices (scrapped / decommissioned): out of the current state, the history stays
    """
    CREATE TABLE retired (
        id INTEGER PRIMARY KEY,
        device TEXT NOT NULL,           -- device key n:NAME / ip:…
        reason TEXT NOT NULL,
        created_by TEXT NOT NULL, created_at TEXT NOT NULL,
        revoked_by TEXT, revoked_at TEXT, revoke_reason TEXT   -- revoked by hand, or by the worker: seen again
    );
    CREATE INDEX retired_dev ON retired(device);
    """,
    # AUD-010 – stable identities (Entra tenant + object ID) with the display name last seen
    """
    CREATE TABLE identities (
        uid TEXT PRIMARY KEY,           -- entra:<tid>/<oid>, local:<name>, or the local user
        display TEXT NOT NULL,          -- UPN / name at the last sign-in: shown only, never used to decide
        last_seen TEXT NOT NULL
    );
    """,
    # AUD-011 – Entra sign-ins ended with "Sign out": their ID token no longer counts, even if presented again
    """
    CREATE TABLE revoked_sessions (
        session TEXT PRIMARY KEY,       -- hash of the sign-in (Identity.session)
        until INTEGER NOT NULL          -- end of its ID token (epoch); removed afterwards
    );
    """,
]


def connect(path: Path, readonly: bool = False) -> sqlite3.Connection:
    if readonly:
        if not path.exists():
            raise SystemExit(f"[-] database missing: {path} – run the import first")
        con = sqlite3.connect(f"file:{path}?mode=ro", uri=True, check_same_thread=False)
    else:
        path.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(path.parent, 0o700)
        new = not path.exists()
        if new:                                   # create with 0600 before SQLite writes anything
            os.close(os.open(path, os.O_CREAT | os.O_WRONLY, 0o600))
        con = sqlite3.connect(path, check_same_thread=False)
        con.execute("PRAGMA journal_mode=WAL")
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys=ON")
    con.execute("PRAGMA busy_timeout=5000")
    if not readonly:
        migrate(con)
    return con


def version(con: sqlite3.Connection) -> int:
    return con.execute("PRAGMA user_version").fetchone()[0]


def migrate(con: sqlite3.Connection) -> None:
    v = version(con)
    for i, sql in enumerate(MIGRATIONS[v:], start=v + 1):
        with con:
            con.executescript("BEGIN;" + sql + f"PRAGMA user_version={i};COMMIT;")


def backup(con: sqlite3.Connection, dest: Path) -> Path:
    """Consistent copy while the app runs (VACUUM INTO) – owner-only like the original."""
    dest = Path(dest)
    if dest.exists():
        raise SystemExit(f"[-] {dest} exists – not overwritten")
    con.execute("VACUUM INTO ?", (str(dest),))
    os.chmod(dest, 0o600)
    return dest
