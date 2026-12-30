"""Import n8watch runs (<runs_dir>/*/result.json) into SQLite – read-only on the n8watch side.

- Idempotent: a run whose result.json is unchanged (SHA-256) is skipped; a changed one (e.g. after
  `n8watch report --run all --reevaluate`) is replaced as a whole.
- Exposure score, device identity and affected-entry keys come from the n8watch modules
  (scoring, changes) – the same rules as in the HTML report.
- Runs that disappeared from the runs folder stay in the database (n8watch may clean up old folders).
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import zlib
from datetime import datetime, timezone
from pathlib import Path

NO_ADDR = ("AD: ", "SYSVOL: ")       # as in the core (changes.py): no address of the scan in these entries
IP_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")


class FS:
    """File access on the n8watch side (runs folder, mitigation status). The worker and a root import replace it with
    one that reads as root, while everything in the database folder is written with the owner's rights."""
    @staticmethod
    def run_dirs(runs_dir: Path) -> list[Path]:
        if not runs_dir.is_dir():
            raise SystemExit(f"[-] runs folder not found or not readable: {runs_dir} (sudo?)")
        return sorted(p for p in runs_dir.iterdir() if p.is_dir() and (p / "result.json").exists())

    @staticmethod
    def read(path: Path) -> bytes:
        return Path(path).read_bytes()

    @staticmethod
    def mitigations(ncfg: dict):
        import report  # noqa: E402  (n8watch – planning status of the mitigations)
        return report._load_mitigations(ncfg)


fs = FS()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def load_blob(b: bytes) -> dict:
    return json.loads(zlib.decompress(b))


def _ports(h: dict) -> list[str]:
    out = []
    def key(x):
        num, _, proto = str(x[0]).partition("/")
        return (proto, int(num) if num.isdigit() else 0, num)
    for p, i in sorted((h.get("ports") or {}).items(), key=key):
        i = i or {}
        if i.get("state", "open") != "open":
            continue
        out.append(" ".join(x for x in (p, i.get("service") or "", i.get("product") or "") if x))
    return out


def _run_hosts(data: dict) -> dict:
    """{ip: {device, name, source, os, ports}} – all devices of a run, incl. IPs that only occur in findings."""
    import changes  # n8watch (on sys.path after config.load)
    idn = changes.idents(data)
    names = {ip: changes._sname(n) for ip, (n, _q) in idn.items()}
    smb = ((data.get("nxc") or {}).get("smb")) or {}
    hosts = data.get("hosts") or {}
    out = {}
    for ip, (n, src) in idn.items():
        h = hosts.get(ip) or {}
        out[ip] = {"device": f"n:{names[ip]}" if names[ip] else f"ip:{ip}", "name": n, "source": src,
                   "os": (smb.get(ip) or {}).get("os") or h.get("os") or "", "ports": _ports(h)}
    for f in data.get("findings", []):
        for a in f.get("affected", []):
            m = None if a.startswith(NO_ADDR) else IP_RE.search(a)       # text from AD and files is not an address of the scan
            if m and m.group(1) not in out:
                out[m.group(1)] = {"device": f"ip:{m.group(1)}", "name": "", "source": "", "os": "", "ports": []}
    return out


def import_run(con, run_dir: Path, catalog: dict, ncfg: dict, force: bool = False) -> str:
    """-> 'new' | 'updated' | 'unchanged' | 'skipped: …'"""
    import changes  # n8watch
    import scoring  # n8watch
    f = run_dir / "result.json"
    raw = fs.read(f)
    sha = hashlib.sha256(raw).hexdigest()
    rid = run_dir.name
    old = con.execute("SELECT sha256 FROM runs WHERE id=?", (rid,)).fetchone()
    if old and old["sha256"] == sha and not force:
        return "unchanged"
    try:
        data = json.loads(raw)
    except ValueError as ex:
        return f"skipped: result.json unreadable ({ex})"
    if not isinstance(data.get("findings"), list):
        return "skipped: no findings (run aborted?)"
    data.pop("_dir", None)
    sc = scoring.score(data["findings"], {"findings": catalog["findings"]}, ncfg)
    hosts = _run_hosts(data)
    names = {ip: (h["device"][2:] if h["device"].startswith("n:") else "") for ip, h in hosts.items()}
    st = [x.get("status") for x in data["findings"]]
    with con:
        con.execute("DELETE FROM runs WHERE id=?", (rid,))
        con.execute(
            "INSERT INTO runs (id, profile, started, finished, scanner, sha256, imported_at, n_hosts, exposure, band,"
            " cov_checked, cov_total, n_open, n_review, score, blob) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (rid, data.get("profile") or rid.rsplit("_", 1)[-1], str(data.get("started") or ""),
             str(data.get("finished") or ""), data.get("scanner") or "", sha, _now(), len(hosts),
             sc["overall"], sc["band"], sc["coverage"]["checked"], sc["coverage"]["total"],
             st.count("OPEN"), st.count("REVIEW"),
             json.dumps({k: sc[k] for k in ("groups", "aggregation", "worst", "incomplete")}),
             zlib.compress(raw, 6)))
        con.executemany("INSERT INTO run_hosts VALUES (?,?,?,?,?,?,?)",
                        [(rid, ip, h["device"], h["name"], h["source"], h["os"], json.dumps(h["ports"]))
                         for ip, h in hosts.items()])
        for x in data["findings"]:
            p = sc["findings"].get(x["id"]) or {}
            con.execute("INSERT OR REPLACE INTO findings VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                        (rid, x["id"], x.get("status"), x.get("note") or "", x.get("method") or "", int(x.get("v", 1)),
                         len(x.get("affected") or []), p.get("points", 0), p.get("calc", ""),
                         p.get("group", ""), p.get("severity", "")))
            rows = []
            for a in sorted(set(x.get("affected") or [])):
                m = None if a.startswith(NO_ADDR) else IP_RE.search(a)
                rows.append((rid, x["id"], a, m.group(1) if m else "", changes._key(a, names)))
            con.executemany("INSERT INTO affected VALUES (?,?,?,?,?)", rows)
    return "updated" if old else "new"


def rebuild_devices(con) -> int:
    """Device table from all imported runs (oldest first): first/last seen, IPs, latest name and OS."""
    dev: dict = {}
    for r in con.execute("SELECT h.*, r.started FROM run_hosts h JOIN runs r ON r.id=h.run_id "
                         "ORDER BY r.started, r.id"):
        d = dev.setdefault(r["device"], {"first_seen": r["started"][:10], "first_run": r["run_id"], "ips": []})
        d.update(last_seen=r["started"][:10], last_run=r["run_id"], last_ip=r["ip"])
        d["name"] = r["name"] or d.get("name", "")
        d["source"] = r["source"] or d.get("source", "")
        d["os"] = r["os"] or d.get("os", "")
        if r["ip"] not in d["ips"]:
            d["ips"] = (d["ips"] + [r["ip"]])[-8:]
    with con:
        con.execute("DELETE FROM devices")
        con.executemany("INSERT INTO devices VALUES (?,?,?,?,?,?,?,?,?,?)",
                        [(k, d.get("name", ""), d.get("source", ""), d.get("os", ""), d["last_ip"], json.dumps(d["ips"]),
                          d["first_seen"], d["first_run"], d["last_seen"], d["last_run"]) for k, d in dev.items()])
    return len(dev)


def set_meta(con, **kv) -> None:
    with con:
        for k, v in kv.items():
            con.execute("INSERT OR REPLACE INTO meta VALUES (?,?)", (k, json.dumps(v, default=str)))


def run_import(con, runs_dir: Path, catalog: dict, ncfg: dict, force: bool = False, log=print) -> dict:
    counts: dict = {}
    failed: dict = {}
    for d in fs.run_dirs(runs_dir):
        # one broken run folder must never block the import of the newer ones
        try:
            res = import_run(con, d, catalog, ncfg, force)
        except PermissionError:
            res = "skipped: no permission (sudo?)"
        except Exception as ex:  # noqa: BLE001 – unexpected content of one result.json
            res = f"skipped: import error ({type(ex).__name__}: {str(ex)[:160]})"
        counts[res.split(":")[0]] = counts.get(res.split(":")[0], 0) + 1
        if res.startswith("skipped"):
            failed[d.name] = res.split(":", 1)[1].strip()
        if res != "unchanged":
            log(f"  {d.name:32} {res}")
    n = rebuild_devices(con)
    _cat, status = fs.mitigations(ncfg)
    _write_status(con, status)
    set_meta(con, last_import=_now(), import_id=secrets.token_hex(8), runs_dir=str(runs_dir), mitigation_status=status, import_skipped=failed,
             scoring=(ncfg or {}).get("scoring") or {}, project=(ncfg or {}).get("project") or "",
             scope={k: (ncfg.get("scope") or {}).get(k) or [] for k in ("include", "exclude")} if ncfg else
             (json.loads(con.execute("SELECT value FROM meta WHERE key='scope'").fetchone()[0])
              if con.execute("SELECT 1 FROM meta WHERE key='scope'").fetchone() else {}))
    counts["devices"] = n
    return counts


def status_file(db_path: Path) -> Path:
    """Copy of the mitigation planning status next to the database – the web app (normal user) cannot read /etc."""
    return Path(db_path).parent / "mitigations-status.yaml"


def _write_status(con, status: dict) -> None:
    import yaml
    db_file = Path(con.execute("PRAGMA database_list").fetchone()[2])
    p = status_file(db_file)
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        yaml.safe_dump(status or {}, fh, allow_unicode=True, sort_keys=True)


def chown_to_sudo_user(path: Path) -> None:
    """Import runs as root (runs are root-only), the web app as the normal user: hand the DB over."""
    uid, gid = os.environ.get("SUDO_UID"), os.environ.get("SUDO_GID")
    if os.geteuid() != 0 or not uid:
        return
    for p in [path.parent, path, Path(str(path) + "-wal"), Path(str(path) + "-shm"), status_file(path)]:
        if p.exists():
            os.chown(p, int(uid), int(gid))
