"""Scans on demand: the web app queues a job, the worker (root) runs n8watch and imports the result.

Separation: the web app runs as a normal user and can only write a row into `jobs`. The worker re-validates
every job against the real n8watch scope before it runs `n8watch.py run --target … --only …` (or `--checks …` for a scan
profile) – n8watch itself checks the scope a third time. One job at a time (n8watch has its own lock as well).
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import signal
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

ORDER = ["listen", "discovery", "tcp", "udp", "smb", "snmp", "ldap", "certipy", "mssql", "wpad", "egress"]
ACTIVE = ("queued", "running")


class JobError(ValueError):
    pass


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def steps_for(fids) -> list[str]:
    """Scan steps that check these findings again on single hosts."""
    import selection  # n8watch
    return selection.steps(fids, hosts=True)


def parse_targets(text: str, names: dict | None = None) -> list[str]:
    """Targets from free text: IPs, CIDR networks, or host names known to the console (-> their current IP)."""
    out = []
    for tok in re.split(r"[\s,;]+", text or ""):
        tok = tok.strip()
        if not tok:
            continue
        try:
            n = ipaddress.ip_network(tok, strict=False)
            out.append(str(n.network_address) if n.num_addresses == 1 else str(n))
            continue
        except ValueError:
            pass
        ip = (names or {}).get(tok.upper())
        if not ip:
            raise JobError(f"unknown target: {tok} (use IP, network or a known host name)")
        out.append(ip)
    return list(dict.fromkeys(out))


WEB_CONFIG = "/etc/n8watch-web/web.yaml"
LIMIT_KEYS = ("scan_steps", "scan_max_addresses", "allow_full_scan", "scan_any_time", "scan_timeout_min")


def effective_limits(cfg: dict, web_cfg: dict | None) -> dict:
    """The worker checks a job against its own settings AND the console's (web.yaml): always the stricter value.
    So the console's limits hold on the worker too, and a changed web.yaml can only tighten, never widen them."""
    out = dict(cfg)
    w = web_cfg or {}
    if "scan_steps" in w:
        out["scan_steps"] = [x for x in (cfg.get("scan_steps") or []) if x in set(w.get("scan_steps") or [])]
    if w.get("scan_max_addresses"):
        out["scan_max_addresses"] = min(int(cfg.get("scan_max_addresses") or 1024), int(w["scan_max_addresses"]))
    if "allow_full_scan" in w:
        out["allow_full_scan"] = bool(cfg.get("allow_full_scan", True)) and bool(w.get("allow_full_scan"))
    if "scan_any_time" in w:
        out["scan_any_time"] = bool(cfg.get("scan_any_time", True)) and bool(w.get("scan_any_time"))
    if isinstance(w.get("scan_timeout_min"), dict):
        mine = dict(cfg.get("scan_timeout_min") or {})
        out["scan_timeout_min"] = {k: min(int(mine.get(k, v)), int(v)) for k, v in w["scan_timeout_min"].items()} | \
            {k: v for k, v in mine.items() if k not in w["scan_timeout_min"]}
    return out


def web_limits(cfg: dict) -> dict | None:
    """The console's scan settings from web.yaml (path: web_config in worker.yaml). None if there is none."""
    import yaml
    path = Path(str(cfg.get("web_config") or WEB_CONFIG)).expanduser()
    try:
        with open(path, encoding="utf-8") as fh:
            d = yaml.safe_load(fh) or {}
    except FileNotFoundError:
        return None
    except (OSError, yaml.YAMLError) as ex:
        raise JobError(f"console settings not readable ({path}: {ex}) – job refused") from ex
    return {k: d[k] for k in LIMIT_KEYS if isinstance(d, dict) and k in d}


def validate(targets: list[str], steps: list[str], scope: dict, cfg: dict, kind: str = "recheck", checks=None) -> None:
    allowed = set(cfg.get("scan_steps") or [])
    if kind not in ("recheck", "full", "profile"):
        raise JobError(f"unknown kind of scan: {kind}")
    if kind == "full" or (kind == "profile" and not targets):
        if not cfg.get("allow_full_scan", True):
            raise JobError("full scans on demand are disabled" if kind == "full" else
                           "scans of the whole scope on demand are disabled – choose hosts or networks for this profile")
        return
    if not targets:
        raise JobError("no target")
    if not steps:
        raise JobError("no step selected")
    bad = [s for s in steps if s not in allowed]
    if bad and kind == "profile":
        import selection  # n8watch
        need = [f for f in checks or [] if set(selection.NEEDS.get(f, ())) & set(bad)]
        raise JobError(f"{', '.join(need)}: needs the step {', '.join(bad)}, which is not allowed for single hosts "
                       "(scan_steps) – leave it out or scan the whole scope")
    if bad:
        raise JobError(f"step not allowed on demand: {', '.join(bad)}")
    inc = [ipaddress.ip_network(n, strict=False) for n in (scope or {}).get("include") or []]
    exc = [ipaddress.ip_network(n, strict=False) for n in (scope or {}).get("exclude") or []]
    if not inc:
        raise JobError("scope unknown – run an import first")
    total = 0
    for t in targets:
        n = ipaddress.ip_network(t, strict=False)
        if not any(n.version == i.version and n.subnet_of(i) for i in inc):
            raise JobError(f"outside the scope: {t}")
        if any(n.version == x.version and n.subnet_of(x) for x in exc):
            raise JobError(f"excluded from the scope: {t}")
        total += n.num_addresses
    if total > int(cfg.get("scan_max_addresses") or 1024):
        raise JobError(f"too many addresses ({total}, at most {cfg.get('scan_max_addresses') or 1024})")


def queue(con, cfg: dict, user: str, kind: str, targets: list[str], steps: list[str], note: str, scope: dict,
          prof: dict | None = None) -> int:
    from . import marks
    steps = [s for s in ORDER if s in set(steps)]
    checks = (prof or {}).get("checks")
    validate(targets, steps, scope, cfg, kind, checks)
    with con:
        active = con.execute("SELECT COUNT(*) FROM jobs WHERE status IN ('queued','running')").fetchone()[0]
        if active >= int(cfg.get("max_queue") or 10):
            raise JobError(f"queue full ({active} active jobs) – wait or cancel one")
        recent = con.execute("SELECT COUNT(*) FROM jobs WHERE created_by=? AND created_at>?",
                             (user, (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat(timespec="seconds"))).fetchone()[0]
        if recent >= int(cfg.get("max_jobs_per_hour") or 20):
            raise JobError(f"too many scan requests ({recent} in the last hour) – try again later")
        dup = con.execute("SELECT id FROM jobs WHERE status IN ('queued','running') AND kind=? AND targets=? AND steps=?"
                          " AND profile_id IS ?",
                          (kind, json.dumps(targets), json.dumps(steps), (prof or {}).get("id"))).fetchone()
        if dup:
            raise JobError(f"the same scan is already queued (job #{dup['id']})")
        cur = con.execute("INSERT INTO jobs (kind, targets, steps, note, created_by, created_at, profile_id, label, checks) "
                          "VALUES (?,?,?,?,?,?,?,?,?)",
                          (kind, json.dumps(targets), json.dumps(steps), (note or "")[:300], user, _now(),
                           prof["id"] if prof else None, prof["name"] if prof else None, json.dumps(checks) if prof else None))
        jid = cur.lastrowid
        if prof:
            con.execute("UPDATE profiles SET last_queued=? WHERE id=?", (_now(), prof["id"]))
        marks.audit(con, cfg, user, "scan.request", f"job #{jid}",
                    {"job": jid, "kind": kind, "targets": targets, "steps": steps, "note": note or "",
                     **({"profile": prof["name"], "checks": checks} if prof else {})})
    return jid


def queue_profile(con, cfg: dict, user: str, prof: dict, note: str, scope: dict) -> int:
    """Queue a scan profile: its checks that are switched on now; the worker works the steps out again itself."""
    import selection  # n8watch
    from . import checksel
    off = set(selection.MANUAL) | set(checksel.state(con, prof["checks"])["off"])
    checks = [f for f in prof["checks"] if f not in off]
    if not checks:
        raise JobError(f"all checks of “{prof['name']}” are switched off")
    return queue(con, cfg, user, "profile", prof["targets"], selection.steps(checks, hosts=bool(prof["targets"])), note, scope, prof)


def cancel(con, cfg: dict, user: str, jid: int) -> str:
    from . import marks
    with con:
        j = con.execute("SELECT * FROM jobs WHERE id=?", (jid,)).fetchone()
        if not j or j["status"] not in ACTIVE:
            raise JobError("job not active")
        if j["status"] == "queued":
            con.execute("UPDATE jobs SET status='cancelled', finished_at=?, error=? WHERE id=?", (_now(), f"cancelled by {user}", jid))
        else:
            con.execute("UPDATE jobs SET cancel=1 WHERE id=?", (jid,))
        marks.audit(con, cfg, user, "scan.cancel", f"job #{jid}", {"job": jid, "status": j["status"]})
    return j["status"]


# ---- worker ----------------------------------------------------------------------------------------
def _fix_owner(cfg: dict) -> None:
    """Kept for compatibility: with privilege separation (privs.py) every file in the database folder is created by
    its owner, so nothing needs to be handed over any more (and root never chowns paths in a user folder)."""
    return None


class RootFS:
    """importer.FS that reads the root-only n8watch side as root – files only, nothing is written as root."""
    def __init__(self, privs):
        self.p = privs

    def run_dirs(self, runs_dir):
        from .importer import FS
        with self.p.root():
            return FS.run_dirs(runs_dir)

    def read(self, path):
        with self.p.root():
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
            with os.fdopen(fd, "rb") as fh:
                return fh.read()

    def mitigations(self, ncfg):
        from .importer import FS
        with self.p.root():
            return FS.mitigations(ncfg)


SAFE_ENV = {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/root/.local/bin",
            "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "HOME": "/root", "PYTHONUNBUFFERED": "1", "NO_COLOR": "1",
            "N8WATCH_STRICT": "1"}


def trust_problems(cfg: dict) -> list[str]:
    """Kept for callers: the check lives in privs.py and imports nothing from the n8watch folder."""
    from . import config, privs
    return privs.root_problems(cfg, config.ROOT)


def command(cfg: dict, job: dict) -> list[str]:
    base = list(cfg.get("n8watch_cmd") or [sys.executable, "-I", str(Path(cfg["n8watch_dir"]) / "scripts" / "n8watch.py")])
    if cfg.get("n8watch_config"):
        base += ["--config", str(cfg["n8watch_config"])]
    cmd = base + ["run"]
    if job["kind"] == "profile":
        cmd += ["--checks", *json.loads(job["checks"]), "--label", job["label"]]
        if json.loads(job["targets"]):
            cmd += ["--target", *json.loads(job["targets"])]
    elif job["kind"] != "full":
        cmd += ["--only", *json.loads(job["steps"]), "--target", *json.loads(job["targets"])]
    if cfg.get("scan_any_time", True) and job["created_by"] != "schedule":     # scheduled: only inside the scan windows
        cmd.append("--force")
    return cmd


RESULT_RE = re.compile(r"(?:result:|Result)\s+(\S+result\.json)")
OUTPUT_RE = re.compile(r"^\s*Output\s+(/\S+)\s*$", re.M)          # header of the core: "Output   <run folder>"
ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")



# ---- AUD-003: a job and everything it starts is stopped as one unit -----------------------------------------
# With systemd (production) every job runs in its own transient scope (own cgroup): stopping the scope reaches every
# process the scan started, also tools in their own sessions or process groups. Without systemd (tests, containers)
# the worker is a child subreaper: orphans stay below it, and the whole process tree is frozen, then stopped.
# A job counts as cancelled only after no process of it is left; only then are its runtime secrets removed.
JOB_UNIT = "n8web-job-{jid}"
_SYSTEMD: dict = {}


def systemd_ok(cfg: dict) -> bool:
    if cfg.get("job_isolation") == "process":                 # forced fallback (self-test)
        return False
    if "ok" not in _SYSTEMD:
        _SYSTEMD["ok"] = (os.getuid() == 0 and os.path.isdir("/run/systemd/system")      # real uid: root worker
                          and bool(_which("systemd-run")) and bool(_which("systemctl")))
    return _SYSTEMD["ok"]


def _which(name: str) -> str | None:
    for d in ("/usr/bin", "/bin", "/usr/sbin", "/sbin"):
        if os.access(f"{d}/{name}", os.X_OK):
            return f"{d}/{name}"
    return None


def scope_cmd(jid: int, cmd: list[str]) -> tuple[str, list[str]]:
    """systemd-run execs the command itself inside the new scope (same PID, same stdout)."""
    unit = JOB_UNIT.format(jid=jid) + f"-{os.urandom(3).hex()}"
    return unit, [_which("systemd-run") or "systemd-run", "--scope", "--quiet", "--collect", f"--unit={unit}",
                  "--property=KillMode=control-group", "--property=SendSIGKILL=yes", "--property=TimeoutStopSec=20",
                  "--description=n8watch-web scan job", "--", *cmd]


def _systemctl(*a: str) -> tuple[int, str]:
    """-> (exit code, stdout); 127 if systemctl is missing or does not answer."""
    try:
        r = subprocess.run([_which("systemctl") or "systemctl", *a], stdin=subprocess.DEVNULL, capture_output=True,
                           text=True, timeout=60)
        return r.returncode, r.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return 127, ""


SCHEDULE_UNITS = ("discovery", "full", "report")     # timers that n8watch install-schedule creates (n8watch-<name>)


def _unix(v: str) -> str | None:
    """systemctl show --timestamp=unix value ('@1797843128') -> ISO time (UTC); empty/0 -> None."""
    v = (v or "").strip().lstrip("@")
    if not v.isdigit() or int(v) == 0:
        return None
    return datetime.fromtimestamp(int(v), timezone.utc).isoformat()


def parse_schedule(show: str) -> list[dict]:
    """Output of `systemctl show --timestamp=unix -p Id,… <timers and services>` (blocks separated by empty lines)
    -> [{name, next, last, running, since}] for the n8watch timers that exist. The services are Type=oneshot: while
    they run they are "activating", ActiveEnterTimestamp is never set – InactiveExitTimestamp is the start."""
    units: dict = {}
    for block in show.strip().split("\n\n"):
        kv = dict(ln.split("=", 1) for ln in block.splitlines() if "=" in ln)
        uid = kv.get("Id", "")
        if uid.startswith("n8watch-"):
            units[uid] = kv
    out = []
    for name in SCHEDULE_UNITS:
        t = units.get(f"n8watch-{name}.timer") or {}
        if t.get("LoadState") != "loaded":
            continue
        sv = units.get(f"n8watch-{name}.service") or {}
        running = sv.get("ActiveState") in ("active", "activating", "deactivating")
        out.append({"name": name, "enabled": t.get("UnitFileState") == "enabled",
                    "next": _unix(t.get("NextElapseUSecRealtime", "")), "last": _unix(t.get("LastTriggerUSec", "")),
                    "running": running, "since": _unix(sv.get("InactiveExitTimestamp", "")) if running else None})
    return out


def schedule_tick(con, log=print) -> None:
    """Read the state of the n8watch timers from systemd (read only) and keep it for the Scans page."""
    units = [f"n8watch-{n}.{k}" for n in SCHEDULE_UNITS for k in ("timer", "service")]
    rc, txt = _systemctl("show", "--timestamp=unix", "-p",
                         "Id,LoadState,UnitFileState,ActiveState,NextElapseUSecRealtime,LastTriggerUSec,InactiveExitTimestamp",
                         *units)
    val = {"checked": _now(), "available": rc == 0, "timers": parse_schedule(txt) if rc == 0 else []}
    with con:
        con.execute("INSERT OR REPLACE INTO meta VALUES ('schedule', ?)", (json.dumps(val),))


CGROUP_ROOTS = ("/sys/fs/cgroup", "/sys/fs/cgroup/unified", "/sys/fs/cgroup/systemd")


def unit_cgroup(unit: str) -> tuple[str, str]:
    """-> (state, cgroup path) from systemd itself: state "gone" (unit no longer loaded – removed once empty),
    "active"/"inactive"/… or "unknown" (systemctl failed)."""
    rc, out = _systemctl("show", "-p", "LoadState", "-p", "ActiveState", "-p", "ControlGroup", f"{unit}.scope")
    if rc != 0:
        return "unknown", ""
    v = dict(ln.split("=", 1) for ln in out.splitlines() if "=" in ln)
    if v.get("LoadState") == "not-found":
        return "gone", ""
    return v.get("ActiveState") or "unknown", v.get("ControlGroup", "")


def _cg_pids(cg: str) -> list[int] | None:
    """PIDs in the cgroup (systemd's own path), or None if it cannot be read."""
    if not cg.startswith("/") or ".." in cg:
        return None
    for root in CGROUP_ROOTS:
        f = Path(root + cg) / "cgroup.procs"
        try:
            return [int(x) for x in f.read_text().split()]
        except FileNotFoundError:
            continue
        except (OSError, ValueError):
            return None
    return None


def _proc_scan(unit: str) -> list[int] | None:
    """Independent of systemd: every process whose /proc/<pid>/cgroup names the scope. None = not determinable:
    /proc not listable, or the cgroup of a process that still exists could not be read (permission, I/O error).
    A process that ended in between (ENOENT/ESRCH) is simply gone."""
    try:
        pids = [d for d in os.listdir("/proc") if d.isdigit()]
    except OSError:
        return None
    hit = []
    for d in pids:
        try:
            if f"/{unit}.scope" in Path(f"/proc/{d}/cgroup").read_text():
                hit.append(int(d))
        except (FileNotFoundError, ProcessLookupError):
            continue                                  # ended meanwhile
        except OSError:
            if os.path.exists(f"/proc/{d}"):
                return None                           # exists, but unreadable: no statement possible
    return hit


def unit_state(unit: str) -> tuple[bool | None, str]:
    """-> (empty?, detail): True = confirmed that no process of the job is left, False = processes left,
    None = cannot be determined (then a job is never reported as cancelled)."""
    st, cg = unit_cgroup(unit)
    scan = _proc_scan(unit)
    if scan:
        return False, f"{len(scan)} process(es) left in {unit}.scope"
    if st == "gone":
        return (True, "scope removed by systemd (empty)") if scan is not None else (None, "scope gone, /proc not readable")
    pids = _cg_pids(cg) if cg else None
    if pids is None:
        return None, f"cgroup of {unit}.scope not readable (state {st}, path {cg or '?'})"
    if pids:
        return False, f"{len(pids)} process(es) left in {cg}"
    return (True, f"cgroup {cg} empty") if scan is not None else (None, "cgroup empty, /proc not readable")


def stop_unit(unit: str, wait: int = 20) -> tuple[bool, str]:
    """TERM to every process of the scope, KILL after `wait` s; True only once an empty cgroup is confirmed."""
    detail = ""
    for sig, w in (("SIGTERM", wait), ("SIGKILL", 10)):
        rc, _ = _systemctl("kill", "--kill-whom=all", f"--signal={sig}", f"{unit}.scope")
        end = time.time() + w
        while True:
            empty, detail = unit_state(unit)
            if empty:
                _systemctl("stop", f"{unit}.scope")
                return True, detail
            if time.time() >= end:
                break
            time.sleep(0.5)
        if rc != 0 and empty is None:
            detail += f" · systemctl kill {sig} failed (exit {rc})"
    rc, _ = _systemctl("stop", f"{unit}.scope")
    empty, d2 = unit_state(unit)
    return bool(empty), d2 + ("" if rc == 0 else f" · systemctl stop failed (exit {rc})")


def leftover_units() -> list[str]:
    """Scopes of jobs from before a worker restart (they survive the worker)."""
    rc, out = _systemctl("list-units", "--plain", "--no-legend", "--all", "n8web-job-*.scope")
    if rc != 0:
        return []
    return [ln.split()[0][:-len(".scope")] for ln in out.splitlines()
            if ln.split() and re.fullmatch(r"n8web-job-\d+-[0-9a-f]{6}\.scope", ln.split()[0])]


def become_subreaper() -> bool:
    """PR_SET_CHILD_SUBREAPER: processes whose parent ends are re-parented to the worker, not to init."""
    try:
        import ctypes
        return ctypes.CDLL(None, use_errno=True).prctl(36, 1, 0, 0, 0) == 0
    except (OSError, AttributeError):
        return False


_SCAN = {"unreadable": False}


def _children() -> dict[int, list[int]]:
    """{ppid: [pid]} of all processes. A process that exists but whose stat cannot be read sets
    _SCAN["unreadable"] – its parent is unknown, so a tree built from this scan may be incomplete."""
    kids: dict[int, list[int]] = {}
    _SCAN["unreadable"] = False
    try:
        entries = os.listdir("/proc")
    except OSError:
        _SCAN["unreadable"] = True
        return kids
    for d in entries:
        if not d.isdigit():
            continue
        try:
            st = Path(f"/proc/{d}/stat").read_text()
            ppid = int(st[st.rindex(")") + 2:].split()[1])
        except (FileNotFoundError, ProcessLookupError):
            continue                                  # ended meanwhile
        except (OSError, ValueError, IndexError):
            if os.path.exists(f"/proc/{d}"):
                _SCAN["unreadable"] = True
            continue
        kids.setdefault(ppid, []).append(int(d))
    return kids


def _alive(pid: int) -> bool:
    """False only if the process is gone (or a zombie); unreadable = treated as alive (never confirms an end)."""
    try:
        st = Path(f"/proc/{pid}/stat").read_text()
        return st[st.rindex(")") + 2] != "Z"
    except (FileNotFoundError, ProcessLookupError):
        return False
    except (OSError, ValueError, IndexError):
        return os.path.exists(f"/proc/{pid}")


def tree(root_pid: int) -> list[int]:
    """root_pid and all its descendants (live ones)."""
    kids, out, todo = _children(), [], [root_pid]
    while todo:
        p_ = todo.pop()
        if p_ in out:
            continue
        out.append(p_)
        todo.extend(kids.get(p_, []))
    return [x for x in out if _alive(x)]


def _reap() -> None:
    while True:                                  # orphans re-parented to the worker: collect them (no zombies)
        try:
            pid, _ = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            return
        if pid == 0:
            return


def stop_tree(p, wait: int = 20, before: set | None = None) -> bool:
    """Freeze the job's tree (nothing new can start), TERM everything, KILL what is left, verify. Orphans of the
    tree are re-parented to the worker (subreaper), so they are found below the worker after their parent ended."""
    me = os.getpid()
    def members() -> set[int]:
        if _SUB.get("on"):                       # below the worker, but nothing that existed before the job
            return {x for x in tree(me) if x != me and x not in (before or set())} | set(tree(p.pid))
        return set(tree(p.pid))
    seen: set[int] = set()
    for _ in range(5):                           # stop until the set no longer grows
        cur = members() - seen
        if not cur:
            break
        for x in cur:
            try:
                os.kill(x, signal.SIGSTOP)
            except ProcessLookupError:
                pass
        seen |= cur
    for sig, w in ((signal.SIGTERM, wait), (signal.SIGKILL, 10)):
        for x in members() | seen:
            try:
                os.kill(x, sig)
                os.kill(x, signal.SIGCONT)
            except ProcessLookupError:
                pass
        end = time.time() + w
        while time.time() < end:
            try:
                p.wait(0.2)
            except subprocess.TimeoutExpired:
                pass
            _reap()
            if not [x for x in members() | seen if _alive(x)] and not _SCAN["unreadable"]:
                return True
    _reap()
    left = [x for x in members() | seen if _alive(x)]
    return not left and not _SCAN["unreadable"]          # an unreadable process table never confirms the end


_SUB: dict = {}


def purge_runtime(cfg: dict, ncfg: dict, log=print) -> list[str]:
    """After a stopped job: remove its runtime folder (password files, NetExec database) – only while holding the
    n8watch run lock, so a scan that is still running (timer) keeps its folder."""
    import fcntl
    import shutil
    import stat as _st
    base = Path(((ncfg or {}).get("paths") or {}).get("runtime") or "/run/n8watch")
    lockp = Path(ncfg.get("output_dir") or "/nonexistent") / ".lock" if ncfg else None
    out: list[str] = []
    try:
        st = os.lstat(base)
    except OSError:
        return out
    if _st.S_ISLNK(st.st_mode) or not _st.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid():
        return out
    try:
        fd = os.open(lockp, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600) if lockp else None
    except OSError:
        fd = None
    if fd is None:
        log("[!] run lock not reachable – runtime folder left for the next n8watch run")
        return out
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            log("[!] another n8watch run is active – its runtime folder stays; the next run cleans up")
            return out
        for d in sorted(base.iterdir()):
            if re.fullmatch(r"(run|chk)-[A-Za-z0-9_]+", d.name) and not d.is_symlink():
                shutil.rmtree(d, ignore_errors=True)
                out.append(str(d))
    finally:
        os.close(fd)
    return out


def profile_checks(con, cfg: dict, job) -> tuple[list[str], list[str]]:
    """Worker: the checks of a profile job as far as the catalogue knows them and they are switched on -> (checks, steps)."""
    import selection  # n8watch
    from . import checksel, config
    known = [f["id"] for f in config.catalog(cfg)["findings"]]
    try:
        ids = json.loads(job["checks"] or "[]")
    except ValueError:
        ids = None
    if not isinstance(ids, list) or not ids or any(x not in known for x in ids):
        raise JobError("scan profile with unknown checks")
    if not isinstance(job["label"], str) or not selection.LABEL.fullmatch(job["label"]):
        raise JobError("scan profile without a valid name")
    act = set(checksel.state(con, known)["active"])
    ids = [x for x in ids if x in act]
    if not ids:
        raise JobError("all checks of this profile are switched off")
    return ids, selection.steps(ids, hosts=bool(json.loads(job["targets"])))


def scan_running(ncfg: dict) -> bool:
    """Does another n8watch scan (timer, command line) hold the run lock? Only read from /proc/locks – taking the lock
    to test it could make a scan that starts in this moment give up."""
    try:
        st = os.stat(Path(ncfg["output_dir"]) / ".lock")
        want = f"{os.major(st.st_dev):02x}:{os.minor(st.st_dev):02x}:{st.st_ino}"
        return any(" FLOCK " in ln and "->" not in ln and want in ln.split() for ln in
                   Path("/proc/locks").read_text().splitlines())
    except (OSError, KeyError, TypeError):
        return False


def run_job(con, cfg: dict, job, ncfg: dict, log=print, privs=None, idle=None) -> None:
    """idle: called about every 30 s while the scan runs (weekly reports do not wait for a long scan)."""
    from . import config, importer, marks
    jid = job["id"]
    scope = {k: (ncfg.get("scope") or {}).get(k) or [] for k in ("include", "exclude")} if ncfg else {}
    try:
        with (privs.root() if privs else _null()):
            lim = effective_limits(cfg, web_limits(cfg))
        steps, checks = json.loads(job["steps"]), None
        if job["kind"] == "profile":            # nothing from the database is trusted: IDs, name, steps from the checks
            checks, steps = profile_checks(con, cfg, job)
        validate(json.loads(job["targets"]), steps, scope, lim, job["kind"], checks)
    except (JobError, ValueError, TypeError, KeyError, AttributeError) as ex:     # a damaged row ends the job, not the worker
        ex = ex if isinstance(ex, JobError) else JobError(f"job not readable ({type(ex).__name__})")
        with con:
            con.execute("UPDATE jobs SET status='rejected', finished_at=?, error=? WHERE id=?", (_now(), str(ex), jid))
            marks.audit(con, cfg, "worker", "scan.rejected", f"job #{jid}", {"job": jid, "error": str(ex)})
        log(f"[-] job #{jid} rejected: {ex}")
        return
    from contextlib import nullcontext
    root = privs.root if privs else nullcontext
    logdir = Path(cfg["db"]).parent / "jobs"
    logdir.mkdir(mode=0o700, exist_ok=True)
    lp = logdir / f"{jid}.log"
    cmd = command(lim, job)
    with con:
        con.execute("UPDATE jobs SET status='running', started_at=?, log=? WHERE id=?", (_now(), str(lp), jid))
        marks.audit(con, cfg, "worker", "scan.start", f"job #{jid}", {"job": jid, "cmd": cmd[2:] if len(cmd) > 2 else cmd})
    _fix_owner(cfg)
    log(f"[*] job #{jid}: {' '.join(cmd)}")
    timeout = 60 * int((lim.get("scan_timeout_min") or {}).get(
        "full" if job["kind"] == "profile" and not json.loads(job["targets"]) else "recheck" if job["kind"] == "profile"
        else job["kind"], 90))
    t0 = time.time()
    try:
        fd = os.open(lp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)   # as the database owner
    except OSError as ex:
        with con:
            con.execute("UPDATE jobs SET status='failed', finished_at=?, error=? WHERE id=?",
                        (_now(), f"log file not usable ({ex.strerror}) – symlink?", jid))
            marks.audit(con, cfg, "worker", "scan.failed", f"job #{jid}", {"job": jid, "error": f"log file: {ex.strerror}"})
        log(f"[-] job #{jid}: log file {lp} not usable ({ex.strerror}) – not started")
        return
    env = dict(SAFE_ENV) if not cfg.get("n8watch_cmd") else {**os.environ, "PYTHONUNBUFFERED": "1", "NO_COLOR": "1"}
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(f"$ {' '.join(cmd)}\n")
        fh.flush()
        unit = None
        before = set(tree(os.getpid())) if _SUB.get("on") else set()
        with root():
            run = cmd
            if systemd_ok(cfg):
                unit, run = scope_cmd(jid, cmd)
            p = subprocess.Popen(run, cwd=str(cfg["n8watch_dir"]), stdout=fh, stderr=subprocess.STDOUT,
                                 stdin=subprocess.DEVNULL, start_new_session=True, env=env)
        with con:
            con.execute("UPDATE jobs SET pid=? WHERE id=?", (p.pid, jid))
        _fix_owner(cfg)
        why, stopped, sdetail = "", True, ""
        last_idle = time.time()
        while p.poll() is None:
            time.sleep(1)
            if idle and time.time() - last_idle >= 30:
                idle()
                last_idle = time.time()
            c = con.execute("SELECT cancel FROM jobs WHERE id=?", (jid,)).fetchone()
            if c and c["cancel"]:
                why = "cancelled"
            elif time.time() - t0 > timeout:
                why = f"timeout after {timeout // 60} min"
            if why:
                log(f"[*] job #{jid}: {why} – stopping every process of the job")
                break
        if unit:                       # the scan may have ended while tools it started keep running: always stop
            with root():
                stopped, sdetail = stop_unit(unit, int(cfg.get("stop_wait_s", 20)))
            log(f"[{'*' if stopped else '-'}] job #{jid}: {unit}.scope – {sdetail}")
        elif why or (_SUB.get("on") and [x for x in tree(os.getpid()) if x not in before and x != os.getpid()]):
            with root():
                stopped = stop_tree(p, int(cfg.get("stop_wait_s", 20)), before)
        try:
            rc = p.wait(30)
        except subprocess.TimeoutExpired:
            rc, stopped = None, False
        if not stopped:
            why = (why + " – " if why else "") + "end of all job processes not confirmed" + (f" ({sdetail})" if sdetail else "")
            log(f"[-] job #{jid}: processes still running – runtime secrets kept until they end, check the host")
        elif why:
            with root():
                for d in purge_runtime(cfg, ncfg, log):
                    log(f"[*] job #{jid}: removed runtime folder {d}")
    text = ANSI_RE.sub("", lp.read_text(encoding="utf-8", errors="replace"))
    m = RESULT_RE.findall(text) or [f"{o.rstrip('/')}/result.json" for o in OUTPUT_RE.findall(text)]
    run_id = Path(m[-1]).parent.name if m else None
    rdir = None
    if run_id:                       # the path comes from a log in the user's folder: only the configured runs folder
        try:
            with root():
                rdir = config.runs_dir(cfg, ncfg).resolve()
                ok = (Path(m[-1]).resolve().parent.parent == rdir and re.fullmatch(r"[0-9A-Za-z_.-]+", run_id)
                      and Path(m[-1]).is_file())
        except (OSError, SystemExit):
            ok = False
        if not ok:
            log(f"[!] job #{jid}: result outside the runs folder ignored: {m[-1]}")
            run_id = None
    if run_id:                                   # import right away: "Current state" shows the result
        try:
            importer.run_import(con, rdir, config.catalog(cfg), ncfg, log=lambda *_: None)
            from . import retired
            for k in retired.lift_seen(con, cfg):
                log(f"[+] {k} seen again – no longer retired")
        except Exception as ex:  # noqa: BLE001 – the job result stays visible in the log
            log(f"[!] import after job #{jid} failed: {ex}")
    status = "cancelled" if why == "cancelled" else ("done" if rc == 0 and run_id and not why else "failed")
    if why == "cancelled" and not stopped:
        status = "failed"
    err = why or ("" if status == "done" else f"exit code {rc}" + ("" if run_id else ", no result"))
    with con:
        con.execute("UPDATE jobs SET status=?, finished_at=?, exit_code=?, run_id=?, error=?, pid=NULL WHERE id=?",
                    (status, _now(), rc, run_id, err or None, jid))
        marks.audit(con, cfg, "worker", f"scan.{status}", f"job #{jid}", {"job": jid, "run": run_id, "exit": rc, "error": err})
    _fix_owner(cfg)
    log(f"[{'+' if status == 'done' else '-'}] job #{jid} {status}{' – ' + err if err else ''}{' – run ' + run_id if run_id else ''}")


_SIEM: dict = {}


def siem_tick(cfg: dict, ncfg: dict, pv, log) -> None:
    """AUD-008: send what is queued (console and core spool) and report a change of the forwarding state."""
    from . import marks
    import siem  # n8watch
    fw = marks.siem_forwarder(cfg)
    states = []
    if fw is not None:
        fw.flush()
        states.append(("console", siem.health(cfg.get("siem"), fw.spool)))
    sc = (ncfg or {}).get("siem") or {}
    if sc.get("host"):
        try:
            with (pv.root() if pv else _null()):
                spool = Path(((ncfg.get("paths") or {}).get("log")) or "/var/log/n8watch") / "siem-spool.jsonl"
                f2 = siem.Forwarder(sc, spool, app="n8watch")
                f2.flush()
                states.append(("core", siem.health(sc, f2.spool)))
        except OSError:
            pass
    for who, h in states:
        if _SIEM.get(who) != h["state"]:
            _SIEM[who] = h["state"]
            if h["state"] == "failing":
                log(f"[-] SIEM forwarding ({who}) failing: {h.get('last_error', '?')} – {h.get('backlog', 0)} entries queued")
            elif h["state"] == "ok":
                log(f"[+] SIEM forwarding ({who}) ok: {h.get('target', '')}")
            elif h["state"] == "not_verified":
                log(f"[!] SIEM forwarding ({who}) NOT_VERIFIED – no successful transfer yet")


_APP: dict = {}


def _null():
    from contextlib import nullcontext
    return nullcontext()


def _app(cfg: dict):
    """The web app's renderer inside the worker, so files and reports look exactly like the console."""
    if "app" not in _APP:
        from .web import create_app
        _APP["app"] = create_app(cfg)
    return _APP["app"].state


def archive(cfg: dict, force: bool = False) -> list[str]:
    """Write the missing archive files."""
    return _app(cfg).archive_tick(force)


def report_tick(con, cfg: dict, pv=None, log=print, most: int = 20) -> None:
    """Weekly reports by e-mail: queue what is due, send what is queued. Never stops the scans."""
    from . import reports
    try:
        reports.tick(con, cfg, lambda pid, parts: _app(cfg).report_build(pid, parts), log=log, root=pv.root if pv else None, most=most)
    except Exception as ex:  # noqa: BLE001
        log(f"[!] weekly reports: {type(ex).__name__}: {ex}")


def worker(cfg: dict, once: bool = False, log=print, unsafe_ok: bool = False, _selftest: bool = False) -> int:
    """Endless loop: heartbeat, auto-import of new runs (e.g. scheduled ones), next queued job."""
    from . import checksel, config, db, importer, privs as PV
    from . import marks
    os.umask(0o077)
    marks.QUEUE_ONLY = True
    if os.geteuid() != 0 and not cfg.get("n8watch_cmd"):
        log("[-] the worker needs root (n8watch scans and the runs folder are root-only): sudo ./n8web.py worker")
        return 2
    pv = None
    if _selftest or os.geteuid() != 0:
        config.add_n8watch_path(cfg)
    if os.geteuid() == 0 and not _selftest:         # _selftest: only reachable from tests/selftest.py, not the CLI
        if cfg.get("n8watch_cmd"):
            log("[-] n8watch_cmd is for the self-test only – refused as root")
            return 2
        bad = trust_problems(cfg)
        if bad and not unsafe_ok:
            log("[-] refusing to run as root: code or configuration can be changed by other users")
            for x in bad[:20]:
                log("    " + x)
            log("    Install to root-owned folders (/opt/n8watch, /opt/n8watch-web, /etc/n8watch-web/worker.yaml) – see README.")
            return 3
        if bad:
            log(f"[!] UNPROTECTED PATHS accepted for this lab run ({len(bad)}): {bad[0]}")
        config.add_n8watch_path(cfg)                # only now: n8watch modules may be imported
        try:
            with_runs = config.runs_dir(cfg, config.n8watch_cfg(cfg))
        except (SystemExit, OSError) as ex:
            log(f"[-] {ex}")
            return 2
        rb = PV.problems(with_runs)
        if rb and not unsafe_ok:
            log("[-] runs folder not protected: " + rb[0])
            return 3
        pv = PV.enter(cfg)                          # from here on: the database owner's rights, root only on demand
        importer.fs = RootFS(pv)
        left = PV.foreign_files(cfg["db"], pv.uid)
        if left:
            log(f"[-] files in {Path(cfg['db']).parent} that do not belong to {PV.user_name(pv.uid)} (older version?):")
            for x in left[:10]:
                log("    " + x)
            log(f"    Fix once: sudo chown -R {PV.user_name(pv.uid)}: {Path(cfg['db']).parent}")
            return 3
        log(f"[*] privileges: files as {PV.user_name(pv.uid)}, root only to read n8watch data and to run n8watch")
    if systemd_ok(cfg):                           # scopes of jobs from before a restart: stop them first
        for u in leftover_units():
            with (pv.root() if pv else _null()):
                ok_, d_ = stop_unit(u)
            log(f"[{'*' if ok_ else '-'}] scan processes left from before the restart: {u} – {d_}")
    else:
        _SUB["on"] = become_subreaper()
    con = db.connect(cfg["db"])
    with con:                                     # jobs that were running when the worker stopped
        for j in con.execute("SELECT id FROM jobs WHERE status='running'").fetchall():
            con.execute("UPDATE jobs SET status='failed', finished_at=?, error='worker restarted' WHERE id=?", (_now(), j["id"]))
    last_import, last_mtime, last_archive, last_sched = 0.0, None, 0.0, 0.0
    prev_tick, busy = datetime.now(), False       # scan profiles with a schedule
    warned: set = set()                           # skipped run folders already reported in the journal
    log(f"[*] n8watch-web worker – db {cfg['db']}")
    while True:
        try:
            with (pv.root() if pv else _null()):
                ncfg = config.n8watch_cfg(cfg)
        except Exception as ex:  # noqa: BLE001
            log(f"[!] n8watch config not readable: {ex}")
            ncfg = {}
        with con:
            con.execute("INSERT OR REPLACE INTO meta VALUES ('worker_seen', ?)", (json.dumps(_now()),))
        try:
            with (pv.root() if pv else _null()):
                rdir = config.runs_dir(cfg, ncfg)
                # newest run folders by name (= start time): a run that finishes renames result.json into its folder,
                # which changes that folder's mtime – unsorted iterdir() could leave it out and delay the import
                mt = max([rdir.stat().st_mtime] + [p.stat().st_mtime for p in sorted(rdir.iterdir()) if p.is_dir()][-5:])
        except (OSError, SystemExit, ValueError):
            rdir, mt = None, None
        if rdir and mt != last_mtime and time.time() - last_import > 30:
            try:
                def _imp_log(ln: str) -> None:            # a skipped run folder: once in the journal, not every loop
                    if "skipped" in ln and ln not in warned:
                        warned.add(ln)
                        log(f"[!] not imported:{ln}")
                c = importer.run_import(con, rdir, config.catalog(cfg), ncfg, log=_imp_log)
                if c.get("new") or c.get("updated"):
                    log(f"[+] auto-import: {c}")
                from . import retired
                for k in retired.lift_seen(con, cfg):
                    log(f"[+] {k} seen again – no longer retired")
            except Exception as ex:  # noqa: BLE001
                log(f"[!] auto-import failed: {ex}")
            last_import, last_mtime = time.time(), mt
        if time.time() - last_archive > 300 or once:       # HTML archive (weekly snapshot, one report per full run)
            last_archive = time.time()
            try:
                for pth in archive(cfg):
                    log(f"[+] archived {pth}")
            except Exception as ex:  # noqa: BLE001 – the archive must not stop the scans
                log(f"[!] archive failed: {ex}")
        siem_tick(cfg, ncfg, pv, log)
        if time.time() - last_sched >= 15:              # state of the scheduled scans for the Scans page
            last_sched = time.time()
            try:
                schedule_tick(con, log)
            except Exception as ex:  # noqa: BLE001 – only a display
                log(f"[!] schedule state not readable: {ex}")
        _fix_owner(cfg)
        sel_err = ""
        try:                                            # before any job: what is switched off must not run in it
            sel_err = checksel.publish(con, ncfg, [f["id"] for f in config.catalog(cfg)["findings"]], pv.root if pv else None, log)
            now = datetime.now()
            if (now - prev_tick).total_seconds() > 300 and not busy:    # machine was asleep: a missed run is not caught up
                prev_tick = now
            checksel.tick(con, cfg, {k: (ncfg.get("scope") or {}).get(k) or [] for k in ("include", "exclude")}, prev_tick, now, log)
            prev_tick = now
        except Exception as ex:  # noqa: BLE001
            sel_err = f"{type(ex).__name__}: {ex}"
            log(f"[!] selection of the checks / scan profiles: {sel_err}")
        report_tick(con, cfg, pv, log)
        job = con.execute("SELECT * FROM jobs WHERE status='queued' ORDER BY id LIMIT 1").fetchone()
        busy = bool(job)
        if job and not sel_err and ncfg.get("output_dir"):          # changed while reports were sent: publish it first
            ap = con.execute("SELECT value FROM meta WHERE key='selection_applied'").fetchone()
            if ap and json.loads(ap["value"]).get("sig") != checksel.signature(con):
                continue
        if job:
            with (pv.root() if pv else _null()):
                wait = f"selection of the checks not written ({sel_err})" if sel_err else \
                    "another scan is running" if scan_running(ncfg) else ""
            with con:
                con.execute("INSERT OR REPLACE INTO meta VALUES ('worker_wait', ?)", (json.dumps(wait),))
            if wait:                                    # e.g. a scheduled scan is running: the job waits for it
                if once:
                    return 0
                time.sleep(3)
                continue
            def idle(ncfg=ncfg):                        # one e-mail, then look for a cancel again
                siem_tick(cfg, ncfg, pv, log)
                report_tick(con, cfg, pv, log, most=1)
            run_job(con, cfg, job, ncfg, log, pv, idle=idle)
        elif once:
            siem_tick(cfg, ncfg, pv, log)
            return 0
        if once and not con.execute("SELECT 1 FROM jobs WHERE status='queued'").fetchone():
            siem_tick(cfg, ncfg, pv, log)
            return 0
        time.sleep(0 if job else 3)
