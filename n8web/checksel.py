"""Which checks run at all (base selection) and the scan profiles – the console's side.

The console only writes the database. The root worker copies the base selection to <output_dir>/checks.json, where every
scan reads it, also the scheduled ones (rules and meaning: scripts/selection.py of n8watch). It takes nothing over
unchecked: only IDs of the catalogue, the reason as plain text; checks.disabled in scope.yaml always wins.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone

SCHEDULES = ("none", "daily", "weekdays", "weekly")
DAYS = ("Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday")
MIN_REASON = 5
MAX_PROFILES = 50


class SelError(ValueError):
    pass


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _clean(s, limit: int) -> str:
    return re.sub(r"[\x00-\x1f\x7f]+", " ", str(s or "")).strip()[:limit]


# ---- base selection --------------------------------------------------------------------------------------------
def rows(con) -> dict:
    """{fid: newest row} of the checks somebody switched."""
    return {r["fid"]: dict(r) for r in con.execute(
        "SELECT s.*, i.display AS by_name FROM check_selection s LEFT JOIN identities i ON i.uid = s.created_by "
        "WHERE s.id IN (SELECT MAX(id) FROM check_selection GROUP BY fid)")}


def doc(con, known) -> dict:
    """The selection as written to checks.json; IDs that are not in the catalogue (any more) are left out."""
    import selection as S  # n8watch
    out: dict = {"off": {}, "on": []}
    for fid, r in sorted(rows(con).items()):
        if fid not in known:
            continue
        if not r["active"]:
            out["off"][fid] = {"reason": r["reason"], "by": r["by_name"] or r["created_by"], "at": r["created_at"]}
        elif fid in S.CARE:
            out["on"].append(fid)
    return out


def signature(con) -> str:
    return str(con.execute("SELECT COALESCE(MAX(id), 0) FROM check_selection").fetchone()[0])


def core_checks(con) -> dict | None:
    """What scope.yaml says about checks, as the worker last read it (the console cannot read it itself)."""
    r = con.execute("SELECT value FROM meta WHERE key='core_checks'").fetchone()
    return json.loads(r["value"]) if r else None


def state(con, known: list[str], last: dict | None = None) -> dict:
    """Base selection now -> selection.base() plus "rows". last: latest full run, only used while the worker has not
    reported scope.yaml yet (then a CARE check that has a result there counts as switched on)."""
    import selection as S  # n8watch
    c = core_checks(con)
    if c is None:
        st = {f["id"]: f.get("status") for f in (last or {}).get("findings", [])}
        c = {"disabled": sorted(S.off_ids(last) - set(S.CARE)) if last and "selection" not in last else [],
             **{flag: st.get(fid) in ("OPEN", "REVIEW", "RESOLVED", "INFO") for fid, flag in S.CARE.items()}}
    b = S.base({"checks": c}, known, S.check_doc(doc(con, known), set(known)))
    b["rows"] = rows(con)
    return b


def change(con, cfg: dict, user: str, known: list[str], want: set, reason: str, sig: str, was: dict,
           reasons: dict | None = None, care_ok=()) -> dict:
    """Save the selection: want = checks that shall run. reasons: own reasons of templates/suggestions per check, the
    others get the shared one; care_ok: checks that need care and were confirmed. -> {"off": [...], "on": [...]}"""
    import selection as S  # n8watch
    from . import marks
    with con:
        con.execute("BEGIN IMMEDIATE")                          # two saves never overlap
        if sig != signature(con):
            raise SelError("somebody else changed the selection meanwhile – please check it again")
        now = state(con, known)
        bad = [x for x in want if x not in known or x in S.MANUAL]
        if bad:
            raise SelError(f"unknown check: {_clean(sorted(bad)[0], 20)}")
        act = set(now["active"])
        off = [f for f in known if f in act and f not in want]
        on = [f for f in known if f in want and f not in act]
        locked = [f for f in on if now["off"][f]["src"] == "config"]
        if locked:
            raise SelError(f"{', '.join(locked)}: switched off in scope.yaml on the scanner (checks.disabled) – only there it can be switched on")
        if not off and not on:
            raise SelError("nothing changed")
        if len(act) - len(off) + len(on) < 1:
            raise SelError("at least one check must stay switched on")
        reason = _clean(reason, 300)
        own = {f: _clean((reasons or {}).get(f), 300) for f in off}
        own = {f: r if len(r) >= MIN_REASON else reason for f, r in own.items()}
        if any(len(r) < MIN_REASON for r in own.values()):
            raise SelError(f"please give a reason (at least {MIN_REASON} characters) – it is shown in the report")
        care = [f for f in on if f in S.CARE]
        if set(care) - set(care_ok):
            raise SelError(f"{', '.join(sorted(set(care) - set(care_ok)))} needs care – please confirm that you want to switch it on")
        ts = _now()
        for f in off:
            con.execute("INSERT INTO check_selection (fid, active, reason, was, created_by, created_at) VALUES (?,0,?,?,?,?)",
                        (f, own[f], json.dumps(was[f]) if was.get(f) else None, user, ts))
        for f in on:
            con.execute("INSERT INTO check_selection (fid, active, reason, created_by, created_at) VALUES (?,1,?,?,?)",
                        (f, reason, user, ts))
        if off:
            marks.audit(con, cfg, user, "checks.off", f"{len(off)} check{'s' if len(off) != 1 else ''}",
                        {"checks": off, "reasons": own})
        if on:
            marks.audit(con, cfg, user, "checks.on", f"{len(on)} check{'s' if len(on) != 1 else ''}",
                        {"checks": on, "reason": reason, **({"needs_care": care} if care else {})})
    return {"off": off, "on": on}


def mask(data: dict, sel: dict, was: dict) -> dict:
    """The state as it counts now: findings of switched-off checks are "off", never fixed. A check that was off in the
    base run and is on again waits for its next result. -> copy of data (findings replaced, the rest shared)"""
    import selection as S  # n8watch
    out = {**data, "findings": [dict(f) for f in data.get("findings", [])]}
    for f in out["findings"]:
        old = f.pop("off", None)
        if old and f["id"] in sel["active"]:
            f["note"] = "switched on again – the result comes with the next scan"
    S.apply(out["findings"], {"off": sel["off"]})
    for f in out["findings"]:
        if f.get("off") and was.get(f["id"]):
            f["was"] = was[f["id"]]
    out["selection"] = {k: sel[k] for k in ("active", "off", "manual", "total")}
    return out


# ---- templates and suggestions ---------------------------------------------------------------------------------
def templates(known: list[str]) -> list[dict]:
    """[{key, name, on: [ids], why}] – starting points; checks that need care are in none of them."""
    import selection as S  # n8watch
    auto = [f for f in known if f not in S.MANUAL and f not in S.CARE]
    ids, t = S._ids, S.topic
    return [{"key": "all", "name": "Everything", "on": auto, "why": "Needs care"},
            {"key": "ad", "name": "Active Directory", "why": "Template “Active Directory”",
             "on": [f for f in auto if t(f) in ("ad", "smb") or f in ids("005 006 007 026 038")]},
            {"key": "noad", "name": "Without AD", "why": "No Active Directory in this network",
             "on": [f for f in auto if t(f) != "ad" and f not in ids("008 009")]},
            {"key": "srv", "name": "Servers and web only", "why": "Template “Servers and web only”",
             "on": [f for f in auto if t(f) in ("rem", "db", "cve", "dev") and f != "NWATCH-031"]}]


def suggestions(con, run: dict | None, sel: dict) -> list[dict]:
    """What the last full scan says about the selection -> [{kind, fid, on, head, text, why}]"""
    if not run:
        return []
    kept = {r["kind"] for r in con.execute("SELECT kind FROM check_hints")}
    st = {f["id"]: f.get("status") for f in run.get("findings", [])}
    ran = ("OPEN", "REVIEW", "RESOLVED", "INFO")
    act, out = set(sel["active"]), []
    web = run.get("web") or {}
    for kind, fid, name in (("vcenter", "NWATCH-053", "vCenter"), ("exchange", "NWATCH-052", "Exchange server")):
        if fid in act and st.get(fid) in ran and web.get("asked") and not web.get(kind) and not web.get("failed") and not web.get("not_asked"):
            out.append({"kind": kind, "fid": fid, "on": False, "head": f"No {name} found",
                        "text": f"The last full scan saw no {name}, so {fid} had nothing to check. Switch it on again when one is added.",
                        "why": f"No {name} found in the last full scan"})
    if "NWATCH-047" in sel["off"] and sel["off"]["NWATCH-047"]["src"] != "config":
        ips = {ip for ip, h in (run.get("hosts") or {}).items() for p, i in (h.get("ports") or {}).items()
               if p.endswith("/tcp") and (p == "1433/tcp" or (i or {}).get("service") in ("ms-sql-s", "mssql"))}
        ips |= set(run.get("sql_browser") or {})
        if ips:
            out.append({"kind": "mssql", "fid": "NWATCH-047", "on": True, "head": "SQL servers found, check is off",
                        "text": f"{len(ips)} host{'s run' if len(ips) != 1 else ' runs'} MSSQL, but NWATCH-047 (EPA) is switched off.", "why": ""})
    return [x for x in out if x["kind"] not in kept]


def keep_hint(con, cfg: dict, user: str, kind: str) -> None:
    from . import marks
    if kind not in ("vcenter", "exchange", "mssql"):
        raise SelError("unknown suggestion")
    with con:
        con.execute("INSERT OR IGNORE INTO check_hints VALUES (?,?,?)", (kind, user, _now()))
        marks.audit(con, cfg, user, "checks.hint", kind, {"kept": kind})


def overlaps(p: dict, others: list[dict]) -> list[str]:
    """Names of the scans that start within an hour of this profile on the same day. others: [{name, days, time}]"""
    if p["schedule"] == "none" or not p.get("time"):
        return []
    mins = lambda t: int(t[:2]) * 60 + int(t[3:5])  # noqa: E731
    return [f"{o['name']} ({o['time']})" for o in others
            if any(runs_on(p, d) for d in o["days"]) and abs(mins(o["time"]) - mins(p["time"])) < 60]


# ---- worker (root side) ----------------------------------------------------------------------------------------
def publish(con, ncfg: dict, known: list[str], root=None, log=print) -> str:
    """Worker: report what scope.yaml says and write checks.json when it differs from the console's selection.
    -> error text; then no job may start, it would run with the old selection"""
    from contextlib import nullcontext
    import selection as S  # n8watch
    root = root or nullcontext
    if not ncfg or not ncfg.get("output_dir"):
        return ""
    c = ncfg.get("checks") or {}
    core = {"disabled": [str(x) for x in c.get("disabled") or []], **{f: bool(c.get(f)) for f in S.CARE.values()},
            "windows": (ncfg.get("schedule") or {}).get("windows") or []}
    sig, err = signature(con), ""                   # before the rows: a change in between is published again
    want = S.check_doc(doc(con, known), set(known))
    try:
        with root():
            try:
                have = S.read(ncfg, set(known)) if S.path(ncfg).exists() else None
            except SystemExit:
                have = False                                # damaged: written again below
            if have != want and (have is not None or want["off"] or want["on"]):
                S.write(ncfg, {**want, "selection": sig, "written": _now()})
                log(f"[+] selection of the checks written: {len(want['off'])} switched off")
    except OSError as ex:
        err = f"{S.path(ncfg)}: {ex.strerror or ex}"
    val = {"core_checks": core, "selection_applied": {"sig": sig, "error": err}}
    with con:
        for k, v in val.items():
            t = json.dumps(v, default=str)
            r = con.execute("SELECT value FROM meta WHERE key=?", (k,)).fetchone()
            if not r or r["value"] != t:
                con.execute("INSERT OR REPLACE INTO meta VALUES (?,?)", (k, t))
                if err:
                    log(f"[-] selection of the checks not written: {err}")
    return err


# ---- scan profiles ---------------------------------------------------------------------------------------------
def profiles(con) -> list[dict]:
    return [_prow(r) for r in con.execute("SELECT * FROM profiles WHERE deleted_at IS NULL ORDER BY lower(name)")]


def _prow(r) -> dict:
    return {**dict(r), "checks": json.loads(r["checks"]), "targets": json.loads(r["targets"])}


def profile(con, pid: int) -> dict | None:
    r = con.execute("SELECT * FROM profiles WHERE id=? AND deleted_at IS NULL", (pid,)).fetchone()
    return _prow(r) if r else None


def when(p: dict) -> str:
    t = p.get("time") or ""
    return {"none": "started by hand", "daily": f"every day, {t}", "weekdays": f"Monday to Friday, {t}",
            "weekly": f"every {DAYS[p.get('day') or 0]}, {t}"}[p["schedule"]]


def runs_on(p: dict, weekday: int) -> bool:
    return p["schedule"] == "daily" or (p["schedule"] == "weekdays" and weekday < 5) or \
        (p["schedule"] == "weekly" and weekday == (p.get("day") or 0))


def in_windows(windows: list, hm: str) -> bool:
    """Same rule as n8watch (schedule.windows): may a scan start at this time? No windows = always."""
    return not windows or any(lo <= hm <= hi if lo <= hi else (hm >= lo or hm <= hi) for lo, hi in windows)


def save_profile(con, cfg: dict, user: str, form: dict, checks: list[str], targets: list[str], known: list[str],
                 scope: dict, windows: list, pid: int | None = None) -> int:
    import selection as S  # n8watch
    from . import jobs, marks
    name = _clean(form.get("name"), 60)
    if len(name) < 2 or not S.LABEL.fullmatch(name):
        raise SelError("please give the profile a name (2 to 60 characters, not starting with “-”)")
    if name.lower() in ("full scan", "discovery", "weekly report", "whole scope"):
        raise SelError(f"the name “{name}” is already used by a built-in scan")
    checks = [f for f in known if f in set(checks)]
    if not checks:
        raise SelError("select at least one check")
    if any(f in S.MANUAL for f in checks):
        raise SelError("checks that are done by hand cannot be part of a scan")
    sched = form.get("schedule") or "none"
    if sched not in SCHEDULES:
        raise SelError("unknown schedule")
    day, hm = None, None
    if sched != "none":
        hm = str(form.get("time") or "")
        if not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", hm):
            raise SelError("time as HH:MM, for example 06:30")
        if sched == "weekly":
            if str(form.get("day")) not in "0123456" or len(str(form.get("day"))) != 1:
                raise SelError("please choose a day")
            day = int(form["day"])
        if not in_windows(windows, hm):
            raise SelError(f"{hm} is outside the scan time windows of the scanner (schedule.windows in scope.yaml): "
                           + ", ".join("–".join(w) for w in windows))
    try:
        jobs.validate(targets, S.steps(checks, hosts=bool(targets)), scope, cfg, "profile", checks)
    except jobs.JobError as ex:
        raise SelError(str(ex)) from ex
    val = (name, _clean(form.get("note"), 200), json.dumps(checks), json.dumps(targets), sched, day, hm)
    with con:
        con.execute("BEGIN IMMEDIATE")
        if con.execute("SELECT 1 FROM profiles WHERE lower(name)=lower(?) AND deleted_at IS NULL AND id IS NOT ?",
                       (name, pid)).fetchone():
            raise SelError(f"there is already a profile “{name}”")
        if pid is None:
            if con.execute("SELECT COUNT(*) FROM profiles WHERE deleted_at IS NULL").fetchone()[0] >= MAX_PROFILES:
                raise SelError(f"at most {MAX_PROFILES} profiles")
            pid = con.execute("INSERT INTO profiles (name, note, checks, targets, schedule, day, time, created_by, created_at) "
                              "VALUES (?,?,?,?,?,?,?,?,?)", (*val, user, _now())).lastrowid
            act = "profile.create"
        else:
            if not con.execute("UPDATE profiles SET name=?, note=?, checks=?, targets=?, schedule=?, day=?, time=?, updated_by=?,"
                               " updated_at=? WHERE id=? AND deleted_at IS NULL", (*val, user, _now(), pid)).rowcount:
                raise SelError("this profile no longer exists")
            act = "profile.change"
        marks.audit(con, cfg, user, act, name, {"profile": pid, "checks": checks, "targets": targets, "schedule": sched,
                                                "day": day, "time": hm})
    return pid


def delete_profile(con, cfg: dict, user: str, pid: int) -> str:
    from . import marks
    with con:
        r = con.execute("SELECT name FROM profiles WHERE id=? AND deleted_at IS NULL", (pid,)).fetchone()
        if not r:
            raise SelError("this profile no longer exists")
        con.execute("UPDATE profiles SET deleted_by=?, deleted_at=? WHERE id=?", (user, _now(), pid))
        marks.audit(con, cfg, user, "profile.delete", r["name"], {"profile": pid})
    return r["name"]


def next_run(p: dict, now: datetime | None = None) -> str | None:
    """Next start (local time of the scanner) as ISO text, None without a schedule."""
    from datetime import timedelta
    if p["schedule"] == "none":
        return None
    now = now or datetime.now()
    h, m = map(int, p["time"].split(":"))
    for i in range(8):
        d = (now + timedelta(days=i)).replace(hour=h, minute=m, second=0, microsecond=0)
        if d > now and runs_on(p, d.weekday()):
            return d.isoformat(timespec="seconds")
    return None


def due(p: dict, prev: datetime, now: datetime) -> bool:
    """Did the start time pass since the last look? Only today's – a missed run is not caught up."""
    if p["schedule"] == "none":
        return False
    h, m = map(int, p["time"].split(":"))
    at = now.replace(hour=h, minute=m, second=0, microsecond=0)
    return prev < at <= now and runs_on(p, now.weekday())


def tick(con, cfg: dict, scope: dict, prev: datetime, now: datetime, log=print) -> int:
    """Worker: queue the profiles whose time has come."""
    from . import jobs, marks
    n = 0
    for p in profiles(con):
        if not due(p, prev, now):
            continue
        try:
            jid = jobs.queue_profile(con, cfg, "schedule", p, "scheduled", scope)
            log(f"[*] scan profile {p['name']}: job #{jid} queued ({when(p)})")
            n += 1
        except jobs.JobError as ex:
            log(f"[!] scan profile {p['name']} not started: {ex}")
            with con:
                marks.audit(con, cfg, "worker", "scan.rejected", p["name"], {"profile": p["id"], "error": str(ex)})
    return n
