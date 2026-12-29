"""Removed ("retired") devices: they leave the current state, the score and the host list.

A device that is not reached is not fixed – its last known state keeps counting (state.carry). Only a person can
remove a device: with a reason, in the audit log. The runs and old reports stay as they are.
A retirement is in effect while the device has not been seen after it. If a later run reaches the device again,
the worker ends the retirement (audit: retire.lifted) and the device counts normally again.
"""
from __future__ import annotations


from . import marks as M


class RetireError(ValueError):
    pass


def _ts(v):
    """ISO time -> aware datetime (no zone = local time of the scanner); None if unreadable."""
    from datetime import datetime
    try:
        d = datetime.fromisoformat(str(v))
    except (TypeError, ValueError):
        return None
    return d if d.tzinfo else d.astimezone()


def _last_seen_at(con) -> dict:
    """{device key: start of the latest run that reached it} – precise, so a scan the same day counts too."""
    return {r["key"]: _ts(r["started"]) for r in con.execute(
        "SELECT d.key, ru.started FROM devices d LEFT JOIN runs ru ON ru.id=d.last_run")}


def _seen_after(seen, created) -> bool:
    c = _ts(created)
    return bool(seen and c and seen > c)


def active(con) -> dict:
    """{device key: row} – removals (retirements) not revoked and not overtaken by a run that reached the device
    after them. Works for devices seen right now too: removed from the current state until a later scan finds it."""
    out = {}
    seen = _last_seen_at(con)
    for r in con.execute("SELECT * FROM retired WHERE revoked_at IS NULL ORDER BY id"):
        if not _seen_after(seen.get(r["device"]), r["created_at"]):
            out[r["device"]] = dict(r)
    return out


def strip(data: dict, gone: dict, ckey: dict | None = None) -> dict:
    """Current state without the entries of removed devices (they leave findings, score and host list).
    A per-host finding whose only entries were on removed devices no longer counts."""
    import changes  # n8watch
    if not gone:
        return data
    names = changes._names(data)
    ckey = ckey or {}
    for f in data.get("findings", []):
        aff = f.get("affected") or []
        keep = [e for e in aff if (ckey.get((f["id"], e)) or changes._key(e, names)) not in gone]
        if len(keep) != len(aff):
            f["affected"] = keep
            if not keep and f.get("status") in ("OPEN", "REVIEW"):
                f["status"] = "RESOLVED"
                f["note"] = ((f.get("note") or "") + (" · " if f.get("note") else "")
                             + "remaining entries were on devices removed in the console")
    return data


def signature(con) -> tuple:
    return tuple(con.execute("SELECT COUNT(*), MAX(id), MAX(revoked_at), COUNT(revoked_at) FROM retired").fetchone())


def create(con, cfg: dict, user: str, keys: list[str], reason: str, seen_now: set) -> int:
    reason = (reason or "").strip()[:500]
    if not reason:
        raise RetireError("a reason is required (e.g. scrapped, ticket number)")
    if not keys:
        raise RetireError("no device selected")
    known = {r["key"] for r in con.execute("SELECT key FROM devices")}
    unknown = [k for k in keys if k not in known]
    if unknown:
        raise RetireError("unknown device: " + ", ".join(k.split(":", 1)[1] for k in unknown[:5]))
    now = M._now()                    # also devices seen right now: they come back with the next scan that finds them
    eff = active(con)
    n = 0
    with con:
        for k in keys:
            if k in eff:
                continue
            con.execute("INSERT INTO retired (device, reason, created_by, created_at) VALUES (?,?,?,?)", (k, reason, user, now))
            M.audit(con, cfg, user, "retire.create", k, {"reason": reason, "seen_now": k in (seen_now or set())})
            n += 1
    return n


def revoke(con, cfg: dict, user: str, rid: int, reason: str = "", action: str = "retire.revoke") -> str:
    with con:
        r = con.execute("SELECT * FROM retired WHERE id=? AND revoked_at IS NULL", (rid,)).fetchone()
        if not r:
            raise RetireError("retirement not found or already ended")
        con.execute("UPDATE retired SET revoked_by=?, revoked_at=?, revoke_reason=? WHERE id=?",
                    (user, M._now(), (reason or "").strip()[:500], rid))
        M.audit(con, cfg, user, action, r["device"], {"reason": (reason or "").strip()[:500], "retired_by": r["created_by"]})
    return r["device"]


def lift_seen(con, cfg: dict) -> list[str]:
    """Worker, after an import: end the retirements of devices that were seen again after them."""
    out = []
    seen = _last_seen_at(con)
    for r in con.execute("SELECT r.id, r.device, r.created_at, d.last_run FROM retired r JOIN devices d ON d.key=r.device "
                         "WHERE r.revoked_at IS NULL").fetchall():
        if _seen_after(seen.get(r["device"]), r["created_at"]):
            revoke(con, cfg, "worker", r["id"], f"seen again in run {r['last_run']}", action="retire.lifted")
            out.append(r["device"])
    return out
