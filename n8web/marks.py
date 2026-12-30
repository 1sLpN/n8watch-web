"""Marks (reviewed / accepted risk) and the audit log.

Scope of a mark:  finding on one device (fid, device) · finding on all devices (fid, '*') · all findings of a device ('*', device)
Effect:           reviewed = false positive / not exploitable -> the entry counts 0 points (hidden from the score)
                  accepted = known risk, still counted, but shown as accepted until it expires
                  expired or revoked marks have no effect – the entry is open again.
Every change writes an audit entry (database + one JSON line in audit_log for the SIEM).
"""
from __future__ import annotations

import json
import os
import re
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

KINDS = ("reviewed", "accepted")
QUEUE_ONLY = False         # set in processes that switch between root and the database owner: they only queue events for
                           # the SIEM; siem_tick of the worker delivers them, never a thread beside a change of rights
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


class MarkError(ValueError):
    pass


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def today() -> str:
    return date.today().isoformat()


# created_by / owner stay the stable ID (Entra: tenant + object ID); by_name / owner_name are the display names
_SEL = ("SELECT m.*, ib.display AS by_name, io.display AS owner_name FROM marks m "
        "LEFT JOIN identities ib ON ib.uid = m.created_by LEFT JOIN identities io ON io.uid = m.owner ")


def active(con, day: str | None = None) -> list[dict]:
    day = day or today()
    return [dict(r) for r in con.execute(
        _SEL + "WHERE m.revoked_at IS NULL AND (m.expires IS NULL OR m.expires='' OR m.expires>=?) ORDER BY m.id", (day,))]


def expired(con, day: str | None = None) -> list[dict]:
    day = day or today()
    return [dict(r) for r in con.execute(
        _SEL + "WHERE m.revoked_at IS NULL AND m.expires IS NOT NULL AND m.expires<>'' AND m.expires<? ORDER BY m.expires",
        (day,))]


def finder(marks: list[dict]):
    """-> find(fid, device) returning the most specific active mark or None."""
    exact, per_f, per_d = {}, {}, {}
    for m in marks:
        if m["fid"] != "*" and m["device"] != "*":
            exact.setdefault((m["fid"], m["device"]), m)
        elif m["device"] == "*":
            per_f.setdefault(m["fid"], m)
        else:
            per_d.setdefault(m["device"], m)

    def find(fid: str, device: str):
        return exact.get((fid, device)) or per_f.get(fid) or per_d.get(device)
    return find


def label(m: dict) -> str:
    who = m.get("by_name") or m.get("created_by") or "?"
    if m["kind"] == "reviewed":
        return f"reviewed by {who}: {m['reason']}"
    return f"accepted until {m.get('expires')} ({m.get('owner_name') or m.get('owner') or who}): {m['reason']}"


def _who(k: str) -> str:
    """Device or entry in a note, always without a blank (compact() reads the first word as the name)."""
    return "entry" if k.startswith("x:") else k.split(":", 1)[1]


def _names_short(xs: list[str], n: int = 6) -> str:
    return ", ".join(xs[:n]) + (f" +{len(xs) - n}" if len(xs) > n else "")


def _of(xs: list[str]) -> str:
    """"3 hosts", or "3 entries" for accounts and files"""
    one, many = ("entry", "entries") if any(x.startswith(("ad: ", "sysvol: ")) for x in xs) else ("host", "hosts")
    return f"{len(xs)} {one if len(xs) == 1 else many}"


def _plain(xs: list[str]) -> list[str]:
    return [re.sub(r"^(?:ad|sysvol): ", "", x) for x in xs]


def compact(lines: list[str], split: bool = False) -> list:
    """split: [{"text": line without names, "names": [(what, [names])]}] – for a page that folds the names away."""
    out, parts = _compact(lines)
    return parts if split else out


def _compact(lines: list[str]) -> tuple[list[str], list[dict]]:
    """Group per-host notes for display: one line per mark and one per re-check run instead of one per host.
    "✓ WS-1 reviewed by a: x" ×28      -> "✓ reviewed by a: x – 28 hosts: WS-1, WS-2, … +22"
    "16 Dec 12:10 · rid: WS-1 fixed"   -> "16 Dec 12:10 · rid: 2 fixed (WS-1, WS-2) · 4 still open (…)" """
    marks: dict = {}
    runs: dict = {}
    carried: dict = {}
    other: list = []
    for t in lines:
        m = re.match(r"^([✓⚑]) (\S+) (.+)$", t)
        if m and not t.startswith("✓ reviewed by") and not t.startswith("✓ accepted"):
            marks.setdefault((m.group(1), m.group(3)), []).append(m.group(2))
            continue
        m = re.match(r"^(.+? · \S+): (.+) (fixed|new|still open)$", t)
        if m:
            runs.setdefault(m.group(1), {}).setdefault(m.group(3), []).append(m.group(2))
            continue
        m = re.match(r"^([◌◐]) (.+?) (not (?:seen since|verified in) .+)$", t)
        if m:
            carried.setdefault((m.group(1), m.group(3)), []).append(m.group(2))
            continue
        other.append(t)
    out, parts = list(other), [{"text": x, "names": []} for x in other]
    for head, kinds in runs.items():
        ks = [(k, _plain(kinds[k])) for k in ("fixed", "still open", "new") if kinds.get(k)]
        out.append(head + ": " + " · ".join(f"{len(v)} {k} ({_names_short(v, 4)})" for k, v in ks))
        parts.append({"text": head + ": " + " · ".join(f"{len(v)} {k}" for k, v in ks), "names": ks})
    for (sym, lab), hosts in marks.items():
        if set(hosts) == {"entry"}:
            out.append(f"{sym} {lab} – {len(hosts)} entr{'ies' if len(hosts) > 1 else 'y'}")
            parts.append({"text": out[-1], "names": []})
            continue
        out.append(f"{sym} {lab} – {len(hosts)} host{'s' if len(hosts) > 1 else ''}: {_names_short(hosts)}")
        parts.append({"text": f"{sym} {lab} – {_of(hosts)}", "names": [("", hosts)]})
    for (sym, lab), hosts in carried.items():
        out.append(f"{sym} {_of(hosts)} {lab}: {_names_short(_plain(hosts))}")
        parts.append({"text": f"{sym} {_of(hosts)} {lab}", "names": [("", _plain(hosts))]})
    return out, parts


def apply(data: dict, marks: list[dict], ckey: dict | None = None) -> tuple[dict, dict, dict]:
    """Effective state: reviewed entries removed (0 points), accepted ones kept.
    -> (data copy, notes {fid: [text]}, counts {"reviewed": n, "accepted": n})"""
    import copy
    import changes  # n8watch
    if not marks:
        return data, {}, {"reviewed": 0, "accepted": 0}
    find = finder(marks)
    names = changes._names(data)
    out = copy.copy(data)
    out["findings"] = []
    notes: dict = {}
    cnt = {"reviewed": 0, "accepted": 0}
    for f in data.get("findings", []):
        if f.get("status") not in ("OPEN", "REVIEW", "INFO") or not f.get("affected"):
            m = find(f["id"], "*") if f.get("status") in ("OPEN", "REVIEW") else None
            if m and m["kind"] == "reviewed" and m["device"] == "*":
                notes.setdefault(f["id"], []).append("✓ " + label(m))
                cnt["reviewed"] += 1
                f = dict(f, status="INFO")
            out["findings"].append(f)
            continue
        keep = []
        for e in f["affected"]:
            k = (ckey or {}).get((f["id"], e)) or changes._key(e, names)
            m = find(f["id"], k)                       # "x:…": an entry without a device – marked by its own text
            if m and m["kind"] == "reviewed":
                cnt["reviewed"] += 1
                notes.setdefault(f["id"], []).append(f"✓ {_who(k)} {label(m)}")
                continue
            if m and m["kind"] == "accepted":
                cnt["accepted"] += 1
                notes.setdefault(f["id"], []).append(f"⚑ {_who(k)} {label(m)}")
            keep.append(e)
        nf = dict(f, affected=keep)
        if not keep and f["status"] in ("OPEN", "REVIEW"):
            nf["status"] = "INFO"                       # everything reviewed: no points, but not "no finding"
        out["findings"].append(nf)
    return out, notes, cnt


MAX_CHANGES = {"view.": 100, "mark.": 3000}       # audit entries of one kind per person and hour


def quota(con, user: str, prefix: str, more: int = 1) -> bool:
    """May this person write `more` further entries of this kind? One person cannot flood the audit log and the SIEM."""
    since = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat(timespec="seconds")
    n = con.execute("SELECT COUNT(*) FROM audit WHERE user=? AND substr(action,1,?)=? AND ts>?",
                    (user, len(prefix), prefix, since)).fetchone()[0]
    return n + more <= MAX_CHANGES[prefix]


# ---- writing ---------------------------------------------------------------------------------------
def audit(con, cfg: dict, user: str, action: str, obj: str, details: dict) -> None:
    ts = _now()
    con.execute("INSERT INTO audit (ts, user, action, object, details) VALUES (?,?,?,?,?)",
                (ts, user, action, obj, json.dumps(details, ensure_ascii=False)))
    p = cfg.get("audit_log")
    if p:
        p = Path(p)
        p.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"timestamp": ts, "app": "n8watch-web", "user": user, "action": action,
                                 "object": obj, **details}, ensure_ascii=False) + "\n")
    forward(cfg, {"timestamp": ts, "app": "n8watch-web", "user": user, "action": action, "object": obj, **details})


def siem_forwarder(cfg: dict):
    sc = cfg.get("siem") or {}
    if not sc.get("host"):
        return None
    try:
        import siem  # n8watch core (scripts/ is on the path in the console and the worker)
    except ImportError:
        return None
    return siem.Forwarder(sc, Path(cfg["db"]).parent / "siem-spool.jsonl", app="n8watch-web")


def forward(cfg: dict, event: dict) -> None:
    """AUD-008: every audit entry also to the SIEM (spooled while it is unreachable, never blocks the app)."""
    fw = siem_forwarder(cfg)
    if fw is not None:
        fw.send(event, background=not QUEUE_ONLY, deliver=not QUEUE_ONLY)     # queued now, delivered without holding up the request


def _validate(cfg: dict, fid: str, device: str, kind: str, reason: str, expires: str,
              valid_fids: set | None, valid_devices: set | None) -> None:
    if kind not in KINDS:
        raise MarkError("unknown kind")
    if fid == "*" and device == "*":
        raise MarkError("a mark needs a finding or a device")
    if fid != "*" and valid_fids is not None and fid not in valid_fids:
        raise MarkError("unknown finding")
    if device != "*" and valid_devices is not None and device not in valid_devices:
        raise MarkError("unknown device")
    if len(reason) < 5:
        raise MarkError("a reason is required (at least 5 characters)")
    if len(reason) > 2000:
        raise MarkError("reason too long")
    if expires:
        if not DATE_RE.match(expires):
            raise MarkError("expiry must be YYYY-MM-DD")
        try:
            d = date.fromisoformat(expires)
        except ValueError as ex:
            raise MarkError("invalid expiry date") from ex
        if d < date.today():
            raise MarkError("expiry lies in the past")
        if d > date.today() + timedelta(days=int(cfg.get("max_accept_days") or 365)):
            raise MarkError(f"expiry more than {cfg.get('max_accept_days') or 365} days ahead")
    elif kind == "accepted":
        raise MarkError("an accepted risk needs an expiry date")


def check(fid: str, kind: str, reason: str, expires: str, cfg: dict, valid_fids: set | None = None) -> None:
    """Validate the common part of a mark before creating it for several hosts (nothing written on error)."""
    _validate(cfg, (fid or "").strip(), "*", (kind or "").strip(), (reason or "").strip(), (expires or "").strip(),
              valid_fids, None)


def create(con, cfg: dict, user: str, fid: str, device: str, kind: str, reason: str, owner: str = "",
           expires: str = "", valid_fids: set | None = None, valid_devices: set | None = None) -> int:
    fid, device, kind = (fid or "").strip(), (device or "").strip(), (kind or "").strip()
    reason, owner, expires = (reason or "").strip(), (owner or "").strip()[:120], (expires or "").strip()
    _validate(cfg, fid, device, kind, reason, expires, valid_fids, valid_devices)
    with con:
        # one active mark per scope: a new one replaces the old (revoked, kept for the record)
        old = con.execute("SELECT * FROM marks WHERE fid=? AND device=? AND revoked_at IS NULL", (fid, device)).fetchall()
        if len(old) == 1 and (old[0]["kind"], old[0]["reason"], old[0]["owner"] or "", old[0]["expires"] or "", old[0]["created_by"]) \
                == (kind, reason, owner, expires, user):
            return old[0]["id"]                        # exactly this mark exists
        for o in old:
            con.execute("UPDATE marks SET revoked_by=?, revoked_at=?, revoke_reason=? WHERE id=?",
                        (user, _now(), "replaced by a new mark", o["id"]))
        cur = con.execute("INSERT INTO marks (fid, device, kind, reason, owner, expires, created_by, created_at) "
                          "VALUES (?,?,?,?,?,?,?,?)", (fid, device, kind, reason, owner or None, expires or None, user, _now()))
        mid = cur.lastrowid
        audit(con, cfg, user, f"mark.{kind}", f"{fid} @ {device}",
              {"mark_id": mid, "fid": fid, "device": device, "reason": reason, "owner": owner, "expires": expires,
               "replaced": [o["id"] for o in old]})
    return mid


def revoke(con, cfg: dict, user: str, mid: int, reason: str = "") -> None:
    reason = (reason or "").strip()[:500]
    if not quota(con, user, "mark."):
        raise MarkError("too many changes in the last hour – try again later")
    with con:
        m = con.execute("SELECT * FROM marks WHERE id=? AND revoked_at IS NULL", (mid,)).fetchone()
        if not m:
            raise MarkError("mark not found or already revoked")
        con.execute("UPDATE marks SET revoked_by=?, revoked_at=?, revoke_reason=? WHERE id=?",
                    (user, _now(), reason or "revoked", mid))
        audit(con, cfg, user, "mark.revoke", f"{m['fid']} @ {m['device']}",
              {"mark_id": mid, "kind": m["kind"], "reason": reason})
