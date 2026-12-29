"""Own views of the current state: they filter and arrange the page, nothing else.

A view never changes a scan, a finding or the score. The score stays the one of the whole network, and every view says how
many open findings it leaves out. The weekly archive and the reports are always complete. A view is no access control: who
can sign in can open "Everything".
"""
from __future__ import annotations

import ipaddress
import json
import re
from datetime import datetime, timezone

MAX_VIEWS = 100          # per person and shared together
MAX_NETS = 50
SEVS = ("all", "high")
DEFAULT_SHOW = ("groups", "nums", "over")


class ViewError(ValueError):
    pass


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _clean(s, limit: int) -> str:
    return re.sub(r"[\x00-\x1f\x7f]+", " ", str(s or "")).strip()[:limit]


def blocks() -> list[str]:
    import report  # n8watch
    return [k for k, _n in report.VIEW_BLOCKS]


def clean(spec: dict, strict: bool = False) -> dict:
    """Only known values, in a fixed form. strict: raise instead of leaving out (saving)."""
    import selection as S  # n8watch
    all_, known = blocks(), [t[0] for t in S.TOPICS]
    nets = []
    seen: set = set()
    for n in list(spec.get("nets") or [])[:10 * MAX_NETS]:
        if len(nets) > MAX_NETS:                      # one too many is enough to know
            break
        try:
            x = str(ipaddress.ip_network(str(n).strip()[:64], strict=False))
        except ValueError:
            if strict:
                raise ViewError(f"not a network: {_clean(n, 40)} (for example 10.0.10.0/24)") from None
            continue
        if x not in seen:
            seen.add(x)
            nets.append(x)
    if strict and len(nets) > MAX_NETS:
        raise ViewError(f"at most {MAX_NETS} networks")
    order = list(dict.fromkeys(k for k in spec.get("order") or [] if k in all_))
    order += [k for k in all_ if k not in order]
    show = [k for k in all_ if k in (spec.get("show") or [])]
    if strict and not show:
        raise ViewError("show at least one block")
    prof = spec.get("profile")
    return {"topics": [t for t in known if t in (spec.get("topics") or [])], "sev": spec.get("sev") if spec.get("sev") in SEVS else "all",
            "profile": number(prof), "nets": nets[:MAX_NETS], "show": show or list(DEFAULT_SHOW), "order": order}


def number(v) -> int:
    """An ID from a form or address: ASCII digits only, small enough for the database; anything else is 0."""
    return int(v) if re.fullmatch(r"[0-9]{1,15}", str(v or "")) else 0


def from_form(form: dict, lists: dict, strict: bool = False) -> dict:
    """Form fields -> spec. order: the position of every block as pos_<key>."""
    def pos(k):
        v = str(form.get("pos_" + k) or "")
        return int(v) if re.fullmatch(r"[0-9]{1,3}", v) else 99
    all_ = blocks()
    nets = list(lists.get("net", [])) + [x for x in re.split(r"[\s,;]+", form.get("nets") or "") if x]
    src = str(form.get("src") or "")
    return clean({"topics": lists.get("topic", []) if src != "profile" else [], "profile": form.get("profile") if src == "profile" else 0,
                  "sev": form.get("sev"), "nets": nets, "show": lists.get("show", []),
                  "order": sorted(all_, key=lambda k: (pos(k), all_.index(k)))}, strict)


def _row(r) -> dict:
    return {**dict(r), "spec": clean(json.loads(r["spec"]))}


def visible(con, user: str) -> list[dict]:
    """The shared views and the person's own ones."""
    return [_row(r) for r in con.execute("SELECT * FROM views WHERE deleted_at IS NULL AND (shared=1 OR created_by=?) "
                                         "ORDER BY shared DESC, lower(name), id", (user,))]


def get(con, user: str, vid: int) -> dict | None:
    r = con.execute("SELECT * FROM views WHERE id=? AND deleted_at IS NULL AND (shared=1 OR created_by=?)", (vid, user)).fetchone()
    return _row(r) if r else None


def start(con, user: str) -> int:
    r = con.execute("SELECT view_id FROM view_start WHERE user=?", (user,)).fetchone()
    return r["view_id"] if r else 0


def may_change(v: dict, user: str, analyst: bool) -> bool:
    """An own private view: its owner. A view for everyone: analyst or operator."""
    return analyst if v["shared"] else v["created_by"] == user


def save(con, cfg: dict, user: str, analyst: bool, form: dict, lists: dict, vid: int | None = None) -> int:
    from . import marks
    name = _clean(form.get("name"), 60)
    if len(name) < 2:
        raise ViewError("please give the view a name (2 to 60 characters)")
    if name.lower() == "everything":
        raise ViewError("“Everything” is the complete page – please choose another name")
    shared = 1 if form.get("who") == "all" else 0
    if shared and not analyst:
        raise ViewError("a view for everyone needs the analyst role – save it for yourself")
    if not marks.quota(con, user, "view."):
        raise ViewError("too many changes in the last hour – try again later")
    spec = from_form(form, lists, strict=True)
    if form.get("src") == "profile" and not con.execute("SELECT 1 FROM profiles WHERE id=? AND deleted_at IS NULL", (spec["profile"],)).fetchone():
        raise ViewError("please choose a scan profile")
    with con:
        con.execute("BEGIN IMMEDIATE")
        if vid is None:
            if con.execute("SELECT COUNT(*) FROM views WHERE deleted_at IS NULL AND created_by=?", (user,)).fetchone()[0] >= MAX_VIEWS:
                raise ViewError(f"at most {MAX_VIEWS} views")
            vid = con.execute("INSERT INTO views (name, spec, shared, created_by, created_at) VALUES (?,?,?,?,?)",
                              (name, json.dumps(spec), shared, user, _now())).lastrowid
            act = "view.create"
        else:
            old = get(con, user, vid)
            if not old:
                raise ViewError("this view no longer exists")
            if not may_change(old, user, analyst):
                raise ViewError("changing a view for everyone needs the analyst role")
            # a view for everyone that becomes private again belongs to the person who made it private
            con.execute("UPDATE views SET name=?, spec=?, shared=?, created_by=?, updated_by=?, updated_at=? WHERE id=?",
                        (name, json.dumps(spec), shared, old["created_by"] if shared else user, user, _now(), vid))
            act = "" if (name, spec, shared) == (old["name"], old["spec"], old["shared"]) else "view.change"
        if form.get("start"):
            con.execute("INSERT OR REPLACE INTO view_start VALUES (?,?)", (user, vid))
        else:
            con.execute("DELETE FROM view_start WHERE user=? AND view_id=?", (user, vid))
        if act:                                       # nothing changed: no entry
            marks.audit(con, cfg, user, act, name, {"view": vid, "shared": bool(shared), **spec})
    return vid


def delete(con, cfg: dict, user: str, analyst: bool, vid: int) -> str:
    from . import marks
    with con:
        v = get(con, user, vid)
        if not v:
            raise ViewError("this view no longer exists")
        if not may_change(v, user, analyst):
            raise ViewError("deleting a view for everyone needs the analyst role")
        con.execute("UPDATE views SET deleted_by=?, deleted_at=? WHERE id=?", (user, _now(), vid))
        con.execute("DELETE FROM view_start WHERE view_id=?", (vid,))
        marks.audit(con, cfg, user, "view.delete", v["name"], {"view": vid, "shared": bool(v["shared"])})
    return v["name"]


def retire_private(con, user: str) -> int:
    """A new account gets a name that somebody had before: the private views of that person are not handed on."""
    with con:
        con.execute("DELETE FROM view_start WHERE user=?", (user,))
        return con.execute("UPDATE views SET deleted_by=?, deleted_at=? WHERE created_by=? AND shared=0 AND deleted_at IS NULL",
                           ("account created again", _now(), user)).rowcount


def set_start(con, user: str, vid: int) -> None:
    with con:
        if vid:
            con.execute("INSERT OR REPLACE INTO view_start VALUES (?,?)", (user, vid))
        else:
            con.execute("DELETE FROM view_start WHERE user=?", (user,))


def resolve(spec: dict, order: list[str], sev_of: dict, profiles: dict) -> tuple[set, str]:
    """-> (finding IDs the view shows, what it shows as text). profiles: {id: profile}"""
    import selection as S  # n8watch
    ids, txt = set(order), []
    if spec["profile"]:
        p = profiles.get(spec["profile"])
        if p:
            ids &= set(p["checks"])
            txt.append(f"checks of the scan profile {p['name']}")
        else:
            txt.append("all checks (the scan profile of this view was deleted)")
    elif spec["topics"]:
        ids = {f for f in ids if S.topic(f) in spec["topics"]}
        txt.append(", ".join(t[1] for t in S.TOPICS if t[0] in spec["topics"]))
    if spec["sev"] == "high":
        ids = {f for f in ids if sev_of.get(f) in ("critical", "high")}
        txt.append("high and critical")
    if spec["nets"]:
        txt.append(", ".join(spec["nets"][:4]) + (f" +{len(spec['nets']) - 4}" if len(spec["nets"]) > 4 else ""))
    return ids, " · ".join(txt) or "all checks, all networks"
