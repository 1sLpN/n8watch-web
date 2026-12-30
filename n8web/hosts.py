"""Host view of the current state: which findings are open on which device (from state.merge)."""
from __future__ import annotations

import ipaddress
import json
from datetime import datetime, timedelta

SEV_ORDER = ["critical", "high", "medium", "low", "info"]
SHOWN = ("OPEN", "REVIEW", "INFO")


def _dt(s):
    try:
        return datetime.fromisoformat(str(s)[:19])
    except ValueError:
        return None


def net_of(ip: str) -> str:
    try:
        return str(ipaddress.ip_network(f"{ip}/24", strict=False))
    except ValueError:
        return "no IP"


def build(m: dict, sc: dict, devrows: list, titles: dict, find=None, retired: dict | None = None,
          long_days: int = 30) -> dict:
    """m = state.merge() result, sc = scoring.score() of the merged findings, devrows = rows of the devices table.
    -> {key: host dict}"""
    import changes  # n8watch
    from . import importer
    cur = m["data"]
    names = changes._names(cur)
    smb = ((cur.get("nxc") or {}).get("smb")) or {}
    hostsd = cur.get("hosts") or {}
    idn = changes.idents(cur)
    keyof = {ip: (f"n:{n}" if n else f"ip:{ip}") for ip, n in names.items()}
    # when was each device checked last: base run, or the latest re-check that reached it
    last = {k: (m["base"], "full run") for k in keyof.values()}
    for ev in m["events"]:
        for ip in ev["reached"]:
            k = keyof.get(ip) or f"ip:{ip}"
            last[k] = (ev["started"], "re-check")
    H: dict = {}
    for r in devrows:
        H[r["key"]] = {"key": r["key"], "label": r["key"].split(":", 1)[1], "ip": r["last_ip"], "os": r["os"] or "",
                       "source": r["source"] or "", "first_seen": r["first_seen"], "first_run": r["first_run"],
                       "last_seen": r["last_seen"], "seen_now": False, "items": [], "ports": [],
                       "ips": json.loads(r["ips"] or "[]")}
    for ip, k in keyof.items():
        h = H.setdefault(k, {"key": k, "label": k.split(":", 1)[1], "first_seen": "", "first_run": "", "last_seen": "",
                             "source": "", "items": [], "ips": []})
        h.update(ip=ip, seen_now=True, os=(smb.get(ip) or {}).get("os") or h.get("os") or (hostsd.get(ip) or {}).get("vendor", ""),
                 source=(idn.get(ip) or ("", ""))[1] or h.get("source", ""), ports=importer._ports(hostsd.get(ip) or {}))
    for n, ips in changes.identity_conflicts(cur).items():      # AUD-002: one name on several IPs at the same time
        h = H.get(f"n:{n}")
        if h is not None:
            h["conflict"] = ips
    ckey = m.get("ckey") or {}
    for f in cur.get("findings", []):
        if f.get("status") not in SHOWN:
            continue
        p = sc["findings"].get(f["id"]) or {}
        for e in f.get("affected") or []:
            k = ckey.get((f["id"], e)) or changes._key(e, names)
            if k.startswith("x:"):
                continue
            h = H.setdefault(k, {"key": k, "label": k.split(":", 1)[1], "ip": e.split()[0], "os": "", "source": "",
                                 "first_seen": "", "first_run": "", "last_seen": "", "seen_now": True, "items": [],
                                 "ports": [], "ips": []})
            it = next((x for x in h["items"] if x["fid"] == f["id"]), None)
            if not it:
                it = {"fid": f["id"], "title": titles.get(f["id"], f["id"]), "status": f["status"], "entries": [],
                      "sev": p.get("severity", "info"), "grp": p.get("group", ""),
                      "pts": round(p.get("base", 0) * p.get("status_factor", 0)), "mark": None}
                mk = find(f["id"], k) if find else None
                if mk:
                    it["mark"] = mk
                    if mk["kind"] == "reviewed":
                        it["pts"] = 0
                h["items"].append(it)
            it["entries"].append(e)
    now = _dt(m["as_of"]) or datetime.now()
    for k, h in H.items():
        h["items"].sort(key=lambda x: (SHOWN.index(x["status"]), SEV_ORDER.index(x["sev"]) if x["sev"] in SEV_ORDER else 9, x["fid"]))
        live = [x for x in h["items"] if not (x["mark"] and x["mark"]["kind"] == "reviewed")]
        h["n_open"] = sum(1 for x in live if x["status"] == "OPEN")
        h["n_review"] = sum(1 for x in live if x["status"] == "REVIEW")
        h["n_marked"] = sum(1 for x in h["items"] if x["mark"])
        h["n_accepted"] = sum(1 for x in h["items"] if x["mark"] and x["mark"]["kind"] == "accepted")
        h["pts"] = sum(x["pts"] for x in h["items"])
        act = [x for x in live if x["status"] in ("OPEN", "REVIEW")]
        h["worst"] = min((x["sev"] for x in act), key=lambda s: SEV_ORDER.index(s) if s in SEV_ORDER else 9) if act else ""
        h["checked"], h["checked_by"] = last.get(k, (None, ""))
        ls = _dt(h["last_seen"]) or _dt(h["checked"])
        h["stale"] = (not h["seen_now"]) and bool(ls) and (now - ls) > timedelta(days=7)
        h["long"] = (not h["seen_now"]) and bool(ls) and (now - ls) > timedelta(days=long_days)
        h["carried"] = k in (m.get("carried") or {})
        h["retired"] = (retired or {}).get(k)
        if not h["seen_now"]:
            h["checked"], h["checked_by"] = (h["last_seen"] or None), "last seen"
        h["net"] = net_of(h.get("ip") or "")
        h["state"] = "open" if h["n_open"] else ("review" if h["n_review"] else "clean")
        h["rc"] = h["checked_by"] == "re-check"
    return H


def flags(h: dict, full_run: str) -> set:
    """The filters a host belongs to – one definition for the Hosts page and the host inventory of the current state."""
    if h["retired"]:
        return {"retired"}
    seen, out = h["seen_now"], set()
    for name, ok in (("all", seen), ("open", h["n_open"]), ("crit", h["worst"] == "critical"), ("review", h["n_review"] and not h["n_open"]),
                     ("clean", seen and not h["n_open"] and not h["n_review"]), ("new", seen and h["first_run"] == full_run),
                     ("rc", h["rc"]), ("gone", not seen), ("long", h["long"])):
        if ok:
            out.add(name)
    return out
