"""Which checks run: the base selection of this installation and the part of it a scan profile uses.

Base selection (one per installation) = all checks of the catalogue, minus
  - checks that are never automated (MANUAL),
  - checks.disabled in scope.yaml – the lock of whoever has root on the scanner, nothing else can switch them on again,
  - checks switched off in the web console (<output_dir>/checks.json, written by the root worker),
  - CARE checks that nobody switched on (scope.yaml flag or the console).
A switched-off check does not run anywhere: its step is left out when nothing else needs it, and inside a step its own
queries are left out. Its finding is NOT_CHECKED with "off" – never RESOLVED, so nothing counts as fixed.
A scan profile (`run --checks …`) is a part of the base selection. All other findings of that run are NOT_CHECKED.
"""
from __future__ import annotations

import json
import os
import re
import stat
from pathlib import Path

FILE = "checks.json"                       # in output_dir, next to runs/
MAX_FILE = 256 * 1024
ID = re.compile(r"NWATCH-\d{3}")
LABEL = re.compile(r"[^\x00-\x1f\x7f-][^\x00-\x1f\x7f]{0,59}")          # never looks like an option


def _ids(text: str) -> frozenset:
    return frozenset(f"NWATCH-{x}" for x in text.split())


# never automated: could lock accounts or disturb the network – checked by hand
MANUAL = _ids("010 024 036 037 039")
# off by default, each needs a deliberate decision: check -> its flag under checks: in scope.yaml
CARE = {"NWATCH-043": "ntlm_reflection", "NWATCH-044": "ssh_domain_creds"}
# checks that sign in with the audit account – without any of them a run makes no logon at all
LOGON = _ids("008 009 011 012 013 014 027 029 043 044 047 049 050 051 055 056 057 058 059 060 061 062 063")

ORDER = ("listen", "discovery", "tcp", "udp", "smb", "snmp", "ldap", "certipy", "mssql", "wpad", "egress")
# check -> steps that deliver its data
NEEDS = {f"NWATCH-{k}": v for k, v in {
    "001": ("tcp", "smb"), "002": ("tcp", "smb"), "003": ("tcp",), "004": ("udp",), "005": ("listen",),
    "006": ("listen",), "007": ("listen",), "008": ("smb",), "009": ("tcp", "smb"), "011": ("ldap",),
    "012": ("ldap",), "013": ("ldap",), "014": ("ldap",), "015": ("tcp",), "016": ("snmp",), "017": ("udp", "mssql"),
    "018": ("tcp", "smb"), "019": ("tcp",), "020": ("tcp",), "021": ("tcp", "mssql"), "022": ("tcp",),
    "023": ("snmp",), "025": ("tcp",), "026": ("wpad",), "027": ("certipy",), "028": ("tcp",), "029": ("certipy",),
    "030": ("tcp",), "031": ("tcp",), "032": ("tcp",), "033": ("tcp", "udp"), "034": ("tcp",), "035": ("tcp",),
    "038": ("tcp", "smb"), "040": ("tcp", "udp"), "041": ("tcp", "smb"), "042": ("tcp", "smb"), "043": ("tcp", "smb"),
    "044": ("tcp", "smb"), "045": ("tcp",), "046": ("egress",), "047": ("tcp", "mssql"), "048": ("tcp",),
    "049": ("certipy",), "050": ("ldap",), "051": ("ldap",), "052": ("tcp",), "053": ("tcp",), "054": ("tcp",),
    **{f"{n:03d}": ("ldap",) for n in range(55, 64)},
}.items()}
# NWATCH-038 (computer list) and NWATCH-021 (SPNs) also use AD, but only when the ldap step runs for another check
# anyway: without Active Directory they still work from what the devices show.
# checks whose results belong to a device: the SMB banner gives the device its name (device identity)
PER_HOST_STEPS = {"tcp", "udp", "snmp", "mssql"}

TOPICS = (
    ("ad", "Active Directory & Kerberos", _ids("010 011 012 013 014 027 029 041 042 049 050 051 055 056 057 058 059 060 061 062 063")),
    ("smb", "SMB & NTLM", _ids("001 002 008 009 018 039 043 046")),
    ("net", "Name resolution & network", _ids("004 005 006 007 024 026 034 036 037 040")),
    ("rem", "Remote access & file transfer", _ids("003 015 019 020 028 035 044 048")),
    ("db", "Databases", _ids("017 021 022 047")),
    ("cve", "Known exploited versions", _ids("045 052 053 054")),
    ("dev", "Web, devices & systems", _ids("016 023 025 030 031 032 033 038")),
)


class SelectionError(SystemExit):
    pass


def topic(fid: str) -> str:
    return next((k for k, _n, ids in TOPICS if fid in ids), "dev")


def steps(active, full: bool = False, hosts: bool = False) -> list[str]:
    """Scan steps the given checks need. full: a full scan always keeps discovery, tcp and smb (host list and device
    names). hosts: single hosts or networks – no discovery by itself."""
    need: set = set()
    for fid in active:
        need |= set(NEEDS.get(fid, ()))
    if need & PER_HOST_STEPS:
        need.add("smb")
    if full:
        need |= {"discovery", "tcp", "smb"}
    elif need and not hosts:
        need.add("discovery")
    return [s for s in ORDER if s in need]


# ---- the file the worker writes ------------------------------------------------------------------------------
def clean_text(v, limit: int) -> str:
    return re.sub(r"[\x00-\x1f\x7f]+", " ", str(v or "")).strip()[:limit]


def check_doc(doc, known: set) -> dict:
    """-> {"off": {id: {reason, by, at}}, "on": [ids]}; ValueError for anything else. known = IDs of the catalogue."""
    if not isinstance(doc, dict) or not isinstance(doc.get("off"), dict) or not isinstance(doc.get("on"), list):
        raise ValueError("off (mapping) and on (list) expected")
    ids = [*doc["off"], *doc["on"]]
    bad = [x for x in ids if not isinstance(x, str) or not ID.fullmatch(x)]
    if bad or len(ids) > 1000:
        raise ValueError(f"not a check ID: {str(bad[:1])[:80]}" if bad else "too many entries")
    off = {}
    for k, v in doc["off"].items():
        v = v if isinstance(v, dict) else {}
        if k in known and k not in MANUAL:
            off[k] = {"reason": clean_text(v.get("reason"), 300), "by": clean_text(v.get("by"), 120),
                      "at": clean_text(v.get("at"), 40)}
    return {"off": off, "on": sorted(x for x in set(doc["on"]) if x in CARE and x in known and x not in off)}


def path(cfg: dict) -> Path:
    return Path(cfg["output_dir"]) / FILE


def read(cfg: dict, known: set) -> dict:
    """The console's selection, or an empty one if there is no file. A file that cannot be trusted or read stops the
    run: going on would run checks somebody switched off."""
    p = path(cfg)
    try:
        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return {"off": {}, "on": []}
    except OSError as ex:
        raise SelectionError(f"[-] {p}: {ex.strerror} – scan stopped (selection of the checks not readable)")
    with os.fdopen(fd, "rb") as fh:
        st = os.fstat(fh.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid not in (0, os.geteuid()) or st.st_mode & 0o022:
            raise SelectionError(f"[-] {p}: must be a file of root that nobody else can write – scan stopped")
        raw = fh.read(MAX_FILE + 1)
    try:
        if len(raw) > MAX_FILE:
            raise ValueError("too large")
        return check_doc(json.loads(raw.decode("utf-8")), known)
    except (ValueError, RecursionError) as ex:
        raise SelectionError(f"[-] {p}: {ex} – scan stopped (selection of the checks not readable)")


def write(cfg: dict, doc: dict) -> None:
    p = path(cfg)
    tmp = p.with_name(f".{FILE}.{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(doc, fh, ensure_ascii=False, indent=1, sort_keys=True)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, p)
    except OSError:
        tmp.unlink(missing_ok=True)
        raise


# ---- the selection of one run --------------------------------------------------------------------------------
def base(cfg: dict, known, doc: dict | None = None) -> dict:
    """-> {"active": [ids], "off": {id: {src, reason, by, at}}, "manual": [ids], "total": n}
    src: config (scope.yaml, locked) | console | default (needs care, nobody switched it on)."""
    doc = doc or {"off": {}, "on": []}
    c = cfg.get("checks") or {}
    locked = set(c.get("disabled") or [])
    off, manual = {}, []
    for fid in known:
        if fid in MANUAL:
            manual.append(fid)
        elif fid in locked:
            off[fid] = {"src": "config", "reason": "checks.disabled in scope.yaml", "by": "", "at": ""}
        elif fid in doc["off"]:
            off[fid] = {"src": "console", **doc["off"][fid]}
        elif fid in CARE and not c.get(CARE[fid]) and fid not in doc["on"]:
            off[fid] = {"src": "default", "reason": "off by default, needs care", "by": "", "at": ""}
    return {"active": [f for f in known if f not in off and f not in manual], "off": off, "manual": manual,
            "total": len(list(known))}


def for_run(cfg: dict, known: list, only: list | None = None, label: str = "") -> dict:
    """Selection of a run; also sets the flags of the CARE checks in cfg. only: the checks of a scan profile."""
    sel = base(cfg, known, read(cfg, set(known)))
    if only is not None:
        bad = [x for x in only if x not in known]
        if bad:
            raise SelectionError(f"[-] unknown checks: {', '.join(bad[:5])}")
        sel["only"] = [f for f in known if f in set(only)]
        sel["skipped"] = [f for f in sel["only"] if f not in sel["active"]]
        if label:
            if not LABEL.fullmatch(label):
                raise SelectionError("[-] --label: at most 60 printable characters")
            sel["name"] = label
    c = cfg.setdefault("checks", {})
    for fid, flag in CARE.items():
        c[flag] = fid in sel["active"]
    cfg["_run_checks"] = runs(sel)
    return sel


def runs(sel: dict) -> list:
    """Checks that really run: the active ones, in a profile only its part of them."""
    return [f for f in sel["active"] if "only" not in sel or f in sel["only"]]


def want(cfg: dict, *nums: str) -> bool:
    """Does this run need one of these checks? Without a selection (older callers, tests) everything runs."""
    act = cfg.get("_run_checks")
    return act is None or any(f"NWATCH-{n}" in act for n in nums)


def apply(findings: list, sel: dict | None, locked=()) -> None:
    """Marks the findings of checks that did not run – after the evaluation, whatever their data says."""
    off = {fid: {"src": "config", "reason": "checks.disabled in scope.yaml", "by": "", "at": ""} for fid in locked}
    off.update((sel or {}).get("off") or {})
    only = (sel or {}).get("only")
    for f in findings:
        if f["id"] in MANUAL:
            continue
        o = off.get(f["id"])
        if o:
            f.update(status="NOT_CHECKED", affected=[], note=off_note(o), off=o)
            f.pop("checked", None)
        elif only is not None and f["id"] not in only:
            f.update(status="NOT_CHECKED", affected=[], note="not part of this scan profile")
            f.pop("checked", None)


def off_note(o: dict) -> str:
    who = " · ".join(x for x in (o.get("by"), str(o.get("at") or "")[:10]) if x)
    if o.get("src") == "default":
        return "switched off (default, needs care)"
    return f"switched off: {o.get('reason') or 'no reason'}" + (f" ({who})" if who else "")


def shown(f: dict | None) -> str | None:
    """Status as displayed: a switched-off check is "off" – and "off, was open" if its last result was open. Never fixed."""
    if not f or not f.get("off"):
        return (f or {}).get("status")
    return "OFF_OPEN" if (f.get("was") or {}).get("status") in ("OPEN", "REVIEW") else "OFF"


def summary(run: dict, known: list) -> dict:
    """How much of the catalogue a run (or a merged state) covers by choice -> {"active", "total", "manual", "off": [ids],
    "name", "only"}; also for results from before the selection existed."""
    s = run.get("selection") or {}
    off = off_ids(run)
    man = [f for f in known if f in MANUAL]
    return {"active": len([f for f in known if f not in off and f not in MANUAL]), "total": len(known), "manual": len(man),
            "off": [f for f in known if f in off], "name": s.get("name", ""), "only": s.get("only")}


def same_checks(prev: dict, cur: dict) -> dict:
    """prev as if the checks that are off now had been off then, too: otherwise the score would seem to improve just
    because somebody switched checks off."""
    gone = off_ids(cur) - off_ids(prev)
    if not gone:
        return prev
    cf = {f["id"]: f for f in cur.get("findings", [])}
    return {**prev, "findings": [{**f, "status": "NOT_CHECKED", "affected": [], "off": cf[f["id"]].get("off") or {"src": "config"},
                                  **({"was": {"status": f.get("status"), "n": len(f.get("affected") or [])}}
                                     if f.get("status") in ("OPEN", "REVIEW") else {})}
                                 if f["id"] in gone else f for f in prev.get("findings", [])]}


def off_ids(run: dict) -> set:
    """Checks that were switched off in a stored run (older runs: only the note says so)."""
    return {f["id"] for f in run.get("findings", [])
            if f.get("off") or f.get("note") == "disabled in the configuration"
            or (f["id"] in CARE and f.get("status") == "NOT_CHECKED" and "selection" not in run)}
