"""Device history: when was a device seen for the first time?

No database needed: a small JSON file <output_dir>/inventory.json, updated after every run.
If it does not exist yet, it is built once from all existing runs (runs/*/result.json).

A device is recognised by the name it reports itself (SMB banner, certificate), otherwise by its IP. That way a
Windows notebook that gets a new IP via DHCP does not count as a new device. Reverse DNS does not count: stale
and multiple PTR records would mix up devices. If this rule changes (KEYV), the file is rebuilt once from the
stored runs; the old one is kept as inventory.bak-<time>.json.
Name = SMB name (unique, not generic) or a TLS certificate with the IP in its SAN; if both fail: the IP.
"""
from __future__ import annotations

import json
import os
import time
from pathlib import Path

import changes


KEYV = 3


def _sig() -> str:
    """Key rule; if it changes, the history is rebuilt."""
    return str(KEYV)


def _key(ip: str, name: str) -> str:
    n = (name or "").strip().lower().split(".")[0]
    return f"n:{n}" if n else f"ip:{ip}"


def _hosts(data: dict) -> dict:
    """{ip: name} of all hosts of a run (SMB name or certificate, otherwise empty = IP)."""
    return {ip: n for ip, (n, _q) in changes.idents(data).items()}


def _date(data: dict) -> str:
    return str(data.get("started") or data.get("finished") or "")[:10]


def _path(cfg: dict) -> Path:
    return Path(cfg["output_dir"]) / "inventory.json"


def _merge(state: dict) -> None:
    """Device seen first without, later with a name: merge the entries,
    the earlier "first seen" wins."""
    state["_v"] = _sig()
    for k in [k for k in state if k.startswith("ip:")]:
        ip = k[3:]
        named = [n for n, e in state.items() if n.startswith("n:") and ip in e.get("ips", [])]
        if len(named) == 1:
            e, o = state[named[0]], state.pop(k)
            if o.get("first") and (not e.get("first") or o["first"] < e["first"]):
                e["first"], e["first_run"] = o["first"], o.get("first_run")
            e["last"] = max(e.get("last") or "", o.get("last") or "")


def _apply(state: dict, data: dict, run: str) -> None:
    day = _date(data)
    for ip, name in _hosts(data).items():
        k = _key(ip, name)
        if name and k not in state and f"ip:{ip}" in state:      # known device now has a name
            state[k] = state.pop(f"ip:{ip}")
        e = state.setdefault(k, {"first": day, "first_run": run, "ips": []})
        if day and (not e.get("first") or day < e["first"]):
            e["first"], e["first_run"] = day, run
        e["last"] = max(e.get("last") or "", day)
        e["name"] = name or e.get("name", "")
        if ip not in e["ips"]:
            e["ips"] = (e["ips"] + [ip])[-5:]


def load(cfg: dict, runs: list[dict]) -> dict:
    """Load the existing history; if missing, build it from the existing runs (oldest first)."""
    p = _path(cfg)
    if p.exists():
        try:
            st = json.loads(p.read_text(encoding="utf-8"))
            if st.get("_v") == _sig():
                _merge(st)
                return st
            p.replace(p.with_name(time.strftime("inventory.bak-%Y%m%d-%H%M%S.json")))   # different key rule: back up, rebuild
        except (OSError, ValueError):
            pass
    state: dict = {"_v": _sig()}
    for r in sorted(runs, key=lambda x: str(x.get("started", ""))):
        _apply(state, r, Path(r.get("_dir", "")).name)
    _merge(state)
    return state


def update(cfg: dict, runs: list[dict], data: dict, run: str) -> dict:
    """Record the run and save (readable by root only: contains host names/IPs)."""
    state = load(cfg, [r for r in runs if Path(r.get("_dir", "")).name != run])
    _apply(state, data, run)
    _merge(state)
    p = _path(cfg)
    tmp = p.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(state, fh, indent=1, sort_keys=True)
    os.replace(tmp, p)
    return state


def for_run(state: dict, data: dict, run: str) -> dict:
    """{ip: {"first": date, "new": bool, "other_ips": earlier IPs}} for the hosts of this run."""
    res = {}
    for ip, name in _hosts(data).items():
        e = state.get(_key(ip, name)) or {}
        res[ip] = {"first": e.get("first", ""), "new": e.get("first_run") == run,
                   "other_ips": [x for x in e.get("ips", []) if x != ip]}
    return res
