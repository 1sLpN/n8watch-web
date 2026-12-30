"""History per host and finding over the last runs (for the detail panel and the host inventory).

Cells per run:  O open · P review · I info · B checked, not affected · N device not seen · X not checked
Devices are tracked by their self-reported name (DHCP changes don't matter), otherwise by IP; if the name is
missing in one run, it is filled in via the IP from another run as long as it is unique there.
"""
from __future__ import annotations

from datetime import datetime

import changes

CHECKED = {"OPEN": "O", "REVIEW": "P", "INFO": "I", "RESOLVED": "B"}


def _label(run: dict) -> str:
    try:
        return datetime.fromisoformat(str(run.get("started"))[:19]).strftime("%d %b")
    except ValueError:
        return str(run.get("started", ""))[:10]


def build(runs: list, maxruns: int = 8) -> dict:
    """runs: oldest first, last = current run.
    -> {"runs": [...], "f": {fid: [[key, label, seq]]}, "h": {key: [[fid, seq]]}, "ip": {ip: key}}"""
    runs = [r for r in runs if r][-maxruns:]
    if not runs:
        return {}
    names = [changes._names(r) for r in runs]
    # fill in names across runs: an IP without a name gets the (unique) name from another run
    known: dict = {}
    for nm in names:
        for ip, n in nm.items():
            if n:
                known.setdefault(ip, set()).add(n)
    for nm in names:
        used = set(nm.values())
        for ip, n in nm.items():
            if not n and len(known.get(ip, ())) == 1:
                cand = next(iter(known[ip]))
                if cand not in used:
                    nm[ip] = cand

    def key(nm, ip):
        return f"n:{nm[ip]}" if nm.get(ip) else f"ip:{ip}"

    seen = [{key(nm, ip) for ip in nm} for nm in names]
    last_ip: dict = {}
    for nm in names:
        for ip in nm:
            last_ip[key(nm, ip)] = ip
    ips_of: list = []                                   # per run: device key -> its addresses
    for nm in names:
        m: dict = {}
        for ip in nm:
            m.setdefault(key(nm, ip), set()).add(ip)
        ips_of.append(m)
    per_f: dict = {}
    for i, (r, nm) in enumerate(zip(runs, names)):
        for f in r.get("findings", []):
            st = CHECKED.get(f.get("status"))
            per = per_f.setdefault(f["id"], {"status": [None] * len(runs), "aff": [set() for _ in runs],
                                             "chk": [None] * len(runs)})
            per["status"][i] = st
            per["chk"][i] = set(f["checked"] or []) if "checked" in f else None      # AUD-001: covered hosts
            for a in f.get("affected", []):
                per["aff"][i].add(changes._key(a, nm))
    out_f, out_h = {}, {}
    for fid, per in per_f.items():
        devs = sorted(set().union(*per["aff"]))
        rows = []
        for k in devs:
            seq = ""
            for i in range(len(runs)):
                st = per["status"][i]
                if st is None:
                    seq += "X"
                elif k in per["aff"][i]:
                    seq += st if st in "OPI" else "O"
                elif not k.startswith("x:") and k not in seen[i]:
                    seq += "N"
                elif (not changes.entry_checked(runs[i], fid, k) if k.startswith("x:") else
                      per["chk"][i] is not None and not ips_of[i].get(k, set()) <= per["chk"][i]):
                    seq += "X"                          # the check did not cover this device in that run
                else:
                    seq += "B"
            kind, v = k.split(":", 1)
            ip = last_ip.get(k, v if kind == "ip" else "")
            lbl = v if kind in ("n", "x") else ""
            rows.append([ip or v, lbl, seq])
            out_h.setdefault(k, []).append([fid, seq])
        # most recently affected first
        rows.sort(key=lambda x: (x[2][-1] not in "OP", x[2][-1] != "O", x[0]))
        if rows:
            out_f[fid] = rows
    ipmap = {ip: key(names[-1], ip) for ip in names[-1]}
    base = [_label(r) for r in runs]
    labels = [b + " " + str(r.get("started", ""))[11:16] if base.count(b) > 1 else b   # two runs on the same day: add the time
              for b, r in zip(base, runs)]
    return {"runs": labels, "f": out_f, "h": out_h, "ip": ipmap}
