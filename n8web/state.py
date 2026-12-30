"""Current state: the latest result per device and check, merged from the last full run and the re-checks after it.

Base = the latest full run. Every later re-check (n8watch run --target/--only, profile "test") is applied in time order:
- Only checks the re-check really ran count (status OPEN/REVIEW/RESOLVED/INFO); NOT_CHECKED/MANUAL/ERROR change nothing.
- Per-host checks: only the devices the re-check reached ("live") are updated – their old entries are replaced by
  the new ones. A target that did not answer keeps its old state: nothing is closed by an unreachable device.
- Domain-wide checks (catalog count: domain) and entries without an IP are replaced as a whole, but only if the
  re-check evaluated them (e.g. it had the AD step and the DC as a target).
- Host data (ports, SMB banner) of the reached devices is taken over, so the evidence in the report is current.
A device is identified like everywhere in n8watch: self-reported name (SMB/certificate), otherwise the IP.

Coverage (AUD-001): a finding may carry 'checked' – the IPs its check really covered. A re-check only updates those
devices for that finding; in the base run, a device that answered but was not covered keeps the entries of its last
known state ("not verified in this run"). Findings without 'checked' (older runs, domain-wide checks) work as before.

Last known state (carry): a device the base run did not reach is not "fixed". carry() adds its entries from the last
state it was seen in (its last full run plus the re-checks after it), marked "not seen since …". They keep counting
until a run reaches the device again, or the device is marked as retired. Not carried: domain-wide findings,
findings the base run did not evaluate or measures differently now (check version), and devices tracked by IP
only whose IP now answers in the base run (the IP belongs to another device now, so the old entries would be guesswork).
"""
from __future__ import annotations

import copy
import ipaddress
from datetime import datetime

CHECKED = ("OPEN", "REVIEW", "RESOLVED", "INFO")
RANK = {"OPEN": 0, "REVIEW": 1, "INFO": 2}


def _hm(ts: str) -> str:
    try:
        d = datetime.fromisoformat(str(ts)[:19])
        return d.strftime("%d %b %H:%M")
    except ValueError:
        return str(ts or "")


def _single_ips(targets: list) -> list[str]:
    out = []
    for t in targets or []:
        try:
            n = ipaddress.ip_network(t, strict=False)
        except ValueError:
            continue
        if n.num_addresses == 1:
            out.append(str(n.network_address))
    return out


def _dd(ts: str) -> str:
    try:
        return datetime.fromisoformat(str(ts)[:10]).strftime("%d %b")
    except ValueError:
        return str(ts or "")


def answered(run: dict) -> set:
    """IPs that answered in a run (alive, port scan or SMB)."""
    return set(run.get("live") or []) | set(run.get("hosts") or {}) | set(((run.get("nxc") or {}).get("smb")) or {})


def device_keys(run: dict) -> set:
    import changes  # n8watch
    names = changes._names(run)
    smb = ((run.get("nxc") or {}).get("smb")) or {}
    out = set()
    for ip in answered(run):
        n = names.get(ip) or changes._sname((smb.get(ip) or {}).get("name") or "")
        out.add(f"n:{n}" if n else f"ip:{ip}")
        out.add(f"ip:{ip}")                       # same IP, earlier without a name = the same device
    return out


def unchecked(run: dict, lastfull: dict, gone: set) -> dict:
    """{device key: {"state": its last full run, "fids": set}} – devices the run reached whose finding check did not
    cover them ('checked' without their IP). Their old entries are carried instead of being dropped (AUD-001)."""
    import changes  # n8watch
    names = changes._names(run)
    smb = ((run.get("nxc") or {}).get("smb")) or {}
    ipkey = {}
    for ip in answered(run):
        n = names.get(ip) or changes._sname((smb.get(ip) or {}).get("name") or "")
        ipkey[ip] = f"n:{n}" if n else f"ip:{ip}"
    out: dict = {}
    for f in run.get("findings", []):
        if "checked" not in f or f.get("status") not in CHECKED:
            continue
        chk = set(f.get("checked") or [])
        for ip, k in ipkey.items():
            if ip in chk:
                continue
            sid = lastfull.get(k) or lastfull.get(f"ip:{ip}")
            if sid and k not in gone:
                out.setdefault(k, {"state": sid, "fids": set()})["fids"].add(f["id"])
    return out


def carry(base: dict, missing: dict, states: dict, catalog_findings: list[dict], partial: dict | None = None,
          ad: dict | None = None) -> dict:
    """base = run dict (not changed). missing = {device key: {"state": id of its last known state, "since": date}} –
    devices the base run did not reach. states = {state id: merged run dict (its last full run + later re-checks)}.
    ad = {finding id: [(state id, paths or None, paths)]}: last states that had the AD data the base run lacks
    (changes.ad_checked) or had read a file in SYSVOL that the base run could not read: which paths to take from it (None: all)
    and which not.
    -> {"data": base + carried entries, "ckey": {(fid, entry): device key}, "carried": {key: {"since", "fids"}},
        "notes": {fid: [text]}}"""
    import changes  # n8watch
    import checks  # n8watch
    import scoring  # n8watch
    domain = {m["id"] for m in catalog_findings if scoring.meta(m)[2]}
    cur = copy.deepcopy(base)
    cur.pop("_dir", None)
    fmap = {f["id"]: f for f in cur.get("findings", [])}
    live = answered(cur)
    src = cur["_src"] = dict(cur.get("_src") or {})
    ckey: dict = {}
    carried: dict = {}
    notes: dict = {}
    by_state: dict = {}
    for k, v in missing.items():
        if k.startswith("ip:") and k[3:] in live:          # the IP answers again – as another device
            continue
        by_state.setdefault(v["state"], []).append(k)
    partial = partial or {}
    for k, v in partial.items():                          # answered, but the check did not cover it (AUD-001)
        if k not in missing:
            by_state.setdefault(v["state"], []).append(k)
    for sid, keys in by_state.items():
        old = states.get(sid)
        if not old:
            continue
        want = set(keys)
        onames = changes._names(old)
        for f in old.get("findings", []):
            if f.get("status") not in ("OPEN", "REVIEW") or f["id"] in domain:
                continue
            b = fmap.get(f["id"])
            if not b or b.get("status") not in CHECKED or b.get("v", 1) != f.get("v", 1):
                continue
            for e in f.get("affected") or []:
                k = changes._key(e, onames)
                if k not in want:
                    continue
                label = k.split(":", 1)[1]
                if k in partial and k not in missing:
                    if f["id"] not in partial[k]["fids"] or checks.unverified(e):    # a missing result is no last known state
                        continue
                    text = f"{e} · not verified in this run"
                    if text in (b.get("affected") or []):
                        continue
                    b.setdefault("affected", []).append(text)
                    ckey[(f["id"], text)] = k
                    src[(f["id"], text)] = origin(old, f["id"], e)
                    st = [x for x in (b.get("status"), f["status"]) if x in RANK]
                    b["status"] = min(st, key=RANK.get)
                    notes.setdefault(f["id"], []).append(f"◐ {label} not verified in this run – last known state counts")
                    continue
                since = _dd(missing[k]["since"])
                text = f"{e} · {'' if label in e else label + ' '}not seen since {since}"
                if text in (b.get("affected") or []):
                    continue
                b.setdefault("affected", []).append(text)
                ckey[(f["id"], text)] = k
                src[(f["id"], text)] = origin(old, f["id"], e)
                st = [x for x in (b.get("status"), f["status"]) if x in RANK]
                b["status"] = min(st, key=RANK.get)
                c = carried.setdefault(k, {"since": missing[k]["since"], "fids": []})
                if f["id"] not in c["fids"]:
                    c["fids"].append(f["id"])
                notes.setdefault(f["id"], []).append(f"◌ {label} not seen since {since} – last known state counts")
    for fid, sid, only, but in [(f_, *x) for f_, xs in (ad or {}).items() for x in xs]:                    # AUD-001: entries from AD that the base run did not verify
        f = next((x for x in (states.get(sid) or {}).get("findings", []) if x["id"] == fid), None)
        b = fmap.get(fid)
        if not f or not b or f.get("status") not in ("OPEN", "REVIEW") or b.get("status") not in CHECKED \
                or b.get("v", 1) != f.get("v", 1):
            continue
        n = 0
        for e in f.get("affected") or []:
            k = changes._key(e, {})
            if not k.startswith("x:") or (only is not None and not changes.in_paths(k, only)) or changes.in_paths(k, but):
                continue
            text = f"{changes.CARRIED.sub('', e)} · not verified in this run"
            if text not in b.setdefault("affected", []):
                b["affected"].append(text)
                ckey[(fid, text)] = k
                src[(fid, text)] = origin(states[sid], fid, e)
                n += 1
        if n:
            b["status"] = min((x for x in (b.get("status"), f["status"]) if x in RANK), key=RANK.get)
            notes.setdefault(fid, []).append(f"◐ {n} AD entries not verified in this run – last known state counts")
    return {"data": cur, "ckey": ckey, "carried": carried, "notes": notes}


def merge(base: dict, rechecks: list[dict], catalog_findings: list[dict], run_ids: list[str] | None = None,
          ckey: dict | None = None) -> dict:
    """-> {"data": merged run dict, "rc": {fid: [text]}, "events": [...], "base": started, "as_of": started,
    "ckey": {(fid, entry): key} of the carried entries that are still there}.
    ckey: device keys of carried entries (their IP may belong to another device now)."""
    ckey = dict(ckey or {})
    import changes  # n8watch
    import scoring  # n8watch
    domain = {m["id"] for m in catalog_findings if scoring.meta(m)[2]}
    cur = copy.deepcopy(base)
    cur.pop("_dir", None)
    cur.pop("inventory", None)
    fmap = {f["id"]: f for f in cur.get("findings", [])}
    names = dict(changes._names(cur))
    live = set(cur.get("live") or [])
    src = cur["_src"] = dict(cur.get("_src") or {})
    rc: dict = {}
    events = []
    rechecks = sorted(rechecks, key=lambda r: str(r.get("started", "")))
    for i, t in enumerate(rechecks):
        rid = (run_ids or [])[i] if run_ids and i < len(run_ids) else _hm(t.get("started"))
        when = _hm(t.get("started"))
        tnames = changes._names(t)
        conf_base = changes.identity_conflicts(cur)
        reached = set(t.get("live") or [])
        covered = {(f"n:{tnames[ip]}" if tnames.get(ip) else f"ip:{ip}") for ip in reached}
        # same IP, earlier without a name (e.g. no SMB answer in the full run) = the same device (as in changes.compare)
        alias = {f"ip:{ip}": f"n:{tnames[ip]}" for ip in reached if tnames.get(ip)}
        covered |= set(alias)
        unreachable = [ip for ip in _single_ips(t.get("targets")) if ip not in reached]
        ev = {"run": rid, "when": when, "started": t.get("started"), "steps": t.get("steps") or [],
              "targets": t.get("targets") or [], "reached": sorted(reached), "unreachable": unreachable, "changes": []}
        for f in t.get("findings", []):
            if f.get("status") not in CHECKED:
                continue
            fid = f["id"]
            if "checked" in f:                     # AUD-001: only the devices this check really covered
                chk = set(f.get("checked") or [])
                cov_f = {(f"n:{tnames[ip]}" if tnames.get(ip) else f"ip:{ip}") for ip in reached & chk}
                cov_f |= {a for a, n in alias.items() if a[3:] in chk}
            else:
                cov_f = covered
            b = fmap.get(fid)
            if b is None:
                b = {"id": fid, "status": "NOT_CHECKED", "affected": [], "note": "", "method": ""}
                cur.setdefault("findings", []).append(b)
                fmap[fid] = b
            old = list(b.get("affected") or [])
            if fid in domain:
                if set(old) != set(f.get("affected") or []) or b.get("status") != f["status"]:
                    ev["changes"].append({"fid": fid, "dev": "domain", "kind": "changed",
                                          "text": f"{b.get('status')} → {f['status']}"})
                rc.setdefault(fid, []).append(f"{when} · {rid}: re-checked domain-wide – {f['status'].lower()}")
                b.update(status=f["status"], affected=list(f.get("affected") or []), note=f.get("note", ""),
                         method=f.get("method", ""), v=f.get("v", b.get("v", 1)))
                src.update({(fid, x): (t.get("_run"), x) for x in f.get("affected") or []})
                continue
            okey = {x: ckey.get((fid, x)) or changes._key(x, names) for x in old}
            nkey = {x: changes._key(x, tnames) for x in f.get("affected") or []}
            # AUD-001: a positive result always counts (coverage only limits closing); placeholders of services that
            # could not be verified ("… (not verified)") stand in for nothing on an uncovered device
            new_here = [x for x, k in nkey.items()
                        if k in cov_f or k.startswith("x:") or not x.endswith("(not verified)")]
            chk_ips = (reached & set(f.get("checked") or [])) if "checked" in f else reached
            base_conf = conf_base
            ips_of: dict = {}
            for ip, n in tnames.items():
                if n and ip in reached:
                    ips_of.setdefault(f"n:{n}", []).append(ip)

            def confirmed(x, k):
                """AUD-002 (architecture decision): a name-keyed entry closes when the device of that name (+ domain)
                was checked – after an address change too. If the name answered on several addresses (LAN + Wi-Fi,
                identity conflict), every one of them must have been checked."""
                if not k.startswith("n:"):
                    return True
                tips = ips_of.get(k) or []
                eip = changes.entry_ip(x)
                if k[2:] in base_conf and eip and eip not in chk_ips:
                    return False                    # the name was on several addresses: this one must be checked
                return bool(tips) and set(tips) <= chk_ips and (not eip or changes.same_asset(cur, eip, t, tips[0]))
            keep = [x for x, k in okey.items() if not ((k in cov_f and confirmed(x, k)) or (k.startswith("x:") and changes.entry_checked(t, fid, k)))]
            if "checked" in b:                     # the history shows what this check covered by now
                b["checked"] = sorted(set(b["checked"] or []) | chk_ips)
            old_here = {alias.get(okey[x], okey[x]) for x in old if x not in keep}
            now_here = {nkey[x] for x in new_here}
            touched = sorted(old_here | now_here)
            if not touched:
                continue
            for k in touched:
                kind = "fixed" if k in old_here and k not in now_here else "new" if k not in old_here else "still open"
                ev["changes"].append({"fid": fid, "dev": k.split(":", 1)[1], "kind": kind})
                rc.setdefault(fid, []).append(f"{when} · {rid}: {k.split(':', 1)[1]} {kind}")
            merged = keep + new_here
            if merged:
                cands = [s for s in (b.get("status"), f["status"] if new_here else None) if s in RANK]
                b["status"] = min(cands, key=RANK.get) if cands else "OPEN"
            else:
                b["status"] = "RESOLVED"
            b["affected"] = sorted(set(merged))
            src.update({(fid, x): (t.get("_run"), x) for x in new_here})
        # host data of the reached devices
        steps = set(t.get("steps") or [])
        for ip in reached:
            if ("tcp" in steps or t.get("tcp_scanned")) and ip in (t.get("hosts") or {}):
                cur.setdefault("hosts", {})[ip] = keep_scripts(cur["hosts"].get(ip), t["hosts"][ip]) if "selection" in t \
                    else t["hosts"][ip]
            tsmb = ((t.get("nxc") or {}).get("smb") or {})
            if ip in tsmb:
                cur.setdefault("nxc", {}).setdefault("smb", {})[ip] = tsmb[ip]
            if tnames.get(ip):
                names[ip] = tnames[ip]
        if changes.ad_checked(t, "NWATCH-038"):
            cur["_ad_checked"] = True
        cur["_sysvol_checked"] = sorted(set(cur.get("_sysvol_checked") or []) | {
            f["id"] for f in t.get("findings", []) if f["id"] in changes.SYSVOL_FIDS and f.get("status") in CHECKED
            and changes.ad_checked(t, f["id"])})
        for f in t.get("findings", []):                # what the re-check read counts from now on, what it did not read stays open
            if f["id"] in changes.SYSVOL_FIDS and f.get("status") in CHECKED and changes.ad_checked(t, f["id"]):
                cur["_sysvol_unread"] = {**(cur.get("_sysvol_unread") or {}), f["id"]: changes.unread(t, f["id"])}
        live |= reached
        events.append(ev)
    cur["live"] = sorted(live, key=lambda x: (0, int(ipaddress.ip_address(x)), "") if _isip(x) else (1, 0, x))
    as_of = rechecks[-1].get("started") if rechecks else base.get("started")
    still = {(f["id"], e) for f in cur.get("findings", []) for e in f.get("affected") or []}
    ckey = {fk: k for fk, k in ckey.items() if fk in still}
    return {"data": cur, "rc": rc, "events": events, "base": base.get("started"), "as_of": as_of, "ckey": ckey}


def keep_scripts(old: dict | None, new: dict) -> dict:
    """A scan profile asks each service only what its checks need. What an earlier scan learned about the same service
    stays, otherwise the evidence of the other findings would disappear."""
    ports = {}
    for p, i in (new.get("ports") or {}).items():
        o = ((old or {}).get("ports") or {}).get(p) or {}
        same = o.get("scripts") and (o.get("service"), o.get("product")) == (i.get("service"), i.get("product"))
        ports[p] = {**i, "scripts": {**o["scripts"], **(i.get("scripts") or {})}} if same else i
    return {**new, "ports": ports}


def fill_off(data: dict, earlier) -> dict:
    """data = a last known state. A check that was switched off in it says nothing about its devices – take their
    entries from the newest earlier run that ran the check. Only for devices both runs name the same way: an address
    may have moved to another device. earlier: run dicts, newest first."""
    import changes  # n8watch
    off = {f["id"] for f in data.get("findings", []) if f.get("off")}
    if not off:
        return data
    keys, new, src = device_keys(data), {}, dict(data.get("_src") or {})
    for r in earlier:
        names = None
        for f in r.get("findings", []):
            if f["id"] in off and f["id"] not in new and f.get("status") in CHECKED:
                names = names if names is not None else changes._names(r)
                aff = [e for e in f.get("affected") or [] if (k := changes._key(e, names)).startswith("x:") or k in keys]
                src.update({(f["id"], e): origin(r, f["id"], e) for e in aff})
                new[f["id"]] = {**f, "affected": aff, "status": f["status"] if aff or f["status"] == "RESOLVED" else "INFO"}
        if off <= set(new):
            break
    return {**data, "_src": src, "findings": [new.get(f["id"], f) for f in data["findings"]]}


def origin(run: dict, fid: str, entry: str) -> tuple:
    """(run id, text of the entry there): the run that found an entry of a merged state – its evidence is in that result."""
    return (run.get("_src") or {}).get((fid, entry)) or (run.get("_run"), entry)


def _isip(x: str) -> bool:
    try:
        ipaddress.ip_address(x)
        return True
    except ValueError:
        return False
