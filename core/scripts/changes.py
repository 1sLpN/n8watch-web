"""What changed – comparison with the previous run, per device instead of per IP.

Rules:
- A device is its self-reported name (SMB, TLS certificate), without a name its IP – so a DHCP change is not a change.
- Compare per device instead of per entry text – a different spelling is not a change.
- "fixed" only if the device was seen in BOTH runs. If it was missing this time: "not seen" (neutral).
- "newly affected" only for devices that were already there in the previous run. New devices and "back again" are
  counted separately.
- If the check logic of a finding changed (check version "v"), it is "measurement changed – not comparable".
"""
from __future__ import annotations

import ipaddress
import re

IP_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")


GENERIC = {"", "LOCALHOST", "NAS", "DISKSTATION", "WORKGROUP", "SAMBA", "UBUNTU", "DEBIAN", "RASPBERRYPI",
           "SERVER", "PRINTER", "DEFAULT", "NONE", "UNKNOWN", "OPENWRT", "TRUENAS", "OPENMEDIAVAULT"}


def _sname(n: str) -> str:
    return (n or "").strip().rstrip(".").split(".")[0].upper()


def cert_name(ip: str, host: dict) -> str:
    """Hostname from a TLS certificate (nmap ssl-cert) – only if the IP itself is in the SAN.
    That way the device confirms its own name, without DNS."""
    for p in (host.get("ports") or {}).values():
        out = ((p or {}).get("scripts") or {}).get("ssl-cert") or ""
        m = re.search(r"Subject Alternative Name:([^\n]*)", out)
        if not m:
            continue
        san = [x.strip() for x in m.group(1).split(",")]
        if f"IP Address:{ip}" not in san:
            continue
        cands = [x[4:].strip() for x in san if x.startswith("DNS:")]
        subj = re.search(r"Subject:([^\n]*)", out)          # the subject only – not "Issuer: commonName=<CA>"
        cn = re.search(r"commonName=([^/\n,]+)", subj.group(1)) if subj else None
        if cn:
            cands.insert(0, cn.group(1).strip())
        for c in cands:
            if c and "*" not in c and not IP_RE.fullmatch(c) and _sname(c) not in GENERIC:
                return c
    return ""


def _dom(s: dict) -> str:
    """SMB domain as reported (short form, upper case); empty if unknown."""
    return str((s or {}).get("domain") or "").split(".")[0].upper()


def idents(run: dict) -> dict:
    """{ip: (name, source)} – the name the device reports itself; empty = the device is tracked by its IP.
    Order: SMB name (not generic) → TLS certificate with this IP in the SAN → IP.
    Architecture decision (AUD-002): the SMB name together with the SMB domain is the asset identity – also after an
    address change (e.g. into the Wi-Fi) or a hardware replacement. The same name + domain on several IPs at once is
    one asset with an identity conflict (identity_conflicts); the same name in different domains is ambiguous and
    tracked by IP. Reverse DNS does not count: stale and multiple PTR records are too common."""
    smb = ((run.get("nxc") or {}).get("smb")) or {}
    hosts = run.get("hosts") or {}
    ips = set(run.get("live") or []) | set(hosts)
    doms: dict = {}
    for ip in ips:
        n = _sname((smb.get(ip) or {}).get("name"))
        if n:
            doms.setdefault(n, set()).add(_dom(smb.get(ip)))
    out = {}
    for ip in ips:
        s = smb.get(ip) or {}
        n = _sname(s.get("name"))
        if n and n not in GENERIC and len(doms.get(n, ())) == 1:
            out[ip] = (s["name"], "SMB")
            continue
        c = cert_name(ip, hosts.get(ip) or {})
        out[ip] = (c, "certificate") if c else ("", "")
    return out


def identity_conflicts(run: dict) -> dict:
    """{NAME: [ips]} – one name (same domain) answered on several addresses in this run at the same time: the same
    device on LAN + Wi-Fi, or two devices with the same name. Shown in the console and the report; a finding of that
    name only closes once every one of these addresses was checked without it."""
    by: dict = {}
    for ip, n in _names(run).items():
        if n:
            by.setdefault(n, []).append(ip)
    return {n: sorted(v, key=_ipkey) for n, v in by.items() if len(v) > 1}


def _ipkey(x: str):
    try:
        return (0, tuple(int(p) for p in x.split(".")))
    except ValueError:
        return (1, x)


def same_asset(prev: dict, prev_ip: str, cur: dict, cur_ip: str) -> bool:
    """Is the device at cur_ip in `cur` the asset that was at prev_ip in `prev`? Architecture decision (AUD-002):
    the self-reported SMB name (+ domain, where both runs know it) decides – no MAC or objectGUID required. The
    accepted residual risk: a device that reports a foreign name is taken for that device."""
    a, b = _names(prev).get(prev_ip, ""), _names(cur).get(cur_ip, "")
    if not a or not b:
        return prev_ip == cur_ip            # one side without a name: only the same address is the same device
    if a != b:
        return False
    da = _dom(((prev.get("nxc") or {}).get("smb") or {}).get(prev_ip))
    db = _dom(((cur.get("nxc") or {}).get("smb") or {}).get(cur_ip))
    return not da or not db or da == db


NO_ADDR = ("AD: ", "SYSVOL: ")       # texts from AD and from files: an address in them is not a device of the scan
SYSVOL_FIDS = ("NWATCH-055", "NWATCH-056")


def entry_ips(entry: str) -> list:
    return [] if entry.startswith(NO_ADDR) else IP_RE.findall(entry)


def entry_ip(entry: str) -> str:
    m = None if entry.startswith(NO_ADDR) else IP_RE.search(entry)
    return m.group(1) if m else ""


def _names(run: dict) -> dict:
    """{ip: DEVICENAME (short, upper case)} of a run; empty = the IP is the key."""
    return {ip: _sname(n) for ip, (n, _q) in idents(run).items()}


# Runs of older versions (before the switch to English) stored some entries without an IP in German.
# They are translated for the comparison, so a pure text change does not show up as "new" + "no longer affected".
LEGACY = [(re.compile(r"\berreichbar\b"), "reachable"),
          (re.compile(r"\b(\d+) Tage alt\b"), r"\1 days old"),
          (re.compile(r"^Vorlage "), "template ")]


def legacy(entry: str) -> str:
    for rx, rep in LEGACY:
        entry = rx.sub(rep, entry)
    return entry


CARRIED = re.compile(r" · (?:.* )?not (?:verified in this run|seen since .*)$")    # added by the console (state.carry)


def ad_checked(run: dict, fid: str) -> bool:
    """Did the run check the part of a finding that has no address (AUD-001)? NWATCH-038 lists end-of-life computers
    from AD ("AD: …") next to the scanned hosts; without the LDAP computer list these entries are not verified.
    NWATCH-055/056 only count as checked after a complete search of SYSVOL."""
    if fid in SYSVOL_FIDS:                                   # a search that was cut short closes nothing
        return fid in (run.get("_sysvol_checked") or ()) or bool((run.get("sysvol") or {}).get("complete"))
    if fid != "NWATCH-038" or run.get("_ad_checked"):
        return True
    ldap = run.get("ldap") or {}
    return "error" not in ldap and ldap.get("computers") is not None


def unread(run: dict, fid: str) -> list:
    """NWATCH-055/056: keys of the files and folders in SYSVOL that this run did not look into (no access, locked, too large)."""
    if fid not in SYSVOL_FIDS:
        return []
    if fid in (run.get("_sysvol_unread") or {}):              # base run and later re-checks (state.merge)
        return list(run["_sysvol_unread"][fid])
    s, kind = run.get("sysvol") or {}, "gpp" if fid == "NWATCH-055" else "scripts"
    return sorted({"x:sysvol: " + " ".join(str(x.get("path", "")).split()).lower() for k in ("unreadable", "large")
                   for x in s.get(k) or [] if x.get("check") == kind})


def in_paths(key: str, paths: list) -> bool:
    """Does the entry belong to one of these files, or lie in one of these folders?"""
    return any(key == p or key.startswith((p + ":", p + "\\", p + " – ")) for p in paths)


def entry_checked(run: dict, fid: str, key: str) -> bool:
    """AUD-001 for one entry without an address: a file that could not be read closes nothing that was found in it."""
    return ad_checked(run, fid) and not in_paths(key, unread(run, fid))


def _key(entry: str, names: dict) -> str:
    if entry.startswith("SYSVOL: "):        # file and masked command; only the last bracket (line, date) may change
        return "x:" + re.sub(r" \([^()]*\)$", "", CARRIED.sub("", " ".join(entry[:2000].split()))).lower()
    m = None if entry.startswith(NO_ADDR) else IP_RE.search(entry)     # AD attributes are written by the computer itself
    if not m:
        entry = " ".join(entry[:2000].split())
        k = re.sub(r" ?\([^()]{0,200}\) ?", "", CARRIED.sub("", legacy(entry))).strip().lower()   # e.g. CA or domain entries
        return "x:" + re.sub(r"\b\d+ days old\b", "# days old", k)             # krbtgt age grows every run
    ip = m.group(1)
    return f"n:{names[ip]}" if names.get(ip) else f"ip:{ip}"


def _label(key: str, ip_of: dict) -> str:
    kind, v = key.split(":", 1)
    if kind == "n":
        return f"{v} ({ip_of.get(key, '?')})" if ip_of.get(key) else v
    return v


def compare(cur: dict, prev: dict | None, history: list | None = None) -> dict | None:
    """-> {"rows": [...], "meth": [...], "new_devices": [...], "unseen_devices": [...], "counts": {...}} or None."""
    if not prev:
        return None
    cn, pn = _names(cur), _names(prev)
    # same IP, once with and once without a name (e.g. previous run without SMB answer) = the same device
    cnames, pnames = set(cn.values()), set(pn.values())
    for ip in set(cn) & set(pn):
        if cn[ip] and not pn[ip] and cn[ip] not in pnames:
            pn[ip] = cn[ip]
        elif pn[ip] and not cn[ip] and pn[ip] not in cnames:
            cn[ip] = pn[ip]
    cur_dev = {(f"n:{n}" if n else f"ip:{ip}") for ip, n in cn.items()}
    prev_dev = {(f"n:{n}" if n else f"ip:{ip}") for ip, n in pn.items()}
    ip_cur = {(f"n:{n}" if n else f"ip:{ip}"): ip for ip, n in cn.items()}
    prev_conf = identity_conflicts(prev)
    ips_cur: dict = {}
    for ip, n in cn.items():
        ips_cur.setdefault(f"n:{n}" if n else f"ip:{ip}", []).append(ip)
    ip_prev = {(f"n:{n}" if n else f"ip:{ip}"): ip for ip, n in pn.items()}
    inv = cur.get("inventory") or {}
    first_now = {(f"n:{cn[ip]}" if cn.get(ip) else f"ip:{ip}") for ip, i in inv.items() if i.get("new")}

    pmap = {f["id"]: f for f in prev.get("findings", [])}
    hist_by = [{f["id"]: f["status"] for f in h.get("findings", [])} for h in (history or [])]
    rows, meth = [], []
    for f in cur.get("findings", []):
        fid = f["id"]
        p = pmap.get(fid)
        if not p:
            continue
        hist = [h.get(fid) for h in hist_by][-4:] + [p["status"], f["status"]]
        if int(f.get("v", 1)) != int(p.get("v", 1)):
            if p["status"] != f["status"] or set(p.get("affected", [])) != set(f.get("affected", [])):
                meth.append({"id": fid, "before": _short(p), "after": _short(f), "why": f.get("v_note", "")})
            continue
        comparable = p["status"] not in ("NOT_CHECKED", "ERROR", "MANUAL") and f["status"] not in ("NOT_CHECKED", "ERROR", "MANUAL")
        if not comparable:
            if p["status"] != f["status"]:
                rows.append({"id": fid, "p": p["status"], "s": f["status"], "added": [], "fix": [], "newdev": [],
                             "back": 0, "unseen": [], "hist": hist, "neutral": True})
            continue
        ca = {_key(x, cn): x for x in f.get("affected", [])}
        pa = {_key(x, pn): legacy(x) for x in p.get("affected", [])}
        added, newdev, back, fix, unseen = [], [], 0, [], []
        for k in sorted(set(ca) - set(pa)):
            if k.startswith("x:") and not entry_checked(prev, fid, k):
                back += 1                          # the previous run had no AD data to compare with
            elif k in prev_dev or k.startswith("x:"):
                added.append(ca[k])                # was there last time and not affected -> real deterioration
            elif k in first_now:
                newdev.append(ca[k])               # device seen for the very first time
            else:
                back += 1                          # was unreachable last time, is back again
        chk = set(f["checked"]) if "checked" in f else None     # AUD-001: covered by the check in this run?
        for k in sorted(set(pa) - set(ca)):
            eip = entry_ip(pa[k])
            if k.startswith("x:") and not entry_checked(cur, fid, k):
                unseen.append(f"{pa[k]} – not verified in this run")
            elif chk is not None and k in cur_dev and not k.startswith("x:") and (
                    not set(ips_cur.get(k, [])) <= chk or (k[2:] in prev_conf and eip and eip not in chk)):
                unseen.append(f"{pa[k]} – not verified in this run")
            elif (k.startswith("n:") and k in cur_dev
                  and not same_asset(prev, entry_ip(pa[k]) or ip_prev.get(k, ""), cur, ip_cur.get(k, ""))):
                unseen.append(f"{pa[k]} – other device with this name ({k[2:]} now answers at {ip_cur.get(k, '?')})")
            elif k in cur_dev or k.startswith("x:"):
                fix.append(pa[k] if not k.startswith("n:") else f"{pa[k]}" + _moved(k, ip_prev, ip_cur))
            else:
                unseen.append(pa[k])
        if added or fix or newdev or p["status"] != f["status"]:
            # a status change caused only by missing/new devices (e.g. the only affected host was off) is not a real change
            neutral = not added and not fix
            rows.append({"id": fid, "p": p["status"], "s": f["status"], "added": added, "fix": fix, "newdev": newdev,
                         "back": back, "unseen": unseen, "hist": hist, "neutral": neutral})
    rows.sort(key=lambda r: bool(r.get("neutral")))          # real changes first
    new_devices = sorted(first_now) if inv else sorted(cur_dev - prev_dev)
    unseen_devices = sorted(prev_dev - cur_dev)
    # IP now taken by another device (DHCP) – explains cases like "switch gone, notebook there"
    taken = {k: cn.get(ip_prev[k]) for k in unseen_devices
             if ip_prev.get(k) in cn and (f"n:{cn[ip_prev[k]]}" if cn.get(ip_prev[k]) else f"ip:{ip_prev[k]}") != k}
    return {
        "rows": rows, "meth": meth,
        "new_devices": [{"key": k, "label": _label(k, ip_cur), "ip": ip_cur.get(k, "")} for k in new_devices],
        "unseen_devices": [{"key": k, "label": _label(k, ip_prev), "ip": ip_prev.get(k, ""),
                            "taken_by": taken.get(k) or ""} for k in unseen_devices],
        "identity_conflicts": identity_conflicts(cur),
        "counts": {"real": sum(1 for r in rows if not r.get("neutral")),
                   "meth": len(meth), "new": len(new_devices), "unseen": len(unseen_devices)},
    }


def _moved(k: str, ip_prev: dict, ip_cur: dict) -> str:
    a, b = ip_prev.get(k), ip_cur.get(k)
    return f" – now {b}" if a and b and a != b else ""


def _short(f: dict) -> str:
    n = len(f.get("affected") or [])
    st = {"OPEN": "Open", "REVIEW": "Review", "RESOLVED": "No finding", "INFO": "Info", "MANUAL": "Manual",
          "NOT_CHECKED": "Not checked", "ERROR": "Error"}.get(f.get("status"), "–")
    return f"{st} · {n}" if n else st
