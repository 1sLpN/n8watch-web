"""HTML report: key figures, grid of all findings, findings table in a fixed order, inventory.
Comparison is only with the tool's own previous run. Clicking a tile/row opens a panel on the right with the tabs
"Finding" (description, risk, fix, comparison) and "Devices" (per device: why affected, name, OS, ports).
One file, offline, no external JS/CSS.
"""
from __future__ import annotations

import html
import ipaddress
import json
import re
from datetime import datetime
from html import escape as e
from pathlib import Path
from urllib.parse import quote

import yaml
import sys as _sys
_sys.path.insert(0, str(Path(__file__).resolve().parent))
import checks  # noqa: E402
import scoring  # noqa: E402
import changes  # noqa: E402
import history as hist_mod  # noqa: E402
import selection  # noqa: E402

INFO_FILE = Path(__file__).resolve().parent.parent / "catalog" / "finding-info.yaml"
IP_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")


MITI_FILE = Path(__file__).resolve().parent.parent / "catalog" / "mitigations.yaml"


# Older versions used German keys and values in the catalogue and the planning status file – still accepted.
_MKEY = {"titel": "title", "wo": "where", "aufwand": "effort", "vorher": "before", "schritte": "steps", "kontrolle": "check"}
_SKEY = {"verantwortlich": "owner", "datum": "date", "bis": "due", "notiz": "note"}
_SVAL = {"geplant": "planned", "in_umsetzung": "in_progress", "umgesetzt": "done", "akzeptiert": "accepted",
         "gering": "low", "mittel": "medium", "hoch": "high"}
_IKEY = {"beschreibung": "description", "risiko": "risk", "massnahme": "fix"}


def _load_mitigations(cfg: dict) -> tuple[dict, dict]:
    """Mitigation catalogue (tool) + planning status (/etc/n8watch/mitigations.yaml)."""
    try:
        cat = yaml.safe_load(open(MITI_FILE, encoding="utf-8")) or {}
    except OSError:
        cat = {}
    cat = {k: {_MKEY.get(kk, kk): (_SVAL.get(vv, vv) if kk in ("aufwand", "effort") else vv) for kk, vv in (v or {}).items()}
           for k, v in cat.items()}
    st: dict = {}
    sp = cfg.get("mitigations_status")
    if sp:
        try:
            st = yaml.safe_load(open(sp, encoding="utf-8")) or {}
        except (OSError, yaml.YAMLError):
            st = {}
    out = {}
    for k, v in st.items():
        if isinstance(v, dict) or v is None:
            e2 = {_SKEY.get(kk, kk): str(vv) for kk, vv in (v or {}).items()}
            if "status" in e2:
                e2["status"] = _SVAL.get(e2["status"], e2["status"])
            out[k] = e2
    return cat, out


def _load_info() -> dict:
    try:
        raw = yaml.safe_load(open(INFO_FILE, encoding="utf-8")) or {}
    except OSError:
        return {}
    return {fid: {_IKEY.get(k, k): v for k, v in (d or {}).items()} for fid, d in raw.items()}


def _icon_link() -> str:
    """Favicon as a data URI – the standalone HTML report has no server to fetch it from."""
    from urllib.parse import quote
    p = Path(__file__).resolve().parent.parent / "assets" / "n8watch-icon.svg"
    try:
        return f'<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,{quote(p.read_text().strip())}">'
    except OSError:
        return ""


def _logo_uri() -> str:
    """n8watch logo (lettering as in the console) as an embedded image – the report stays one file."""
    import base64
    p = Path(__file__).resolve().parent.parent / "assets" / "n8watch-logo.png"
    try:
        return "data:image/png;base64," + base64.b64encode(p.read_bytes()).decode()
    except OSError:
        return ""


def _snip(s, n=260):
    s = re.sub(r"\s+", " ", str(s or "")).strip()
    return s if len(s) <= n else s[:n] + " …"


def count(entries: list) -> str:
    """"12 entries", or how many of them only stand for a missing result."""
    u = sum(map(checks.unverified, entries))
    return (f"{len(entries) - u} affected, " if 0 < u < len(entries) else "") + f"{u} not verified" if u else f"{len(entries)} entries"


def _why(fid: str, entry: str, ip: str | None, cur: dict) -> str:
    """why() for the report: the explanation is optional – unexpected data of one device never stops the report."""
    try:
        return why(fid, entry, ip, cur)
    except Exception:  # noqa: BLE001
        return ""


def why(fid: str, entry: str, ip: str | None, cur: dict) -> str:
    """Reason why an entry is affected – from the run's raw data."""
    H = cur.get("hosts", {})
    U = cur.get("udp_hosts") or {}
    nxc = cur.get("nxc") or {}
    smb = (nxc.get("smb") or {}).get(ip or "", {})
    h = H.get(ip or "", {})
    port = None
    m = re.match(r"^\d{1,3}(?:\.\d{1,3}){3}:(\d+)", entry)
    if m:
        port = m.group(1)

    def script(p, sid):
        return (h.get("ports", {}).get(p, {}).get("scripts", {}) or {}).get(sid)

    def port_txt(p):
        pi = h.get("ports", {}).get(p, {})
        return f"port {p} open" + (f" – {pi.get('service')}" if pi.get("service") else "") + \
            (f" ({pi.get('product')})" if pi.get("product") else "")

    if fid in ("NWATCH-001", "NWATCH-002"):
        hit, by = checks.smb_state(cur, ip or "", fid)
        if hit is None:
            seen = "SMBv1:" + str(smb.get("smbv1")) if fid == "NWATCH-002" else f"signing:{smb.get('signing')}, SMBv1:{smb.get('smbv1')}"
            return (f"NetExec reported {seen}, which does not settle it, and there is no answer from nmap" if smb else
                    "neither NetExec nor nmap got a usable answer")
        if smb and by == "nxc":
            return (f"SMB banner: signing:{smb.get('signing')}, SMBv1:{smb.get('smbv1')}"
                    + (f" – {smb.get('os')}" if smb.get("os") else ""))
        o = checks.smb_script(h, checks.SMB_CHECKS[fid][1])
        return "nmap: " + _snip(o) if o else ""
    if fid == "NWATCH-003":
        o = script("3389/tcp", "rdp-enum-encryption")
        return "accepted security layers: " + _snip(o) if o else ""
    if fid == "NWATCH-004":
        o = (U.get(ip or "", {}).get("hostscripts") or {}).get("nbstat")
        return "NetBIOS answer: " + _snip(o) if o else ""
    if fid == "NWATCH-008":
        return "NTLM logon of the audit account at the DC was successful"
    if fid == "NWATCH-009":
        s = (nxc.get("sessions") or {}).get(ip or "", [])
        if "remote registry" in entry.lower():
            return "logged-on users readable via the remote registry (HKEY_USERS) with a regular domain account"
        return (f"sessions visible to a regular domain user: {', '.join(s[:8])}" if s else
                "NetSessionEnum allowed with a regular domain account – no other sessions right now, the query itself is the finding")
    if fid == "NWATCH-018":
        return "retrievable without logon (null/guest session): " + entry.split(": ", 1)[-1]
    if fid == "NWATCH-019":
        return "nmap ftp-anon: " + _snip(script("21/tcp", "ftp-anon"))
    if fid in ("NWATCH-016", "NWATCH-023"):
        c = (cur.get("snmp") or {}).get(ip or "")
        if c:
            return f"answers to SNMP community: {', '.join(checks.snmp_name(x) for x in c)} (v1/v2c confirmed)"
        return "SNMP agent answers nmap's SNMPv3 request – v1/v2c not confirmed, check the device configuration"
    if fid == "NWATCH-017":
        o = (U.get(ip or "", {}).get("hostscripts") or {}).get("ms-sql-info")
        sb = (cur.get("sql_browser") or {}).get(ip or "")
        if sb:
            return "SQL Browser answers: " + ", ".join(f"{i.get('instance') or 'MSSQLSERVER'} on TCP {i.get('port')}" for i in sb)
        return "SQL Browser answers: " + _snip(o) if o else "UDP 1434 answers"
    if fid == "NWATCH-021" and ip and port:
        sb = [i for i in (cur.get("sql_browser") or {}).get(ip, []) if str(i.get("port")) == port]
        if sb:
            return f"SQL instance {sb[0].get('instance') or 'MSSQLSERVER'} on TCP {port} (found via SQL Browser)"
    if fid == "NWATCH-049":
        if "ESC16" in entry:
            return "certipy: the CA does not write the SID extension (1.3.6.1.4.1.311.25.2) into issued certificates"
        return "certipy: CA flag EDITF_ATTRIBUTESUBJECTALTNAME2 set – every request may include a SAN"
    if fid == "NWATCH-029":
        if "ESC1" in entry:
            return "certipy: the template allows \"Supply in the request\" and can be enrolled by regular users"
        return "certipy find -vulnerable reports: " + entry
    if fid == "NWATCH-033" and ip:
        return "rpcbind (portmapper) answers on port 111 " + (entry.split("(")[-1].rstrip(")") if "(" in entry else "")
    if fid in ("NWATCH-025", "NWATCH-030"):
        t = (script(f"{port}/tcp", "http-title") or "").strip() if port else ""     # a title of blanks only is no title
        return f"page title on port {port}: \"{_snip(html.unescape(t.splitlines()[0][:600]), 120)}\"" if t else ""
    if fid == "NWATCH-035":
        return "outdated algorithms offered: " + (entry.split("(", 1)[-1].rstrip(")") if "(" in entry else "")
    if fid == "NWATCH-048":
        return "offered authentication methods: " + _snip(script("22/tcp", "ssh-auth-methods"))
    if fid == "NWATCH-038":
        return "detected system: " + (smb.get("os") or entry.split(": ", 1)[-1])
    if fid == "NWATCH-040":
        return "nmap dns-recursion: recursion enabled" + (" (DC – intended as internal resolver)" if ip in (cur.get("dcs") or []) else "")
    if fid in ("NWATCH-041", "NWATCH-042"):
        ld = (nxc.get("ldap") or {}).get(ip or "", {})
        return f"LDAP banner: signing:{ld.get('signing')}, channel binding:{ld.get('channel_binding')}" if ld else ""
    if fid == "NWATCH-047":
        rs = [r for r in ((cur.get("mssql_epa") or {}).get("results") or []) if entry.startswith(f"{r['ip']}:{r['port']}")]
        if rs:
            r = rs[0]
            if r.get("error"):
                return f"no result: {r['error']} (source: {', '.join(r.get('sources', []))})"
            return (f"RelayInformer: EPA {r.get('epa')}, encryption {r.get('encryption')} "
                    f"(found via {', '.join(r.get('sources', []))})")
    if fid == "NWATCH-045":
        return port_txt("23/tcp") + " – no clear product detected, check on the device whether it is GNU inetutils telnetd"
    if fid in ("NWATCH-052", "NWATCH-053", "NWATCH-054"):
        w = cur.get("web") or {}
        x = next((x for x in w.get({"NWATCH-052": "exchange", "NWATCH-053": "vcenter"}.get(fid, "iis")) or []
                  if x["ip"] == ip and str(x["port"]) == port), None)
        if x:
            return {"NWATCH-052": f"Outlook on the web shows build {x.get('build') or '?'} ({x.get('source')})",
                    "NWATCH-053": f"vSphere API answers without a logon: version {x.get('version')}, build {x.get('build')}",
                    "NWATCH-054": f"{x.get('sign')}" + (f", build {x['build']}" if x.get("build") else "")
                                  + (f", {x['date']}" if x.get("date") else "")
                                  + (f" (host name {x['name']})" if x.get("name") else "")}[fid]
    if entry.startswith("SYSVOL: "):
        if re.search(r" – not read(?:able for the audit account|, larger than \d+ MB)|^SYSVOL: search not finished", entry):
            return "nobody looked in there – this is no all-clear"
        return ("the file holds an encrypted password whose key Microsoft published: every domain user can read it in clear text"
                if fid == "NWATCH-055" else "every domain user can read this file · the password itself is masked and was not stored")
    if fid == "NWATCH-057":
        return "every device in the network can ask for a ticket of this account and guess the password offline"
    if fid == "NWATCH-059":
        return "every domain user can read this field"
    if fid == "NWATCH-026":
        return "the name wpad resolves in DNS"
    if port:
        return port_txt(f"{port}/tcp")
    return ""

STATUS_LABEL = {"OPEN": "Open", "RESOLVED": "No finding", "REVIEW": "Review", "NOT_CHECKED": "Not checked",
                "NOT_VALIDATED": "Not validated", "MANUAL": "Manual", "INFO": "Info", "ERROR": "Error", None: "–",
                "OFF": "Off", "OFF_OPEN": "Off, was open", "ELSEWHERE": "Open elsewhere"}      # switched-off checks (selection.shown)
STATUS_VAR = {"OPEN": "--crit", "REVIEW": "--high", "RESOLVED": "--accent", "INFO": "--info", "ERROR": "--err",
              "MANUAL": "--muted", "NOT_CHECKED": "--muted-2", "NOT_VALIDATED": "--muted-2", None: "--muted-2",
              "OFF": "--muted-2", "OFF_OPEN": "--med", "ELSEWHERE": "--med"}


SEV_LABEL = {"critical": ("Critical", "CRIT", "--crit"), "high": ("High", "HIGH", "--high"), "medium": ("Medium", "MED", "--med"),
             "low": ("Low", "LOW", "--accent"), "info": ("Info", "INFO", "--info")}
SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
BAND_VAR = {"low": "--accent", "medium": "--med", "elevated": "--high", "high": "--crit"}


def gauge(v: int) -> str:
    """Semicircle gauge 0–100 in four bands, needle at v."""
    import math
    t = math.pi * (1 - max(0, min(100, v)) / 100)
    nx, ny = 150 + 92 * math.cos(t), 150 - 92 * math.sin(t)
    arcs = (("38 150", "69.3 72.3", "--accent"), ("72.3 69.3", "147.9 38", "--med"),
            ("152.1 38", "227.7 69.3", "--high"), ("230.7 72.3", "262 150", "--crit"))
    return ('<svg class="gauge" viewBox="0 0 300 180" role="img" aria-label="Exposure score ' + str(v) + ' of 100">'
            + "".join(f'<path d="M {a} A 112 112 0 0 1 {b}" fill="none" stroke="var({c})" stroke-width="30"/>' for a, b, c in arcs)
            + f'<line x1="150" y1="150" x2="{nx:.1f}" y2="{ny:.1f}" stroke="var(--ink)" stroke-width="6" stroke-linecap="round"/>'
            '<circle cx="150" cy="150" r="10" fill="var(--ink)"/>'
            '<text x="24" y="175">0</text><text x="141" y="18">50</text><text x="252" y="175">100</text></svg>')


def checks_box(sm: dict, fmap: dict, titles: dict, turned: tuple[list, list], fresh: list | None = None) -> str:
    """Next to the score, always: how many checks are active, what is switched off (reason, who, when) and what was open."""
    offs = [fmap[x] for x in sm["off"] if x in fmap]
    was = [f for f in offs if selection.shown(f) == "OFF_OPEN"]
    li = "".join(
        f'<li><span class="id">{e(f["id"])}</span> {e(titles.get(f["id"], ""))}{" <b>· was open</b>" if f in was else ""}'
        f'<div class="mut">{e(_off_text(f))}</div></li>' for f in offs)
    out = (f'<div class="rl-chk"><b>{sm["active"]} of {sm["total"]} checks active</b>'
           + (f'<span class="mut"> · {sm["manual"]} by hand only</span>' if sm["manual"] else "")
           + (f'<details><summary>{len(offs)} switched off</summary><ul>{li}</ul></details>' if offs else "") + '</div>')
    if was:
        n = len(was)
        out += (f'<div class="rl-warn">{n} open finding{"s belong" if n != 1 else " belongs"} to {"" if n != 1 else "a "}switched-off '
                f'check{"s" if n != 1 else ""} and {"are" if n != 1 else "is"} not counted. Not counted does not mean fixed.</div>')
    less, more = turned
    if fresh:
        out += (f'<div class="mut" style="font-size:12.5px">{len(fresh)} check{"s are" if len(fresh) != 1 else " is"} new in this version of n8watch ('
                + ", ".join(x[-3:] for x in fresh) + '). They can raise the score although nothing changed in the network.</div>')
    if less or more:
        out += ('<div class="mut" style="font-size:12.5px">The selection of the checks changed since the previous run ('
                + ", ".join([f"−{x[-3:]}" for x in less] + [f"+{x[-3:]}" for x in more])
                + '). ' + ("The comparison leaves out what is switched off now. " if less else "")
                + ("Newly switched on checks can raise the score." if more else "") + '</div>')
    return out


def _off_text(f: dict) -> str:
    o = f.get("off") or {}
    who = " · ".join(x for x in (o.get("by"), str(o.get("at") or "")[:10]) if x)
    return (o.get("reason") or "disabled in the configuration") + (f" ({who})" if who else "")


def risk_section(sc: dict, psc: dict | None, box: str = "") -> str:
    v, b = sc["overall"], sc["band"]
    cov = sc["coverage"]
    cp = round(cov["checked"] / max(cov["total"], 1) * 100)
    delta = ""
    if psc is not None:
        dv = v - psc["overall"]
        delta = (f'<span class="rl-d {"up" if dv > 0 else "down" if dv < 0 else ""}">'
                 + (f'{"+" if dv > 0 else ""}{dv} vs. previous run' if dv else 'unchanged vs. previous run') + '</span>')
    agg = ("Highest value of the groups – here \"" + sc["worst"] + "\". The weakest spot sets the overall picture."
           if sc["aggregation"] != "mean" else "Average of the groups.")
    warn = (f'<div class="rl-warn">Barely checked: {e(", ".join(sc["incomplete"]))}. The value may be higher there.</div>'
            if sc["incomplete"] else "")
    H = [f'<h2 id="risk">Exposure</h2><div class="rl"><div class="rl-main">{gauge(v)}<div class="rl-txt">'
         f'<div class="rl-k">Exposure score</div><div class="rl-v" style="color:var({BAND_VAR.get(b, "--ink")})">{v}'
         f'<span>/ 100</span></div><div class="rl-tags"><span class="rl-b" style="--sev:var({BAND_VAR.get(b, "--ink")})">Risk {e(b)}'
         f'{" · coverage incomplete" if sc["incomplete"] else ""}</span>{delta}</div><p>{e(agg)}</p>'
         f'<div class="rl-cov"><i><b style="width:{cp}%"></b></i><span>Coverage {cov["checked"]} / {cov["total"]} ({cp} %)</span></div>'
         f'{warn}{box}</div></div>'
         f'</div>']
    return "".join(H)


def risk_groups(sc: dict, psc: dict | None, titles: dict) -> str:
    H = ['<div class="rl-groups">']
    pg = {g["key"]: g for g in (psc or {}).get("groups", [])}
    for g in sc["groups"]:
        val = g["score"]
        col = BAND_VAR.get(g["band"], "--ink") if val is not None else "--muted-2"
        gcp = round(g["coverage"] * 100)
        pd = ""
        if g["key"] in pg and pg[g["key"]]["score"] is not None and val is not None and pg[g["key"]]["score"] != val:
            d = val - pg[g["key"]]["score"]
            pd = f'<span class="rl-d {"up" if d > 0 else "down"}">{"+" if d > 0 else ""}{d}</span>'
        top = "".join(f'<li><span>{e(fid)} {e(titles.get(fid, ""))}</span><b>+{sc["findings"][fid]["points"]}</b></li>'
                      for fid in g["top"]) or '<li class="mut">no points</li>'
        H.append(f'<button type="button" class="rl-g" data-grp="{e(g["key"])}" style="--sev:var({col})">'
                 f'<div class="rl-gh"><span>{e(g["name"])}</span><span class="rl-gv">{"–" if val is None else val}{pd}</span></div>'
                 f'<i class="rl-bar"><b style="width:{val or 0}%"></b></i>'
                 f'<div class="rl-gc {"low" if g["incomplete"] else ""}"><span>Coverage {g["checked"]} of {g["total"]}</span><span>{gcp} %</span></div>'
                 f'<div class="rl-gt">Top drivers</div><ul>{top}</ul></button>')
    H.append('</div>')
    return "".join(H)


def pts_html(p: dict | None) -> str:
    if not p:
        return ""
    lab, short, var = SEV_LABEL.get(p["severity"], SEV_LABEL["info"])
    pt = (f'<span class="pt">+{p["points"]}</span>' if p["points"] else '<span class="pt z">0</span>') if p["checked"] \
        else '<span class="pt z">–</span>'
    return f'<span class="pts" title="{e(lab)} · {e(p["calc"])}"><span class="sv" style="--sv:var({var})">{short}</span>{pt}</span>'


def _clean_os(o: str | None) -> str:
    """Older runs: a banner without OS was stored as "(name:…)"."""
    return "" if not o or o.lstrip().startswith("(") else o


def first_td(i: dict | None) -> str:
    """Column "first seen" in the host inventory: date, NEW mark, earlier IPs (DHCP)."""
    if not i or not i.get("first"):
        return '<td class="mut">–</td>'
    d = i["first"]
    try:
        d = datetime.strptime(d, "%Y-%m-%d").strftime("%Y-%m-%d")
    except ValueError:
        pass
    other = i.get("other_ips") or []
    return (f'<td class="id" style="white-space:nowrap"' + (f' title="earlier at: {e(", ".join(other))}"' if other else "")
            + f'>{e(d)}' + (' <span class="newb">NEW</span>' if i.get("new") else "")
            + (f' <span class="mut">· new IP</span>' if other else "") + '</td>')


def phantom_ports(hosts: dict, share: float = 0.85, min_hosts: int = 20, min_nets: int = 3) -> dict:
    """Ports that are "open" on almost all hosts in several networks (e.g. 2000/5060 through the firewall's SIP/SCCP
    helper) – the answer of a device in between, not of the host. -> {port: count}"""
    if len(hosts) < min_hosts:
        return {}
    cnt: dict = {}
    nets: dict = {}
    for ip, h in hosts.items():
        for p in h.get("ports", {}):
            cnt[p] = cnt.get(p, 0) + 1
            nets.setdefault(p, set()).add(ip.rsplit(".", 1)[0])
    return {p: n for p, n in cnt.items() if n >= share * len(hosts) and len(nets[p]) >= min_nets}


def badge(s):
    return f'<span class="b" style="--sev:var({STATUS_VAR.get(s, "--muted-2")})">{e(STATUS_LABEL.get(s, s or "–"))}</span>'


def _fmt_ts(ts):
    try:
        return datetime.fromisoformat(ts).strftime("%Y-%m-%d %H:%M")
    except (TypeError, ValueError):
        return ts or "–"


def _host_ports(run):
    return {ip: set(h.get("ports", {}).keys()) for ip, h in (run or {}).get("hosts", {}).items()}


def _ipsort(xs):
    return sorted(xs, key=lambda x: ipaddress.ip_address(x))


def _ipkey(ip) -> int:
    """Address as a number for sorting and range filters; -1 without a valid address."""
    try:
        return int(ipaddress.ip_address(ip))
    except ValueError:
        return -1


CSS = r"""
:root{--bg-fade:rgba(10,14,22,.85);--bg:#0a0e16;--panel:#111726;--panel-2:#0d1320;--line:#1d2840;--ink:#d8e2f0;--muted:#76859e;--muted-2:#566479;
--crit:#ff465a;--high:#ff9d3c;--med:#ffd23f;--info:#57b8ff;--err:#9575e6;--accent:#56e0bf;
--mono:ui-monospace,"JetBrains Mono","SF Mono",Menlo,Consolas,monospace;--sans:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
*{box-sizing:border-box}html,body{margin:0}
body{background:radial-gradient(1200px 600px at 80% -10%,rgba(86,224,191,.05),transparent 60%),var(--bg);background-attachment:fixed;
min-height:100vh;color:var(--ink);font:14px/1.5 var(--sans);-webkit-font-smoothing:antialiased}
.mono{font-family:var(--mono)}
.eyebrow{font-family:var(--mono);font-size:11px;letter-spacing:.22em;text-transform:uppercase;color:var(--muted-2)}
.topbar{position:sticky;top:0;z-index:20;display:flex;align-items:center;gap:16px;padding:14px 22px;border-bottom:1px solid var(--line);
background:linear-gradient(var(--bg),var(--bg-fade));backdrop-filter:blur(6px)}
.brand{display:flex;align-items:baseline;gap:10px;font-family:var(--mono)}
.brand .dot{width:9px;height:9px;border-radius:50%;background:var(--accent);box-shadow:0 0 10px var(--accent);display:inline-block}
.brand b{letter-spacing:.06em;font-size:16px;color:var(--accent)}.brand span{color:var(--muted);font-size:13px}
.brand .by{color:var(--muted-2);font-size:11px}
.spacer{flex:1}
.nav{display:flex;gap:2px;flex-wrap:wrap}
.nav a{font-family:var(--mono);font-size:12px;color:var(--muted);text-decoration:none;padding:6px 10px;border-radius:6px}
.nav a:hover{color:var(--ink);background:rgba(255,255,255,.04)}
.btn{font-family:var(--mono);font-size:12px;color:var(--muted);background:transparent;border:1px solid var(--line);border-radius:7px;padding:8px 13px;cursor:pointer}
.btn:hover{color:var(--ink);border-color:var(--muted-2)}
.diffpill{font-family:var(--mono);font-size:11px;color:var(--accent);border:1px solid rgba(86,224,191,.4);border-radius:999px;padding:5px 11px}
.diffpill.bad{color:var(--crit);border-color:rgba(255,70,90,.5)}
main{max-width:1320px;margin:0 auto;padding:0 22px 70px}
.hero{margin:28px 0 6px}
.hero .domain{font-family:var(--mono);font-size:clamp(22px,3.2vw,34px);font-weight:600;line-height:1.15;margin:6px 0 12px}
.meta-row{display:flex;flex-wrap:wrap;gap:12px 26px;font-family:var(--mono);font-size:12.5px}
.meta-row .k{display:block;color:var(--muted-2);text-transform:uppercase;letter-spacing:.12em;font-size:10px;margin-bottom:2px}
.alert{margin:16px 0;border:1px solid var(--crit);border-left:3px solid var(--crit);background:rgba(255,70,90,.06);border-radius:10px;padding:12px 16px;font-family:var(--mono);font-size:13px}
h2{font-family:var(--mono);font-size:11px;letter-spacing:.2em;text-transform:uppercase;color:var(--muted-2);font-weight:500;margin:32px 0 12px;display:flex;align-items:center;gap:12px}
h2::after{content:"";flex:1;height:1px;background:var(--line)}
.kpis{display:grid;grid-template-columns:repeat(6,1fr);gap:10px;margin-top:20px}
@media(max-width:900px){.kpis{grid-template-columns:repeat(3,1fr)}}
.kpi{border:1px solid var(--line);border-radius:10px;background:var(--panel);padding:13px 14px}
.kpi .v{font-family:var(--mono);font-size:26px;font-weight:600;line-height:1;font-variant-numeric:tabular-nums}
.kpi .l{font-size:10.5px;color:var(--muted);margin-top:7px;letter-spacing:.03em}
.surface{display:flex;height:8px;border-radius:3px;overflow:hidden;background:var(--panel-2);border:1px solid var(--line);margin-top:12px}
.surface i{display:block;height:100%}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:12px}
@media(max-width:900px){.grid2{grid-template-columns:1fr}}
.card{border:1px solid var(--line);border-radius:12px;background:var(--panel);padding:14px 16px}
.card.bad{border-left:3px solid var(--crit);background:linear-gradient(90deg,rgba(255,70,90,.05),transparent 60%),var(--panel)}
.card.good{border-left:3px solid var(--accent);background:linear-gradient(90deg,rgba(86,224,191,.05),transparent 60%),var(--panel)}
.card .lab{font-family:var(--mono);font-size:10px;font-weight:600;letter-spacing:.14em;text-transform:uppercase;margin-bottom:8px}
.card.bad .lab{color:var(--crit)}.card.good .lab{color:var(--accent)}.card .lab.n{color:var(--muted-2)}
.card ul{margin:0;padding-left:16px}.card li{font-size:12.5px;margin-bottom:5px}
.mut{color:var(--muted)}.idm{font-family:var(--mono);font-size:11.5px;color:var(--ink)}
.filters{display:flex;flex-wrap:wrap;gap:6px;align-items:center;margin-bottom:10px}
.chip{font-family:var(--mono);font-size:11.5px;cursor:pointer;border:1px solid var(--line);background:var(--panel-2);color:var(--muted);padding:5px 11px;border-radius:999px;display:inline-flex;gap:6px;align-items:center}
.chip:hover{color:var(--ink)}.chip.on{color:var(--ink);border-color:var(--accent);background:rgba(86,224,191,.08)}
.chip .c{width:7px;height:7px;border-radius:50%}
.search{font-family:var(--mono);font-size:12px;color:var(--ink);background:var(--panel-2);border:1px solid var(--line);border-radius:8px;padding:6px 11px;min-width:220px;margin-left:auto}
.search::placeholder{color:var(--muted-2)}
.tw{border:1px solid var(--line);border-radius:12px;background:var(--panel)}
th:first-child{border-top-left-radius:12px}th:last-child{border-top-right-radius:12px}
table{width:100%;border-collapse:collapse}
th{font-family:var(--mono);font-size:10px;letter-spacing:.12em;text-transform:uppercase;color:var(--muted-2);text-align:left;font-weight:500;
padding:9px 10px;border-bottom:1px solid var(--line);background:var(--panel-2);position:sticky;top:57px;z-index:2}
td{padding:9px 10px;border-bottom:1px solid rgba(29,40,64,.6);vertical-align:top;font-size:12.5px;color:#e8eef8}
table{--muted:#a6b3c6;--muted-2:#8f9db2}
html.light{--bg-fade:rgba(244,246,250,.9);--bg:#f4f6fa;--panel:#fff;--panel-2:#eef2f7;--line:#d3dbe6;--ink:#101828;--muted:#4b596e;--muted-2:#6a778c;
--crit:#d0263a;--high:#c2620a;--med:#9a7400;--info:#1a6bbf;--err:#6b48c9;--accent:#08866a;color-scheme:light}
html.light body{background:var(--bg)}
html.light td{color:#101828;border-bottom-color:#e2e8f0}html.light table{--muted:#4b596e;--muted-2:#6a778c}
html.light tbody tr:hover td{background:rgba(16,24,40,.03)}
.ibtn{display:inline-flex;align-items:center;justify-content:center;padding:6px 9px}.ibtn svg{display:block}
html.light img.logo{filter:drop-shadow(0 0 1px #101828) drop-shadow(0 0 1px #101828)}
tr:last-child td{border-bottom:0}
tbody tr:hover td{background:rgba(255,255,255,.02)}
td.id{font-family:var(--mono);font-size:11.5px;white-space:nowrap;color:var(--muted)}
td.ttl .cat{font-family:var(--mono);font-size:10px;letter-spacing:.08em;text-transform:uppercase;color:var(--muted-2);display:block}
tr.reg td{background:rgba(255,70,90,.045)}
tr.reg td:first-child{box-shadow:inset 3px 0 0 var(--crit)}
.b{font-family:var(--mono);font-size:10px;letter-spacing:.08em;text-transform:uppercase;color:var(--sev);border:1px solid var(--sev);border-radius:5px;padding:2px 6px;white-space:nowrap;display:inline-block}
.delta{font-family:var(--mono);font-size:11.5px;white-space:nowrap}.up{color:var(--crit)}.down{color:var(--accent)}
details summary{cursor:pointer;font-family:var(--mono);font-size:11.5px;color:var(--info);list-style:none}
details summary::-webkit-details-marker{display:none}
details summary::before{content:"▸ ";color:var(--muted-2)}details[open] summary::before{content:"▾ "}
ul.aff{margin:6px 0 0;padding:0;list-style:none;max-height:240px;overflow:auto}
ul.aff li{font-family:var(--mono);font-size:11.5px;padding:2px 0;color:var(--ink)}
ul.aff li.new{color:var(--crit)}ul.aff li.new::after{content:"  new";font-size:9px;letter-spacing:.1em;text-transform:uppercase}
td.meth{color:var(--muted);font-size:12px;max-width:380px}
.tiles{display:grid;grid-template-columns:repeat(auto-fill,minmax(150px,1fr));gap:6px}
.tile{border:1px solid var(--line);border-left:3px solid var(--sev);border-radius:8px;background:var(--panel);padding:7px 9px;text-decoration:none;color:var(--ink);display:block}
.tile:hover{border-color:var(--sev)}
.tile .ti{font-family:var(--mono);font-size:10px;color:var(--muted-2);display:flex;justify-content:space-between}
.tile .tt{font-size:11.5px;line-height:1.3;margin-top:3px;display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden}
.tile .ts{font-family:var(--mono);font-size:10px;color:var(--sev);margin-top:4px;letter-spacing:.06em;text-transform:uppercase}
.tile.reg{box-shadow:0 0 0 1px var(--crit)}
/* same bar as on the Hosts page of the console; the search comes first, so opening the detail panel does not move it */
#fbar{gap:8px;padding:10px;margin:0 0 12px;border:1px solid var(--line);border-radius:12px;background:var(--panel-2)}
#fbar .search{font:13px var(--sans);padding:8px 11px;margin-left:0;background:var(--bg)}
#fbar #ftSearch{min-width:180px;flex:0 1 260px}#fbar #fGrp{min-width:0;max-width:200px;text-overflow:ellipsis}
#fbar .chip,.hst .chip{font:500 12px var(--sans);padding:6px 11px;background:none;color:var(--muted)}#fbar .chip.on,.hst .chip.on{color:var(--ink);background:rgba(128,140,160,.16)}
#fbar .chip .n,.hst .chip .n{color:inherit;font-size:12px}
.fsep{width:1px;height:22px;background:var(--line);margin:0 4px}.fend{margin-left:auto;display:flex;align-items:center;gap:10px}
#raster,.tg{scroll-margin-top:120px}
.search.sel.act{border-color:var(--accent);color:var(--accent)}
.topbar .logo{display:block;height:30px;width:auto;flex:none}
@media(max-width:900px){.topbar .logo{height:22px}}
.newb{font-family:var(--mono);font-size:10px;font-weight:600;padding:1px 6px;border-radius:4px;color:var(--accent);background:color-mix(in srgb,var(--accent) 16%,transparent)}
.ck{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:10px;margin-bottom:14px}
.ckb{all:unset;box-sizing:border-box;cursor:pointer;border:1px solid var(--line);border-radius:12px;background:var(--panel);padding:12px 16px;display:flex;flex-direction:column;gap:3px}
.ckb b{font-family:var(--mono);font-size:26px;font-weight:600;line-height:1}.ckb span{font-weight:600;font-size:13px}.ckb small{color:var(--muted);font-size:12px}
.ckb.on,.ckb:hover{border-color:var(--accent)}.ckb:focus-visible{outline:2px solid var(--accent)}
.cs{margin-bottom:16px}.cs.hide{display:none}.csh{font-weight:600;font-size:14px;margin:4px 0 8px}.csh small{font-weight:400;color:var(--muted);font-size:12px;margin-left:8px}
.ct{width:100%;border-collapse:collapse;font-size:13px;table-layout:fixed}.ct th{position:static!important}
.ct th:nth-child(1){width:24%}.ct th:nth-child(2){width:11%}.ct th:nth-child(3),.ct th:nth-child(4){width:21%}.ct th:nth-child(5){width:13%}.ct th:nth-child(6){width:10%}.ct td:last-child{overflow:visible;white-space:nowrap}
.ct td{overflow:hidden;text-overflow:ellipsis}.ci{overflow:hidden;text-overflow:ellipsis}.ct th{text-align:left;font-family:var(--mono);font-size:10.5px;letter-spacing:.12em;text-transform:uppercase;color:var(--muted);font-weight:500;padding:10px 12px}
.ct td{padding:10px 12px;border-top:1px solid var(--line);vertical-align:top}.ci{font-size:12.5px;white-space:nowrap}.ci.up{color:var(--crit)}.ci.down{color:var(--accent)}
.hd{display:inline-block;width:10px;height:10px;border-radius:50%;margin-right:3px;background:var(--c);border:1px solid var(--c)}
.cm{display:grid;grid-template-columns:repeat(auto-fit,minmax(360px,1fr));gap:8px}
.cmb{border:1px dashed var(--line);border-radius:10px;padding:10px 12px;font-size:13px;display:flex;flex-direction:column;gap:4px}.cmb small{color:var(--muted);font-size:12px}
.ct tr.neutral td{opacity:.7}
.ctw{overflow-x:auto;border:1px solid var(--line);border-radius:12px;background:var(--panel)}
.hvw{overflow-x:auto}.hv{border-collapse:collapse;width:100%;font-size:12.5px;table-layout:auto}
.hv th{position:static!important;background:transparent;padding:6px 4px;text-align:center;border-bottom:1px solid var(--line);white-space:nowrap}
.hv th:first-child,.hv th:last-child{text-align:left;padding-left:8px}
.hv td{padding:5px 4px;border-bottom:1px solid rgba(29,40,64,.6);text-align:center;vertical-align:middle}
.hv td.hva{text-align:left;padding-left:8px;white-space:nowrap;max-width:280px;overflow:hidden;text-overflow:ellipsis}.hv td.hvs{text-align:left;font-size:12px;padding-left:8px;min-width:120px}
.dock .hv td.hva{max-width:130px}.hv th .hvt{font-size:9.5px;letter-spacing:.06em;color:var(--muted)}.hv th{vertical-align:bottom}
.hv td:not(.hva):not(.hvs),.hv th:not(:first-child):not(:last-child){width:58px}.hv td.hvs{width:auto}
.hvc{display:inline-block;width:26px;height:16px;border-radius:4px;vertical-align:middle;border:1px solid transparent}
.hv-o{background:var(--crit)}.hv-p{background:var(--high)}.hv-i{background:var(--info);opacity:.7}
.hv-b{background:color-mix(in srgb,var(--accent) 22%,transparent);border-color:color-mix(in srgb,var(--accent) 45%,transparent)}
.hv-n{border:1px dashed var(--muted-2)}.hv-x{background:repeating-linear-gradient(45deg,var(--line) 0 3px,transparent 3px 6px)}
.hvl{display:flex;flex-wrap:wrap;gap:12px;font-size:11.5px;color:var(--muted);margin-top:8px}.hvl span{display:flex;align-items:center;gap:6px}.hvl .hvc{width:18px;height:11px}
#ht tr.hvrow td{background:var(--panel-2);padding:10px 12px}#ht tbody tr.sel td{background:rgba(86,224,191,.05)}
.tg{margin-bottom:14px}.tg.hide{display:none}
.tgh{display:flex;flex-wrap:wrap;align-items:baseline;gap:12px;margin:4px 0 8px}
.tgn{font-size:13px;font-weight:600}.tgv{font-family:var(--mono);font-size:12.5px;font-weight:600}
.tgc{font-family:var(--mono);font-size:11px;color:var(--muted)}.tgc.low{color:var(--high)}
.rc{font-family:var(--mono);font-size:10px;color:var(--info);margin-top:3px}.navsep{width:1px;height:20px;background:var(--line)}
.tile .ts{display:flex;justify-content:space-between;gap:6px}.tile .ts>span:first-child{min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.tile .pts{display:flex;gap:5px;align-items:center;text-transform:none;letter-spacing:0}
.sv{font-family:var(--mono);font-size:9.5px;font-weight:600;padding:1px 5px;border-radius:4px;color:var(--sv);background:color-mix(in srgb,var(--sv) 16%,transparent)}
.pt{font-family:var(--mono);font-size:10.5px;font-weight:600;color:var(--ink)}.pt.z{color:var(--muted-2);font-weight:400}
.rl{display:grid;grid-template-columns:1fr;gap:12px}
.rl-main,.rl-how{border:1px solid var(--line);border-radius:12px;background:var(--panel);padding:18px 20px}
.rl-main{display:flex;flex-wrap:wrap;gap:22px;align-items:center}
.gauge{width:260px;max-width:100%;height:auto}.gauge text{fill:var(--muted);font:11px var(--mono)}
.rl-txt{flex:1 1 220px;display:flex;flex-direction:column;gap:7px;min-width:0}
.rl-k,.rl-gt{font-family:var(--mono);font-size:10.5px;letter-spacing:.14em;text-transform:uppercase;color:var(--muted)}
.rl-v{font-family:var(--mono);font-size:52px;font-weight:600;line-height:1}.rl-v span{font-size:18px;color:var(--muted);margin-left:6px}
.rl-tags{display:flex;flex-wrap:wrap;gap:8px;align-items:center}
.rl-b{font-family:var(--mono);font-size:11px;font-weight:600;padding:3px 10px;border-radius:999px;color:var(--sev);background:color-mix(in srgb,var(--sev) 16%,transparent)}
.rl-d{font-family:var(--mono);font-size:11px;color:var(--muted)}.rl-d.up{color:var(--crit)}.rl-d.down{color:var(--accent)}
.rl-txt p,.rl-how p{margin:0;font-size:12.5px;color:var(--muted)}
.rl-cov{display:flex;align-items:center;gap:10px;font-family:var(--mono);font-size:11px;color:var(--muted)}
.rl-cov i,.rl-bar{flex:none;display:block;height:6px;border-radius:3px;background:var(--panel-2);overflow:hidden}
.rl-cov i{flex:1 1 auto}.rl-cov b{display:block;height:100%;background:var(--accent)}.rl-bar b{display:block;height:100%;background:var(--sev)}
.rl-warn{font-size:12.5px;color:var(--high)}
.rl-chk{font-size:13px}.rl-chk summary{cursor:pointer;color:var(--muted);font-size:12.5px}.rl-chk ul{margin:6px 0 0;padding:0;list-style:none;display:grid;gap:6px;max-height:260px;overflow:auto;font-size:12.5px}
.rl-how summary{cursor:pointer;font-family:var(--mono);font-size:10.5px;letter-spacing:.14em;text-transform:uppercase;color:var(--muted)}
.rl-how[open] summary{margin-bottom:12px}
.rl-grid{display:grid;grid-template-columns:1fr 1fr;gap:10px 18px;margin-bottom:12px;font-size:12.5px}
.rl-grid div{display:flex;flex-direction:column;gap:3px}.rl-grid span{color:var(--muted)}
.rl-groups{display:grid;grid-template-columns:repeat(auto-fit,minmax(250px,1fr));gap:10px;margin-top:12px}
.rl-g{all:unset;box-sizing:border-box;cursor:pointer;border:1px solid var(--line);border-radius:12px;background:var(--panel);padding:14px 16px;display:flex;flex-direction:column;gap:9px}
.rl-g:hover,.rl-g.on{border-color:var(--accent)}.rl-g:focus-visible{outline:2px solid var(--accent)}
.rl-gh{display:flex;justify-content:space-between;align-items:baseline;gap:8px;font-size:13px;font-weight:600}
.rl-gv{font-family:var(--mono);font-size:24px;color:var(--sev);display:flex;gap:6px;align-items:baseline}.rl-gv .rl-d{font-size:11px}
.rl-gc{display:flex;justify-content:space-between;font-family:var(--mono);font-size:11px;color:var(--muted)}.rl-gc.low span:last-child{color:var(--high)}
.rl-g ul{list-style:none;margin:0;padding:0;display:flex;flex-direction:column;gap:4px;font-size:12px}
.rl-g li{display:flex;justify-content:space-between;gap:8px}.rl-g li span{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:var(--ink)}
.rl-g li b{font-family:var(--mono);font-weight:600}
@media print{.rl-how{display:block}}
.su{font-family:var(--mono);font-size:11.5px;color:var(--ink);background:var(--panel-2);border:1px solid var(--line);border-radius:6px;padding:3px 8px;display:inline-block;margin:0 4px 4px 0}
main.wide{max-width:1720px}
@media(min-width:901px){.kpis.k7{grid-template-columns:repeat(7,1fr)}}
.vnote{border-top:1px solid var(--line);margin-top:10px;padding-top:10px;font-size:13px;line-height:1.5}.vnote .vout{color:var(--med)}.vnote a{color:var(--accent)}.vnote .mut{font-size:12px}
.cols{display:grid;grid-template-columns:300px minmax(0,1fr);gap:22px;align-items:start}
.cols aside{position:sticky;top:76px;display:grid;gap:12px;max-height:calc(100vh - 90px);overflow:auto}
.cols aside .kpis{grid-template-columns:1fr 1fr;margin-top:0}
.cols aside .grid2{grid-template-columns:1fr}
@media(max-width:1000px){.cols{grid-template-columns:1fr}.cols aside{position:static;max-height:none}}
.foot{margin-top:36px;font-family:var(--mono);font-size:11.5px;color:var(--muted-2);border-top:1px dashed var(--line);padding-top:14px}
tr.hide{display:none}

.filters.sticky{position:sticky;top:57px;z-index:6}
.chip .n{color:var(--muted-2);font-size:10.5px}
select.sel{min-width:0;margin-left:0;flex:none;appearance:auto}
h2 .hint{font-size:10px;letter-spacing:.08em;text-transform:none;color:var(--muted-2);font-weight:400}
th{top:var(--thtop,57px)}
#ft tbody tr{cursor:pointer}
#ft th.sortable{cursor:pointer;user-select:none}
#ft th.sortable:hover{color:var(--text,#fff)}
#ft th[data-dir]{color:var(--accent)}
#ft th[data-dir]::after{content:" " attr(data-dir)}
#ft tbody tr.sel td{background:rgba(86,224,191,.08)}
#ft tbody tr.sel td:first-child{box-shadow:inset 3px 0 0 var(--accent)}
.tile.hide{display:none}.tile.sel{outline:2px solid var(--accent);outline-offset:1px}
main.dockopen{max-width:1680px}
.brand,.diffpill,.nav a{white-space:nowrap}
@media(max-width:1440px){.brand .by{display:none}}
@media(max-width:1300px){.nav{display:none}}
.work{display:grid;grid-template-columns:minmax(0,1fr);gap:18px;align-items:start}
.work.open{grid-template-columns:minmax(0,1fr) minmax(380px,460px)}
.dock{display:none;position:sticky;top:var(--docktop,72px);max-height:calc(100vh - var(--docktop,72px) - 14px);
flex-direction:column;background:var(--panel-2);border:1px solid var(--line);border-radius:12px;overflow:hidden;margin-top:54px}
.work.open .dock{display:flex}
.work.open .meth{display:none}
@media(max-width:1100px){.work.open{grid-template-columns:1fr}.dock{position:fixed;left:8px;right:8px;bottom:8px;top:auto;max-height:62vh;margin:0;z-index:40;box-shadow:0 -20px 50px rgba(0,0,0,.5)}}
.dh{padding:16px 18px 12px;border-bottom:1px solid var(--line);display:flex;flex-wrap:wrap;gap:8px;align-items:center}
.dh h3{width:100%;margin:4px 0 0;font-family:var(--mono);font-size:16px;line-height:1.35}
.dh .did{width:100%;font-family:var(--mono);font-size:11.5px;color:var(--muted)}
.dh .x{margin-left:auto;font-family:var(--mono);font-size:12px;color:var(--muted);background:transparent;border:1px solid var(--line);border-radius:6px;padding:4px 9px;cursor:pointer}
.dh .x:hover{color:var(--ink)}
.dtabs{display:flex;gap:4px;border-bottom:1px solid var(--line);padding:0 12px}
.dtab{font-family:var(--mono);font-size:12.5px;color:var(--muted);background:transparent;border:0;border-bottom:2px solid transparent;padding:10px 12px;cursor:pointer;margin-bottom:-1px}
.dtab:hover{color:var(--ink)}.dtab.on{color:var(--ink);border-bottom-color:var(--accent)}
.dbody{overflow:auto;padding:16px 18px 40px;display:grid;gap:16px;align-content:start}
.fl{font-family:var(--mono);font-size:9.5px;letter-spacing:.14em;text-transform:uppercase;color:var(--muted-2);margin-bottom:5px}
.fv{font-size:13px;line-height:1.55}
.fv.risk{border-left:2px solid var(--crit);padding-left:10px}
.fv.fix{border-left:2px solid var(--accent);padding-left:10px}
.cmp{display:grid;grid-template-columns:repeat(2,1fr);gap:6px}
.cmp>div{border:1px solid var(--line);border-radius:8px;background:var(--panel);padding:7px 9px}
.cmp .l{font-family:var(--mono);font-size:9px;letter-spacing:.12em;text-transform:uppercase;color:var(--muted-2)}
.cmp .v{font-family:var(--mono);font-size:12px;color:var(--sev);margin-top:2px}
.dev{border:1px solid var(--line);border-left:3px solid var(--sev);border-radius:10px;background:var(--panel);padding:11px 13px}
.dev.new{--sev:var(--crit)}
.dev .dt{display:flex;gap:8px;align-items:baseline;flex-wrap:wrap;font-family:var(--mono);font-size:13px}
.dev .dt .ip{color:var(--accent)}.dev .dt .nm{color:var(--ink);min-width:0;overflow-wrap:anywhere}
.dev .os{font-family:var(--mono);font-size:11px;color:var(--muted-2);margin-top:2px}
.dev .w{font-size:12.5px;margin-top:8px;line-height:1.5}
.dev .w b{font-family:var(--mono);font-size:9.5px;letter-spacing:.12em;text-transform:uppercase;color:var(--muted-2);font-weight:500;display:block;margin-bottom:2px}
.dev .ent{font-family:var(--mono);font-size:11px;color:var(--muted);margin-top:6px;word-break:break-word}
.dev .pp{margin-top:8px;display:flex;flex-wrap:wrap;gap:4px}
.dev .pp span{font-family:var(--mono);font-size:10.5px;color:var(--muted);border:1px solid var(--line);border-radius:4px;padding:1px 6px}
.dev .pp span.hl{color:var(--ink);border-color:var(--muted-2)}
.nb{font-family:var(--mono);font-size:9px;letter-spacing:.12em;text-transform:uppercase;border-radius:4px;padding:2px 6px;color:var(--crit);border:1px solid var(--crit)}
.nb.ok{color:var(--accent);border-color:var(--accent)}
.cmd{display:flex;gap:8px;background:var(--bg);border:1px solid var(--line);border-radius:8px;padding:8px 10px}
.cmd code{font-family:var(--mono);font-size:11.5px;white-space:pre-wrap;flex:1;max-height:140px;overflow:auto}
.copy{font-family:var(--mono);font-size:10px;color:var(--accent);background:transparent;border:1px solid rgba(86,224,191,.3);border-radius:6px;padding:3px 8px;cursor:pointer;align-self:flex-start}
.dsearch{width:100%;margin:0}
.hfilters{position:sticky;top:var(--tbh,57px);z-index:5;background:var(--panel);display:flex;flex-wrap:wrap;gap:8px;align-items:center;padding:10px 0 8px}
.hfilters .search{margin-left:0;min-width:460px}
.hchips{display:flex;flex-wrap:wrap;gap:5px;align-items:center;width:100%}
.hchips .chip{font-size:11px;padding:3px 9px}
.hchips .hl{font-family:var(--mono);font-size:10px;letter-spacing:.12em;text-transform:uppercase;color:var(--muted-2);min-width:42px}
.hchips .chip.mode{border-style:dashed;color:var(--accent)}
#ht th{top:var(--hthtop,110px)}
#ht td a{color:var(--ink);text-decoration:none}#ht td a:hover{color:var(--accent);text-decoration:underline}
.hst{display:flex;flex-wrap:wrap;gap:6px;flex:1 1 60%}.chip .c.ring{box-shadow:0 0 0 2px var(--panel-2),0 0 0 3px currentColor}
.hseg{display:flex;border:1px solid var(--line);border-radius:8px;overflow:hidden;margin-left:auto}
.hseg button{font:12px var(--mono);padding:6px 12px;border:0;color:var(--muted);background:var(--panel-2);cursor:pointer}
.hseg button.on{color:var(--ink);background:rgba(128,140,160,.2);font-weight:600}
.hfid{font:600 9.5px var(--mono);border-radius:4px;padding:1px 5px;margin:0 3px 3px 0;display:inline-block;color:var(--sev);background:color-mix(in srgb,var(--sev) 15%,transparent)}
.hfid.rev{outline:1px dashed var(--high)}.hfid.rvd{text-decoration:line-through;color:var(--info);background:none;border:1px solid}.hfid.acc{color:var(--muted);background:none;border:1px solid}
.hsum,.hwhen{display:block;font:10.5px/1.5 var(--mono);color:var(--muted)}
#ht.tiles,#ht.tiles tbody{display:block}#ht.tiles thead{display:none}
#ht.tiles tbody{display:grid;grid-template-columns:repeat(auto-fill,minmax(205px,1fr));gap:6px}
#ht.tiles tbody tr:not(.hide){display:flex;flex-direction:column;gap:3px;border:1px solid var(--line);border-left:3px solid var(--muted-2);border-radius:8px;background:var(--panel);padding:8px 10px}
#ht.tiles tbody tr[data-st*=" clean "]:not(.hide){border-left-color:var(--accent)}#ht.tiles tbody tr[data-st*=" review "]:not(.hide){border-left-color:var(--high)}#ht.tiles tbody tr[data-st*=" open "]:not(.hide){border-left-color:var(--crit)}
#ht.tiles td{padding:0;border:0;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}#ht.tiles td.hfs{white-space:normal}#ht.tiles td.hfs~td{display:none}
#ht.tiles tr.hvrow{grid-column:1/-1}
table:not(#ft):not(#ht) th{position:static}
#ht tbody tr.hide{display:none}
#ht{table-layout:fixed}
#ht:has(.hfs) th:nth-child(4){width:18%}#ht th:nth-child(1){width:120px}#ht th:nth-child(2){width:15%}#ht th:nth-child(3){width:20%}#ht th:nth-child(5){width:190px}
#ht td{overflow:hidden;text-overflow:ellipsis}
#ht td:nth-child(2),#ht td:nth-child(3){white-space:nowrap}
#ht td:nth-child(4){white-space:normal;overflow-wrap:anywhere;line-height:1.6}

.miti{display:grid;gap:12px;padding-bottom:14px;border-bottom:1px dashed var(--line)}
.miti:last-child{border-bottom:0}
.miti .mh{display:flex;gap:6px;align-items:center;flex-wrap:wrap}
.miti .mid{font-family:var(--mono);font-size:11.5px;color:var(--accent);margin-right:4px}
.miti h4{margin:0;font-family:var(--mono);font-size:14px;line-height:1.4}
.miti .os{font-family:var(--mono);font-size:11px;color:var(--muted-2)}
.mf{display:grid;gap:4px}
.mfi{display:flex;gap:8px;align-items:baseline;text-decoration:none;color:var(--ink);font-size:12.5px;border:1px solid var(--line);border-left:3px solid var(--sev);border-radius:7px;padding:5px 9px;background:var(--panel)}
.mfi:hover{border-color:var(--sev)}.mfi.cur{background:rgba(86,224,191,.06)}
.mfi .mfid{font-family:var(--mono);font-size:10.5px;color:var(--muted-2)}
.mfi .mfs{margin-left:auto;font-family:var(--mono);font-size:10px;color:var(--sev);text-transform:uppercase;letter-spacing:.06em;white-space:nowrap}
ol.msteps{margin:0;padding-left:18px;display:grid;gap:6px;font-size:12.5px;line-height:1.5}
.mplan{display:flex;flex-wrap:wrap;gap:4px 14px;font-family:var(--mono);font-size:11.5px}.mplan a{color:var(--info)}

@media print{.dock{display:none!important}.work.open .meth{display:table-cell}.filters.sticky{position:static}}
@media print{
:root{--bg:#fff;--panel:#fff;--panel-2:#f5f7fa;--line:#d5dbe3;--ink:#111;--muted:#444;--muted-2:#666;--accent:#0a7a63;--crit:#c0262f;--high:#b8660b;--info:#1d63b8}
body{background:#fff}.topbar,.filters,.search{display:none!important}th{position:static}
td{color:#111}table{--muted:#444;--muted-2:#666}
details{display:block}details>ul.aff{display:block!important}tr.hide{display:table-row}
.card,.tw,.kpi,.tile{break-inside:avoid}.cols{grid-template-columns:1fr}.cols aside{position:static;max-height:none}}
"""

JS = r"""
(function(){
 const P = JSON.parse(document.getElementById('fdata').textContent);
 const SV={OPEN:['Open','--crit'],REVIEW:['Review','--high'],RESOLVED:['No finding','--accent'],INFO:['Info','--info'],ERROR:['Error','--err'],
   MANUAL:['Manual','--muted'],NOT_CHECKED:['Not checked','--muted-2'],NOT_VALIDATED:['Not validated','--muted-2'],
   OFF:['Off','--muted-2'],OFF_OPEN:['Off, was open','--med'],ELSEWHERE:['Open elsewhere','--med']};
 const sv=s=>SV[s]||['–','--muted-2'];
 const esc=x=>String(x??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
 const $=id=>document.getElementById(id);
 const rows=[...document.querySelectorAll('#ft tbody tr')], tiles=[...document.querySelectorAll('.tile')];
 let cur='all', q='', cat='', grp='', sel=null, tab='f';
 function ok(el){ const okS = el.dataset.fl.includes(' '+cur+' ');
   const okC = (!cat || el.dataset.cat===cat) && (!grp || el.dataset.grp===grp);
   const r = document.getElementById('f-'+el.dataset.id);
   const okQ = !q || (r && r.dataset.q.includes(q));
   return okS && okC && okQ; }
 function apply(){ let n=0; rows.forEach(r=>{const v=ok(r); r.classList.toggle('hide',!v); n+=v;});
   tiles.forEach(t=>t.classList.toggle('hide',!ok(t)));
   document.querySelectorAll('.tg').forEach(g=>g.classList.toggle('hide',!g.querySelector('.tile:not(.hide)')));
   $('ftCount').textContent=n+' / '+rows.length; }
 document.querySelectorAll('#fbar .chip').forEach(b=>b.onclick=()=>{ document.querySelectorAll('#fbar .chip').forEach(x=>{ x.classList.toggle('on',x===b); x.setAttribute('aria-pressed',x===b); }); cur=b.dataset.f; apply(); });
 // list: the table of the findings takes the place of the tiles; tiles: it goes back to its own block (also a hidden one)
 const box=$('ftBox'), home=document.createComment('findings'), fh=$('findings'); box.before(home);
 function setOv(list){ $('tiles').hidden=list; fh.style.display=list?'none':''; list?$('tiles').after(box):home.after(box);
   [['ovList',list],['ovTiles',!list]].forEach(([i,x])=>{ $(i).classList.toggle('on',x); $(i).setAttribute('aria-pressed',x); });
   try{localStorage.setItem('nw-overview',list?'list':'tiles')}catch(e){} }
 $('ovList').onclick=()=>setOv(true); $('ovTiles').onclick=()=>setOv(false);
 try{ if(localStorage.getItem('nw-overview')==='list') setOv(true); }catch(e){}
 // ---- sorting: click a column header (up/down, third click = catalogue order) ----
 const RANK={OPEN:0,REVIEW:1,ERROR:2,NOT_VALIDATED:3,MANUAL:4,NOT_CHECKED:5,OFF:5,OFF_OPEN:5,INFO:6,RESOLVED:7,ELSEWHERE:4};
 const tb=document.querySelector('#ft tbody'); let sk=null, sd=1;
 const key=(r,i)=>{const v=r.dataset.k.split('|')[i];
   return i===1?v : (i===2||i===3)?(v in RANK?RANK[v]:9) : Number(v);};
 document.querySelectorAll('#ft th[data-sk]').forEach(th=>{ th.classList.add('sortable');
   th.onclick=()=>{ const i=+th.dataset.sk;
     if(sk===i && sd===1 && i!==0){ sd=-1; } else if(sk===i){ sk=null; sd=1; } else { sk=i; sd=(i===4||i===5||i===7)?-1:1; }
     const k=sk===null?0:sk;
     rows.slice().sort((a,b)=>{const x=key(a,k), y=key(b,k);
       const c=(typeof x==='string'?x.localeCompare(y,'en'):x-y)*(sk===null?1:sd);
       return c || key(a,0)-key(b,0);}).forEach(r=>tb.appendChild(r));
     document.querySelectorAll('#ft th[data-sk]').forEach(h=>h.removeAttribute('data-dir'));
     if(sk!==null) document.querySelectorAll(`#ft th[data-sk="${sk}"]`).forEach(h=>h.dataset.dir=sd>0?'▲':'▼');
   }; });
 $('ftSearch').oninput=e=>{q=e.target.value.toLowerCase().trim(); apply();};
 function setGrp(v){ grp=v||''; $('fGrp').value=grp; $('fGrp').classList.toggle('act',!!grp);
   document.querySelectorAll('.rl-g').forEach(x=>x.classList.toggle('on', x.dataset.grp===grp)); apply(); }
 $('fGrp').onchange=e=>setGrp(e.target.value);
 let ck='';
 document.querySelectorAll('.ckb').forEach(b=>b.onclick=()=>{ ck = ck===b.dataset.ck ? '' : b.dataset.ck;
   document.querySelectorAll('.ckb').forEach(x=>x.classList.toggle('on', !!ck && x.dataset.ck===ck));
   document.querySelectorAll('.cs').forEach(x=>x.classList.toggle('hide', !!ck && x.dataset.ck!==ck)); });
 document.querySelectorAll('.rl-g').forEach(b=>b.onclick=()=>{ setGrp(grp===b.dataset.grp ? '' : b.dataset.grp);
   if(grp) document.getElementById('raster').scrollIntoView({behavior:'smooth'}); });

 // ---- fix tab -----------------------------------------------------------------
 const MST={planned:['planned','--info'],in_progress:['in progress','--high'],done:['done','--accent'],accepted:['risk accepted','--muted']};
 const EFF={low:'effort low',medium:'effort medium',high:'effort high'};
 const dfmt=x=>{const m=String(x||'').match(/^(\d{4})-(\d{2})-(\d{2})/); return m?`${m[1]}-${m[2]}-${m[3]}`:esc(x||'');};
 function accState(st){ if(!st||st.status!=='accepted') return null;
   if(st.due && st.due < P.today) return 'expired'; return 'ok'; }
 function accBadge(f){ let out='';
   for(const mid of f.mi){ const st=(P.m[mid]||{}).st||{}; const a=accState(st);
     if(a==='ok') out+=`<span class="nb ok" title="${esc(mid)}">accepted${st.due?' until '+dfmt(st.due):''}</span>`;
     else if(a==='expired') out+=`<span class="nb" title="${esc(mid)}">acceptance expired ${dfmt(st.due)}</span>`; }
   return out; }
 // One fix in parts; the panel puts them below each other, the large window of the console next to each other.
 function miti(mid){ const m=P.m[mid]||{}; const st=m.st||{};
     const fs=(m.findings||[]).map(id=>[id,P.f[id]]).filter(x=>x[1]);
     const open=fs.filter(([,x])=>['OPEN','REVIEW'].includes(x.s));
     const nNow=fs.reduce((a,[,x])=>a+(['OPEN','REVIEW'].includes(x.s)?x.na:0),0);
     const nPrev=fs.some(([,x])=>x.pa!==null)?fs.reduce((a,[,x])=>a+(x.pa||0),0):null;
     const [stt,stc]=MST[st.status]||['not planned','--muted-2'];
     let warn='';
     if(st.status==='done' && open.length) warn=`<div class="fv risk">Marked as done, but the scan still finds ${open.length} open finding${open.length>1?'s':''} – check the implementation.</div>`;
     if(accState(st)==='expired') warn+=`<div class="fv risk">Risk acceptance expired on ${dfmt(st.due)} – reassess.</div>`;
     if(st.status==='in_progress' && st.due && st.due < P.today) warn+=`<div class="fv risk">Target date ${dfmt(st.due)} passed.</div>`;
     const prog = nPrev===null ? `${nNow} entries` :
       `${nNow} entries · ${P.pl}: ${nPrev}` + (nNow<nPrev?` · <span style="color:var(--accent)">−${nPrev-nNow}</span>`:nNow>nPrev?` · <span style="color:var(--crit)">+${nNow-nPrev}</span>`:'');
     return {m, warn, prog,
       tags:`<span class="mid">${esc(mid)}</span><span class="b" style="--sev:var(${stc})">${esc(stt)}</span>${m.effort?`<span class="b" style="--sev:var(--muted-2)">${esc(EFF[m.effort]||m.effort)}</span>`:''}`,
       fixLabel:`Fixes (${fs.length}) – ${open.length} open${fs.filter(([,x])=>['MANUAL','NOT_CHECKED','ERROR','OFF','OFF_OPEN'].includes(x.s)).length?` · ${fs.filter(([,x])=>['MANUAL','NOT_CHECKED','ERROR','OFF','OFF_OPEN'].includes(x.s)).length} not checked automatically`:''}`,
       fixes:`<div class="mf">${fs.map(([id,x])=>{const [t,v]=sv(x.s); return `<a href="#f-${esc(id)}" data-jump="${esc(id)}" class="mfi${id===sel?' cur':''}" style="--sev:var(${v})"><span class="mfid">${esc(id.replace('NWATCH-',''))}</span>${esc(x.t)}<span class="mfs">${t}${x.na?' · '+x.na:''}</span></a>`;}).join('')}</div>`,
       plan:(st.status||st.owner||st.due||st.ticket||st.note)?`<div class="fv mplan">${st.owner?`<span>Owner: ${esc(st.owner)}</span>`:''}${st.due?`<span>${st.status==='accepted'?'Accepted until':'Target'}: ${dfmt(st.due)}</span>`:''}${st.date?`<span>Updated: ${dfmt(st.date)}</span>`:''}${st.ticket?(/^https?:\/\//i.test(st.ticket)?`<span><a href="${esc(st.ticket)}" target="_blank" rel="noopener noreferrer">Ticket ↗</a></span>`:`<span>Ticket: ${esc(st.ticket)}</span>`):''}${st.note?`<div style="margin-top:4px">${esc(st.note)}</div>`:''}</div>`
         :`<div class="fv" style="color:var(--muted)">No entry yet – maintain it in /etc/n8watch/mitigations.yaml under ${esc(mid)}.</div>`,
       check:m.check?`<div class="cmd"><code>${esc(m.check)}</code><button class="copy" data-c="${esc(m.check)}">copy</button></div>`:''}; }
 function mitiHtml(f){
   if(!f.mi.length) return '<div class="fv" style="color:var(--muted)">No fix is defined for this finding (catalog/mitigations.yaml).</div>';
   return f.mi.map(mid=>{ const x=miti(mid), m=x.m; return `<div class="miti">
       <div class="mh">${x.tags}</div>
       <h4>${esc(m.title||mid)}</h4>
       ${m.where?`<div class="os">${esc(m.where)}</div>`:''}
       ${x.warn}
       <div><div class="fl">${x.fixLabel}</div>${x.fixes}</div>
       <div><div class="fl">Progress according to the scan</div><div class="fv">${x.prog}</div></div>
       <div><div class="fl">Planning</div>${x.plan}</div>
       ${m.before?`<div><div class="fl">Check before</div><div class="fv">${esc(m.before)}</div></div>`:''}
       ${(m.steps||[]).length?`<div><div class="fl">Steps</div><ol class="msteps">${m.steps.map(s=>`<li>${esc(s)}</li>`).join('')}</ol></div>`:''}
       ${x.check?`<div><div class="fl">Verify</div>${x.check}</div>`:''}
     </div>`; }).join('');
 }
 // "(not verified)": nothing shows that this device is affected, and nothing shows that it is not
 const cnt=d=>{const u=d.filter(x=>x.u).length; return u?(u<d.length?`${d.length-u} affected, `:'')+`${u} not verified`:`${d.length} entries`;};
 const NOANS='Not verified: the scan got no usable answer. Nothing shows that the device is affected, and this is no all-clear either.';
 // Panel
 function cmpBox(l,s){const [t,v]=sv(s); return `<div style="--sev:var(${v})"><div class="l">${l}</div><div class="v">${s?t:'–'}</div></div>`;}
 function render(){
   const f=P.f[sel]; if(!f) return; const [st,sc]=sv(f.s);
   $('dHead').innerHTML=`<span class="b" style="--sev:var(${sc})">${st}</span><span class="b" style="--sev:var(--muted-2)">${esc(f.cat)}</span>`
     +(f.reg?'<span class="nb">open again vs. previous run</span>':'')+(f.imp?'<span class="nb ok">fixed since previous run</span>':'')
     +accBadge(f)
     +`<button class="x" id="dClose">close ✕</button><h3>${esc(f.t)}</h3><div class="did">${esc(sel)} · no. ${f.n} · ← → browse</div>`;
   $('dClose').onclick=close;
   $('tabG').textContent=`Devices (${f.d.length})`;
   $('tabM').textContent=f.mi.length>1?`Fixes (${f.mi.length})`:'Fix';
   $('tabF').classList.toggle('on',tab==='f'); $('tabG').classList.toggle('on',tab==='g'); $('tabM').classList.toggle('on',tab==='m'); $('tabV').classList.toggle('on',tab==='v');
   let h='';
   if(tab==='f'){
     const i=f.i||{};
     if(f.sc) h+=`<div><div class="fl">Rating</div><div class="fv">${esc(f.sc.g)} · severity ${esc(f.sc.severity||'–')} · `
       +(f.sc.checked?`<b>${f.sc.points} points</b> <span style="color:var(--muted)">(${esc(f.sc.calc)})</span>`:'not checked – does not count')+`</div></div>`;
     h+=`<div><div class="fl">Comparison</div><div class="cmp">${cmpBox(P.pl,f.p)}${cmpBox('Current',f.s)}</div></div>`;
     if((f.rc||[]).length) h+=`<div><div class="fl">Re-checks</div><div class="fv">${f.rc.map(x=>`<div class="rc">↻ ${esc(x)}</div>`).join('')}</div></div>`;
     if(i.description) h+=`<div><div class="fl">What it is</div><div class="fv">${esc(i.description)}</div></div>`;
     if(i.risk) h+=`<div><div class="fl">Risk</div><div class="fv risk">${esc(i.risk)}</div></div>`;
     if(i.fix) h+=`<div><div class="fl">Fix</div><div class="fv fix">${esc(i.fix)}</div></div>`;
     h+=`<div><div class="fl">Affected</div><div class="fv">${f.d.length?`${cnt(f.d)}${f.d.filter(x=>x.n).length?` · <span style="color:var(--crit)">${f.d.filter(x=>x.n).length} new</span>`:''}${f.g.length?` · <span style="color:var(--accent)">${f.g.length} no longer affected</span>`:''} – details in the "Devices" tab`:'none'}</div></div>`;
     if(f.d.some(x=>x.u)) h+=`<div class="fv">${NOANS}</div>`;
     if(f.m) h+=`<div><div class="fl">How it was checked</div><div class="fv" style="color:var(--muted)">${esc(f.m)}</div></div>`;
     if(f.no) h+=`<div><div class="fl">Note</div><div class="fv" style="color:var(--muted)">${esc(f.no)}</div></div>`;
   } else if(tab==='v'){
     const hv=P.hv||{}; const rs=(hv.f||{})[sel]||[];
     h=rs.length?`<div class="fv" style="color:var(--muted)">All devices that were affected in the last ${hv.runs.length} runs.</div>`+hvTable(hv.runs, rs.map(r=>[r[0], r[1], r[2]]), 'Device')
       :'<div class="fv" style="color:var(--muted)">No device was affected here in the stored runs.</div>';
   } else if(tab==='m'){
     h=mitiHtml(f);
   } else {
     if(!f.d.length && !f.g.length) h='<div class="fv" style="color:var(--muted)">No device is affected in this run.</div>';
     if(f.d.length>3) h+=`<input class="search dsearch" id="dSearch" placeholder="filter devices …">`;
     const ips=[...new Set(f.d.map(x=>x.ip).filter(Boolean))];
     if(ips.length) h+=`<div><div class="fl">IP list (${ips.length})</div><div class="cmd"><code>${esc(ips.join('\n'))}</code><button class="copy" id="dCopy">copy</button></div></div>`;
     h+='<div id="devs" style="display:grid;gap:10px">'+f.d.map(x=>{
       const hh=P.h[x.ip]||{}; const port=(x.e.match(/^\d{1,3}(?:\.\d{1,3}){3}:(\d+)/)||[])[1];
       return `<div class="dev ${x.n?'new':''}" style="--sev:var(${sc})" data-e="${esc(x.e)}" data-q="${esc((x.e+' '+(hh.name||'')+' '+(hh.os||'')+' '+x.w).toLowerCase())}">
         <div class="dt">${x.ip?`<span class="ip">${esc(x.ip)}${port?':'+port:''}</span>`:''}<span class="nm">${esc(hh.name||(!x.ip?x.e:''))}</span>${x.n?'<span class="nb">new</span>':''}</div>
         ${hh.os?`<div class="os">${esc(hh.os)}</div>`:''}
         <div class="w"><b>${x.u?'Not verified':'Why affected'}</b>${esc(x.w||(x.u?'no usable answer':f.m||'see method'))}</div>
         ${x.ip && x.e!==x.ip?`<div class="ent">Entry: ${esc(x.e)}</div>`:''}
         ${(hh.ports||[]).length?`<div class="pp">${hh.ports.map(p=>`<span class="${port&&p.startsWith(port+'/')?'hl':''}">${esc(p)}</span>`).join('')}</div>`:''}
       </div>`;}).join('')+'</div>';
     if(f.g.length) h+=`<div><div class="fl">No longer affected (${f.g.length})</div>${f.g.map(x=>`<span class="su" style="text-decoration:line-through;color:var(--accent)">${esc(x)}</span>`).join('')}</div>`;
   }
   $('dBody').innerHTML=h; $('dBody').scrollTop=0;
   document.querySelectorAll('#dBody [data-jump]').forEach(a=>a.onclick=ev=>{ev.preventDefault(); const r=document.getElementById('f-'+a.dataset.jump); open(a.dataset.jump,'m'); if(r) r.scrollIntoView({block:'nearest'});});
   document.querySelectorAll('#dBody .copy[data-c]').forEach(b=>b.onclick=()=>navigator.clipboard&&navigator.clipboard.writeText(b.dataset.c).then(()=>{b.textContent='copied';setTimeout(()=>b.textContent='copy',1200);}));
   const c=$('dCopy'); if(c) c.onclick=()=>navigator.clipboard&&navigator.clipboard.writeText([...new Set(f.d.map(x=>x.ip).filter(Boolean))].join('\n')).then(()=>{c.textContent='copied';setTimeout(()=>c.textContent='copy',1200);});
   document.dispatchEvent(new Event('n8panel'));      // the console adds its buttons (static/window.js)
   const ds=$('dSearch'); if(ds) ds.oninput=e=>{const v=e.target.value.toLowerCase(); document.querySelectorAll('#devs .dev').forEach(d=>d.style.display=d.dataset.q.includes(v)?'':'none');};
 }
 // ---- history (host × run or finding × run) ----
 const HVS={O:['open','hv-o'],P:['review','hv-p'],I:['info','hv-i'],B:['not affected','hv-b'],N:['not seen','hv-n'],X:['not checked','hv-x']};
 function hvSince(runs,seq){ const L=seq[seq.length-1];
   if(L==='N'){ let i=seq.length-1; while(i>0&&seq[i-1]==='N') i--; return ['not seen since '+runs[i],'var(--muted)']; }
   if(L==='X') return ['not checked','var(--muted-2)'];
   if(L==='B'){ const i=Math.max(seq.lastIndexOf('O'),seq.lastIndexOf('P')); return i<0?['not affected','var(--accent)']:['fixed on '+runs[i+1],'var(--accent)']; }
   let i=seq.length-1; while(i>0&&seq[i-1]===L) i--;
   const w=L==='O'?'open since ':L==='P'?'review since ':'info since ';
   return [w+runs[i]+(i===0&&seq.length>1?' or earlier':'')+(i===seq.length-1&&i>0?' · new':''), L==='O'?'var(--crit)':L==='P'?'var(--high)':'var(--info)']; }
 function hvTable(runs,rows,head){
   return `<div class="hvw"><table class="hv"><thead><tr><th>${esc(head)}</th>${runs.map(r=>{const [d,t]=r.split(/ (?=\d\d:\d\d$)/);return `<th>${esc(d)}${t?`<br><span class="hvt">${esc(t)}</span>`:''}</th>`;}).join('')}<th>Status</th></tr></thead><tbody>`
     +rows.map(([a,b,seq])=>{ const [t,c]=hvSince(runs,seq);
       return `<tr><td class="hva"><span class="idm">${esc(a)}</span>${b?` <span class="mut">${esc(b)}</span>`:''}</td>`
         +seq.split('').map((k,i)=>`<td><i class="hvc ${HVS[k][1]}" title="${esc(runs[i]+': '+HVS[k][0])}"></i></td>`).join('')
         +`<td class="hvs" style="color:${c}">${esc(t)}</td></tr>`; }).join('')+'</tbody></table></div>'
     +'<div class="hvl">'+['O','P','B','N','X'].map(k=>`<span><i class="hvc ${HVS[k][1]}"></i>${HVS[k][0]}</span>`).join('')+'</div>'; }
 function open(id,t){ sel=id; if(t) tab=t; $('work').classList.add('open'); document.querySelector('main').classList.add('dockopen');
   rows.forEach(r=>r.classList.toggle('sel',r.dataset.id===id)); tiles.forEach(x=>x.classList.toggle('sel',x.dataset.id===id)); render(); }
 function close(){ $('work').classList.remove('open'); document.querySelector('main').classList.remove('dockopen'); sel=null; rows.forEach(r=>r.classList.remove('sel')); tiles.forEach(x=>x.classList.remove('sel')); }
 window.n8panel={P,esc,sv,miti,mitiHtml,hvTable,open,sel:()=>sel,tab:()=>tab};      // for the large window of the console
 rows.forEach(r=>r.addEventListener('click',ev=>{ if(ev.target.closest('summary,details')) return; open(r.dataset.id); }));
 tiles.forEach(t=>t.onclick=ev=>{ ev.preventDefault(); open(t.dataset.id); });
 $('tabF').onclick=()=>{tab='f'; render();}; $('tabG').onclick=()=>{tab='g'; render();}; $('tabM').onclick=()=>{tab='m'; render();}; $('tabV').onclick=()=>{tab='v'; render();};
 function step(d){ const vis=rows.filter(r=>!r.classList.contains('hide')); const i=vis.findIndex(r=>r.dataset.id===sel);
   const n=vis[Math.max(0,Math.min(vis.length-1,i+d))]; if(n){ open(n.dataset.id); n.scrollIntoView({block:'nearest'}); } }
 document.addEventListener('keydown',e=>{
   if(e.target.tagName==='INPUT'||e.target.tagName==='SELECT'){ if(e.key==='Escape') e.target.blur(); return; }
   if(e.key==='/'){e.preventDefault(); $('ftSearch').focus();}
   else if(e.key==='Escape') close();
   else if(sel && (e.key==='ArrowDown'||e.key==='ArrowRight'||e.key==='j')){e.preventDefault(); step(1);}
   else if(sel && (e.key==='ArrowUp'||e.key==='ArrowLeft'||e.key==='k')){e.preventDefault(); step(-1);}
   else if(sel && e.key==='g'){tab=tab==='f'?'g':tab==='g'?'m':tab==='m'?'v':'f'; render();}
 });

 // ---- host inventory filter ----------------------------------------------------
 // Groups (network, OS, port, new) are combined with AND; within network/OS one match is enough,
 // for ports switchable (all / any). Search: space = and, comma = or,
 // IP ranges as CIDR (10.80.0.0/25) or span (10.80.0.10-50 or a.b.c.d-e.f.g.h).
 const hrows=[...document.querySelectorAll('#ht tbody tr')];
 // click on a host row: show/hide the history of all findings of this device below it
 hrows.forEach(r=>{ r.style.cursor='pointer'; r.addEventListener('click',ev=>{ if(ev.target.closest('a')) return;
   const nx=r.nextElementSibling; if(nx&&nx.classList.contains('hvrow')){ nx.remove(); r.classList.remove('sel'); return; }
   const hv=P.hv||{}; const ip=r.dataset.addr||r.cells[0].textContent.trim(); const k=r.dataset.key||(hv.ip||{})[ip]; const fs=((hv.h||{})[k]||[]).slice()
     .sort((a,b)=>('OPIBNX'.indexOf(a[1].slice(-1)))-('OPIBNX'.indexOf(b[1].slice(-1))));
   const tr=document.createElement('tr'); tr.className='hvrow';
   tr.innerHTML=`<td colspan="${r.cells.length}">`+(fs.length?hvTable(hv.runs, fs.map(([fid,seq])=>[fid.replace('NWATCH-',''), ((P.f[fid]||{}).cat||'')+' – '+((P.f[fid]||{}).t||''), seq]), 'Finding')
     :'<div class="mut" style="padding:6px 0">This device was not affected by any finding in the stored runs.</div>')+'</td>';
   r.after(tr); r.classList.add('sel'); }); });
 const hsel={net:new Set(),os:new Set(),port:new Set(),new:new Set()}; let hAll=true, hst='all';
 const ipn=s=>{const p=s.split('.').map(Number); return p.length===4&&p.every(x=>x>=0&&x<256)?((p[0]*256+p[1])*256+p[2])*256+p[3]:null;};
 function rng(t){ let m=t.match(/^(\d+\.\d+\.\d+\.\d+)\/(\d{1,2})$/);
   if(m){const b=ipn(m[1]),l=+m[2]; if(b===null||l>32) return null; const sz=2**(32-l), lo=Math.floor(b/sz)*sz; return [lo,lo+sz-1];}
   m=t.match(/^(\d+\.\d+\.\d+\.\d+)-(\d+\.\d+\.\d+\.\d+|\d{1,3})$/);
   if(m){const a=ipn(m[1]); let b=m[2].includes('.')?ipn(m[2]):(a===null?null:Math.floor(a/256)*256+(+m[2])); if(a===null||b===null) return null; return [Math.min(a,b),Math.max(a,b)];}
   return null; }
 function termOk(r,t){ return t.split(',').filter(Boolean).some(x=>{const g=rng(x); if(g){const v=+r.dataset.ip; return v>=g[0]&&v<=g[1];} return r.dataset.q.includes(x);}); }
 function happly(){ const terms=($('hSearch').value||'').toLowerCase().split(/\s+/).filter(Boolean); let n=0;
   document.querySelectorAll('#ht tr.hvrow').forEach(x=>x.remove()); hrows.forEach(r=>r.classList.remove('sel'));
   hrows.forEach(r=>{
     const ports=[...hsel.port], hasP=p=>r.dataset.p.includes(','+p+',');
     const v= (!r.dataset.st || r.dataset.st.includes(' '+hst+' ')) && terms.every(t=>termOk(r,t))
       && (!hsel.net.size || hsel.net.has(r.dataset.net))
       && (!hsel.os.size || hsel.os.has(r.dataset.os))
       && (!ports.length || (hAll ? ports.every(hasP) : ports.some(hasP)))
       && (!hsel.new.size || r.dataset.new==='1');
     r.classList.toggle('hide',!v); n+=v; });
   const act=Object.values(hsel).reduce((a,s)=>a+s.size,0)+terms.length+(hst==='all'?0:1);
   $('hCount').textContent=n+' / '+hrows.length+(act?` · ${act} filters active`:''); $('hEmpty').style.display=n?'none':'block'; }
 if($('hSearch')){ $('hSearch').oninput=happly;
   document.querySelectorAll('#hbar .chip[data-g]').forEach(b=>b.onclick=()=>{ const g=hsel[b.dataset.g], v=b.dataset.v;
     g.has(v)?g.delete(v):g.add(v); b.classList.toggle('on',g.has(v)); happly(); });
   const setSt=v=>{ hst=v; document.querySelectorAll('#hbar .chip[data-st]').forEach(b=>{ const on=b.dataset.st===v; b.classList.toggle('on',on); b.setAttribute('aria-pressed',on); }); };
   document.querySelectorAll('#hbar .chip[data-st]').forEach(b=>b.onclick=()=>{ setSt(b.dataset.st); happly(); });
   const tiles=on=>{ $('ht').classList.toggle('tiles',on); [['hList',!on],['hTiles',on]].forEach(([i,x])=>{ $(i).classList.toggle('on',x); $(i).setAttribute('aria-pressed',x); }); };
   if($('hTiles')){ $('hTiles').onclick=()=>tiles(true); $('hList').onclick=()=>tiles(false); }
   $('hMode').onclick=()=>{ hAll=!hAll; $('hMode').textContent=hAll?'all':'any'; happly(); };
   $('hReset').onclick=()=>{ Object.values(hsel).forEach(s=>s.clear()); $('hSearch').value=''; setSt('all');
     document.querySelectorAll('#hbar .chip[data-g]').forEach(b=>b.classList.remove('on')); happly(); };
   happly(); }
 function thtop(){ const tb=document.querySelector('.topbar').offsetHeight, fb=$('fbar').offsetHeight;
   document.documentElement.style.setProperty('--thtop',(tb+fb-4)+'px'); document.documentElement.style.setProperty('--docktop',(tb+12)+'px'); $('fbar').style.top=tb+'px';
   const hb=$('hbar'); document.documentElement.style.setProperty('--tbh',tb+'px');
   if(hb) document.documentElement.style.setProperty('--hthtop',(tb+hb.offsetHeight)+'px'); }
 if($('hostsBox')) $('hostsBox').addEventListener('toggle',()=>thtop());
 window.addEventListener('resize',thtop); thtop();
 const p=$('printBtn'); if(p) p.onclick=()=>window.print();
 const thB=$('themeBtn'), HE=document.documentElement;
 const SUN='<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/></svg>', MOON='<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"/></svg>';
 const icon=l=>{ if(!thB) return; thB.innerHTML=l?MOON:SUN; const t=l?'Switch to dark mode':'Switch to light mode'; thB.title=t; thB.setAttribute('aria-label',t); };
 const setT=l=>{ HE.classList.toggle('light',l); icon(l); try{localStorage.setItem('nw-theme',l?'light':'dark')}catch(e){} };
 if(thB){ icon(HE.classList.contains('light')); thB.onclick=()=>setT(!HE.classList.contains('light')); }
 apply();
})();
"""

DOCK = ('<aside class="dock" id="dock" aria-label="Finding details"><div class="dh" id="dHead"></div>'
          '<div class="dtabs"><button class="dtab on" id="tabF">Finding</button><button class="dtab" id="tabG">Devices</button><button class="dtab" id="tabM">Fix</button><button class="dtab" id="tabV">History</button></div>'
          '<div class="dbody" id="dBody"></div></aside>')


def tile_note(notes: list[str]) -> str:
    """Short form of the re-check notes for a tile – the finding page keeps the full text (who, why, which hosts)."""
    tags = []
    for x in notes:
        if x.startswith("✓"):
            t = "⚑ accepted" if " accepted until " in x else "✓ reviewed"
        elif x.startswith("⚑"):
            t = "⚑ accepted"
        elif x.startswith(("◐", "◌")):
            t = "◌ last known state"
        else:
            t = "↻ re-checked"
        if t not in tags:
            tags.append(t)
    return " · ".join(tags)


VIEW_BLOCKS = (("groups", "Groups with top drivers"), ("nums", "Key numbers"), ("over", "Overview (tiles)"), ("finds", "Findings (table)"),
               ("mssql", "MSSQL instances · EPA"), ("runs", "History and runs"), ("hosts", "Host inventory"))


# filters of the console for hosts (Hosts page, host inventory of the current state): key, label, colour
HOST_FILTERS = (("all", "All", ""), ("open", "Open", "#ff465a"), ("crit", "Critical", "#ff465a"), ("review", "Review", "#ff9d3c"),
                ("clean", "Clean", "#56e0bf"), ("new", "New", "#57b8ff"), ("rc", "↻ Re-checked", "#57b8ff"), ("gone", "◌ Not seen", "#76859e"),
                ("long", "Not seen > {days} d", "#76859e"), ("retired", "Removed", "#566479"))


SEV_VAR = {"critical": "--crit", "high": "--high", "medium": "--med", "low": "--accent"}


def host_bar(rows: list[dict], days: int) -> str:
    """Filter by state with counts, and list or tiles – as on the Hosts page of the console."""
    out = ['<span class="hst" role="group" aria-label="State">']
    for k, label, col in HOST_FILTERS:
        dot = f'<i class="c{" ring" if k == "crit" else ""}" style="background:{col};color:{col}"></i>' if col else ""
        out.append(f'<button type="button" class="chip{" on" if k == "all" else ""}" data-st="{k}" aria-pressed="{"true" if k == "all" else "false"}">'
                   f'{dot}{e(label.replace("{days}", str(days)))} <span class="n">{sum(1 for h in rows if k in h["flags"])}</span></button>')
    return "".join(out) + ('</span><span class="hseg" role="group" aria-label="View"><button type="button" class="on" id="hList" aria-pressed="true">☰ List</button>'
                           '<button type="button" id="hTiles" aria-pressed="false">▦ Tiles</button></span>')


def host_cells(h: dict) -> str:
    """Findings, points and time of the last check of a host (console only)."""
    tags = []
    for x in h["items"]:
        if x["status"] not in ("OPEN", "REVIEW"):
            continue
        mk = x.get("mark") or {}
        cls = "rvd" if mk.get("kind") == "reviewed" else "acc" if mk else "rev" if x["status"] == "REVIEW" else ""
        tip = f'{x["fid"]} {x["title"]}' + (f' – {"reviewed" if cls == "rvd" else "risk accepted"}: {mk.get("reason", "")}' if mk else "")
        tags.append(f'<span class="hfid {cls}" style="--sev:var({SEV_VAR.get(x["sev"], "--info")})" title="{e(tip)}">{"⚑" if cls == "acc" else ""}{e(x["fid"][-3:])}</span>')
    st = " · ".join([f'{h["n_open"]} open'] * bool(h["n_open"]) + [f'{h["n_review"]} review'] * bool(h["n_review"]))
    if h["retired"]:
        when = f'removed {_fmt_ts(h["retired"]["created_at"])[:10]}'
    elif not h["seen_now"]:
        when = f'seen {(h["last_seen"] or "–")[:10]}' + (" · last known state" if h["n_open"] or h["n_review"] else "")
    else:
        when = ("↻ " + _fmt_ts(h["checked"])) if h["rc"] else ""
    return (f'<td class="hfs">{"".join(tags)}<span class="hsum" style="color:var({"--crit" if h["n_open"] else "--high" if h["n_review"] else "--muted"})">'
            f'{st or ("clean" if h["seen_now"] and not h["retired"] else "")}{" · +" + str(h["pts"]) if h["pts"] else ""}</span>'
            + (f'<span class="hwhen">{e(when)}</span>' if when else "") + '</td>')


def in_nets(ip: str | None, nets: list) -> bool:
    """Is the address in one of the networks? No networks = no limit; an entry without an address (domain-wide) always counts."""
    if not nets or not ip:
        return True
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return True
    return any(a in n for n in nets)


def _entry_in(x: str, nets: list) -> bool:
    m = None if x.startswith(changes.NO_ADDR) else IP_RE.search(x)      # text from AD is no address
    return in_nets(m.group(0) if m else None, nets)


def view_rows(rows: list[dict], ids, nets: list) -> list[dict]:
    """Only what a view shows. A finding that is open in other networks only becomes "Open elsewhere", never "No finding"."""
    out = []
    for r in rows:
        if r["id"] not in ids:
            continue
        f = r["f"]
        if nets and f.get("affected"):
            aff = [x for x in f["affected"] if _entry_in(x, nets)]
            r = {**r, "all": len(f["affected"]), "new": [x for x in r["new"] if _entry_in(x, nets)],
                 "gone": [x for x in r["gone"] if _entry_in(x, nets)]}
            r["f"] = {**f, "affected": aff}
            if not aff and f["status"] in ("OPEN", "REVIEW"):
                r["f"]["status"] = r["s"] = "ELSEWHERE"
            r["changed"] = r["changed"] and (bool(r["new"] or r["gone"]) or bool(aff))
        elif nets and r["gone"]:
            r = {**r, "gone": [x for x in r["gone"] if _entry_in(x, nets)]}
        out.append(r)
    return out


def view_note(view: dict, rows_all: list[dict], rows: list[dict]) -> str:
    """On the exposure card of every view: the score is the one of the whole network, and how much the view leaves out."""
    n = lambda rs, st: sum(1 for r in rs if r["f"]["status"] == st)  # noqa: E731
    total, seen = n(rows_all, "OPEN"), n(rows, "OPEN")
    out, rev = total - seen, n(rows_all, "REVIEW") - n(rows, "REVIEW")
    left = ([f'{out} more {"are" if out != 1 else "is"} open'] if out else []) + ([f'{rev} to review'] if rev else [])
    return (f'<div class="vnote"><b>This view shows {seen} of {total} open findings.</b> '
            + (f'<span class="vout">{" and ".join(left)} outside this view.</span> ' if left else "")
            + (f'<a href="{e(view["all_url"])}">Show everything</a>' if view.get("all_url") else "")
            + f'<div class="mut">View "{e(view["name"])}", not the complete report. The score is for the whole network, in every view.</div></div>')


def render(cur: dict, catalog: dict, prev: dict | None, period_runs: list, cfg: dict,
           trend: list | None = None, title: str = "Report", history: list | None = None,
           live: dict | None = None) -> str:
    """live (optional, e.g. from a web console): the report shows a merged current state instead of one run.
    {"as_of", "base", "rechecks": [str], "prev_label", "rc": {fid: [str]}, "links": [(label, href)],
    "nav": str (menu of the console as HTML, instead of links),
    "version": str (shown in the footer), "hosts": all devices the console knows, with "flags" (keys of HOST_FILTERS), "long_days",
    "view": {"name", "scope" (text), "ids": finding IDs, "nets": [ip_network], "blocks": [keys of VIEW_BLOCKS], "all_url"} – a
    filtered and rearranged page; score, coverage and the box about switched-off checks stay those of the whole network}"""
    live = live or {}
    rc = live.get("rc") or {}
    info = _load_info()
    order = [b["id"] for b in catalog.get("findings", [])]
    turned = (sorted(selection.off_ids(cur) - selection.off_ids(prev)), sorted(selection.off_ids(prev) - selection.off_ids(cur))) \
        if prev and prev.get("findings") else ([], [])
    known_before = {f["id"] for f in (prev or {}).get("findings", [])}
    fresh = [f["id"] for f in cur.get("findings", []) if f["id"] not in known_before] if known_before else []
    if turned[0]:
        prev = selection.same_checks(prev, cur)
    cur = {**cur, "findings": [dict(f) for f in cur.get("findings", [])]}
    for f in cur["findings"]:                                   # last result before the check was switched off
        if f.get("off") and not f.get("was"):
            for r in [prev, *reversed(history or [])]:
                x = next((y for y in (r or {}).get("findings", []) if y["id"] == f["id"]), {})
                if x.get("was") or x.get("status") in ("OPEN", "REVIEW", "RESOLVED", "INFO"):
                    f["was"] = x.get("was") or {"status": x["status"], "n": len(x.get("affected") or [])}
                    break
    fmap = {f["id"]: f for f in cur.get("findings", [])}
    pmap = {f["id"]: f for f in (prev or {}).get("findings", [])}
    titles = {b["id"]: b["title"] for b in catalog.get("findings", [])}
    order += [fid for fid in fmap if fid not in order]

    cnt: dict = {}
    for f in fmap.values():
        cnt[f["status"]] = cnt.get(f["status"], 0) + 1
    regress, improved, new_aff, fixed_aff, rows = [], [], [], [], []
    chg = changes.compare(cur, prev, history)
    crow = {x["id"]: x for x in (chg or {}).get("rows", [])}
    cmeth = {x["id"] for x in (chg or {}).get("meth", [])}
    for n, fid in enumerate(order, 1):
        f = fmap.get(fid) or {"status": None, "affected": [], "note": "", "method": ""}
        p = pmap.get(fid)
        b = None
        same_check = fid not in cmeth and not (crow.get(fid) or {}).get("neutral")
        if p and same_check and p["status"] == "RESOLVED" and f["status"] == "OPEN":
            regress.append(fid)
        if p and same_check and p["status"] == "OPEN" and f["status"] == "RESOLVED":
            improved.append(fid)
        # compared per device (changes.py): only really newly affected and really fixed
        cr = crow.get(fid) or {}
        nw = list(cr.get("added", []))
        gn = list(cr.get("fix", []))
        if nw:
            new_aff.append((fid, nw))
        if gn:
            fixed_aff.append((fid, gn))
        t = titles.get(fid, fid)
        cat, ttl = (t.split(" – ", 1) if " – " in t else ("", t))
        rows.append(dict(n=n, id=fid, cat=cat, title=ttl, base=b, prev=selection.shown(p), f=f, s=selection.shown(f), new=nw, gone=gn,
                         changed=bool(nw or gn or (p and same_check and p["status"] != f["status"]) or fid in regress or fid in improved)))

    view = live.get("view")
    nets, rows_all = (view.get("nets") or []) if view else [], rows
    if view:
        rows = view_rows(rows, view["ids"], nets)
        regress = [r["id"] for r in rows if r["id"] in regress]
        cnt = {}
        for r in rows:
            cnt[r["f"]["status"]] = cnt.get(r["f"]["status"], 0) + 1

    hp_cur, hp_prev = _host_ports(cur), _host_ports(prev)
    seen = set()
    for r in period_runs:
        seen |= set(r.get("live", []))
    new_hosts = _ipsort(set(hp_cur) - set(hp_prev)) if prev else []
    gone_hosts = _ipsort(set(hp_prev) - set(hp_cur)) if prev else []
    port_new, port_gone = [], []
    if prev:
        for ip in _ipsort(set(hp_cur) & set(hp_prev)):
            port_new += [f"{ip} {p}" for p in sorted(hp_cur[ip] - hp_prev[ip])]
            port_gone += [f"{ip} {p}" for p in sorted(hp_prev[ip] - hp_cur[ip])]
    disc_only = _ipsort(seen - set(hp_cur))
    tmap = {r["id"]: r["cat"] + (" – " if r["cat"] else "") + r["title"] for r in rows_all}
    sc = scoring.score(cur.get("findings", []), catalog, cfg)
    psc = scoring.score(prev.get("findings", []), catalog, cfg) if prev and prev.get("findings") else None
    gname = {g["key"]: g["name"] for g in sc["groups"]}

    H = []
    a = H.append
    a(f'<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
      f'<title>n8watch // {e(title)}</title>{_icon_link()}<style>{CSS}</style><script>try{{if(localStorage.getItem("nw-theme")==="light")document.documentElement.classList.add("light")}}catch(e){{}}</script></head><body>')
    n_chg = sum(r["changed"] for r in rows)
    pill = ""
    if prev:
        pill = (f'<span class="diffpill {"bad" if regress or new_aff else ""}">Δ {n_chg} changed · '
                f'{len(regress)} open again</span>')
    logo = _logo_uri()
    a(f'<div class="topbar">' + (f'<img class="logo" src="{logo}" alt="n8watch">' if logo else '<b>n8watch</b>')
      + f'<nav class="nav"><a href="#risk">Exposure</a><a href="#raster">Grid</a>'
      f'<a href="#findings">Findings</a><a href="#runs">Runs</a><a href="#hosts">Hosts</a></nav>'
      + ('<span class="navsep"></span><nav class="nav">' + "".join(f'<a href="{e(h)}">{e(lb)}</a>' for lb, h in live.get("links", []))
         + '</nav>' if live.get("links") else "") + (live.get("nav") or "")
      + f'<div class="spacer"></div>{pill}<button class="btn ibtn" id="themeBtn" title="Switch to light mode" aria-label="Switch to light mode"><svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/></svg></button><button class="btn" id="printBtn">Print</button></div>'
      f'<main>')

    # ---- head --------------------------------------------------------------
    meta = [("Run", _fmt_ts(cur.get("started"))), ("Compared with", _fmt_ts(prev.get("started")) if prev else "no previous run"),
            ("Scanner", cur.get("scanner", "–")), ("Audit account", "yes" if cur.get("have_creds") else "not needed" if cur.get("no_logon") else "no")]
    if live.get("as_of"):
        meta = [("State as of", _fmt_ts(live.get("as_of"))), ("Base run", _fmt_ts(live.get("base")) + " (full)"),
                ("Re-checks since", ", ".join(live.get("rechecks") or []) or "none")] + meta[2:]
    if view:
        meta.append(("View shows", view["scope"]))
    a(f'<section class="hero"><div class="eyebrow">{e(title)}</div><div class="domain">{e(view["name"] if view else cur.get("project", ""))}</div>'
      f'<div class="meta-row">' + "".join(f'<div><span class="k">{e(k)}</span>{e(v)}</div>' for k, v in meta) + '</div></section>')
    sm = selection.summary(cur, order)
    if sm["only"] is not None:
        a(f'<p class="mut">Scan profile{" <b>" + e(sm["name"]) + "</b>" if sm["name"] else ""}: only {len(sm["only"])} checks were part of this '
          'scan. The others are listed as not checked and keep their last state in the current state.</p>')
    if cur.get("error"):
        a(f'<div class="alert">Run failed: {e(cur["error"])}</div>')

    # ---- key figures -------------------------------------------------------------
    K = []
    nc = cnt.get("NOT_CHECKED", 0) + cnt.get("MANUAL", 0) + cnt.get("ERROR", 0)
    K.append(f'<div class="kpis{" k7" if cnt.get("ELSEWHERE") else ""}">')
    for val, lab, col in ((cnt.get("OPEN", 0), "Open", "--crit"), (cnt.get("REVIEW", 0), "Review", "--high"),
                          (cnt.get("RESOLVED", 0), "No finding", "--accent"), (nc, "Not checked / manual", "--muted"),
                          (sum(in_nets(x, nets) for x in cur.get("live", [])), "Active hosts", "--ink"),
                          (len(regress), "Open again vs. previous run", "--crit" if regress else "--ink"),
                          *([(cnt["ELSEWHERE"], "Open in other networks", "--med")] if cnt.get("ELSEWHERE") else [])):
        K.append(f'<div class="kpi"><div class="v" style="color:var({col})">{val}</div><div class="l">{e(lab)}</div></div>')
    K.append('</div>')
    tot = max(len(rows), 1)
    K.append('<div class="surface">' + "".join(
        f'<i style="width:{cnt.get(s, 0) / tot * 100:.2f}%;background:var({STATUS_VAR[s]})" title="{STATUS_LABEL[s]}: {cnt.get(s, 0)}"></i>'
        for s in ("OPEN", "REVIEW", "INFO", "RESOLVED", *(["ELSEWHERE"] if view else []), "MANUAL", "NOT_CHECKED", "ERROR")) + '</div>')

    # ---- filter (applies to grid and table) --------------------------------------
    def ff(r) -> list[str]:
        """The filters a finding belongs to – one definition for the numbers in the bar and for the script (data-fl)."""
        st, act = r["f"]["status"], r["f"]["status"] in ("OPEN", "REVIEW")
        sev = (sc["findings"].get(r["id"]) or {}).get("severity")
        return [k for k, ok in (("all", True), (st, st in ("OPEN", "REVIEW", "RESOLVED", "INFO", "ELSEWHERE")), ("CRIT", act and sev == "critical"),
                                ("NEW", act and r["new"]), ("RC", "re-checked" in tile_note(rc.get(r["id"]) or [])),
                                ("NC", st in ("NOT_CHECKED", "MANUAL", "ERROR", None) or r["f"].get("off")), ("OFF", r["f"].get("off")),
                                ("CHG", r["changed"]), ("REG", r["id"] in regress)) if ok]
    fl = {r["id"]: ff(r) for r in rows}
    FB = ['<div class="filters sticky" id="fbar"><input type="search" class="search" id="ftSearch" placeholder="Search ID, title, IP, host …" '
          'aria-label="Search findings" title="Search in ID, title, IP and host name (key /)"><span class="fsep" aria-hidden="true"></span>']
    for k, lbl, col, always, tip in (
            ("all", "All", None, 1, ""), ("OPEN", "Open", "--crit", 1, ""), ("CRIT", "Critical", "--crit", 1, "Open or to review, severity critical"),
            ("REVIEW", "Review", "--high", 1, ""), ("RESOLVED", "No finding", "--accent", 1, ""), ("INFO", "Info", "--info", 0, ""),
            ("NEW", "New", "--info", 1, "Open or to review with devices or entries that the previous full run did not have"),
            ("RC", "↻ Re-checked", "--info", bool(live), "Checked again since the last full run"), ("ELSEWHERE", "Open elsewhere", "--med", 0, ""),
            ("NC", "Not checked / manual", "--muted-2", 0, ""), ("OFF", "Switched off", "--muted-2", 0, ""),
            ("CHG", "Changes only", "--med", 0, "Everything that differs from the previous full run, also fixed entries"), ("REG", "Open again", "--crit", 0, "")):
        n = sum(k in x for x in fl.values())
        if not n and not always:
            continue
        dot = f'<span class="c{" ring" if k == "CRIT" else ""}" style="background:var({col});color:var({col})"></span>' if col else ""
        FB.append(f'<button type="button" class="chip{" on" if k == "all" else ""}" data-f="{k}" aria-pressed="{"true" if k == "all" else "false"}"'
                  + (f' title="{e(tip)}"' if tip else "") + f'>{dot}{lbl} <span class="n">{n}</span></button>')
    FB.append('<span class="fend"><span class="mono mut" id="ftCount" style="font-size:11.5px"></span>'
              '<select class="search sel" id="fGrp" aria-label="Group"><option value="">all groups</option>'
              + "".join(f'<option value="{e(g["key"])}">{e(g["name"])}</option>' for g in sc["groups"]) + '</select>'
              '<span class="hseg" role="group" aria-label="View"><button type="button" id="ovList" aria-pressed="false">☰ List</button>'
              '<button type="button" class="on" id="ovTiles" aria-pressed="true">▦ Tiles</button></span></span></div>')

    # ---- grid -----------------------------------------------------------------
    T = ['<h2 id="raster">Overview</h2>'] + FB + ['<div id="tiles">']
    tile_html: dict = {}
    for r in rows:
        s = r["s"]
        extra = f' · +{len(r["new"])}' if r["new"] else (f' · {len(r["f"]["affected"])}' if r["f"]["affected"] else "")
        if r["f"]["affected"] and r.get("all", 0) > len(r["f"]["affected"]):
            extra += f' (of {r["all"]})'
        tile_html.setdefault((sc["findings"].get(r["id"]) or {}).get("group", ""), []).append(f'<a class="tile {"reg" if r["id"] in regress else ""}" href="#f-{e(r["id"])}" data-id="{e(r["id"])}" '
                 f'data-s="{e(str(s))}" data-c="{int(r["changed"])}" data-fl=" {" ".join(fl[r["id"]])} " data-r="{int(r["id"] in regress)}" data-cat="{e(r["cat"])}" '
                 f'data-grp="{e((sc["findings"].get(r["id"]) or {}).get("group", ""))}" '
                 f'style="--sev:var({STATUS_VAR.get(s, "--muted-2")})"><div class="ti"><span>{r["n"]:02d}</span>'
                 f'<span>{e(r["id"])}</span></div><div class="tt">{e(r["cat"])} – {e(r["title"])}</div>'
                 f'<div class="ts"><span>{e(STATUS_LABEL.get(s, "–"))}{extra}</span>{pts_html(sc["findings"].get(r["id"]))}</div>'
                 + (f'<div class="rc">{e(tile_note(rc[r["id"]]))}</div>' if rc.get(r["id"]) else "") + '</a>')
    for g in sc["groups"] + ([{"key": "", "name": "No group", "score": None, "band": "", "checked": 0, "total": 0,
                                "coverage": 1, "incomplete": False}] if tile_html.get("") else []):
        items = tile_html.get(g["key"], [])
        if not items:
            continue
        col = BAND_VAR.get(g["band"], "--ink") if g["score"] is not None else "--muted-2"
        T.append(f'<section class="tg" data-grp="{e(g["key"])}"><div class="tgh"><span class="tgn">{e(g["name"])}</span>'
                 f'<span class="tgv" style="color:var({col})">{"–" if g["score"] is None else g["score"]} / 100</span>'
                 f'<span class="tgc {"low" if g["incomplete"] else ""}">Coverage {g["checked"]} of {g["total"]}</span></div>'
                 f'<div class="tiles">' + "".join(items) + '</div></section>')
    T.append('</div>')

    # ---- findings table ------------------------------------------------------
    FT = ['<h2 id="findings">Findings <span class="hint">click a row for details</span></h2>']
    FT.append('<div class="tw" id="ftBox"><table id="ft"><thead><tr><th data-sk="0">#</th><th data-sk="0">ID</th><th data-sk="1">Finding</th><th data-sk="2">__PREV__</th>'
              '<th data-sk="3">Current</th><th data-sk="4">Δ hosts</th><th data-sk="5">Affected</th><th data-sk="6">Severity</th><th data-sk="7">Points</th><th class="meth">Method / note</th></tr></thead><tbody>')
    idm_cur = changes.idents(cur)   # device name: SMB or certificate, no DNS
    smb_all = ((cur.get("nxc") or {}).get("smb")) or {}
    plabel = f"Previous ({datetime.fromisoformat(prev['started']):%d %b})" if prev and prev.get("started") else "Previous"
    if live.get("prev_label"):
        plabel = live["prev_label"]
    FT[-1] = FT[-1].replace("__PREV__", plabel)
    mkat, mst = _load_mitigations(cfg)
    ghost_all = phantom_ports(cur.get("hosts", {}))
    try:
        seen_r, hr = set(), []
        for r in sorted(list(history or []) + ([prev] if prev else []) + [cur], key=lambda r: str(r.get("started", ""))):
            k = r.get("_dir") or r.get("started")
            if k not in seen_r:
                seen_r.add(k)
                hr.append(r)
        hv = hist_mod.build(hr[-8:])
    except Exception:  # noqa: BLE001 – the history must never break the report
        hv = {}
    payload = {"f": {}, "h": {}, "hv": hv, "pl": plabel, "today": datetime.now().strftime("%Y-%m-%d"),
               "m": {mid: {**{k: m.get(k) for k in ("title", "where", "effort", "findings", "before", "steps", "check")},
                           "st": mst.get(mid, {})} for mid, m in mkat.items()}}
    f2m: dict = {}
    for mid, m in mkat.items():
        for fid in m.get("findings", []):
            f2m.setdefault(fid, []).append(mid)
    for r in rows:
        f = r["f"]
        d = []
        if r["new"]:
            d.append(f'<span class="up">+{len(r["new"])}</span>')
        if r["gone"]:
            d.append(f'<span class="down">−{len(r["gone"])}</span>')
        ns = set(r["new"])
        aff = "–" if not f["affected"] else (
            f'<details><summary>{count(f["affected"])}</summary><ul class="aff">'
            + "".join(f'<li class="{"new" if x in ns else ""}">{e(x)}</li>' for x in f["affected"]) + "</ul></details>")
        meth = e(f.get("method", "")) + ("<br>" if f.get("method") and f.get("note") else "") + e(_snip(f.get("note", ""), 220))
        if rc.get(r["id"]):
            meth += "".join(f'<div class="rc">↻ {e(x)}</div>' for x in rc[r["id"]])
        devs = []
        for x in f["affected"]:
            ips = changes.entry_ips(x)
            ip = ips[0] if ips else None
            devs.append({"e": x, "ip": ip, "w": _why(r["id"], x, ip, cur), "n": x in ns, "u": checks.unverified(x)})
            if ip and ip not in payload["h"]:
                hh = cur.get("hosts", {}).get(ip, {})
                payload["h"][ip] = {"name": (idm_cur.get(ip) or ("", ""))[0],
                                    "os": _clean_os((smb_all.get(ip) or {}).get("os")) or hh.get("vendor", ""),
                                    "ports": sorted((p for p in hh.get("ports", {}) if p not in ghost_all),
                                                    key=lambda p: (p.split("/")[1], int(p.split("/")[0])))}
        inf = info.get(r["id"]) or {}
        payload["f"][r["id"]] = {"n": r["n"], "cat": r["cat"], "t": r["title"], "s": r["s"], "p": r["prev"],
                                 "reg": r["id"] in regress, "imp": r["id"] in improved, "m": f.get("method", ""),
                                 "no": f.get("note", ""), "d": devs, "g": r["gone"], "mi": f2m.get(r["id"], []),
                                 "na": len(f["affected"]), "pa": (len(f["affected"]) - len(r["new"]) + len(r["gone"])) if prev else None,
                                 "i": {k: inf.get(k, "") for k in ("description", "risk", "fix")}, "rc": rc.get(r["id"], [])}
        scf = sc["findings"].get(r["id"]) or {}
        sl, _, sv_ = SEV_LABEL.get(scf.get("severity"), ("–", "", "--muted-2"))
        sev_td = f'<span class="sv" style="--sv:var({sv_})">{e(sl)}</span>' if scf else "–"
        pts_td = (str(scf["points"]) if scf.get("checked") else "–") if scf else "–"
        payload["f"][r["id"]]["sc"] = {k: scf.get(k) for k in ("severity", "points", "calc", "checked")} | {"g": gname.get(scf.get("group"), "")}
        search = " ".join([r["id"], r["cat"], r["title"], *f["affected"],
                           *[payload["h"].get(dv["ip"] or "", {}).get("name", "") for dv in devs]]).lower()
        FT.append(f'<tr id="f-{e(r["id"])}" data-id="{e(r["id"])}" data-s="{e(str(r["s"]))}" data-c="{int(r["changed"])}" data-fl=" {" ".join(fl[r["id"]])} " '
                  f'data-r="{int(r["id"] in regress)}" data-cat="{e(r["cat"])}" data-q="{e(search)}" '
                  f'data-k="{r["n"]}|{e((r["cat"] + " " + r["title"]).lower())}|{e(str(r["prev"]))}|{e(str(r["s"]))}|'
                  f'{len(r["new"]) - len(r["gone"])}|{len(f["affected"])}|{SEV_RANK.get(scf.get("severity"), 9)}|{scf.get("points", -1) if scf.get("checked") else -1}" '
                  f'data-grp="{e(scf.get("group", ""))}" '
                  f'class="{"reg" if r["id"] in regress else ""}"><td class="id">{r["n"]}</td><td class="id">{e(r["id"])}</td>'
                  f'<td class="ttl"><span class="cat">{e(r["cat"])}</span>{e(r["title"])}</td>'
                  f'<td>{badge(r["prev"])}</td><td>{badge(r["s"])}</td><td class="delta">{" ".join(d) or "–"}</td>'
                  f'<td>{aff}</td><td>{sev_td}</td><td class="id" style="color:var(--ink)" title="{e(scf.get("calc", ""))}">{pts_td}</td>'
                  f'<td class="meth">{meth}</td></tr>')
    FT.append('</tbody></table></div>')

    # ---- inventory, MSSQL, history, runs, hosts -------------------------------------------
    R = []
    cut = {"mssql": 0}

    m = cur.get("mssql_epa") or {}
    if m and nets:
        m = {**m, "results": [x for x in m.get("results") or [] if in_nets(x.get("ip"), nets)], "out_of_scope": [],
             "error": m.get("error") or "no instance in the networks of this view"}
    if m:
        R.append('<h2 id="mssql">MSSQL instances · EPA</h2>')
        if m.get("results"):
            R.append('<div class="tw"><table><thead><tr><th>Instance</th><th>Source</th><th>Encryption</th><th>EPA</th>'
                     '<th>Error</th></tr></thead><tbody>')
            for x in m["results"]:
                ok = x.get("epa") == "required" and x.get("encryption") == "required"
                col = "--high" if x.get("error") else ("--accent" if ok else ("--high" if x.get("epa") == "required" else "--crit"))
                R.append(f'<tr><td class="id">{e(x["ip"])}:{x["port"]}</td><td class="id">{e(", ".join(x.get("sources", [])))}</td>'
                         f'<td class="id">{e(x.get("encryption") or "?")}</td><td><span class="b" style="--sev:var({col})">'
                         f'{e(x.get("epa") or "–")}</span></td><td class="mut">{e(x.get("error") or "")}</td></tr>')
            R.append('</tbody></table></div>')
        else:
            R.append(f'<div class="card mut">{e(m.get("error") or "no instances tested")}</div>')
        if m.get("out_of_scope"):
            R.append('<div class="card" style="margin-top:10px"><div class="lab n">SPN targets outside scope – not tested</div>'
                     + "".join(f'<span class="su">{e(o)}</span>' for o in m["out_of_scope"]) + '</div>')

    cut["runs"] = len(R)
    R.append('<h2 id="runs">History and runs</h2><div class="grid2">')
    if trend:
        R.append('<div class="tw"><table><thead><tr><th>Run "full"</th><th>Hosts</th><th>Open</th><th>Review</th>'
                 '<th>No finding</th><th>Not checked</th></tr></thead><tbody>')
        for t in trend:
            c: dict = {}
            for f in t.get("findings", []):
                c[f["status"]] = c.get(f["status"], 0) + 1
            R.append(f'<tr><td class="id">{_fmt_ts(t.get("started"))}</td><td class="id">{len(t.get("live", []))}</td>'
                     f'<td class="id" style="color:var(--crit)">{c.get("OPEN", 0)}</td><td class="id" style="color:var(--high)">{c.get("REVIEW", 0)}</td>'
                     f'<td class="id" style="color:var(--accent)">{c.get("RESOLVED", 0)}</td>'
                     f'<td class="id">{c.get("NOT_CHECKED", 0) + c.get("MANUAL", 0) + c.get("ERROR", 0)}</td></tr>')
        R.append('</tbody></table></div>')
    elif prev:
        seq = list(history or []) + [prev, cur]
        R.append('<div class="tw"><table><thead><tr><th>Run</th><th>Exposure score</th><th>Coverage</th><th>Open</th>'
                 '<th>Review</th><th>Hosts</th></tr></thead><tbody>')
        for t in seq[-8:]:
            ts = scoring.score(t.get("findings", []), catalog, cfg)
            c: dict = {}
            for f in t.get("findings", []):
                c[f["status"]] = c.get(f["status"], 0) + 1
            cv = ts["coverage"]
            R.append(f'<tr><td class="id">{_fmt_ts(t.get("started"))}</td>'
                     f'<td class="id" style="color:var({BAND_VAR.get(ts["band"], "--ink")})">{ts["overall"]}</td>'
                     f'<td class="id">{cv["checked"]}/{cv["total"]}</td>'
                     f'<td class="id" style="color:var(--crit)">{c.get("OPEN", 0)}</td>'
                     f'<td class="id" style="color:var(--high)">{c.get("REVIEW", 0)}</td>'
                     f'<td class="id">{len(t.get("live", []))}</td></tr>')
        R.append('</tbody></table></div>')
    else:
        R.append('<div class="card mut">no previous run yet</div>')
    R.append('<div class="tw"><table><thead><tr><th>Run in period</th><th>Profile</th><th>Hosts</th><th>Status</th></tr></thead><tbody>')
    for r in period_runs or [cur]:
        R.append(f'<tr><td class="id">{_fmt_ts(r.get("started"))}</td><td class="id">{e(r.get("profile", ""))}</td>'
                 f'<td class="id">{len(r.get("live", []))}</td><td class="id" style="color:var({"--crit" if r.get("error") else "--accent"})">'
                 f'{e(r.get("error") or "ok")}</td></tr>')
    R.append('</tbody></table></div></div>')

    smb = ((cur.get("nxc") or {}).get("smb")) or {}
    cut["hosts"] = len(R)
    hosts_all = cur.get("hosts", {})
    pcount: dict = {}
    ncount: dict = {}
    ocount: dict = {}
    rows_meta = []
    ghost = phantom_ports(hosts_all)
    hosts_all = {ip: h for ip, h in hosts_all.items() if in_nets(ip, nets)}
    nets_view = nets
    inv = cur.get("inventory") or {}
    # "new": with device history = first seen in this run (name instead of IP, DHCP-proof); otherwise IP comparison with the previous run
    is_new = (lambda ip: (inv.get(ip) or {}).get("new")) if inv else (lambda ip: ip in new_hosts)
    n_new = sum(1 for ip in hosts_all if is_new(ip))
    idm = changes.idents(cur)
    for ip in _ipsort(hosts_all):
        h = hosts_all[ip]
        ports = sorted((p for p in h.get("ports", {}) if p not in ghost),
                       key=lambda p: (p.split("/")[1], int(p.split("/")[0])))
        name, src = (idm.get(ip) or ("", ""))
        osv = _clean_os((smb.get(ip) or {}).get("os")) or h.get("vendor", "") or "unknown"
        net = str(ipaddress.ip_network(f"{ip}/24", strict=False))
        for p in ports:
            pcount[p] = pcount.get(p, 0) + 1
        ncount[net] = ncount.get(net, 0) + 1
        ocount[osv] = ocount.get(osv, 0) + 1
        rows_meta.append((ip, name, osv, net, ports, src, None))
    known = live.get("hosts")
    if known is not None:                       # one row per device, also those not seen now or removed
        names, at = changes._names(cur), {}
        for ip in _ipsort(names):
            at.setdefault(f"n:{names[ip]}" if names[ip] else f"ip:{ip}", []).append(ip)
        old, rows_meta, known = {r[0]: r for r in rows_meta}, [], [h for h in known if not nets_view or (h.get("ip") and in_nets(h["ip"], nets_view))]
        for h in sorted(known, key=lambda h: (not h["seen_now"], _ipkey(h.get("ip")), h["label"])):
            ips = at.get(h["key"], []) if h["seen_now"] else []
            ports = sorted({p for ip in ips if ip in old for p in old[ip][4]}, key=lambda p: (p.split("/")[1], int(p.split("/")[0])))
            rows_meta.append((h.get("ip") or "", h["label"] if h["key"].startswith("n:") else "", _clean_os(h.get("os")) or "unknown", h["net"], ports,
                              h.get("source") or "", {**h, "at": ips}))
    top_ports = sorted(pcount, key=lambda p: (-pcount[p], int(p.split("/")[0])))[:16]
    nets = sorted(ncount, key=lambda n: ipaddress.ip_network(n))
    oses = sorted(ocount, key=lambda o: -ocount[o])[:10]

    def chips(group, items, counts, label=lambda x: x):
        return "".join(f'<button class="chip" data-g="{group}" data-v="{e(v)}" title="{e(v)}">{e(label(v))}'
                       f'<span class="n">{counts[v]}</span></button>' for v in items)

    conf = changes.identity_conflicts(cur)            # AUD-002: one name on several IPs at once
    if conf:
        R.append('<div class="rl-warn" style="margin:8px 0"><b>Identity conflict</b> – the same device name answered on '
                 'several addresses (LAN + Wi-Fi, or two devices with the same name); its findings close only once every '
                 'address was checked: ' + "; ".join(f"{e(n)} ({e(', '.join(ips))})" for n, ips in sorted(conf.items()))
                 + '</div>')
    R.append(f'<h2 id="hosts">Host inventory</h2><details class="tw" id="hostsBox" style="padding:10px 12px"><summary>'
             f'show {len(hosts_all) if known is None else sum(1 for h in known if "all" in h["flags"])} hosts</summary>'
             + (f'<div class="rl-warn" style="margin:8px 0">Hidden: {e(", ".join(sorted(ghost)))} – "open" on '
                f'{max(ghost.values())} of {len(cur.get("hosts", {}))} hosts in all networks. It is not the host that answers '
                f'but a device in between (typically the firewall\'s SIP/SCCP helper).</div>' if ghost else "")
             + ('<div class="mut" style="margin:8px 0;font-size:12.5px">The state of a host counts all checks, not only those of this view.</div>'
                if known is not None and view else "")
             + '<div class="hfilters" id="hbar">'
             '<input class="search" id="hSearch" placeholder="filter: text · 10.80.0.0/25 · 10.80.0.10-50 · pc-,srv- (comma = or)">'
             '<span class="mono mut" id="hCount" style="font-size:11.5px"></span>'
             '<button class="btn" id="hReset" style="padding:4px 10px">reset</button>'
             + (host_bar(known, live.get("long_days") or 30) if known is not None else "") +
             '<div class="hchips"><span class="hl">Network</span>' + chips("net", nets, ncount) + '</div>'
             '<div class="hchips"><span class="hl">OS</span>'
             + chips("os", oses, ocount, lambda o: o if len(o) <= 34 else o[:33] + "…") + '</div>'
             '<div class="hchips"><span class="hl">Port</span>'
             '<button class="chip mode" id="hMode" title="several ports: all must be open / any is enough">all</button>'
             + chips("port", top_ports, pcount)
             + (f'<button class="chip" data-g="new" data-v="1">{"first seen" if inv else "new since previous run"}'
                f'<span class="n">{n_new}</span></button>' if n_new and known is None else "") + '</div></div>'
             '<table id="ht"><thead><tr><th>IP</th><th>Name</th>'
             '<th>OS / vendor</th>' + ('<th>Findings</th>' if known is not None else '') + '<th>Open ports</th>' + ('<th>First seen</th>' if inv else '')
             + '</tr></thead><tbody>')
    for ip, name, osv, net, ports, src, h in rows_meta:
        q = " ".join([ip, name, osv, *ports, *((h["at"] + [x["fid"] for x in h["items"]]) if h else [])]).lower()
        i_ = inv.get(ip) if h is None or h["seen_now"] else {"first": h.get("first_seen")}
        new = is_new(ip) if h is None else "new" in h["flags"]
        extra = f' data-st=" {e(" ".join(sorted(h["flags"])))} " data-key="{e(h["key"])}"' if h else ""
        nm = e(name or (h["label"] if h and not ip else ""))
        if h:
            nm = f'<a href="/devices/{quote(h["key"], safe=":")}">{"" if h["seen_now"] else "◌ "}{nm or "host page"}</a>'
        R.append(f'<tr data-q="{e(q)}" data-p=",{e(",".join(ports))}," data-ip="{_ipkey(ip)}" '
                 f'data-addr="{e(ip)}" data-net="{e(net)}" data-os="{e(osv)}" data-new="{1 if new else 0}"{extra}>'
                 f'<td class="id" style="color:var(--accent)">{e(ip)}'
                 + (f' <span class="mut" title="{e(", ".join(h["at"]))}">+{len(h["at"]) - 1}</span>' if h and len(h["at"]) > 1 else "") + '</td>'
                 + f'<td title="{e("name from " + src) if src else "no name – the device is tracked by its IP"}">{nm}</td>'
                 + f'<td class="mut" title="{e(osv)}">{e(osv if osv != "unknown" else "")}</td>' + (host_cells(h) if h else "") +
                 f'<td class="id" style="color:var(--ink)">{e("  ".join(ports))}</td>' + (first_td(i_) if inv else "")
                 + '</tr>')
    R.append('</tbody></table><div class="mut" id="hEmpty" style="display:none;padding:10px;font-size:12.5px">'
             'No host matches the filter.</div></details>')

    # ---- assemble --------------------------------------------------------------
    inc = cur.get("incomplete") or {}
    inc_html = "".join(
        f'<div class="rl-warn" style="margin:0 0 12px;padding:10px 14px;border:1px solid var(--high);border-radius:10px">'
        f'<b>Run incomplete – {e(step.upper())}:</b> {e(v.get("reason", ""))}, {v.get("done", "?")} of {v.get("total", "?")} '
        f'hosts scanned. Not scanned ({len(v.get("missing", []))}): '
        f'<span class="idm">{e(", ".join(v.get("missing", [])[:30]))}{" …" if len(v.get("missing", [])) > 30 else ""}</span>. '
        f'Findings for these hosts are missing in this run.</div>' for step, v in inc.items())
    # SEC-028: tools that failed (exit code), timed out or hit the output limit; refused tool output
    if cur.get("creds_rejected"):
        inc_html += (f'<div class="rl-warn" style="margin:0 0 12px;padding:10px 14px;border:1px solid var(--crit, var(--high));'
                     f'border-radius:10px"><b>Credentials rejected – authenticated checks not run:</b> '
                     f'{e(cur["creds_rejected"])}. All checks that need a logon are marked "not checked".</div>')
    te = cur.get("tool_errors") or {}
    pe = cur.get("parse_errors") or []
    if te or pe:
        items = [f'{e(k)}: {e(v.get("error") or ("timeout" if v.get("timeout") else "output limit"))}' for k, v in list(te.items())[:20]]
        items += [e(x) for x in pe[:10]]
        inc_html += (f'<div class="rl-warn" style="margin:0 0 12px;padding:10px 14px;border:1px solid var(--high);border-radius:10px">'
                     f'<b>Tool problems in this run ({len(te) + len(pe)}):</b> {"; ".join(items)}. Findings that depend on '
                     f'these calls may be missing or incomplete.</div>')
    silent = cur.get("dns_silent") or []
    dns_html = ""
    if silent:
        dns_html = (f'<details class="rl-how" style="margin:12px 0 0"><summary>{len(silent)} addresses only in DNS, '
                     f'without an answer – not scanned</summary><p>Listed in reverse DNS, but they answered neither to ping nor '
                     f'to the quick check (22, 80, 135, 139, 443, 445, 3389, 5985, 8080, 9100). Usually devices that are off '
                     f'or stale DNS records.</p><p class="idm">'
                     + e(", ".join(f"{ip} ({(cur.get('rdns') or {}).get(ip, '')})" for ip in silent[:200]))
                     + ('' if len(silent) <= 200 else ' …') + '</p></details>')
    # Changes are visible via the filter "changes only" and the Δ column. DNS records without an answer are at the bottom.
    part = {"groups": risk_groups(sc, psc, tmap), "nums": "".join(K), "over": "".join(T), "finds": "".join(FT),
            "mssql": "".join(R[:cut["runs"]]), "runs": "".join(R[cut["runs"]:cut["hosts"]]), "hosts": "".join(R[cut["hosts"]:])}
    box = checks_box(sm, fmap, tmap, turned, fresh)
    if view:                                    # blocks that are switched off stay in the page (hidden), the script needs them
        show = [k for k in view["blocks"] if k in part]
        a(inc_html + risk_section(sc, psc, box + view_note(view, rows_all, rows)) + '<div class="work" id="work"><div class="wl">'
          + "".join(f'<div data-block="{k}">{part[k]}</div>' for k in show)
          + "".join(f'<div data-block="{k}" hidden>{part[k]}</div>' for k in part if k not in show) + '</div>' + DOCK + '</div>' + dns_html)
    else:
        a(inc_html + risk_section(sc, psc, box) + part["groups"] + part["nums"] + '<div class="work" id="work"><div class="wl">' + part["over"]
          + part["finds"] + '</div>' + DOCK + '</div>' + part["mssql"] + part["runs"] + part["hosts"] + dns_html)
    a(f'<div class="foot">Generated {datetime.now():%Y-%m-%d %H:%M} · n8watch{" " + e(live["version"]) if live.get("version") else ""} · read-only audit · '
      f'"No finding" means: the check ran and found nothing – "fixed" only appears where a previous run was affected · raw data per run under runs/&lt;run&gt;/raw</div></main>')
    data = json.dumps(payload, ensure_ascii=False, default=str).replace("<", "\\u003c")   # no "<" at all: neither a tag nor a comment can start in it
    a(f'<script id="fdata" type="application/json">{data}</script><script>{JS}</script></body></html>')
    return "".join(H)
