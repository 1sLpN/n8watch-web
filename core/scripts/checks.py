"""Evaluation: turns the collected data into findings (IDs = NWATCH catalogue).

Status:
  OPEN         vulnerability confirmed (affected hosts in 'affected')
  RESOLVED     check ran with data and found nothing – on the hosts in 'checked' (where the finding has that list)
  REVIEW       hits that need a manual assessment
  NOT_CHECKED  deliberately not automated / prerequisite missing (reason in 'note')
  MANUAL       can only be checked manually (hint in 'note')
  ERROR        check failed
"""
from __future__ import annotations

import html
import ipaddress
import re
from datetime import datetime, timezone

import selection
import sysvol

WEAK_SSH = {"diffie-hellman-group1-sha1", "diffie-hellman-group-exchange-sha1", "ssh-dss",
            "3des-cbc", "arcfour", "arcfour128", "arcfour256", "blowfish-cbc", "cast128-cbc",
            "hmac-md5", "hmac-md5-96", "hmac-sha1-96"}
# Community names everybody knows; any other name is a password of the network and stays out of findings and report.
KNOWN_COMMUNITIES = {"public", "private", "manager", "admin", "write", "secret", "cisco", "community", "snmp", "monitor",
                     "read", "default", "password", "snmpd", "internal", "security", "all private"}


def snmp_name(community) -> str:
    c = str(community)
    return c if c.lower() in KNOWN_COMMUNITIES else "(own community name, hidden)"


SENSITIVE_TITLES = re.compile(
    r"idrac|ilo |integrated lights|fortigate|fortinet|vcenter|vsphere|esxi|tomcat|jenkins|phpmyadmin|"
    r"grafana|kibana|opensearch|wazuh|portainer|proxmox|synology|qnap|unifi|zabbix|prtg|veeam|"
    r"web ?config|router|switch|admin|management|login|sign in|anmeld", re.I)
IIS_DEFAULT = re.compile(r"IIS Windows|IIS7|IIS8|Internet Information Services", re.I)

# Windows builds -> (name, EoL?)  as of 12/2026 – cross-check with Microsoft Lifecycle
WIN_BUILDS = {
    "2600": ("Windows XP / Server 2003", True), "3790": ("Server 2003", True),
    "6001": ("Vista / Server 2008", True), "6002": ("Vista / Server 2008", True), "6003": ("Server 2008", True),
    "7600": ("Windows 7 / Server 2008 R2", True), "7601": ("Windows 7 / Server 2008 R2", True),
    "9200": ("Windows 8 / Server 2012", True), "9600": ("Windows 8.1 / Server 2012 R2", True),
    "10240": ("Windows 10 1507", True), "10586": ("Windows 10 1511", True),
    "14393": ("Server 2016 / Win10 1607 (EoL Server 2016: 01/2027)", False),
    "15063": ("Windows 10 1703", True), "16299": ("Windows 10 1709", True), "17134": ("Windows 10 1803", True),
    "17763": ("Server 2019 / Win10 1809 LTSC", False), "18362": ("Windows 10 1903", True),
    "18363": ("Windows 10 1909", True), "19041": ("Windows 10 2004", True), "19042": ("Windows 10 20H2", True),
    "19043": ("Windows 10 21H1", True), "19044": ("Windows 10 21H2 (LTSC 2021: supported)", False),
    "19045": ("Windows 10 22H2 (EoL 10/2025, ESU?)", True),
    "20348": ("Server 2022", False), "22000": ("Windows 11 21H2", True), "22621": ("Windows 11 22H2", True),
    "22631": ("Windows 11 23H2 (Ent/Edu EoL 11/2026)", True), "26100": ("Windows 11 24H2 / Server 2025", False),
    "26200": ("Windows 11 25H2", False),
}
EOL_STRINGS = re.compile(r"Windows (XP|Vista|7|8\b|Server 2003|Server 2008|Server 2012)|Samba 3\.", re.I)


def _f(fid, status, affected=None, note="", method=""):
    return {"id": fid, "status": status, "affected": sorted(set(affected or [])), "note": note, "method": method}


def _ports(d: dict, port: str):
    """Yield (ip, portinfo) for all hosts with open port 'nnn/tcp'."""
    for ip, h in d.get("hosts", {}).items():
        if port in h.get("ports", {}):
            yield ip, h["ports"][port]


def _port_check(d, fid, ports, label, full_required=False):
    if d.get("tcp_scanned") is not True and any(p.endswith("/tcp") for p in ports):
        return _f(fid, "NOT_CHECKED", note="no TCP scan in this run")
    aff = [f"{ip}:{p.split('/')[0]}" for p in ports for ip, _ in _ports(d, p)]
    return _f(fid, "OPEN" if aff else "RESOLVED", aff, method=f"nmap: open port {', '.join(ports)} ({label})")


def _script_hits(d, port, script, predicate):
    hits = []
    for ip, p in _ports(d, port):
        out = p.get("scripts", {}).get(script)
        if out is not None and predicate(out):
            hits.append(ip)
    return hits


ENC_LABEL = {"required": "TLS enforced", "optional": "TLS optional", "not_supported": "no TLS",
             "client_cert": "client certificate", None: "TLS ?"}


def evaluate_mssql_epa(m: dict | None, cfg: dict) -> dict:
    """NWATCH-047 MSSQL – EPA not required.
    Required + TLS enforced   -> ok (channel binding effective)
    Required + TLS optional   -> REVIEW (service binding only, not sufficient without channel binding)
    Allowed / Off             -> OPEN (relay possible)
    error / no result         -> REVIEW
    Entries in mssql_epa.verified (ip:port) are listed as verified, not as OPEN."""
    fid = "NWATCH-047"
    method = "RelayInformer mssql (Windows logon with tampered channel/service binding values, no relay)"
    if m is None:
        return _f(fid, "NOT_CHECKED", note="only in profile 'full', or mssql_epa.enabled: false")
    if "results" not in m:
        if not m.get("targets"):
            return _f(fid, "RESOLVED", note="no MSSQL instance found in scope", method=method)
        return _f(fid, "NOT_CHECKED", note=f"{m.get('error')} – {len(m['targets'])} instances not tested")
    verified = {str(v.get("target")): v for v in ((cfg.get("mssql_epa") or {}).get("verified") or [])}
    opn, rev, ok, ver = [], [], [], []
    for x in m["results"]:
        key = f"{x['ip']}:{x['port']}"
        label = f"{key} – EPA {x['epa'] or '?'}, {ENC_LABEL.get(x['encryption'], x['encryption'])}"
        if x.get("error"):
            label = f"{key} – error: {x['error']}"
        bad = x["epa"] in ("off", "allowed") or (x["epa"] == "required" and x["encryption"] != "required")
        if key in verified and (bad or x.get("error")):
            v = verified[key]
            ver.append(f"{key} (verified {v.get('date') or v.get('datum') or '?'}: {v.get('note') or v.get('notiz') or ''})")
        elif x.get("error") or x["epa"] in (None, "unknown"):
            rev.append(label)
        elif x["epa"] in ("off", "allowed"):
            opn.append(label)
        elif x["encryption"] != "required":
            rev.append(label + " – service binding only, enforce TLS")
        else:
            ok.append(key)
    if not m["results"]:
        if m.get("auth_skipped") or m.get("targets"):
            return _f(fid, "NOT_CHECKED", method=method,
                      note=f"{len(m.get('targets') or [])} instance(s) found but none tested (skipped: "
                           f"{', '.join((m.get('auth_skipped') or [])[:8]) or 'no result'})")
        return _f(fid, "RESOLVED", note="no MSSQL instance found", method=method)
    notes = [f"{len(m['results'])} instances tested, {len(ok)} ok"]
    if ver:
        notes.append("verified/excluded: " + "; ".join(ver))
    if m.get("out_of_scope"):
        notes.append("SPN targets outside scope, not tested: " + ", ".join(m["out_of_scope"][:8])
                     + (" …" if len(m["out_of_scope"]) > 8 else ""))
    if m.get("unresolved"):
        # SPN names whose host was already tested via its IP (same NetBIOS name) are not a finding –
        # usually just a DNS problem on the scanner (e.g. WSL)
        names = {str(v.get("name", "")).lower() for v in ((cfg.get("_smb_banner") or {}).values())}
        un = [u for u in m["unresolved"] if u.split(".")[0].split(":")[0].lower() not in names]
        if un:
            notes.append("SPN not resolvable, not tested: " + ", ".join(un[:8]))
    if opn:
        notes.append("Note: depending on the SQL version RelayInformer may report \"Off\" although EPA is configured "
                     "correctly – if in doubt, check the configuration and add it to mssql_epa.verified")
    errs = [x for x in rev if " – error: " in x]
    rev = [x for x in rev if x not in errs]
    if errs:
        notes.append("not testable (does not count): " + "; ".join(errs))
    # AUD-001: a tested instance never hides an untested one – errors make it REVIEW, not RESOLVED
    status = "OPEN" if opn else ("REVIEW" if rev else ("NOT_CHECKED" if errs and not ok else "REVIEW" if errs else "RESOLVED"))
    return _f(fid, status, opn + rev + (errs if status == "REVIEW" and not rev and not opn else []),
              note=" · ".join(notes), method=method)


def _tier0_protected(t: dict | None) -> dict:
    """NWATCH-050: enabled Tier-0 accounts (Domain/Enterprise/Schema Admins, Administrators – also nested) that are
    not in Protected Users."""
    if not t:
        return _f("NWATCH-050", "NOT_CHECKED", note="no LDAP data")
    if t.get("error"):
        return _f("NWATCH-050", "NOT_CHECKED" if t.get("not_checked") else "ERROR", note=t["error"])
    acc = t.get("accounts") or []
    miss = [f"{a['user']} ({', '.join(a['groups'])})" for a in acc if not a.get("protected")]
    note = f"{len(acc)} active Tier-0 account(s), {len(acc) - len(miss)} in Protected Users"
    if not t.get("protected_users_found"):
        note += " · group Protected Users not found (domain functional level below 2012 R2?)"
    return _f("NWATCH-050", "OPEN" if miss else "RESOLVED", miss, note=note,
              method="LDAP: group RIDs (primaryGroupToken), memberOf of accounts with adminCount=1, nested groups resolved")


def _ntlmv1_dcs(n: dict | None) -> dict:
    """NWATCH-051: domain controllers that accept NTLMv1 – LmCompatibilityLevel below 5 (or not set = 3) in the GPOs
    that apply to them. Windows Server 2025 and later have no NTLMv1 at all."""
    if not n:
        return _f("NWATCH-051", "NOT_CHECKED", note="no LDAP data")
    if n.get("error"):
        return _f("NWATCH-051", "NOT_CHECKED" if n.get("not_checked") else "ERROR", note=n["error"])
    opn, rev, notes = [], [], []
    for d in n.get("dcs") or []:
        name = d.get("name") or "?"
        m = re.search(r"Windows Server (\d{4})", d.get("os") or "")
        if m and int(m.group(1)) >= 2025:
            notes.append(f"{name}: {m.group(0)} – NTLMv1 removed")
            continue
        gp = d.get("gpos") or []
        errs = [g for g in gp if g.get("error")]
        vals = [(g["level"], g["name"]) for g in gp if g.get("level") is not None]
        if errs and not vals:
            rev.append(f"{name} (GPO not readable: {', '.join(g['name'] for g in errs)})")
        elif not vals:
            opn.append(f"{name} (LmCompatibilityLevel not set by any GPO for the DC – default 3: accepts NTLMv1, "
                       f"sends only NTLMv2; a client GPO does not apply to DCs)")
        elif len({v for v, _ in vals}) > 1:
            rev.append(f"{name} (GPOs disagree: {', '.join(f'{g}={v}' for v, g in vals)} – check the precedence)")
        elif vals[0][0] < 5:
            opn.append(f"{name} (LmCompatibilityLevel {vals[0][0]} via \"{vals[0][1]}\" – accepts NTLMv1"
                       + (", the DC itself also sends NTLMv1)" if vals[0][0] <= 2 else ")"))
        else:
            notes.append(f"{name}: level {vals[0][0]} via \"{vals[0][1]}\"")
    st = "OPEN" if opn else ("REVIEW" if rev else "RESOLVED")
    return _f("NWATCH-051", st, opn + rev, note=" · ".join(notes + ["values set locally in the registry of a DC are not visible"]),
              method="LDAP (DCs, GPO links) + GptTmpl.inf from SYSVOL (smbclient, read only)")


SYSVOL_METHOD = "SYSVOL and NETLOGON of the DC over SMB, read only and only in memory – passwords are never decrypted, shown or stored"


def _sysvol_passwords(s: dict | None, why: str) -> list[dict]:
    """NWATCH-055 (cpassword in GPOs) and NWATCH-056 (scripts). Entries start with "SYSVOL: " – changes.py compares them
    without the last bracket (line, date). A file nobody could read is no all-clear: review."""
    if not s or s.get("error"):
        st = "NOT_CHECKED" if not s or s.get("not_checked") else "ERROR"
        return [_f(f, st, note=(s or {}).get("error") or why) for f in ("NWATCH-055", "NWATCH-056")]

    def meta(*x):
        return f" ({', '.join(t for t in x if t)})" if any(x) else ""

    def dated(x):
        return f"changed {x['changed']}" if x.get("changed") else ""
    gpp = [f"SYSVOL: {x['path']}{' – GPO ' + x['gpo'] if x.get('gpo') else ''}: account {x['account'] or '?'}{meta(dated(x))}"
           for x in s.get("gpp") or []]
    hits = sorted(s.get("scripts") or [], key=lambda x: (not x["sure"], x["path"].lower(), x["line"]))
    scr = [f"SYSVOL: {x['path']}: {x['text']}"
           + meta(f"line {x['line']}", "almost certain" if x["sure"] else "possible",
                  f"account {x['account']}" if x.get("account") else "", f"GPO {x['gpo'].replace('(', '[').replace(')', ']')}" if x.get("gpo") else "", dated(x))
           for x in hits]
    out = []
    for fid, kind, aff, clean in (("NWATCH-055", "gpp", gpp, "no saved passwords in Group Policy Preferences"),
                                  ("NWATCH-056", "scripts", scr, "no suspicious lines – the search does not recognise every "
                                   "password, e.g. encoded or composed ones")):
        notes = [f"{s.get('files', 0)} files read"]
        if kind == "scripts" and aff:
            sure = sum(1 for x in hits if x["sure"])
            notes.append(f"{sure} almost certain, {len(hits) - sure} possible – nothing was tried out, please look at each")
        elif not aff:
            notes.append(clean)
        unread = [f"SYSVOL: {x['path']} – not readable for the audit account" for x in s.get("unreadable") or [] if x["check"] == kind]
        unread += [f"SYSVOL: {x['path']} – not read, larger than {sysvol.MAX_FILE // 1024 // 1024} MB" for x in s.get("large") or [] if x["check"] == kind]
        if kind == "scripts" and s.get("elsewhere"):
            e_ = s["elsewhere"]
            notes.append(f"scripts on other servers are called but not read ({len(e_)}): {', '.join(e_[:5])}{' …' if len(e_) > 5 else ''}")
        if not s.get("complete", True):
            unread.append("SYSVOL: search not finished")
            notes.append(f"not everything was read ({s.get('why')})")
        st = ("OPEN" if kind == "gpp" else "REVIEW") if aff else ("REVIEW" if unread else "RESOLVED")
        out.append(_f(fid, st, aff + unread, note=" · ".join(notes), method=SYSVOL_METHOD))
    return out


def _age(iso: str | None) -> int | None:
    try:
        return (datetime.now(timezone.utc) - datetime.fromisoformat(iso)).days if iso else None
    except (ValueError, TypeError):
        return None


def _ad_accounts(ldap: dict, cfg: dict) -> list[dict]:
    """NWATCH-057 to 063 from the LDAP part of the result."""
    F, ad = [], cfg.get("ad") or {}

    def part(fid, v):
        """True if the data is there; otherwise the finding is added as not checked / error."""
        if v is None or (isinstance(v, dict) and v.get("error")):
            v = v or {"error": "not part of this result", "not_checked": True}
            F.append(_f(fid, "NOT_CHECKED" if v.get("not_checked") else "ERROR", note=v["error"]))
            return False
        return True
    v = ldap.get("asrep")
    if part("NWATCH-057", v):
        F.append(_f("NWATCH-057", "OPEN" if v else "RESOLVED", [f"AD: {u}" for u in v],
                    note="enabled accounts only – no ticket was requested", method="LDAP DONT_REQ_PREAUTH (query only)"))
    v = ldap.get("weak_flags")
    if part("NWATCH-058", v):
        F.append(_f("NWATCH-058", "OPEN" if v else "RESOLVED", [f"AD: {x['user']} ({', '.join(x['flags'])})" for x in v],
                    note="enabled users and computers", method="LDAP userAccountControl"))
    v = ldap.get("text_passwords")
    if part("NWATCH-059", v):
        aff = [f"AD: {x['user']} (possible password in {', '.join(x['fields'])})" for x in v["accounts"]]
        F.append(_f("NWATCH-059", "REVIEW" if aff else "RESOLVED", aff,
                    note=f"{v['searched']} accounts with a text searched · the text itself is neither shown nor stored, look at it in AD",
                    method="LDAP description, info and comment of enabled users and computers"))
    v = ldap.get("laps")
    if part("NWATCH-060", v):
        days = int(ad.get("stale_computer_days", 90))
        act = [c for c in v["computers"] if (_age(c.get("lastlogon")) or 0) <= days]
        miss = [c for c in act if not c["laps"]]
        opn = [f"AD: {c['name']} ({c['os'] or 'Windows'}, no LAPS)" for c in miss if not c["hybrid"]]
        rev = [f"AD: {c['name']} ({c['os'] or 'Windows'}, no LAPS in AD, hybrid joined: check Entra ID)" for c in miss if c["hybrid"]]
        note = f"{len(act) - len(miss)} of {len(act)} Windows computers with LAPS in AD"
        if len(act) < len(v["computers"]):
            note += f" · {len(v['computers']) - len(act)} without a logon for >{days} days left out"
        if rev:
            note += f" · {len(rev)} hybrid joined: LAPS may keep the password in Entra ID, which is not visible in AD"
        F.append(_f("NWATCH-060", "OPEN" if opn else "REVIEW" if rev else "RESOLVED" if act else "NOT_CHECKED", opn + rev,
                    note=note if act else "no active Windows computer accounts found", method="LDAP: expiry date of the LAPS password (old and new LAPS) – the password is never read"))
    t = ldap.get("tier0")
    if t is not None and not t.get("error") and any("pwdlastset" not in a for a in t.get("accounts") or []):
        t = None                                        # result of an older version
    if part("NWATCH-061", t):
        idle, old = int(ad.get("admin_inactive_days", 90)), int(ad.get("admin_password_max_age_days", 365))
        aff = []
        for a in t.get("accounts") or []:
            why, ll, pw = [], _age(a.get("lastlogon")), _age(a.get("pwdlastset"))
            if ll is not None and ll > idle:
                why.append(f"last logon {a['lastlogon'][:10]}")
            elif ll is None and (_age(a.get("created")) or 0) > idle:
                why.append("never logged on")
            if pw is not None and pw > old:
                why.append(f"password of {a['pwdlastset'][:10]}")
            if why:
                aff.append(f"AD: {a['user']} ({', '.join(why)})")
        F.append(_f("NWATCH-061", "OPEN" if aff else "RESOLVED", aff,
                    note=f"{len(t.get('accounts') or [])} active Tier-0 account(s) · limits: {idle} days without a logon, password older "
                         f"than {old} days · the last logon in AD can be up to 14 days behind",
                    method="LDAP lastLogonTimestamp, pwdLastSet of enabled Domain/Enterprise/Schema Admins and Administrators"))
    v = ldap.get("pw_policy")
    if part("NWATCH-062", v):
        need, aff = int(ad.get("min_password_length", 12)), []
        ln, pr = v.get("min_length"), v.get("properties")
        if ln is not None and ln < need:
            aff.append(f"minimum password length {ln}, at least {need} expected")
        if pr is not None and pr & 16:
            aff.append("passwords are stored with reversible encryption")
        note = [f"length {ln}, history {v.get('history')}, complexity "
                f"{'?' if pr is None else 'on' if pr & 1 else 'off'}",
                "fine-grained password policies are not visible for the audit account and can differ"]
        F.append(_f("NWATCH-062", "OPEN" if aff else "RESOLVED" if ln is not None else "ERROR", aff,
                    note=" · ".join(note), method="LDAP domain object (Default Domain Policy as applied)"))
    if part("NWATCH-063", v):                                   # on its own: a separate decision (guessing against locking out on purpose)
        lock = v.get("lockout")
        F.append(_f("NWATCH-063", "ERROR" if lock is None else "RESOLVED" if lock else "OPEN",
                    ["no account lockout after wrong passwords"] if lock == 0 else [],
                    note=("lockout threshold not readable" if lock is None else f"lockout after {lock or 'no'} attempts")
                    + " · fine-grained password policies are not visible for the audit account and can differ",
                    method="LDAP lockoutThreshold of the domain object (Default Domain Policy as applied)"))
    return F


# --- Known exploited versions (NWATCH-052/053/054) ---------------------------------------------------------------
# Fixed builds from the vendors (as of 28 Dec 2026): Microsoft build list and MSRC, Broadcom VMSA-2026-0006/0009/0011 and
# KB326316 (build as shown by the API), CVE records. A later cumulative update has a higher build and counts as fixed.
EXCHANGE_FIXED = {(15, 1): [("2016 CU23", 2507, 69)],
                  (15, 2): [("2019 CU14", 1544, 41), ("2019 CU15", 1748, 46), ("SE", 2562, 43)]}
VCENTER_FIXED = {            # (CVE, {major.minor: first fixed build})
    "CVE-2026-59310": {"8.0": 25600417, "9.0": 25629525, "9.1": 25629530},
    "CVE-2026-123890": {"8.0": 25934264, "9.0": 25901331, "9.1": 25901347},
    "CVE-2026-123903": {"8.0": 25934264, "9.0": 25937208, "9.1": 25946533},
}
VCENTER_80U2_FIXED = {"CVE-2026-59310": 25624321}      # 8.0 U2f: own patch line, its builds do not compare with U3


def exchange_state(build: str) -> tuple[str, str]:
    """-> (OPEN | REVIEW | RESOLVED, text) for CVE-2026-42897."""
    p = [int(x) for x in build.split(".")] if build else []
    if len(p) < 3:
        return "REVIEW", "Exchange, build not visible"
    if tuple(p[:2]) not in EXCHANGE_FIXED:
        if p[0] < 15 or p[:2] == [15, 0]:
            return "REVIEW", f"Exchange {build}: out of support, not assessed by Microsoft for this CVE"
        return "REVIEW", f"Exchange {build}: unknown version"
    rel = EXCHANGE_FIXED[tuple(p[:2])]
    for name, cu, su in rel:
        if p[2] == cu:
            if len(p) < 4:
                return "REVIEW", f"Exchange {name}, {build}: security update not visible, fixed from {p[0]}.{p[1]}.{cu}.{su}"
            return ("RESOLVED" if p[3] >= su else "OPEN"), f"Exchange {name}, {build}, fixed from {p[0]}.{p[1]}.{cu}.{su}"
    if p[2] > rel[-1][1]:
        return "RESOLVED", f"Exchange {build}"
    return "OPEN", f"Exchange {build}: cumulative update without a fix, install a supported one first"


def vcenter_state(version: str, build: str) -> tuple[str, str]:
    """-> (OPEN | REVIEW | RESOLVED, text) for the three vCenter CVEs."""
    line = ".".join(version.split(".")[:2])
    shown = f"vCenter {version or '?'} build {build or '?'}"
    if not version or not build:
        return "REVIEW", f"{shown}: version not visible"
    if line == "7.0":
        return "OPEN", f"{shown}: affected, no public fix (out of support; with extended support check the patch with Broadcom)"
    if line not in VCENTER_FIXED["CVE-2026-123903"]:
        known = max(tuple(map(int, k.split("."))) for k in VCENTER_FIXED["CVE-2026-123903"])
        v = tuple(int(x or 0) for x in (version.split(".") + ["0"])[:2])
        return ("RESOLVED", shown) if v > known else ("REVIEW", f"{shown}: out of support, not assessed by Broadcom")
    u2 = version.startswith(("8.0.0", "8.0.1", "8.0.2"))
    hit = [c for c, fx in VCENTER_FIXED.items()
           if int(build) < (VCENTER_80U2_FIXED.get(c, float("inf")) if u2 else fx[line])]
    return ("OPEN", f"{shown}: {', '.join(hit)}") if hit else ("RESOLVED", shown)


# The flaw was reported to Microsoft on 2 Dec 2026, the fix came on 8 Dec: a System.Web.dll written before cannot contain
# it (one day less because the date is the server's local time).
ASPNET_FIX_NOT_BEFORE = "2026-12-01"


def aspnet_state(build: str, date: str = "") -> tuple[str, str]:
    """-> (OPEN | REVIEW | RESOLVED, text) for CVE-2026-142748 from the build in an ASP.NET error page or, without one,
    the file date of System.Web.dll. A newer date is no proof: an older update may have been installed late."""
    p = [int(x) for x in build.split(".")] if build else []
    if not p and date:
        if date < ASPNET_FIX_NOT_BEFORE:
            return "OPEN", f"ASP.NET, System.Web.dll of {date}: older than the fix"
        return "REVIEW", f"ASP.NET, System.Web.dll of {date}: update probably installed"
    if len(p) < 4 or p[:3] == [4, 0, 30319]:
        return "REVIEW", "ASP.NET, build not visible"
    if p[:3] == [2, 0, 50727]:          # .NET 3.5: the fixed build depends on the Windows version
        if p[3] < 8990:
            return "OPEN", f"ASP.NET {build}"
        return ("RESOLVED", f"ASP.NET {build}") if p[3] >= 9192 else \
            ("REVIEW", f"ASP.NET {build}: fixed from 8990 (Server 2016), 9077 (Server 2019) or 9192 (Server 2022/2025)")
    if p[0] != 4:
        return "REVIEW", f"ASP.NET {build}: unknown version"
    fixed = [4, 8, 10011, 0] if p[:2] == [4, 8] and p[2] >= 10000 else [4, 8, 9366, 0] if p[:2] == [4, 8] and p[2] >= 9000 else [4, 8, 4813, 0] if p[:2] == [4, 8] else [4, 7, 4152, 0]
    return ("RESOLVED" if p >= fixed else "OPEN"), f"ASP.NET {build}, fixed from {'.'.join(map(str, fixed))}"


def evaluate_web(w: dict | None) -> list[dict]:
    """NWATCH-052/053/054 from the versions the web services show (webversions.py)."""
    ids = ("NWATCH-052", "NWATCH-053", "NWATCH-054")
    if w is None:
        return [_f(i, "NOT_CHECKED", note="step did not run in this run") for i in ids]
    miss = len(set(w.get("failed") or {}) | set(w.get("not_asked") or []))
    tail = f"{miss} device(s) gave no usable answer – they keep their last state" if miss else ""

    def finding(fid, rows, method, extra=""):
        opn = [f"{x['ip']}:{x['port']} ({t})" for x, s, t in rows if s == "OPEN"]
        rev = [f"{x['ip']}:{x['port']} ({t}) – check on the server" for x, s, t in rows if s == "REVIEW"]
        good = [f"{x['ip']}:{x['port']} ({t})" for x, s, t in rows if s == "RESOLVED"]
        note = " · ".join(filter(None, [("fixed version: " + ", ".join(good[:10]) + (" …" if len(good) > 10 else "")) if good else "",
                                        extra, tail]))
        return _f(fid, "OPEN" if opn else "REVIEW" if rev else "RESOLVED", opn + rev, note=note, method=method)

    iis = w.get("iis") or []
    none = [f"{x['ip']}:{x['port']}" for x in iis if x["aspnet"] == "no"]
    at = lambda x: f"site {x['name']}: " if x.get("name") else ""     # noqa: E731 – host name the site answered to
    return [
        finding("NWATCH-052", [(x, *exchange_state(x["build"])) for x in w.get("exchange") or []],
                "version shown by Outlook on the web (/owa, no logon)",
                "version check only – an active Microsoft mitigation is not visible" if w.get("exchange") else ""),
        finding("NWATCH-053", [(x, *vcenter_state(x["version"], x["build"])) for x in w.get("vcenter") or []],
                "vSphere API: version and build (ServiceContent, no logon)"),
        finding("NWATCH-054", [(x, st, at(x) + t) for x in iis if x["aspnet"] != "no" for st, t in
                               [aspnet_state(x["build"], x.get("date", "")) if x["aspnet"] == "yes" else
                                ("REVIEW", f"IIS, ASP.NET not recognisable: {x['sign']}")]],
                "ordinary page requests by address and known host names: error pages, headers, file date (no exploit test)",
                " · ".join(filter(None, [(f"IIS without a sign of ASP.NET ({len(none)}): " + ", ".join(none[:10])
                                          + (" …" if len(none) > 10 else "")) if none else "",
                                         f"{w['hidden']} web port(s) answer only to a host name that is not known here"
                                         if w.get("hidden") else "",
                                         "CVE-2026-105519 (IIS, separate Windows update) is not visible over the network"
                                         if iis else ""]))),
    ]


# Check version per finding: increase it when the check logic changes. The report then does not compare with the
# previous run but reports "measurement changed – not comparable" (otherwise every fix would look like a network change).
CHECK_VERSION = {
    "NWATCH-009": (2, "Remote registry (HKEY_USERS) is queried in addition to NetSessionEnum."),
    "NWATCH-018": (2, "The anonymous user list runs against all SMB hosts, not only DCs."),
    "NWATCH-021": (2, "Instances on dynamic ports (via SQL Browser) are counted too."),
    "NWATCH-023": (2, "Only confirmed v1/v2c answers count; pure SNMPv3 agents do not."),
    "NWATCH-029": (3, "ESC1 (template) only; ESC6/ESC16 of the CA are now in NWATCH-049."),
    "NWATCH-033": (2, "One entry per host instead of separately for TCP and UDP."),
    "NWATCH-040": (2, "Only DCs recursive = info (internal resolvers)."),
    "NWATCH-045": (2, "Only GNU inetutils telnetd counts (other telnetd are not affected)."),
    "NWATCH-047": (2, "Test errors no longer count as affected."),
}


TIMEOUT_MAP = {"NWATCH-018": ("nxc_smb_null_shares", "nxc_smb_guest_shares", "nxc_smb_null_users"),
               "NWATCH-009": ("nxc_smb_sessions", "nxc_smb_reg_sessions")}


def _timeout_notes(F: list, d: dict) -> None:
    """Note hosts whose call hit the time limit on the finding – the result is incomplete there."""
    to = d.get("timeouts") or {}
    for f in F:
        hosts = sorted({h for n in TIMEOUT_MAP.get(f["id"], ()) for h in to.get(n, [])})
        if hosts:
            f["note"] = ((f.get("note") or "") + (" · " if f.get("note") else "")
                         + f"incomplete – time limit hit on {', '.join(hosts)} (host does not answer, result open there)")


# AUD-001 – which hosts a per-host check really covered in this run. Only those may be closed ("fixed");
# a host the check did not reach (time limit, tool or parser error, no answer of the service) keeps its old state.
# Findings not listed here (domain-wide, from LDAP, or from passive listening) work as before.
SOURCE = {
    "tcp": ("NWATCH-003", "NWATCH-015", "NWATCH-019", "NWATCH-020", "NWATCH-021", "NWATCH-022", "NWATCH-025",
            "NWATCH-028", "NWATCH-030", "NWATCH-031", "NWATCH-032", "NWATCH-033", "NWATCH-034", "NWATCH-035",
            "NWATCH-045", "NWATCH-048"),
    "udp": ("NWATCH-004", "NWATCH-017", "NWATCH-040"),
    "smb": ("NWATCH-001", "NWATCH-002", "NWATCH-018"),
    "sessions": ("NWATCH-009",),
    "os": ("NWATCH-038",),
    "ldap_cb": ("NWATCH-041",),
    "ldap_sign": ("NWATCH-042",),
    "snmp": ("NWATCH-016", "NWATCH-023"),
    "mssql": ("NWATCH-047",),
    "web": ("NWATCH-052", "NWATCH-053", "NWATCH-054"),
}


# AUD-001: what a usable result of each script looks like. Empty output, "ERROR: Script execution failed",
# timeouts or anything without the expected content is no result – the service counts as not verified.
NSE_VALID = {
    "smb2-security-mode": re.compile(r"Message signing (is )?(enabled|disabled)", re.I),
    "smb-protocols": re.compile(r"dialects:", re.I),
    "rdp-enum-encryption": re.compile(r"(Security layer|RDP Protocol Version|CredSSP|Native RDP|SSL)", re.I),
    "http-title": re.compile(r"\S"),
    "ssh2-enum-algos": re.compile(r"kex_algorithms", re.I),
    "ssh-auth-methods": re.compile(r"Supported authentication methods", re.I),
    "ftp-anon": re.compile(r"Anonymous FTP login allowed", re.I),
    "sshv1": re.compile(r"SSHv1", re.I),
    "nbstat": re.compile(r"NetBIOS name", re.I),
    "dns-recursion": re.compile(r"Recursion appears to be enabled", re.I),
}
NSE_ERROR = re.compile(r"^\s*(ERROR\b|.*Script execution failed|.*\bTIMEOUT\b|.*failed to (connect|receive)|"
                       r".*Could not negotiate)", re.I)


def nse_ok(script: str, out) -> bool:
    """A usable, technically valid result of the script (not merely present)."""
    if not isinstance(out, str) or not out.strip() or NSE_ERROR.search(out.strip().splitlines()[0]):
        return False
    rx = NSE_VALID.get(script)
    return bool(rx.search(out)) if rx else True


def _script(pi: dict, name: str) -> str | None:
    """The script output only if it is a usable result, else None."""
    out = (pi.get("scripts") or {}).get(name)
    return out if nse_ok(name, out) else None


SMB_CHECKS = {"NWATCH-001": ("signing", "smb2-security-mode"), "NWATCH-002": ("smbv1", "smb-protocols")}
UNVERIFIED = re.compile(r"\(not verified\)(?= · |$)")


def unverified(entry: str) -> bool:
    """The entry stands for a missing result: nothing shows that the device is affected, and nothing shows that it is not."""
    return bool(UNVERIFIED.search(entry))


def smb_script(h: dict, script: str) -> str | None:
    """Usable output of an SMB script. nmap lists these scripts below the host, not below port 445."""
    out = (h.get("hostscripts") or {}).get(script)
    return out if nse_ok(script, out) else _script((h.get("ports") or {}).get("445/tcp") or {}, script)


def smb_state(d: dict, ip: str, fid: str) -> tuple[bool | None, str]:
    """-> (affected, source "nxc" | "nmap") for NWATCH-001/002. None = no usable result, neither affected nor clean.
    Either tool can show that a host is affected. NetExec 1.5 needs a second opinion for the opposite:
      SMBv1:None    printed instead of False when its SMBv1 connection failed, for whatever reason
      signing:True  printed for every SMB 3.1.1 host, also when signing is only offered and not required (depends on impacket)
    SMBv1:None gives this version away, so signing:True next to it does not count on its own."""
    field, script = SMB_CHECKS[fid]
    b = ((d.get("nxc") or {}).get("smb") or {}).get(ip) or {}
    val = str(b.get(field) or "").lower()
    out = smb_script((d.get("hosts") or {}).get(ip) or {}, script)
    if val == ("false" if fid == "NWATCH-001" else "true"):
        return True, "nxc"
    if out is not None:
        return re.search(r"not required|signing is disabled" if fid == "NWATCH-001" else r"NT LM 0\.12|SMBv1", out, re.I) is not None, "nmap"
    if fid == "NWATCH-001" and val == "true" and str(b.get("smbv1") or "").lower() != "none" or fid == "NWATCH-002" and val == "false":
        return False, "nxc"
    return None, ""


def smb_unclear(d: dict, fids=tuple(SMB_CHECKS)) -> list[str]:
    """Hosts that answered NetExec, but without a usable result for one of these checks."""
    return [ip for ip in (d.get("nxc") or {}).get("smb") or {} if any(smb_state(d, ip, f)[0] is None for f in fids)]


def _http_ports(info: dict) -> bool:
    return "http" in (info.get("service") or "") or info.get("tunnel") == "ssl" and "http" in (info.get("product") or "").lower()


# AUD-001 – per service: which result a host's open port must have delivered for the check to count there.
# (port or None for every port matching `match`, protocol, test on the port/host data, text for the gap)
UNIT_NEEDS = {
    "NWATCH-003": [("3389/tcp", lambda pi, h: _script(pi, "rdp-enum-encryption") is not None, "no valid rdp-enum-encryption result")],
    "NWATCH-019": [("21/tcp", lambda pi, h: _script(pi, "ftp-anon") is not None or
                    ("ftp-anon" not in (pi.get("scripts") or {}) and pi.get("service") == "ftp" and bool(pi.get("product"))),
                    "FTP did not answer the script scan")],
    "NWATCH-025": [(None, lambda pi, h: _script(pi, "http-title") is not None, "no valid http-title result")],
    "NWATCH-030": [(None, lambda pi, h: _script(pi, "http-title") is not None, "no valid http-title result")],
    "NWATCH-035": [("22/tcp", lambda pi, h: _script(pi, "ssh2-enum-algos") is not None, "no valid ssh2-enum-algos result")],
    "NWATCH-048": [("22/tcp", lambda pi, h: _script(pi, "ssh-auth-methods") is not None, "no valid ssh-auth-methods result")],
}
UDP_NEEDS = {
    "NWATCH-004": [("137/udp", lambda pi, h: pi.get("state") != "open" or nse_ok("nbstat", (h.get("hostscripts") or {}).get("nbstat")),
                    "NetBIOS answered, but no nbstat result")],
    "NWATCH-040": [("53/udp", lambda pi, h: pi.get("state") == "open", "DNS did not answer (open|filtered)")],
}


def unit_gaps(fid: str, d: dict) -> dict:
    """{ip: [\"port – reason\"]} – services of a host whose result is missing for this finding (AUD-001)."""
    gaps: dict = {}
    if fid in ("NWATCH-001", "NWATCH-002"):
        smb = (d.get("nxc") or {}).get("smb") or {}
        what = "signing" if fid == "NWATCH-001" else "SMBv1"
        for ip in sorted({ip for ip, h in (d.get("hosts") or {}).items() if "445/tcp" in h.get("ports", {})} | set(smb)):
            if smb_state(d, ip, fid)[0] is None:
                gaps.setdefault(ip, []).append(f"445 – no usable answer about {what}")
        return gaps
    for port, ok, why in UNIT_NEEDS.get(fid, []):
        for ip, h in (d.get("hosts") or {}).items():
            for pk, pi in (h.get("ports") or {}).items():
                if (pk == port) if port else (pk.endswith("/tcp") and _http_ports(pi)):
                    if not ok(pi, h):
                        gaps.setdefault(ip, []).append(f"{pk.split('/')[0]} – {why}")
    for port, ok, why in UDP_NEEDS.get(fid, []):
        for ip, h in (d.get("udp_hosts") or {}).items():
            pi = (h.get("ports") or {}).get(port)
            if pi is not None and not ok(pi, h):
                gaps.setdefault(ip, []).append(f"{port} – {why}")
    if fid in LDAP_FIELD:                               # every known DC must have shown the value in its LDAP banner
        ld = (d.get("nxc") or {}).get("ldap") or {}
        for ip in sorted(set(d.get("dcs") or []) | set(ld)):
            if not (ld.get(ip) or {}).get(LDAP_FIELD[fid]):
                gaps.setdefault(ip, []).append(f"389 – no LDAP {LDAP_FIELD[fid].replace('_', ' ')} information")
    if fid == "NWATCH-047":                             # MSSQL: every instance of a host must have been tested
        m = d.get("mssql_epa") or {}
        res = {}
        for x in m.get("results") or []:
            res.setdefault(x["ip"], []).append(x)
        for t in m.get("targets") or []:
            xs = [x for x in res.get(t["ip"], []) if str(x.get("port")) == str(t.get("port"))]
            if not xs:
                gaps.setdefault(t["ip"], []).append(f"{t.get('port')} – instance not tested")
        for ip, n in (m.get("capped") or {}).items():
            gaps.setdefault(ip, []).append(f"1434 – {n} more reported instance(s) not tested (limit per host)")
        for ip, xs in res.items():
            for x in xs:
                if x.get("error") or x.get("epa") in (None, "unknown"):
                    gaps.setdefault(ip, []).append(f"{x.get('port')} – {x.get('error') or 'EPA state unknown'}")
    return gaps


LDAP_FIELD = {"NWATCH-041": "channel_binding", "NWATCH-042": "signing"}


def coverage(d: dict) -> dict:
    """-> {source: set of IPs whose data is complete in this run} for the sources in SOURCE."""
    errs = {e.split(":")[0] for e in d.get("step_errors") or []}
    live = set(d.get("live") or [])
    tcp = set(d.get("tcp_done") or []) if d.get("tcp_scanned") and "nmap_tcp" not in errs else set()
    udp = set(d.get("udp_done") or []) if "nmap_udp" not in errs else set()
    smb_b = set(((d.get("nxc") or {}).get("smb")) or {}) if "nxc_smb_banner" not in errs else set()
    hosts = d.get("hosts") or {}
    no445 = {ip for ip in tcp if "445/tcp" not in (hosts.get(ip) or {}).get("ports", {})}   # verified: no SMB there
    smb = (smb_b | no445) if smb_b or not tcp else tcp      # without SMB banners NWATCH-001/002 come from nmap scripts
    nxc = d.get("nxc") or {}
    # sessions: only hosts whose logon for the query worked; older data without that list: all but the skipped hosts
    ses = set(nxc["sessions_checked"]) if "sessions_checked" in nxc else smb_b - set(nxc.get("auth_skipped") or [])
    ses |= no445
    # operating system: the port scan (products) and, where SMB is open, the banner with the OS are both needed
    os_ = tcp & ({ip for ip in smb_b if (nxc["smb"][ip] or {}).get("os")} | no445)
    no389 = {ip for ip in tcp if "389/tcp" not in (hosts.get(ip) or {}).get("ports", {})}
    ld = (nxc.get("ldap") or {}) if "nxc_ldap_banner" not in errs else {}
    ldap_b = {k: {ip for ip, v in ld.items() if v.get(LDAP_FIELD[f])} | (no389 - set(ld)) for k, f in
              (("ldap_cb", "NWATCH-041"), ("ldap_sign", "NWATCH-042"))}
    snmp = live if d.get("snmp") is not None and "onesixtyone" not in errs else set()
    m = d.get("mssql_epa") or {}
    # tested without error, plus hosts with a complete TCP scan and no MSSQL instance; skipped instances are not checked
    mssql = {x["ip"] for x in m.get("results") or [] if not x.get("error")}
    mssql -= {x["ip"] for x in m.get("results") or [] if x.get("error") or x.get("epa") in (None, "unknown")}
    mssql |= tcp - {t["ip"] for t in m.get("targets") or []} - set(m.get("auth_skipped") or [])
    # web versions: a device that did not answer (or was not asked in time) is not checked – it never closes a finding
    w = d.get("web")
    web = tcp - set(w.get("failed") or {}) - set(w.get("not_asked") or []) if w is not None else set()
    return {"web": web, "tcp": tcp, "udp": udp, "smb": smb, "snmp": snmp, "mssql": mssql, "sessions": ses, "os": os_, **ldap_b}


def _attach_coverage(F: list, d: dict) -> None:
    """checked = hosts whose data is complete for this finding: the step delivered them (coverage), no time limit, and
    every relevant service / instance there produced its result (unit_gaps). Missing results never close anything:
    a finding without hits but with gaps becomes REVIEW and lists the services it could not verify."""
    legacy = "step_errors" not in d     # older results: no step coverage recorded – every host counts as reached
    cov = coverage(d) if not legacy else {k: set(d.get("live") or []) | set(d.get("hosts") or {}) |
                                               set(((d.get("nxc") or {}).get("smb")) or {}) for k in SOURCE}
    to = d.get("timeouts") or {}
    for f in F:
        src = next((k for k, ids in SOURCE.items() if f["id"] in ids), None)
        if not src or f["status"] in ("NOT_CHECKED", "MANUAL", "ERROR"):
            continue
        slow = {h for n in TIMEOUT_MAP.get(f["id"], ()) for h in to.get(n, [])}
        gaps = unit_gaps(f["id"], d)
        got = cov[src]
        if f["id"] in SMB_CHECKS and not {"nmap_tcp", "nmap_smb"} & {e.split(":")[0] for e in d.get("step_errors") or []}:
            got = got | {ip for ip in d.get("hosts") or {} if smb_state(d, ip, f["id"])[1] == "nmap"}    # nmap alone is enough
        chk = sorted(got - slow - set(gaps), key=lambda x: tuple(int(p) for p in x.split(".")) if x.count(".") == 3 else (999,))
        f["checked"] = chk
        if gaps:
            units = sorted(f"{ip}:{u}" for ip, us in gaps.items() for u in us)
            f["incomplete"] = units
            f["note"] = ((f.get("note") or "") + (" · " if f.get("note") else "")
                         + f"not verified ({len(units)}): " + "; ".join(units[:10]) + (" …" if len(units) > 10 else ""))
        if f["status"] == "RESOLVED" and (gaps or not chk):
            if not chk and not gaps:
                f["status"] = "NOT_CHECKED"
                f["note"] = ((f.get("note") or "") + (" · " if f.get("note") else "")
                             + "no host could be checked in this run (time limit, tool or parser error) – nothing is closed")
            else:
                f["status"] = "REVIEW"            # nothing found, but not everything could be verified
                f["affected"] = sorted(f"{u} (not verified)" for u in f["incomplete"])


def evaluate(d: dict, cfg: dict) -> list[dict]:
    cfg = {**cfg, "_smb_banner": ((d.get("nxc") or {}).get("smb") or {})}
    # nmap script checks only if a complete TCP scan ran (full or a test run with step tcp)
    full = d.get("profile") in ("full", "test") and d.get("tcp_scanned") is True
    smb = (d.get("nxc") or {}).get("smb") or {}
    nxc = d.get("nxc") or {}
    ldap = d.get("ldap")
    certipy = d.get("certipy")
    have_creds = d.get("have_creds", False)
    dc_why = ("DC not among the targets (test run) – check with --target <DC-IP>" if d.get("dc_skipped")
              else "no audit credentials" if not have_creds else "step did not run in this run")
    F = []

    def need_full(fid):
        return _f(fid, "NOT_CHECKED", note="step did not run in this run")

    # --- SMB Signing ---------------------------------------------------------
    if smb or full:
        on445 = {ip for ip, _ in _ports(d, "445/tcp")} | set(smb)
        for fid, what in (("NWATCH-001", "signing"), ("NWATCH-002", "SMBv1")):
            aff = [f"{ip} ({smb[ip]['name']})" if (smb.get(ip) or {}).get("name") else ip for ip in on445 if smb_state(d, ip, fid)[0]]
            F.append(_f(fid, "OPEN" if aff else "RESOLVED", aff,
                        method=" + ".join([f"nxc smb banner ({what})"] * bool(smb) + [f"nmap {SMB_CHECKS[fid][1]}"])))
    else:
        F += [need_full("NWATCH-001"), need_full("NWATCH-002")]

    # --- RDP NLA ---------------------------------------------------------------
    if full:
        aff = _script_hits(d, "3389/tcp", "rdp-enum-encryption",
                           lambda o: re.search(r"(Native RDP|SSL):\s*SUCCESS", o) is not None)
        F.append(_f("NWATCH-003", "OPEN" if aff else "RESOLVED", aff,
                    method="nmap rdp-enum-encryption (native RDP/SSL accepted without NLA)"))
    else:
        F.append(need_full("NWATCH-003"))

    # --- NetBIOS Info Disclosure (nbstat) ------------------------------------------
    udp = d.get("udp_hosts")
    if udp is not None:
        aff = [f"{ip} ({(h['hostscripts'].get('nbstat') or '').split(',')[0].replace('NetBIOS name: ', '')})"
               for ip, h in udp.items() if "nbstat" in h.get("hostscripts", {})]
        F.append(_f("NWATCH-004", "OPEN" if aff else "RESOLVED", aff, method="nmap nbstat (UDP 137)"))
    else:
        F.append(need_full("NWATCH-004"))

    # --- multicast/broadcast name resolution (passive listening, like Responder -A) -----------
    pv = d.get("passive")
    me = d.get("scanner_ip")
    seg_txt = f"{ipaddress.ip_network(f'{me}/24', strict=False)}" if me else "own segment"
    _seg = ipaddress.ip_network(f"{me}/24", strict=False) if me else None
    seg_in_scope = bool(_seg) and any(_seg.overlaps(ipaddress.ip_network(n, strict=False)) for n in cfg["scope"]["include"])
    for fid, proto, port, how in (("NWATCH-005", "NBT-NS", 137, "NetBIOS over TCP/IP via DHCP option/adapter setting"),
                                  ("NWATCH-006", "LLMNR", 5355, "GPO \"Turn off multicast name resolution\""),
                                  ("NWATCH-007", "mDNS", 5353, "registry/GPO EnableMDNS = 0 or firewall UDP 5353")):
        if not pv or pv.get("skipped"):
            why = pv.get("skipped") if pv else "step listen did not run"
            F.append(_f(fid, "MANUAL", note=f"Passive listening: {why}. Check {proto} via the configuration: {how}"))
            continue
        if not seg_in_scope:
            F.append(_f(fid, "MANUAL", note=f"Scanner {me} is not in any scope segment – what it hears says nothing "
                                             f"about the clients in scope. Put Kali into a client VLAN. "
                                             f"Until then check {proto} via the configuration: {how}"))
            continue
        if f"{proto} udp/{port}" not in pv.get("bound", []):
            err = next((e for e in pv.get("errors", []) if e.startswith(proto)), "port not available")
            F.append(_f(fid, "ERROR", note=f"Could not listen: {err} (another service on the port? e.g. avahi/samba)"))
            continue
        src = (pv.get("sources") or {}).get(proto, {})
        method = f"passive listening on UDP {port}, {pv.get('seconds', 0)} s, nothing sent"
        if src:
            aff = [f"{ip} asks for {', '.join(v['names'][:3])}" + (" …" if len(v["names"]) > 3 else "")
                   + (f" ({'/'.join(v['kinds'])})" if proto == "NBT-NS" else "") for ip, v in src.items()]
            F.append(_f(fid, "OPEN", aff, method=method,
                        note=f"{len(src)} devices in {seg_txt} send {proto} queries – only this segment is visible "
                             f"(broadcast/multicast does not cross routers). To fix: {how}"))
        else:
            F.append(_f(fid, "REVIEW", method=method,
                        note=f"No {proto} queries in {seg_txt} within {pv.get('seconds', 0)} s – an indication, not proof; "
                             f"other segments not observed. Confirm the configuration: {how}"))

    # --- NTLM allowed -------------------------------------------------------------
    if "ntlm_auth_ok" in nxc:
        F.append(_f("NWATCH-008", "OPEN" if nxc["ntlm_auth_ok"] else "RESOLVED",
                    [cfg["ad"].get("dc_ip", "DC")] if nxc["ntlm_auth_ok"] else [],
                    method="nxc smb NTLM logon of the audit account at the DC"))
    else:
        F.append(_f("NWATCH-008", "NOT_CHECKED", note=dc_why))

    # --- Net Session Enumeration ------------------------------------------------
    if "sessions" in nxc or "reg_sessions" in nxc:
        aff = [f"{ip} (NetSessionEnum allowed, {len(v)} other session{'s' if len(v) != 1 else ''})"
               for ip, v in (nxc.get("sessions") or {}).items()]
        for ip, users in (nxc.get("reg_sessions") or {}).items():
            names = [u for u in users if u.split("\\")[-1].lower() != (cfg.get("_audit_user") or "").lower()]
            aff.append(f"{ip} (remote registry: {len(names)} logged-on users"
                       + (f", e.g. {', '.join(names[:3])}" if names else "") + ")")
        F.append(_f("NWATCH-009", "OPEN" if aff else "RESOLVED", aff,
                    method="NetrSessionEnum (srvsvc) + nxc --reg-sessions (HKEY_USERS via remote registry) with the audit account"))
    else:
        F.append(_f("NWATCH-009", "NOT_CHECKED", note="no audit credentials / not full"))

    F.append(_f("NWATCH-010", "NOT_CHECKED",
                note="deliberately disabled: brute force can lock accounts"))

    # --- LDAP-based AD checks ---------------------------------------------------
    if ldap and "error" not in ldap:
        pls = ldap.get("krbtgt_pwdlastset")
        try:
            age = (datetime.now(timezone.utc) - datetime.fromisoformat(pls)).days
            lim = int(cfg["ad"].get("krbtgt_max_age_days", 180))
            F.append(_f("NWATCH-011", "OPEN" if age > lim else "RESOLVED",
                        [f"krbtgt: {age} days old"] if age > lim else [],
                        note=f"password last changed {pls[:10]}, age {age} days (limit {lim})"
                             + (f"; {ldap['krbtgt_note']}" if ldap.get("krbtgt_note") else "")
                             + (f"; key version {ldap['krbtgt_kvno']}" if ldap.get("krbtgt_kvno") else ""),
                        method=ldap.get("krbtgt_via", "LDAP pwdLastSet")))
        except Exception:  # noqa: BLE001
            raw = ldap.get("krbtgt_raw", pls)
            F.append(_f("NWATCH-011", "ERROR", note=f"pwdLastSet could not be parsed (raw value: {raw!r}) – "
                        "check on the DC: Get-ADUser krbtgt -Properties PasswordLastSet"))
        maq = ldap.get("maq")
        if maq is None:
            F.append(_f("NWATCH-012", "ERROR", note="ms-DS-MachineAccountQuota not readable"))
        else:
            F.append(_f("NWATCH-012", "OPEN" if maq > 0 else "RESOLVED",
                        [f"ms-DS-MachineAccountQuota = {maq}"] if maq > 0 else [],
                        note=f"value: {maq}", method="LDAP domain object"))
        kr = ldap.get("kerberoastable", [])
        F.append(_f("NWATCH-013", "OPEN" if kr else "RESOLVED",
                    [f"{k['user']} ({k['spn']})" for k in kr],
                    note="user accounts with SPN – no tickets requested; assess password strength/AES manually",
                    method="LDAP servicePrincipalName (query only)"))
        un = ldap.get("unconstrained", [])
        F.append(_f("NWATCH-014", "OPEN" if un else "RESOLVED", un,
                    method="LDAP TRUSTED_FOR_DELEGATION (without DCs)"))
        F.append(_tier0_protected(ldap.get("tier0")))
        F.append(_ntlmv1_dcs(ldap.get("ntlmv1")))
        F += _ad_accounts(ldap, cfg)
    else:
        reason = (ldap or {}).get("error") or dc_why
        for fid in ("NWATCH-011", "NWATCH-012", "NWATCH-013", "NWATCH-014", "NWATCH-050", "NWATCH-051",
                    "NWATCH-057", "NWATCH-058", "NWATCH-059", "NWATCH-060", "NWATCH-061", "NWATCH-062",
                    "NWATCH-063"):
            F.append(_f(fid, "NOT_CHECKED" if not ldap else "ERROR", note=reason))
    F += _sysvol_passwords(d.get("sysvol"), dc_why)

    # --- cleartext/remote access services-----------------------------------------
    F.append(_port_check(d, "NWATCH-015", ["23/tcp"], "Telnet"))

    snmp = d.get("snmp")
    if snmp is None:
        F.append(_f("NWATCH-016", "NOT_CHECKED", note="onesixtyone missing or no 'full' run"))
    else:
        # read-only: a write community cannot be proven without writing – names that are usually read-write are flagged
        rw = {"private", "manager", "admin", "write", "secret", "cisco"}
        F.append(_f("NWATCH-016", "OPEN" if snmp else "RESOLVED",
                    [f"{ip} [{','.join(snmp_name(x) for x in c)}]" + (" – usually a read-write community: check write access (critical)"
                                                if any(str(x).lower() in rw for x in c) else "")
                     for ip, c in snmp.items()], method="onesixtyone (community list)"))

    if udp is not None:
        aff = [ip for ip, h in udp.items() if "1434/udp" in h["ports"] and h["ports"]["1434/udp"]["state"] == "open"]
        # direct SQL Browser query (mssql step): any answer means the Browser is reachable
        aff += [f"{ip} ({', '.join(i['instance'] or 'MSSQLSERVER' for i in insts)})"
                for ip, insts in (d.get("sql_browser") or {}).items()]
        F.append(_f("NWATCH-017", "OPEN" if aff else "RESOLVED", aff, method="nmap UDP 1434 + direct SQL Browser query"))
    else:
        F.append(need_full("NWATCH-017"))

    if "anon_shares" in nxc:
        aff = [f"{ip}: {', '.join(s)}" for ip, s in nxc["anon_shares"].items()]
        aff += [f"{ip}: anonymous user list ({n if n >= 0 else '?'})" for ip, n in nxc.get("anon_users", {}).items()]
        F.append(_f("NWATCH-018", "OPEN" if aff else "RESOLVED", aff,
                    method="nxc smb null/guest session --shares/--users"))
    else:
        F.append(_f("NWATCH-018", "NOT_CHECKED", note=nxc.get("shares_skipped") or "nxc missing or no 'full' run"))

    if full:
        aff = _script_hits(d, "21/tcp", "ftp-anon", lambda o: "Anonymous FTP login allowed" in o)
        F.append(_f("NWATCH-019", "OPEN" if aff else "RESOLVED", aff, method="nmap ftp-anon"))
    else:
        F.append(need_full("NWATCH-019"))
    F.append(_port_check(d, "NWATCH-020", ["21/tcp"], "FTP"))
    sq = _port_check(d, "NWATCH-021", ["1433/tcp"], "MSSQL")
    if sq["status"] != "NOT_CHECKED":
        extra = set()
        for ip, insts in (d.get("sql_browser") or {}).items():
            for i in insts:
                if i.get("port"):
                    extra.add(f"{ip}:{i['port']}")
        for x in ((d.get("mssql_epa") or {}).get("results") or []):
            if not x.get("error"):
                extra.add(f"{x['ip']}:{x['port']}")
        extra |= set(d.get("mssql_open") or [])
        sq["affected"] = sorted(set(sq["affected"]) | extra)
        sq["status"] = "OPEN" if sq["affected"] else "RESOLVED"
        sq["method"] = "nmap port 1433 + SQL Browser instances (dynamic ports)"
    F.append(sq)
    F.append(_port_check(d, "NWATCH-022", ["5432/tcp"], "PostgreSQL"))

    if snmp is None and udp is None:
        F.append(need_full("NWATCH-023"))
    else:
        aff = set((snmp or {}).keys())
        # nmap probes UDP 161 with an SNMPv3 request: "open" only means "SNMP agent active", not v1/v2c
        agents = {ip for ip, h in (udp or {}).items() if h["ports"].get("161/udp", {}).get("state") == "open"} - aff
        F.append(_f("NWATCH-023", "OPEN" if aff else ("REVIEW" if agents else "RESOLVED"), aff or agents,
                    note=(f"v1/v2c confirmed by a community answer on {len(aff)} hosts. " if aff else "")
                         + (f"{len(agents)} more SNMP agents only answer nmap's SNMPv3 request – "
                            f"whether v1/v2c is also active can only be checked in the device configuration"
                            + (" (not counted)" if aff else "") if agents else ""),
                    method="onesixtyone (v1/v2c communities) + nmap UDP 161 (SNMPv3 request)"))

    F.append(_f("NWATCH-024", "MANUAL", note="ARP spoofing is not automated (active MitM) – "
                "check Dynamic ARP Inspection on the switch"))

    # --- HTTP ---------------------------------------------------------------
    if full:
        iis, sens = [], []
        for ip, h in d.get("hosts", {}).items():
            for p, info in h["ports"].items():
                t = info.get("scripts", {}).get("http-title")
                if not t:
                    continue
                if IIS_DEFAULT.search(t):
                    iis.append(f"{ip}:{p.split('/')[0]}")
                elif SENSITIVE_TITLES.search(t):
                    t1 = html.unescape(t.strip().splitlines()[0][:600]).strip()   # without "Requested resource was …"
                    sens.append(f"{ip}:{p.split('/')[0]} – {t1[:70]}")
        F.append(_f("NWATCH-025", "OPEN" if iis else "RESOLVED", iis, method="nmap http-title"))
    else:
        F.append(need_full("NWATCH-025"))

    wp = d.get("wpad")
    if wp is not None:
        aff = [f"{n} -> {', '.join(a)}" for n, a in wp.items() if a]
        F.append(_f("NWATCH-026", "OPEN" if aff else "RESOLVED", aff, method="DNS resolution of wpad"))
    else:
        F.append(need_full("NWATCH-026"))

    if certipy and "vulns" in certipy:
        v = certipy["vulns"]
        F.append(_f("NWATCH-027", "OPEN" if v.get("ESC8") else "RESOLVED", v.get("ESC8", []),
                    method="certipy find -vulnerable"))
    else:
        F.append(_f("NWATCH-027", "NOT_CHECKED" if not certipy else "ERROR",
                    note=(certipy or {}).get("error", dc_why)))

    F.append(_port_check(d, "NWATCH-028", ["143/tcp"], "IMAP"))

    if certipy and "vulns" in certipy:
        v = certipy["vulns"]
        # ESC1: the template lets the requester choose the SAN – exploitable even with current DC updates
        other = sorted(k for k in v if k not in ("ESC1", "ESC6", "ESC8", "ESC16"))
        esc1 = [f"template {x} (ESC1)" for x in v.get("ESC1", [])]
        st = "OPEN" if esc1 else ("REVIEW" if other else "RESOLVED")
        F.append(_f("NWATCH-029", st, esc1 + [f"{k}: {', '.join(v[k])}" for k in other],
                    note=("further ESCs (assess manually): " + ", ".join(other)) if other else "",
                    method="certipy find -vulnerable"))
        # ESC6 (CA flag) and ESC16 (CA without SID extension): each alone is mitigated by strong certificate mapping
        # on the DCs (KB5014754, compatibility mode removed with the updates of 9 Sep 2025); together exploitable
        e6 = [f"CA {x} (ESC6, EDITF_ATTRIBUTESUBJECTALTNAME2)" for x in v.get("ESC6", [])]
        e16 = [f"CA {x} (ESC16, SID extension disabled)" for x in v.get("ESC16", [])]
        both = bool(set(v.get("ESC6", [])) & set(v.get("ESC16", [])))
        note6 = ("ESC6 and ESC16 on the same CA: exploitable together (any SAN, no SID in the certificate)" if both
                 else "not exploitable alone as long as the DCs have updates from 09/2025 or later (strong certificate "
                      "mapping permanently enforced) – check the DCs' patch level, remove the flag anyway" if (e6 or e16) else "")
        F.append(_f("NWATCH-049", "OPEN" if both else ("REVIEW" if (e6 or e16) else "RESOLVED"), e6 + e16,
                    note=note6, method="certipy find -vulnerable"))
    else:
        for fid in ("NWATCH-029", "NWATCH-049"):
            F.append(_f(fid, "NOT_CHECKED" if not certipy else "ERROR", note=(certipy or {}).get("error", dc_why)))

    if full:
        F.append(_f("NWATCH-030", "REVIEW" if sens else "RESOLVED", sens,
                    note="candidates based on the page title – assess manually (default credentials, exposure)",
                    method="nmap http-title + keyword list"))
    else:
        F.append(need_full("NWATCH-030"))

    F.append(_port_check(d, "NWATCH-031", ["9100/tcp", "515/tcp", "631/tcp"], "print services"))
    F.append(_port_check(d, "NWATCH-032", ["135/tcp"], "MSRPC Endpoint Mapper"))
    rpc = _port_check(d, "NWATCH-033", ["111/tcp"], "SunRPC")
    if udp is not None and rpc["status"] != "NOT_CHECKED":
        tcp_ips = {a.split(":")[0] for a in rpc["affected"]}
        udp_ips = {ip for ip, h in udp.items() if h["ports"].get("111/udp", {}).get("state") == "open"}
        rpc["affected"] = sorted(f"{ip}:111 ({'TCP+UDP' if ip in tcp_ips and ip in udp_ips else 'TCP' if ip in tcp_ips else 'UDP'})"
                                 for ip in tcp_ips | udp_ips)
        rpc["status"] = "OPEN" if rpc["affected"] else "RESOLVED"
        rpc["method"] = "nmap: port 111 TCP/UDP (rpcbind)"
    F.append(rpc)

    # --- client isolation (neighbours in the own segment reachable?) -----------
    me = d.get("scanner_ip")
    seg = ipaddress.ip_network(f"{me}/24", strict=False) if me else None
    in_scope = bool(seg) and any(seg.subnet_of(ipaddress.ip_network(n, strict=False)) or
                                 ipaddress.ip_network(n, strict=False).subnet_of(seg)
                                 for n in cfg["scope"]["include"])
    seg_type = (cfg.get("scan") or {}).get("segment_type")
    if not (full and in_scope):
        F.append(_f("NWATCH-034", "MANUAL",
                    note=f"Scanner ({me or '?'}) is not in a scope segment or there was no TCP scan – "
                         "put Kali into a client VLAN, then it is derived automatically"))
    elif seg_type == "server":
        F.append(_f("NWATCH-034", "NOT_CHECKED",
                    note=f"Scanner {me} is in a server segment ({seg}, scan.segment_type: server) – servers reaching "
                         "each other is expected there; client isolation can only be judged from a client VLAN"))
    elif seg_type != "client":
        F.append(_f("NWATCH-034", "MANUAL",
                    note=f"Scanner {me} is in {seg}: set scan.segment_type to client (then it is derived from the TCP "
                         "scan) or server (not applicable) – without it the reachable neighbours are not judged"))
    else:
        aff = []
        for ip, h in d.get("hosts", {}).items():
            a = ipaddress.ip_address(ip)
            if ip == me or a not in seg or int(a) & 0xFF in (1, 254):
                continue
            op = [p.split("/")[0] for p, i in h.get("ports", {}).items()
                  if p.endswith("/tcp") and i.get("state", "open") == "open"]
            if op:
                aff.append(f"{ip} (TCP {','.join(op[:6])}{' …' if len(op) > 6 else ''})")
        F.append(_f("NWATCH-034", "OPEN" if aff else "RESOLVED", aff,
                    note=f"Scanner {me} in {seg}: other devices in the same segment are directly reachable"
                         if aff else f"Scanner {me} in {seg}: no neighbours with open services reachable",
                    method="derived from the TCP scan (own /24, without .1/.254)"))

    if full:
        aff = []
        for ip, p in _ports(d, "22/tcp"):
            sc = p.get("scripts", {})
            if "sshv1" in sc and "supports SSHv1" in sc["sshv1"]:
                aff.append(f"{ip} (SSHv1)")
            algos = set(re.findall(r"^[ \t]+([\w@.\-]{1,100})[ \t\r]*$", sc.get("ssh2-enum-algos", ""), re.M))
            weak = sorted(algos & WEAK_SSH)
            if weak:
                aff.append(f"{ip} ({', '.join(weak[:4])})")
        F.append(_f("NWATCH-035", "OPEN" if aff else "RESOLVED", aff, method="nmap sshv1 / ssh2-enum-algos"))
    else:
        F.append(need_full("NWATCH-035"))

    F.append(_f("NWATCH-036", "MANUAL", note="not automated (no capture of STP BPDUs) – "
                "check BPDU Guard/filter on access ports in the switch configuration"))
    F.append(_f("NWATCH-037", "NOT_CHECKED", note="deliberately disabled: risk of disruption"))

    # --- End of Life ----------------------------------------------------------
    if smb or full:
        aff = []
        for ip, v in smb.items():
            os_s = v.get("os", "")
            b = re.search(r"Build (\d+)", os_s)
            label, eol = WIN_BUILDS.get(b.group(1), (None, False)) if b else (None, False)
            if eol or EOL_STRINGS.search(os_s):
                aff.append(f"{ip} ({v.get('name')}): {label or os_s}")
        for ip, h in d.get("hosts", {}).items():
            for p, info in h["ports"].items():
                if EOL_STRINGS.search(info.get("product", "")):
                    aff.append(f"{ip}:{p.split('/')[0]} {info['product']}")
        ad_note = ""
        comps = (ldap or {}).get("computers") if ldap and "error" not in ldap else None
        if comps is not None:
            stale_days = int(cfg["ad"].get("stale_computer_days", 90))
            stale = 0
            for c_ in comps:
                b = re.search(r"\((\d+)\)", c_.get("version", ""))
                label, eol = WIN_BUILDS.get(b.group(1), (None, False)) if b else (None, False)
                if not (eol or EOL_STRINGS.search(c_.get("os", ""))):
                    continue
                ll = c_.get("lastlogon")
                age = (datetime.now(timezone.utc) - datetime.fromisoformat(ll)).days if ll else None
                if age is not None and age > stale_days:
                    stale += 1
                    continue
                aff.append(f"AD: {c_['name']} – {label or c_['os']} {c_.get('version', '')}".strip())
            ad_note = (f"; additionally {len(comps)} enabled AD computer accounts checked"
                       + (f", {stale} EoL accounts without a logon for >{stale_days} days hidden" if stale else ""))
        F.append(_f("NWATCH-038", "OPEN" if aff else "RESOLVED", aff,
                    note="OS from the SMB banner/build number; lifecycle table in checks.py as of 12/2026" + ad_note,
                    method="nxc smb banner + nmap -sV" + (" + LDAP operatingSystem" if comps is not None else "")))
    else:
        F.append(need_full("NWATCH-038"))

    F.append(_f("NWATCH-039", "NOT_CHECKED",
                note="coercion test (PetitPotam) only with separate approval, manually e.g. nxc -M coerce_plus"))

    if udp is not None:
        aff = [ip for ip, h in udp.items()
               if "Recursion appears to be enabled" in h["ports"].get("53/udp", {}).get("scripts", {}).get("dns-recursion", "")]
        dcs = set(d.get("dcs") or []) | {ip for ip, v in ((d.get("nxc") or {}).get("ldap") or {}).items()}
        non_dc = [ip for ip in aff if ip not in dcs]
        F.append(_f("NWATCH-040", "OPEN" if non_dc else ("INFO" if aff else "RESOLVED"), aff,
                    note=("only the DCs are recursive – intended as internal resolvers, so info only. "
                          "It would matter if they were reachable from foreign networks/the internet" if aff and not non_dc
                          else "recursive outside the DCs too: " + ", ".join(non_dc) if non_dc else ""),
                    method="nmap dns-recursion"))
    else:
        F.append(need_full("NWATCH-040"))

    ld = nxc.get("ldap") or {}
    if ld:
        cb = [f"{ip} ({v['name']}): {v.get('channel_binding')}" for ip, v in ld.items()
              if v.get("channel_binding") and v["channel_binding"].lower() not in ("always",)]
        sg = [f"{ip} ({v['name']}): {v.get('signing')}" for ip, v in ld.items()
              if v.get("signing") and v["signing"].lower() in ("none", "false", "not required")]
        F.append(_f("NWATCH-041", "OPEN" if cb else "RESOLVED", cb, method="nxc ldap banner (channel binding)"))
        F.append(_f("NWATCH-042", "OPEN" if sg else "RESOLVED", sg, method="nxc ldap banner (signing)"))
    else:
        F.append(_f("NWATCH-041", "NOT_CHECKED", note=dc_why if d.get("dc_skipped") else "no nxc LDAP banner (nxc missing/too old, no DC found)"))
        F.append(_f("NWATCH-042", "NOT_CHECKED", note=dc_why if d.get("dc_skipped") else "no nxc LDAP banner (nxc missing/too old, no DC found)"))

    refl = nxc.get("ntlm_reflection", "missing")
    if refl == "missing":
        F.append(_f("NWATCH-043", "NOT_CHECKED",
                    note="off (checks.ntlm_reflection: true) – review how the nxc module checks in its source first"
                    if have_creds else "no audit credentials"))
    elif refl is None:
        F.append(_f("NWATCH-043", "NOT_CHECKED", note="nxc module ntlm_reflection not available"))
    else:
        F.append(_f("NWATCH-043", "OPEN" if refl else "RESOLVED", refl, method="nxc -M ntlm_reflection"))

    if "ssh_domain_ok" in nxc:
        F.append(_f("NWATCH-044", "OPEN" if nxc["ssh_domain_ok"] else "RESOLVED", nxc["ssh_domain_ok"],
                    method="nxc ssh with the audit account"))
    else:
        F.append(_f("NWATCH-044", "NOT_CHECKED",
                    note="off (checks.ssh_domain_creds: true) – mind the lockout risk for the audit account"))

    # CVE-2026-24061 only affects GNU inetutils telnetd (1.9.3–2.7). Other telnetd (e.g. embedded) do not count.
    tel, other_tel = [], []
    for ip, pi in _ports(d, "23/tcp"):
        prod = f"{pi.get('product') or ''} {pi.get('version') or ''}".strip()
        if prod and not re.search(r"inetutils|gnu|linux telnetd", prod, re.I):
            other_tel.append(f"{ip}:23 ({prod})")
        else:
            tel.append(f"{ip}:23" + (f" ({prod})" if prod else " (product unknown)"))
    if d.get("tcp_scanned"):
        F.append(_f("NWATCH-045", "REVIEW" if tel else "RESOLVED", tel,
                    note=("only affects GNU inetutils telnetd 1.9.3–2.7; check product/version on these devices "
                          "(no exploit test)" if tel else "no GNU inetutils telnetd found")
                         + (". Other telnetd, not affected (Telnet itself see NWATCH-015): " + ", ".join(other_tel)
                            if other_tel else ""),
                    method="nmap -sV port 23 (product identification)"))
    else:
        F.append(_f("NWATCH-045", "NOT_CHECKED", note="no TCP scan"))

    eg = d.get("egress")
    if eg is None:
        F.append(_f("NWATCH-046", "NOT_CHECKED", note="egress_test_host not set / not full"))
    else:
        F.append(_f("NWATCH-046", "OPEN" if eg["open"] else "RESOLVED",
                    [f"TCP 445 -> {eg['host']} reachable"] if eg["open"] else [],
                    note="" if eg["open"] else eg.get("error", ""), method="TCP connect 445 to the internet"))

    F.append(evaluate_mssql_epa(d.get("mssql_epa"), cfg))

    if full:
        aff = _script_hits(d, "22/tcp", "ssh-auth-methods", lambda o: re.search(r"^[ \t]+password[ \t\r]*$", o, re.M) is not None)
        F.append(_f("NWATCH-048", "OPEN" if aff else "RESOLVED", aff, method="nmap ssh-auth-methods"))
    else:
        F.append(need_full("NWATCH-048"))

    F += evaluate_web(d.get("web") if full else None)

    # switched-off checks and checks outside the scan profile: nobody looked, so never "fixed" (selection.py)
    selection.apply(F, d.get("selection"), cfg.get("checks", {}).get("disabled") or [])
    _timeout_notes(F, d)
    _attach_coverage(F, d)
    for f in F:
        v, note = CHECK_VERSION.get(f["id"], (1, ""))
        f["v"], f["v_note"] = v, note
    return F
