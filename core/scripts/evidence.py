"""Evidence for one affected entry: what a tool or the directory really answered, when, and how to check it again.

Two halves:
- keep()     at the end of a run: what result.json would otherwise lack – start and end of every call, its command line, the
             LDAP filters and the output lines of the *affected* hosts for tools whose output is only parsed.
- Evidence() when a page is shown: builds the evidence of an entry from the result of the run it comes from. A run of an
             older version has no kept part; it shows what its result holds, without command and time.

Everything in here was written by devices, accounts and files of the network. So: one entry gets at most MAX_LINES lines,
control and direction characters are taken out, and names only go into a command to repeat when they are quoted. Secrets
never come this far: tool output is masked before it is written (collectors.Runner), passwords in SYSVOL and in text fields
are masked while reading (sysvol.py). What a tool lists in free text next to the evidence (descriptions of accounts, remarks
of shares) is left out, own SNMP community names are hidden, and findings about passwords have no command to repeat.
"""
from __future__ import annotations

import re
import shlex
from pathlib import Path

import checks

MAX_LINES = 20
MAX_WIDTH = 300
MAX_READ = 32 * 1024 * 1024
IP = r"(\d{1,3}(?:\.\d{1,3}){3})"
_CTRL = re.compile(r"[\x00-\x08\x0a-\x1f\x7f-\x9f\u061c\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]")


def clean(s, width: int = MAX_WIDTH) -> str:
    """One line of text without characters that a terminal or a browser would act on."""
    s = _CTRL.sub("·", str(s).replace("\t", "    ").rstrip())
    return s if len(s) <= width else s[:width - 2] + " …"


# --- end of a run ---------------------------------------------------------------------------------------------------
# tools whose output is only parsed: file in raw/ -> checks it is evidence for
_BY_HOST = {"nxc_smb_auth_dc": ("008",), "nxc_smb_sessions": ("009",), "nxc_smb_reg_sessions": ("009",), "netsessionenum": ("009",),
            "nxc_smb_null_shares": ("018",), "nxc_smb_guest_shares": ("018",), "nxc_smb_null_users": ("018",),
            "nxc_smb_ntlm_reflection": ("043",), "nxc_ssh_domain": ("044",), "onesixtyone": ("016", "023"),
            "web_versions": ("052", "053", "054")}
_SHARE = re.compile(r"^(SMB\s+\S+\s+\d+\s+\S+\s+)(\S+)(?:\s+(READ(?:,WRITE)?|WRITE)\b)?")
_RELAY = re.compile(r"EPA setting|TDS_ENCRYPT|Prereq|Exception during|TIMEOUT", re.I)


def show_cmd(argv: list, hide: list[str]) -> str:
    """Command line for people: tool without its folder, files by name, no endless lists, nothing from the runtime folder
    (password files)."""
    out = []
    for a in map(str, argv):
        if any(h and a.startswith(h) for h in hide):
            a = "********"
        elif a.startswith("/") and "\n" not in a and "//" not in a:
            a = a.rsplit("/", 1)[-1]
        if len(a) > 90:
            a = a[:60] + "…"
        out.append(a if re.fullmatch(r"<\d+ hosts one by one>", a) else shlex.quote(a))
    return clean(" ".join(out), 1000)


def _line(name: str, line: str, hidden: list[str]) -> str | None:
    """What may be kept of one output line; None: nothing."""
    if name == "nxc_smb_null_users":           # the rows are accounts with their description: people write passwords in there
        return line if re.search(r"\[[+*]\]|-Username-", line) else None
    if name.endswith("_shares"):
        if re.search(r"\s\[[-+*!]\]\s", line):
            return line
        m = _SHARE.match(line)                                  # without the remark, which is free text
        return f"{m.group(1)}{m.group(2)}" + (f"   {m.group(3)}" if m.group(3) else "") if m else None
    if name == "onesixtyone":
        for c in hidden:
            line = line.replace(c, "********")
    if name == "web_versions":
        line = re.sub(r"\?\S+", "?…", line)
    return line


def _host_lines(name: str, text: str, ips: set, hidden: dict) -> dict:
    out: dict = {}
    for line in text.splitlines():
        m = re.match(rf"^\s*(?:[A-Z][\w-]*\s+)?{IP}(?=[\s:])", line)
        if not m or m.group(1) not in ips:
            continue
        rows = out.setdefault(m.group(1), [])
        if len(rows) <= MAX_LINES and (kept := _line(name, line.strip(), hidden.get(m.group(1), []))):
            rows.append(clean(kept))                            # one more than shown: the page can say that there is more
    return {k: v for k, v in out.items() if v}


def _certipy(raw: Path, names: set, load) -> dict:
    """{CA or template: [lines]} from certipy's JSON – plain values and what certipy says about each ESC."""
    files = sorted(raw.glob("*ertipy*.json"))
    data = load(files[0]) if files else None
    out: dict = {}

    def walk(node, depth=0):
        if isinstance(node, dict):
            name = node.get("Template Name") or node.get("CA Name")
            if isinstance(name, str) and name in names:
                rows = [f"{k}: {v}" for k, v in node.items() if isinstance(v, (str, int, float, bool))]
                last = [f"{esc}: {t}" for k, v in node.items() if "Vulnerabilities" in k and isinstance(v, dict) for esc, t in v.items()]
                room = max(3, MAX_LINES - len(last))
                out.setdefault(name, []).extend(clean(x) for x in rows[:room] + last[:MAX_LINES - 3])
            for v in node.values():
                walk(v, depth + 1)
        elif isinstance(node, list):
            for v in node:
                walk(v, depth + 1)
    walk(data)
    return out


def _read(p: Path) -> str:
    with open(p, "rb") as fh:
        return fh.read(MAX_READ).decode("utf-8", "replace")


def keep(data: dict, raw: Path, calls: dict, steps: dict, cfg: dict, filters: dict, load_json) -> dict:
    """-> data["evidence"]. calls: Runner.calls, steps: {step: [start, end]}, filters: {query: LDAP filter}."""
    aff = {f["id"][-3:]: f["affected"] for f in data.get("findings", []) if f.get("affected")}
    ips = {n: {m.group(1) for e in xs if (m := re.match(IP, e))} for n, xs in aff.items()}
    snmp = data.get("snmp") or {}
    hidden = {ip: sorted((str(c) for c in cs if checks.snmp_name(c) != str(c)), key=len, reverse=True) for ip, cs in snmp.items()}
    lines: dict = {}
    for name, nums in _BY_HOST.items():
        want = set().union(*(ips.get(n, set()) for n in nums))
        if want and (raw / f"{name}.txt").is_file():
            lines[name] = _host_lines(name, _read(raw / f"{name}.txt"), want, hidden)
    for e in aff.get("047", []):
        if m := re.match(rf"{IP}:(\d+)", e):
            name = f"relayinformer_{m.group(1)}_{m.group(2)}"
            if (raw / f"{name}.txt").is_file():
                lines[name] = {m.group(1): [clean(x) for x in _read(raw / f"{name}.txt").splitlines() if _RELAY.search(x)][:MAX_LINES + 1]}
    if any(aff.get(n) for n in ("027", "029", "049")):
        names = {x for v in ((data.get("certipy") or {}).get("vulns") or {}).values() for x in v}
        lines["certipy_find"] = _certipy(raw, names, load_json)
    ad = cfg.get("ad") or {}
    return {"calls": calls, "steps": steps, "lines": {k: v for k, v in lines.items() if v},
            "filters": filters if data.get("ldap") and not (data["ldap"] or {}).get("error") else {},
            "ad": {"domain": str(ad.get("domain") or ""), "dc": str(ad.get("dc_name") or ad.get("dc_ip") or "")}}


# --- on the page ----------------------------------------------------------------------------------------------------
UAC = {0x20: "PASSWD_NOTREQD", 0x80: "ENCRYPTED_TEXT_PWD_ALLOWED", 0x200: "NORMAL_ACCOUNT", 0x1000: "WORKSTATION_TRUST_ACCOUNT",
       0x2000: "SERVER_TRUST_ACCOUNT", 0x10000: "DONT_EXPIRE_PASSWORD", 0x40000: "SMARTCARD_REQUIRED",
       0x80000: "TRUSTED_FOR_DELEGATION", 0x100000: "NOT_DELEGATED", 0x200000: "USE_DES_KEY_ONLY",
       0x400000: "DONT_REQ_PREAUTH", 0x800000: "PASSWORD_EXPIRED"}
WEAK = {0x20: "password not required", 0x80: "password stored with reversible encryption", 0x200000: "Kerberos with DES only"}
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9.\-]{0,252}")
LDAP_SRC = "LDAP query to the domain controller"
READ_ONLY = "n8watch read this over LDAP itself. The command asks for your own password."
# nmap: check -> (script, what to point at, only the lines that match or None)
_NSE = {"001": ("smb2-security-mode", r"not required", None), "002": ("smb-protocols", r"NT LM 0\.12.*|SMBv1", None),
        "003": ("rdp-enum-encryption", r"(?:Native RDP|SSL):\s*SUCCESS", None), "019": ("ftp-anon", r"Anonymous FTP login allowed", None),
        "025": ("http-title", r"IIS[^\n]*|Internet Information Services", None), "030": ("http-title", None, None),
        "048": ("ssh-auth-methods", r"\bpassword\b", None)}


def _esc(v: str) -> str:
    return re.sub(r"[\\*()\x00]", lambda m: f"\\{ord(m.group()):02x}", v)


class Evidence:
    """Evidence of the entries of one run. run = its result."""

    def __init__(self, run: dict):
        self.d = run
        kept = run.get("evidence")
        self.k = kept if isinstance(kept, dict) else {}
        self._idx: dict = {}

    def of(self, fid: str, entry: str) -> dict | None:
        """-> {"src", "at", "end", "run", "cmd", "rows": [[(text, highlighted)]], "more", "again", "note"} or None.
        Optional like report.why(): unexpected data of a device never stops the page."""
        try:
            ev = self._of(fid[-3:], entry)
        except Exception:  # noqa: BLE001
            return None
        if not ev or not ev["rows"]:
            return None
        rows, rx = ev["rows"], ev.pop("mark", None)
        ev["more"] = max(0, len(rows) - MAX_LINES)
        ev["rows"] = [self._marked(clean(x), rx) for x in rows[:MAX_LINES]]
        ev["run"] = self.d.get("started") or ""
        return ev

    @staticmethod
    def _marked(line: str, rx: str | None) -> list:
        if not rx:
            return [(line, False)]
        out, pos = [], 0
        for m in re.finditer(rx, line, re.I):
            if m.end() > m.start():
                out += [(line[pos:m.start()], False), (m.group(), True)]
                pos = m.end()
        return [x for x in [*out, (line[pos:], False)] if x[0]]

    def _ev(self, src, rows, mark=None, call=None, step=None, again="", note="") -> dict:
        c = (self.k.get("calls") or {}).get(call) or {}
        t = [c.get("at"), c.get("end")] if c else (self.k.get("steps") or {}).get(step) or [None, None]
        return {"src": src, "rows": rows, "mark": mark, "at": t[0], "end": t[1], "cmd": c.get("cmd") or "", "again": again, "note": note}

    def _lines(self, name, key) -> list:
        return ((self.k.get("lines") or {}).get(name) or {}).get(key) or []

    def _find(self, kind: str, entry: str, build) -> dict | None:
        """Item behind an entry "<name> (…)" or "<name> – …". build() -> [(name, item)], read once per run."""
        if kind not in self._idx:
            self._idx[kind] = dict(build())
        idx = self._idx[kind]
        if entry in idx:
            return idx[entry]
        cuts = [m.start() for m in re.finditer(r" \(| – ", entry)]
        return next((idx[entry[:c]] for c in reversed(cuts) if entry[:c] in idx), None)

    # -- network
    def _nmap(self, host, port, script="", only=None, mark=None, call="nmap_tcp", hostscript=False) -> dict | None:
        pi = (host.get("ports") or {}).get(port) or {}
        out = (host.get("hostscripts") if hostscript else pi.get("scripts") or {}) or {}
        text = [x for x in str(out.get(script) or "").splitlines() if x.strip()] if script else []
        if only:
            text = [x for x in text if re.search(only, x)]
        if not text and (script or not pi):                      # the script's answer is the evidence, not the open port
            return None
        rows = [f"{port}  {pi.get('state') or 'open'}  {pi.get('service') or ''}  {pi.get('product') or ''}".rstrip()] if pi else []
        rows += [f"| {script}:"] * bool(text) + [f"|   {x}" for x in text]
        return self._ev("nmap", rows, mark if text else rf"^{re.escape(port)}  open\S*", call=call)

    def _nmap_cmd(self, ip, port, script="", udp=False) -> str:
        num = port.split("/")[0]
        return f"nmap {'-sU ' if udp else ''}-Pn -p {num} {f'--script {script}' if script else '-sV'} {ip}"

    def _of(self, n: str, e: str) -> dict | None:
        m = re.match(rf"^{IP}(?::(\d{{1,5}}))?(?!\d)", e)
        ip, port = (m.group(1), m.group(2)) if m else ("", None)
        d = self.d
        nxc = d.get("nxc") or {}
        host = (d.get("hosts") or {}).get(ip) or {}
        udp = (d.get("udp_hosts") or {}).get(ip) or {}
        if e.startswith("SYSVOL: "):
            return self._sysvol(n, e)
        if n in ("001", "002") and ip:
            fid = f"NWATCH-{n}"
            script = checks.SMB_CHECKS[fid][1]
            hit, by = checks.smb_state(d, ip, fid)
            if by == "nmap":
                asked = ip in (d.get("smb_asked") or [])
                ev = self._nmap(host, "445/tcp", script, None, _NSE[n][1], "nmap_smb" if asked else "nmap_tcp",
                                hostscript=script in (host.get("hostscripts") or {}))
                return ev and {**ev, "again": self._nmap_cmd(ip, "445/tcp", script)}
            if hit is None and (b := ((nxc.get("smb") or {}).get(ip) or {}).get("raw")):
                return self._ev("NetExec", [b], r"\(SMBv1:None\)" if n == "002" else r"\(signing:[^)]*\) \(SMBv1:None\)", call="nxc_smb_banner",
                                again=self._nmap_cmd(ip, "445/tcp", script),
                                note="This is no proof in either direction. The command asks the device directly.")
        if n in ("001", "002") or n == "038" and ip and not port:
            b = ((nxc.get("smb") or {}).get(ip) or {}).get("raw")
            if b:
                rx = {"001": r"\(signing:False\)", "002": r"\(SMBv1:True\)"}.get(n, r"(?<=\[\*\] ).*?(?= \(name:)")
                return self._ev("NetExec", [b], rx, call="nxc_smb_banner", again=f"nxc smb {ip}")
        if n in _NSE and ip:
            sid, rx, only = _NSE[n]
            p = f"{port}/tcp" if port else {"001": "445/tcp", "002": "445/tcp", "003": "3389/tcp", "019": "21/tcp", "048": "22/tcp"}.get(n, "")
            ev = self._nmap(host, p, sid, only, rx or r"(?<=\|   )\S.*")
            return ev and {**ev, "again": self._nmap_cmd(ip, p, sid)}
        if n == "004":
            ev = self._nmap(udp, "137/udp", "nbstat", None, r"NetBIOS name: [^,]*", "nmap_udp", hostscript=True)
            return ev and {**ev, "again": self._nmap_cmd(ip, "137/udp", "nbstat", udp=True)}
        if n in ("005", "006", "007"):
            proto, num = {"005": ("NBT-NS", 137), "006": ("LLMNR", 5355), "007": ("mDNS", 5353)}[n]
            s = (((d.get("passive") or {}).get("sources") or {}).get(proto) or {}).get(ip)
            return s and self._ev("Passive listening, nothing sent", [f"{proto} udp/{num} from {ip}: who is {x}?" for x in s.get("names") or []],
                                  r"(?<=who is ).*(?=\?)", step="listen")
        if n == "008":
            rows = self._lines("nxc_smb_auth_dc", ip) or str(nxc.get("ntlm_auth_raw") or "").splitlines()
            return self._ev("NetExec", [x for x in rows if x.strip()], r"\[\+\].*", call="nxc_smb_auth_dc")
        if n == "009":
            if "remote registry" in e.lower():
                return self._ev("NetExec", self._lines("nxc_smb_reg_sessions", ip), r"Remote Registry enumerated sessions", call="nxc_smb_reg_sessions")
            if rows := self._lines("nxc_smb_sessions", ip):
                return self._ev("NetExec", rows, r"Enumerated sessions", call="nxc_smb_sessions")
            return self._ev("NetrSessionEnum with the audit account", self._lines("netsessionenum", ip), r"OK \d+ sessions", step="smb")
        if n == "018":
            if "anonymous user list" in e:
                return self._ev("NetExec", self._lines("nxc_smb_null_users", ip), r"\[\+\] Enumerated.*|-Username-.*", call="nxc_smb_null_users",
                                again=f"nxc smb {ip} -u '' -p '' --users", note="The accounts themselves are not kept: their descriptions can hold passwords.")
            who = next((w for w in ("null", "guest") if any("Enumerated shares" in x for x in self._lines(f"nxc_smb_{w}_shares", ip))), "")
            return who and self._ev("NetExec", self._lines(f"nxc_smb_{who}_shares", ip), r"\bREAD(?:,WRITE)?\b|\bWRITE\b|Enumerated shares",
                                    call=f"nxc_smb_{who}_shares", again=f"nxc smb {ip} -u {repr('') if who == 'null' else 'guest'} -p '' --shares --no-write-check",
                                    note="Without --no-write-check NetExec would create and delete a folder on every share.")
        if n in ("016", "023"):
            rows = self._lines("onesixtyone", ip)
            if not rows and (cs := (d.get("snmp") or {}).get(ip)):
                rows = [f"{ip} [{checks.snmp_name(c)}] answers" for c in cs]
            if rows:
                return self._ev("onesixtyone", rows, rf"(?<=^{re.escape(ip)} )\[[^\]]*\]", call="onesixtyone",
                                note="Community names of your own are hidden, they work like a password.")
            ev = self._nmap(udp, "161/udp", call="nmap_udp")
            return ev and {**ev, "again": self._nmap_cmd(ip, "161/udp", udp=True)}
        if n in ("017", "021") and (inst := [i for i in (d.get("sql_browser") or {}).get(ip) or [] if n == "017" or str(i.get("port")) == port]):
            return self._ev("SQL Server Browser, UDP 1434", [f"{ip}: InstanceName {i.get('instance') or 'MSSQLSERVER'}  tcp {i.get('port')}  "
                                                            f"Version {i.get('version') or '?'}" for i in inst], r"InstanceName \S+  tcp \d+", step="mssql",
                            again=self._nmap_cmd(ip, "1434/udp", "ms-sql-info", udp=True))
        if n == "017":
            ev = self._nmap(udp, "1434/udp", call="nmap_udp")
            return ev and {**ev, "again": self._nmap_cmd(ip, "1434/udp", "ms-sql-info", udp=True)}
        if n == "026":
            name = e.split(" -> ")[0]
            a = (d.get("wpad") or {}).get(name)
            return a and self._ev("DNS query", [f"{name} -> {x}" for x in a], r"(?<=-> ).*", step="wpad",
                                  again=f"nslookup {name}" if _NAME.fullmatch(name) else "")
        if n in ("027", "029", "049"):
            return self._certipy(e)
        if n == "034":
            ps = [p for p, i in (host.get("ports") or {}).items() if p.endswith("/tcp") and i.get("state", "open") == "open"]
            return self._ev("nmap", [f"{p}  open  {host['ports'][p].get('service') or ''}  {host['ports'][p].get('product') or ''}".rstrip() for p in ps],
                            r"^\d+/tcp  open", call="nmap_tcp")
        if n == "035":
            weak = "|".join(sorted(map(re.escape, checks.WEAK_SSH), key=len, reverse=True))
            sid, only, rx = ("sshv1", None, "supports SSHv1") if "(SSHv1)" in e else \
                ("ssh2-enum-algos", rf"^\s*\w+: \(\d+\)|^\s*(?:{weak})\s*$", rf"(?<=\s)(?:{weak})$")
            ev = self._nmap(host, "22/tcp", sid, only, rx)
            return ev and {**ev, "again": self._nmap_cmd(ip, "22/tcp", sid), "note": "Only the outdated algorithms are listed." if only else ""}
        if n == "040":
            ev = self._nmap(udp, "53/udp", "dns-recursion", None, r"Recursion appears to be enabled", "nmap_udp")
            return ev and {**ev, "again": self._nmap_cmd(ip, "53/udp", "dns-recursion", udp=True)}
        if n in ("041", "042"):
            b = ((nxc.get("ldap") or {}).get(ip) or {}).get("raw")
            return b and self._ev("NetExec", [b], r"\(channel binding:[^)]*\)" if n == "041" else r"\(signing:[^)]*\)", call="nxc_ldap_banner",
                                  again=f"nxc ldap {ip}")
        if n == "043":
            return self._ev("NetExec", self._lines("nxc_smb_ntlm_reflection", ip), r"VULNERABLE.*", call="nxc_smb_ntlm_reflection")
        if n == "044":
            return self._ev("NetExec", self._lines("nxc_ssh_domain", ip), r"\[\+\].*", call="nxc_ssh_domain")
        if n == "046":
            g = d.get("egress") or {}
            ok = g.get("open") and _NAME.fullmatch(str(g.get("host")))
            return g.get("open") and self._ev("TCP connection", [f"connect {g.get('host')}:445 – connected"], r"connected$", step="egress",
                                              again=f"nc -vz -w 6 {g['host']} 445" if ok else "")
        if n == "047":
            r = next((x for x in (d.get("mssql_epa") or {}).get("results") or [] if x["ip"] == ip and str(x["port"]) == port), None)
            rows = self._lines(f"relayinformer_{ip}_{port}", ip) or ([f"EPA {r.get('epa')}, encryption {r.get('encryption')}"] if r else [])
            return self._ev("RelayInformer", rows, r"EPA setting\s*-\s*\w+|TDS_ENCRYPT_\w+|EPA \w+", call=f"relayinformer_{ip}_{port}", step="mssql")
        if n in ("052", "053", "054"):
            return self._web(n, ip, port)
        if ip and (port or n == "033"):                          # an open port is the finding
            port = port or "111"
            tcp = f"{port}/tcp" in (host.get("ports") or {})
            ev = self._nmap(host if tcp else udp, f"{port}/{'tcp' if tcp else 'udp'}", call="nmap_tcp" if tcp else "nmap_udp")
            return ev and {**ev, "again": self._nmap_cmd(ip, port, udp=not tcp)}
        return self._ldap(n, e)

    def _web(self, n, ip, port) -> dict | None:
        kind = {"052": "exchange", "053": "vcenter", "054": "iis"}[n]
        x = next((x for x in (self.d.get("web") or {}).get(kind) or [] if x["ip"] == ip and str(x["port"]) == port), None)
        if not x:
            return None
        rx = rf"^{re.escape(ip)}:{port}[ \[]" if n == "054" else rf"^{re.escape(ip)}(?::{port})?[ \[]"
        path = {"052": "/owa", "053": "/sdk", "054": ""}[n]
        rows = [y for y in self._lines("web_versions", ip) if re.match(rx, y) and path in y and " – HTTP " in y][:MAX_LINES - 4]
        rows += [f"{k}: {x[k]}" for k in ("name", "version", "build", "date", "source", "sign") if x.get(k)]
        return self._ev("HTTP requests without a logon", rows, r"^(?:build|version|date): .*", step="tcp")

    def _certipy(self, e: str) -> dict | None:
        m = re.match(r"^(?:template|CA) (.*) \(ESC\d+", e)
        names = [m.group(1)] if m else e.split(": ", 1)[1].split(", ") if re.match(r"^ESC\d+: ", e) else [e]
        rows = [x for name in names for x in self._lines("certipy_find", name)]
        ad = self.k.get("ad") or {}
        ok = _NAME.fullmatch(str(ad.get("domain"))) and _NAME.fullmatch(str(ad.get("dc")))
        return self._ev("certipy", rows, r"^ESC\d+: .*", call="certipy_find",
                        again=f"certipy find -vulnerable -stdout -u you@{ad['domain']} -target {ad['dc']}" if ok else "")

    # -- files: always masked, no command to repeat (it would print the password)
    def _sysvol(self, n: str, e: str) -> dict | None:
        s, dom = self.d.get("sysvol") or {}, (self.k.get("ad") or {}).get("domain") or ""
        unc = lambda p: ("\\\\" + dom + "\\" if dom else "") + (p if p.upper().startswith("NETLOGON") else "SYSVOL\\" + (dom + "\\" if dom else "") + p)  # noqa: E731
        if n == "055":
            x = self._find(n, e, lambda: [(f"SYSVOL: {x['path']}{' – GPO ' + x['gpo'] if x.get('gpo') else ''}: account {x['account'] or '?'}", x)
                                          for x in s.get("gpp") or []])
            return x and self._ev("File in SYSVOL, read over SMB", [unc(x["path"]), f"GPO: {x.get('gpo') or x.get('guid') or '?'}", f"changed: {x.get('changed') or '?'}",
                                  f"account: {x.get('account') or '?'}", "cpassword: ********"], r"cpassword: \*+", step="ldap",
                                  note="The password was neither decrypted nor stored.")
        m = re.match(r"^(.*) \(line (\d+), ", e, re.S)
        if n not in self._idx:
            self._idx[n] = {(f"SYSVOL: {x['path']}: {x['text']}", str(x["line"])): x for x in s.get("scripts") or []}
        x = self._idx[n].get((m.group(1), m.group(2))) if m else None
        return x and self._ev("File in SYSVOL, read over SMB", [f"{unc(x['path'])}  changed {x.get('changed') or '?'}", f"line {x['line']} | {x['text']}"],
                              r"\*{8}", step="ldap", note="The password was masked while reading and is not stored, the rest of the line is left out. "
                              f"To see the password, open the file at line {x['line']}.")

    # -- directory
    def _search(self, flt: str, attrs: str, base: bool = False) -> str:
        ad = self.k.get("ad") or {}
        dom, dc = str(ad.get("domain") or ""), str(ad.get("dc") or "")
        if not (_NAME.fullmatch(dom) and _NAME.fullmatch(dc)):
            return ""
        dn = ",".join(f"DC={x}" for x in dom.split("."))
        return f"ldapsearch -LLL -H ldaps://{dc} -D you@{dom} -W \\\n  -b {shlex.quote(dn)}{' -s base' if base else ''} {shlex.quote(flt)} {attrs}"

    def _account(self, name: str, attrs: str, attr="sAMAccountName") -> str:
        name = str(name)                                         # a name nobody can read on the screen is no part of a command
        return "" if _CTRL.search(name) or "\t" in name or len(name) > 255 else self._search(f"({attr}={_esc(name)})", attrs)

    def _dir(self, query: str, rows: list, mark=None, again="", note="") -> dict:
        flt = (self.k.get("filters") or {}).get(query)
        return self._ev(LDAP_SRC, ([f"filter  {flt}"] if flt else []) + rows, mark, step="ldap", again=again, note=note or (READ_ONLY if again else ""))

    def _ldap(self, n: str, e: str) -> dict | None:
        L = self.d.get("ldap") or {}
        if not L or L.get("error"):
            return None
        day = lambda v: str(v)[:10] if v else "never"  # noqa: E731
        row = lambda k, v: f"{k:<28}{v}"  # noqa: E731
        if n == "011":
            return self._dir("krbtgt", [row("sAMAccountName", "krbtgt"), row("pwdLastSet", f"{L.get('krbtgt_raw')} = {day(L.get('krbtgt_pwdlastset'))}")]
                             + ([row("msDS-KeyVersionNumber", L["krbtgt_kvno"])] if L.get("krbtgt_kvno") else []),
                             r"(?<= = )\d{4}-\d\d-\d\d", self._account("krbtgt", "pwdLastSet"))
        if n == "012":
            return self._dir("domain", [row("ms-DS-MachineAccountQuota", L.get("maq"))], r"\d+$",
                             self._search("(objectClass=domain)", "ms-DS-MachineAccountQuota", True))
        if n == "013":
            x = self._find(n, e, lambda: [(f"{k['user']} ({k['spn']})", k) for k in L.get("kerberoastable") or []])
            return x and self._dir("spn", [row("sAMAccountName", x["user"]), row("servicePrincipalName", x["spn"])], r"(?<=servicePrincipalName {8}).*",
                                   self._account(x["user"], "servicePrincipalName"))
        if n == "014":
            return self._dir("unconstrained", [row("sAMAccountName", e), row("userAccountControl", "has 0x080000 TRUSTED_FOR_DELEGATION")], r"0x080000.*",
                             self._account(e, "userAccountControl")) if e in (L.get("unconstrained") or []) else None
        if n == "038":
            x = self._find(n, e, lambda: [(f"AD: {c['name']}", c) for c in L.get("computers") or []])
            return x and self._dir("computers", [row("dNSHostName", x["name"]), row("operatingSystem", x["os"]), row("operatingSystemVersion", x["version"]),
                                                 row("lastLogonTimestamp", day(x["lastlogon"]))], r"(?<=operatingSystem {13}).*|(?<=operatingSystemVersion {6}).*",
                                   self._account(x["name"], "operatingSystem operatingSystemVersion lastLogonTimestamp", "dNSHostName"))
        if n in ("050", "061"):
            pre = "AD: " if n == "061" else ""
            x = self._find(n, e, lambda: [(pre + a["user"], a) for a in (L.get("tier0") or {}).get("accounts") or []])
            if not x:
                return None
            rows = [row("sAMAccountName", x["user"]), row("member of (also nested)", ", ".join(x["groups"]))]
            rows += [row("Protected Users", "yes" if x.get("protected") else "no")] if n == "050" else \
                [row("lastLogonTimestamp", day(x.get("lastlogon"))), row("pwdLastSet", day(x.get("pwdlastset"))), row("whenCreated", day(x.get("created")) if x.get("created") else "?")]
            why = [w for w, t in (("lastLogonTimestamp", r"\(last logon|, last logon|never logged on"), ("pwdLastSet", r"password of \d")) if re.search(t, e)]
            return self._dir("admins", rows, r"(?<=Protected Users {13})no$" if n == "050" else f"^(?:{'|'.join(why)}) .*" if why else None,
                             self._account(x["user"], "memberOf" if n == "050" else "lastLogonTimestamp pwdLastSet whenCreated"))
        if n == "051":
            x = self._find(n, e, lambda: [(c.get("name") or "?", c) for c in (L.get("ntlmv1") or {}).get("dcs") or []])
            return x and self._ev("Group policies of the domain controller, from LDAP and SYSVOL", [f"{x.get('name')}  {x.get('os')}"] + [
                f"GPO \"{g['name']}\" ({g.get('at')}): " + (g["error"] if g.get("error") else "LmCompatibilityLevel " + ("not set" if g.get("level") is None else str(g["level"])))
                for g in x.get("gpos") or []], r"LmCompatibilityLevel .*", step="ldap")
        if n == "057":
            user = e[4:] if e.startswith("AD: ") else ""
            return self._dir("asrep", [row("sAMAccountName", user), row("userAccountControl", "has 0x400000 DONT_REQ_PREAUTH")], r"0x400000.*",
                             self._account(user, "userAccountControl")) if user in (L.get("asrep") or []) else None
        if n == "058":
            x = self._find(n, e, lambda: [(f"AD: {x['user']} ({', '.join(x['flags'])})", x) for x in L.get("weak_flags") or []])
            if not x:
                return None
            uac = x.get("uac")
            rows = [row("sAMAccountName", x["user"])] + ([row("userAccountControl", uac)] if uac else [])
            rows += [f"  0x{b:06x}  {t}" + (f"  = {WEAK[b]}" if b in WEAK else "") for b, t in sorted(UAC.items()) if (uac or 0) & b] if uac else x["flags"]
            return self._dir("weakflags", rows, r"^  0x\w+  (?:PASSWD_NOTREQD|ENCRYPTED_TEXT_PWD_ALLOWED|USE_DES_KEY_ONLY)" if uac else r".*Kerberos.*|^password.*",
                             self._account(x["user"], "userAccountControl"))
        if n == "059":
            x = self._find(n, e, lambda: [(f"AD: {x['user']}", x) for x in (L.get("text_passwords") or {}).get("accounts") or []])
            return x and self._dir("texts", [row("sAMAccountName", x["user"]), *(row(f, "********") for f in x["fields"])], r"\*{8}",
                                   note="The text was only searched in memory and is not stored. To see it, open the account in Active Directory.")
        if n == "060":
            x = self._find(n, e, lambda: [(f"AD: {c['name']}", c) for c in (L.get("laps") or {}).get("computers") or []])
            return x and self._dir("laps", [row("dNSHostName", x["name"]), row("operatingSystem", x["os"]), row("lastLogonTimestamp", day(x["lastlogon"])),
                                            f"{'msLAPS-PasswordExpirationTime':<32}not set", f"{'ms-Mcs-AdmPwdExpirationTime':<32}not set",
                                            f"{'userCertificate':<32}{'set (hybrid joined)' if x.get('hybrid') else 'not set'}"], r"^ms\S+Time +not set$",
                                   self._account(x["name"], "msLAPS-PasswordExpirationTime ms-Mcs-AdmPwdExpirationTime userCertificate", "dNSHostName"))
        if n in ("062", "063"):
            v = L.get("pw_policy") or {}
            keys = {"062": (("minPwdLength", "min_length"), ("pwdProperties", "properties"), ("pwdHistoryLength", "history")),
                    "063": (("lockoutThreshold", "lockout"),)}[n]
            hit = "lockoutThreshold" if n == "063" else "minPwdLength" if "length" in e else "pwdProperties"
            return self._dir("domain", [row(a, v.get(k)) for a, k in keys if v.get(k) is not None], rf"^{hit} .*",
                             self._search("(objectClass=domain)", " ".join(a for a, _ in keys), True))
        return None

