"""Passwords in SYSVOL (NWATCH-055, NWATCH-056) and in AD text fields (NWATCH-059) – search only.

SYSVOL and NETLOGON are read over one SMB connection to the DC with the audit account. Everything stays in memory: no file
is copied to the scanner. ReadOnlyShare is the only way to the share; it can list folders and read files, nothing else.

A password that is found never leaves this module: a hit holds the place (file, line, account) and the command in front of
the password, then "********". What follows the password on the line is dropped, because it could be another one. In front of
it only what is known to be harmless stays readable (command, names of options, paths, the account); the rest is masked too.
"""
from __future__ import annotations

import re
import time
from datetime import datetime, timezone
from itertools import islice

MASK = "********"
SHARE = "SYSVOL"
# files of Group Policy Preferences that can hold a cpassword
GPP_FILES = {"groups.xml", "services.xml", "scheduledtasks.xml", "datasources.xml", "drives.xml", "printers.xml"}
SCRIPT_EXT = {"bat", "cmd", "ps1", "psm1", "psd1", "vbs", "js", "wsf", "kix", "ini", "xml", "txt", "reg", "config", "conf", "cfg"}
CODE_EXT = {"ps1", "psm1", "psd1", "vbs", "js", "wsf", "kix"}       # a value without quotes is an expression there
MAX_FILE = 2 * 1024 * 1024
MAX_FILES = 5000
MAX_ENTRIES = 100_000
MAX_TOTAL = 200 * 1024 * 1024
MAX_DEPTH = 16
MAX_HITS = 500               # per check
SECONDS = 600                # for the whole search
SOCKET_SECONDS = 20
LINE = 4000                  # longer lines are searched in pieces


# --- the share: read only -------------------------------------------------------------------------------------------
class ReadOnlyShare:
    """Lists folders and reads files of one share. Files are opened with read access and FILE_OPEN (never created) and
    shared with everybody else, so nobody on the network is blocked while n8watch reads."""

    def __init__(self, conn, share: str = SHARE):
        self._c, self._share = conn, share
        self._tree = conn.connectTree(share)

    def list(self, folder: str) -> list[tuple]:
        """-> [(name, is folder, size, changed)] – links to other folders are left out."""
        out = []
        for f in self._c.listPath(self._share, folder + "\\*"):
            name = f.get_longname()
            if name in (".", "..") or f.get_attributes() & 0x400:            # FILE_ATTRIBUTE_REPARSE_POINT
                continue
            out.append((name, bool(f.is_directory()), int(f.get_filesize()), _day(f.get_mtime_epoch())))
        return out

    def read(self, path: str, limit: int = MAX_FILE) -> bytes:
        from impacket.smb3structs import (FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_READ_ATTRIBUTES, FILE_READ_DATA,
                                          FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE)
        fid = self._c.openFile(self._tree, path, desiredAccess=FILE_READ_DATA | FILE_READ_ATTRIBUTES,
                               shareMode=FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               creationOption=FILE_NON_DIRECTORY_FILE, creationDisposition=FILE_OPEN)
        try:
            buf = bytearray()
            while len(buf) < limit:
                part = self._c.readFile(self._tree, fid, offset=len(buf), bytesToRead=min(65536, limit - len(buf)))
                if not part:
                    break
                buf += part
            return bytes(buf)
        finally:
            self._c.closeFile(self._tree, fid)


def _day(epoch) -> str:
    try:
        return datetime.fromtimestamp(float(epoch), tz=timezone.utc).strftime("%Y-%m-%d") if float(epoch) > 0 else ""
    except (ValueError, OverflowError, OSError):
        return ""


# --- what counts as a password --------------------------------------------------------------------------------------
_KW = r"(?:password|passwort|passwrd|passwd|passphrase|kennwort|pwd|pw|(?:(?<![A-Za-z])|(?<=[a-z])(?=(?-i:P)))pass)"
_VAL = r"""(?:"(?P<dq>[^"\r\n]{1,256})"|'(?P<sq>[^'\r\n]{1,256})'|(?P<nq>[^\s"'&|<>;,()]{1,256}))"""
_QUOTED = r"""(?:"(?P<dq>[^"\r\n]{1,256})"|'(?P<sq>[^'\r\n]{1,256})')"""
# names that contain "password" but hold a setting, not a password
_NOT_NAME = re.compile(r"expir|length|age\b|polic|last|format|never|chang|hist|requir|hint|prompt|file|path|reset|(?<!ad)min|max|count|"
                       r"title|label|text|char|field|box|url|link|day|store|vault|quality|complex|encrypt|hash|salt|protect|"
                       r"thru|port|provider|option|allow|enable|disable|show|ask|save|type|mode|set\b|sync|valid", re.I)
_NO_VALUE = re.compile(
    r"^(?:|\*+|[xX.\-_#?]{2,}|(?:true|false|yes|no|ja|nein|0|1|null|nil|none|nothing|empty|leer|n/?a|not|kein\w*|"
    r"siehe|see|im|in|bei|beim|at|on|from|von|vom|ask|frage\w*|bitte|please|unknown|unbekannt|never|nie|l(?:ä|ae)uft|"
    r"expires?|keepass\w*|tresor|vault|laps|required|optional|string|securestring|e?ingeben|enter|reset|"
    r"read-host|get-\w+|new-object|function|param)[.!?:]*)$", re.I)
# a value that only names a variable or a placeholder: %PW%, !PW!, $pw, ${pw}, $(…), <password>, {0}, @PW@, [password]
_VARIABLE = re.compile(r"^(?:%~?[^%\s]*%?|%%\w|![^!\s]+!|\$[\w:{(\[.][^\s]*|@\w+@?|<[^<>]*>?|&lt;.*|\{+[^{}]*\}+|\[[^\[\]]*\]|#\{.*|\*.*)$")


def _val(m) -> str:
    d = m.groupdict()
    return next((d[k] for k in ("dq", "sq", "nq") if d.get(k) is not None), "")


def is_secret(v: str) -> bool:
    v = str(v or "").strip()
    return bool(v) and not _NO_VALUE.match(v) and not _VARIABLE.match(v)


_TOKEN = re.compile(r"""(?:[^\s"&|<>]|"[^"\r\n]*")+""")
_NET = re.compile(r"""(?<![\w.-])net1?(?:\.exe)?["']?\s+(use|user)\b""", re.I)
_CMD_END = re.compile(r"[&|<>](?<!\^.)|\r|\n")


def _net(line: str):
    """net use [Z:] \\\\server\\share [password] [/user:…] and net user <name> <password> -> (start of the password, value)"""
    for m in islice(_NET.finditer(line), 20):
        end = _CMD_END.search(line, m.end())
        stop = end.start() if end else len(line)
        if end and end.group(0) in "<>" and re.fullmatch(r"\s\d", line[stop - 2:stop]):       # "2>nul": not an argument
            stop -= 1
        toks = [(t.start(), t.group(0)) for t in islice(_TOKEN.finditer(line, m.end(), stop), 15)]
        plain = [(p, t) for p, t in toks if not t.startswith("/") and not t.startswith("-")]
        if m.group(1).lower() == "use":
            i = next((n for n, (_p, t) in enumerate(plain) if "\\\\" in t), None)
            if i is None:
                i = 1 if plain and re.fullmatch(r"(?:[a-z]:|\*|lpt\d:?|%\S+%?|\$\S+)", plain[0][1].strip('"'), re.I) else 0
            rest = plain[i + 1:i + 2]
        else:
            rest = plain[1:2]
        for pos, t in rest:
            if is_secret(t.strip('"\'')):
                yield pos, t


# (pattern, almost certain?, only these file types or None). The password is the group dq/sq/nq.
_SW = r"(?:\s+|\s*[:=]\s*)"
_TOOLS = [
    r"\bConvertTo-SecureString\s+(?:-String\s+)?" + _QUOTED + r"(?=[^\r\n]{0,200}-AsPlainText)",
    _QUOTED + r"\s*\|\s*ConvertTo-SecureString\b(?=[^\r\n]{0,200}-AsPlainText)",
    r"\bpsexec(?:64)?(?:\.exe)?\b[^\r\n&|]{0,400}?\s[-/]p\s+" + _VAL,
    r"\bschtasks(?:\.exe)?\b[^\r\n&|]{0,600}?\s/rp" + _SW + _VAL,
    r"\b(?:sqlcmd|osql|isql|bcp)(?:\.exe)?\b[^\r\n&|]{0,400}?\s[-/](?-i:P)\s*" + _VAL,
    r"\bcmdkey(?:\.exe)?\b[^\r\n&|]{0,400}?\s[-/]pass:" + _VAL,
    r"\b(?:plink|pscp|psftp|putty|kitty)(?:\.exe)?\b[^\r\n&|]{0,400}?\s-pw\s+" + _VAL,
    r"\bcurl(?:\.exe)?\b[^\r\n&|]{0,400}?\s(?:-u|--user)\s+[\"']?[^\s:\"']{1,100}:" + _VAL,
    r"\breg(?:\.exe)?\s+add\b[^\r\n&|]{0,400}?/v\s+\"?\w{0,40}password\"?\s[^\r\n&|]{0,200}?/d\s+" + _VAL,
    r"\bMapNetworkDrive\s*\(?[^\r\n]{0,400}?,\s*(?:true|false|0|1|\"(?:true|false)?\")?\s*,\s*[^,\r\n]{1,200},\s*" + _QUOTED,
    r"\.(?:SetPassword|ChangePassword)\s*\(?\s*" + _QUOTED,
    r"(?<=\s)[-/](?:password[dou]?|passwd|pass|pwd|pw|rp|kennwort)[:=]\s*" + _VAL,
]
_CERTAIN = [re.compile(p, re.I) for p in _TOOLS]
_SWITCH = re.compile(r"(?<=\s)[-/]{1,2}(?:password|passwd|kennwort)\s+" + _VAL, re.I)
_NAME = r"(?P<name>[\w.\-]{0,60}?" + _KW + r"[\w\-]{0,40})"
_ASSIGN = re.compile(r"(?<![\w%!])" + _NAME + r"[\"'\]]{0,2}\s*(?::=|=(?!=)|=>)\s*" + _VAL, re.I)
_ASSIGN_Q = re.compile(r"(?<![\w%!])" + _NAME + r"[\"'\]]{0,2}\s*(?::=|=(?!=)|=>|:)\s*" + _QUOTED, re.I)
_COLON = re.compile(r"(?<![\w%!])" + _NAME + r"\s*:\s*" + _VAL, re.I)
_CONNECTION = re.compile(r"[;\"'](?P<name>\s*(?:password|pwd))\s*=\s*(?P<nq>[^;\"'\s$%&]{1,256})", re.I)
_XML_EL = re.compile(r"<(?P<name>[\w:.\-]{0,60}" + _KW + r"[\w\-]{0,40})(?:\s[^<>]{0,300})?>\s*(?:<Value>\s*)?(?P<nq>[^<>\r\n]{1,256})<", re.I)
_XML_AT = re.compile(r"\bname\s*=\s*\"(?P<name>[^\"<>]{0,60}" + _KW + r"[^\"<>]{0,40})\"[^<>]{0,1000}?\bvalue\s*=\s*\"(?P<dq>[^\"<>]{1,256})\"", re.I)
_PROMPT = re.compile(r"\bset\s+/p\b|\bRead-Host\b|\bInputBox\b", re.I)
_ACCOUNT = re.compile(r"(?:[-/]{1,2}u(?:ser(?:name)?)?|[-/]ru|\buser(?:\s?id|name)?|\buid)(?:\s*[:=]\s*|\s+)[\"']?([\w.\-$@]{1,80}(?:\\[\w.\-$@]{1,80})?)", re.I)


_MAYBE = re.compile(_KW + r"|\bnet1?\b|securestring|psexec|schtasks|sqlcmd|[oi]sql|\bbcp\b|curl|mapnetworkdrive", re.I)


def _hits(line: str, ext: str):
    """-> [(position of the password, almost certain, value)] of one line"""
    if not _MAYBE.search(line):
        return
    for pos, v in _net(line):
        yield pos, True, v
    for rx in _CERTAIN:
        for m in rx.finditer(line):
            if is_secret(_val(m)):
                yield _start(m), True, _val(m)
    if _PROMPT.search(line):
        return
    loose = [_ASSIGN_Q, _CONNECTION] if ext in CODE_EXT else [_ASSIGN, _ASSIGN_Q]
    if ext in ("txt", "ini", "conf", "cfg"):
        loose.append(_COLON)
    if ext in ("xml", "config"):
        loose += [_XML_EL, _XML_AT]
    for rx in [_SWITCH, *loose]:
        for m in rx.finditer(line):
            name = m.groupdict().get("name") or ""
            if is_secret(_val(m)) and not _NOT_NAME.search(name):
                yield _start(m), False, _val(m)


def _start(m) -> int:
    return next(m.start(k) for k in ("dq", "sq", "nq") if k in m.re.groupindex and m.group(k) is not None)


def _pieces(line: str):
    """A line of any length in pieces the patterns can handle; cut behind a tag or a blank."""
    while len(line) > LINE:
        cut = max(line.rfind(c, LINE // 2, LINE) for c in "> ;,\t") + 1 or LINE
        yield line[:cut]
        line = line[cut:]
    yield line


def _clean(s: str, n: int) -> str:
    """One line of printable text; brackets belong to n8watch's own remarks behind the entry."""
    return " ".join(re.sub(r"[\x00-\x1f\x7f]+", " ", str(s)).replace("(", "[").replace(")", "]").split())[:n]


# --- what may be shown in front of a password ------------------------------------------------------------------------
_WORD = re.compile(r"""[^\s"'`,;=()\[\]{}<>|&:]+""")
_HAS_KW = re.compile(_KW, re.I)
_PLAIN = {"net", "net1", "use", "user", "cmd", "call", "start", "set", "setx", "reg", "add", "if", "not", "exist", "then", "else", "do", "echo", "rem",
          "psexec", "psexec64", "schtasks", "sqlcmd", "osql", "isql", "bcp", "cmdkey", "plink", "pscp", "psftp", "putty", "kitty", "curl", "runas",
          "let", "const", "var", "dim", "local", "global", "script", "private", "function", "param", "string", "securestring", "true", "false", "null",
          "is", "ist", "lautet", "for", "für", "und", "and", "the", "der", "die", "das", "http", "https", "ftp", "sftp", "name", "value", "key"}
_OPTION = re.compile(r"[-/]{1,2}(?:p(?:ass|ath|ort|ersist|rofile|rop|roxy|rotocol|lain|aram|roduct|w)[a-z\-]{0,24}|p|[a-oq-z?][a-z\-]{0,30})", re.I)
_IDENT = re.compile(r"[-/$%@]{0,2}[A-Za-z_][\w.\-]{0,40}%?")
_CMDLET = re.compile(r"(?:new|get|set|add|convertto|connect|invoke|start|enter|import|export|remove|register|test|enable|disable|install|write|out|send)"
                     r"-[a-z]{2,40}", re.I)
_PROGRAM = re.compile(r"[\w.\-%~\\]{1,80}\.(?:exe|bat|cmd|com|ps1|vbs|js|msi)", re.I)


def _masked_head(line: str, pos: int, account: str, code: bool) -> str:
    """The line up to the password at pos, with every word masked that is not known to be harmless: a second password, an API
    key or a URL with credentials on the same line must not get into the result."""
    head, out, at, value_of = line[:pos], [], 0, ""
    words = list(_WORD.finditer(head))
    account = account.lower()
    for i, m in enumerate(words):
        w, before, after = m.group(0), head[at:m.start()], head[m.end():]
        low = w.lower()
        assigned = "=" in before                                    # name=word: the word is a value
        quoted = before[-1:] in ("\"", "'", "`")
        names = re.match(r"\s*(?::=|=(?!=)|=>)", after)              # word=…: the word is a name
        end = i == len(words) - 1
        # the command itself; in a text file the first word of a line can be anything
        first = code and not re.search(r"\d", w) and (not before.strip(" \t@(") if i == 0 else bool(re.search(r"[;&|]\s+[({]?$", before)))
        keep = (w == MASK or low in _PLAIN or len(w) <= 2 or (account and low == account)
                or (end and _HAS_KW.search(w) and not assigned and re.fullmatch(r"[-/$%@<]{0,2}[\w.\-]{1,100}", w))
                or (names and not assigned and not quoted and _IDENT.fullmatch(w))
                or (not assigned and not quoted and _OPTION.fullmatch(w)) or (code and not quoted and _CMDLET.fullmatch(w))
                or (first and not quoted and _IDENT.fullmatch(w))
                or re.fullmatch(r"\\\\[\w.\-$%]+(?:\\[^\\]*)*", w) or (w[0] == "\\" and re.search(r"(?:^|[\s\"'=])[a-z]:$", head[:m.start()], re.I))
                or re.fullmatch(r"%[^%\s]{1,60}%", w) or (_PROGRAM.fullmatch(w) and not quoted)
                # <add name="DbPassword" value="…">, reg add … /v DefaultPassword: the value is the name of the setting
                or (value_of in ("name", "key", "/v") and re.fullmatch(r"[A-Za-z_.\-]{1,100}", w) and _HAS_KW.search(w)))
        out += [before, w if keep else MASK]
        at, value_of = m.end(), low
    text = "".join(out) + head[at:]
    return re.sub(r"\*{8}(?:[\s,:\"'`]*\*{8})+", MASK, text)


def decode(raw: bytes) -> str:
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return raw.decode("utf-16", "replace")
    if raw[:400].count(b"\0") > len(raw[:400]) // 4:
        return raw.decode("utf-16-le" if raw[1:2] == b"\0" else "utf-16-be", "replace")
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return raw.decode("cp1252", "replace")


def scan_text(text: str, ext: str) -> list[dict]:
    """Lines with a password -> [{line, text, account, sure}] – the password itself is not part of the result."""
    out = []
    if ext in ("xml", "config"):                          # <Password> and its value on different lines
        text = re.sub(r"(<[\w:.\-]{0,60}" + _KW + r"[\w\-]{0,40}>)(\s{1,200})(<Value>)", lambda m: m.group(2) + m.group(1) + m.group(3),
                      text, flags=re.I)
    for n, whole in enumerate(text.splitlines(), 1):
        if len(out) >= MAX_HITS:
            break
        for line in _pieces(whole):
            hits = sorted(_hits(line, ext), key=lambda h: h[0])
            if not hits:
                continue
            pos = hits[0][0]
            am = next(_ACCOUNT.finditer(line), None)
            acc = am.group(1) if am else ""
            if am and any(w and (w in acc or line.startswith(w, am.start(1))) for w in (v.strip("\"' ") for _p, _s, v in hits)):   # the password itself
                acc = ""
            head = _masked_head(line, pos, acc, ext in ("bat", "cmd", *CODE_EXT)).rstrip("\"' ")
            if ext in ("xml", "config") and head.endswith(">"):
                head = re.sub(r"\s*<Value>$", "", head, flags=re.I)[:-1]        # <Password>value: show the name of the element
            # only the command that takes the password: what stands before it on the line is not looked at closely enough
            cut = max([head.rfind(c) for c in "&|;<>"] + [len(head) - 160 - 1]) + 1
            head = head[cut:].strip()
            for _p, _s, v in hits:                        # the same password a second time
                v = v.strip("\"' ")
                if len(v) >= 3:
                    head = head.replace(v, MASK)
            out.append({"line": n, "text": f"{_clean(head, 160)} {MASK}".strip(), "account": _clean(acc, 100),
                        "sure": any(s for _p, s, _v in hits)})
    return out


_ELSEWHERE = re.compile(r"\\\\([\w.\-]{1,100})\\([^\s\"'<>|&;,()]{1,200}\.(?:bat|cmd|ps1|vbs|kix|js|wsf))\b", re.I)


def other_scripts(text: str) -> set:
    return {f"\\\\{h}\\{_clean(p, 200)}" for h, p in _ELSEWHERE.findall(text)}


_TEXT_HIT = re.compile(r"(?<![^\W_])(?P<name>\w{0,20}?" + _KW + r"\d{0,2})(?!\w)\s*(?P<sep>:=|=|:|\bist\b|\bis\b|\blautet\b|\s)\s*"
                       r"(?P<v>[^\s]{1,128})", re.I)
_DATE = re.compile(r"^\(?\d{1,4}[./-]\d{1,2}(?:[./-]\d{0,4})?\)?[.,;]?$")


def text_has_password(text: str) -> bool:
    """Does a description look as if it held a password? After "password:" anything but a filler word counts, after a
    blank only something that looks like one (letters with digits or signs, at least 6 characters)."""
    for m in _TEXT_HIT.finditer(str(text or "")[:4000]):
        v, sep = m.group("v").strip("\"'„“,;"), m.group("sep").strip()
        if not is_secret(v) or _DATE.match(v) or len(v) < 4:
            continue
        mixed = len(v) >= 6 and re.search(r"[^\W\d_]", v) and re.search(r"[\d!§$%&?#+*@=]", v)
        if sep in (":", "=", ":=") or mixed:
            return True
    return False


# --- Group Policy Preferences ---------------------------------------------------------------------------------------
_CPW = re.compile(r"""\bcpassword\s*=\s*(?:"([^"]+)"|'([^']+)')""", re.I)


def gpp_accounts(raw: bytes, parse_xml) -> list[dict]:
    """Entries with a filled cpassword -> [{account, changed}]. The value is neither decrypted nor kept."""
    def low(d):
        return {k.lower(): v for k, v in d.items()}
    try:
        root = parse_xml(raw)
    except Exception:  # noqa: BLE001 – broken XML: the entry still counts, without the account
        return [{"account": "", "changed": ""} for _ in _CPW.findall(decode(raw))[:50]]
    out = []

    def walk(el, changed):
        a = low(el.attrib)
        changed = a.get("changed") or changed
        if (a.get("cpassword") or "").strip():
            acc = next((a[k] for k in ("username", "accountname", "runas", "newname", "name") if a.get(k)), "")
            out.append({"account": _clean(acc, 100), "changed": _clean(changed[:10], 10)})
        for c in el:
            walk(c, changed)
    walk(root, "")
    return out


# --- the search -----------------------------------------------------------------------------------------------------
_GUID = re.compile(r"\{[0-9a-f-]{36}\}", re.I)


def shown_path(rel: str) -> str:
    """Path below the domain folder as people know it: scripts\\… is the share NETLOGON."""
    return _clean("NETLOGON" + rel[7:] if rel.lower() == "scripts" or rel.lower().startswith("scripts\\") else rel, 300)


def search(share, domain: str, parse_xml, gpp: bool = True, scripts: bool = True, seconds: float = SECONDS) -> dict:
    """-> {"gpp": [...], "scripts": [...], "unreadable": [{path, check}], "large": [...], "elsewhere": [...],
           "files": n, "complete": bool, "why": text}"""
    end = time.monotonic() + seconds
    res: dict = {"gpp": [], "scripts": [], "unreadable": [], "large": [], "elsewhere": [], "files": 0, "complete": True, "why": ""}
    todo, files, seen, total = [("", 0)], [], 0, 0
    other: set = set()

    def stop(why):
        res["complete"], res["why"] = False, res["why"] or why

    def denied(rel, ex, *hidden):
        if not re.search(r"ACCESS_DENIED|SHARING_VIOLATION|FILE_LOCK|OBJECT_NAME_NOT_FOUND|OBJECT_PATH_NOT_FOUND|DELETE_PENDING", str(ex)):
            raise ex                                          # connection lost …: not a matter of one file
        if "NOT_FOUND" not in str(ex) and "DELETE_PENDING" not in str(ex):       # deleted while reading: not there any more
            res["unreadable"] += [{"path": shown_path(rel), "check": c} for c, on in (("gpp", gpp), ("scripts", scripts)) if on and c in hidden]
    while todo:
        folder, depth = todo.pop()
        if time.monotonic() > end:
            stop("time limit")
            break
        try:
            entries = share.list(domain + ("\\" + folder if folder else ""))
        except Exception as ex:  # noqa: BLE001
            if not folder:
                raise
            denied(folder, ex, *(("gpp", "scripts") if folder.lower().startswith("policies") else ("scripts",)))     # scripts of a GPO are in there too
            continue
        for name, is_dir, size, changed in entries:
            seen += 1
            rel = f"{folder}\\{name}" if folder else name
            if is_dir:
                if name.lower() == "dfsrprivate" and not folder:       # internal folder of the replication
                    continue
                if depth < MAX_DEPTH:
                    todo.append((rel, depth + 1))
                else:
                    stop("folders nested too deep")
                continue
            low = name.lower()
            ext = low.rsplit(".", 1)[-1] if "." in low else ""
            kind = "gpp" if low in GPP_FILES and "\\preferences\\" in f"\\{rel.lower()}" else "scripts" if ext in SCRIPT_EXT else ""
            if (kind == "gpp" and gpp) or (kind == "scripts" and scripts):
                files.append((kind, rel, ext, size, changed))
        if seen > MAX_ENTRIES:
            stop(f"more than {MAX_ENTRIES} entries")
            break
    files.sort(key=lambda f: (f[0] != "gpp", f[1].lower()))
    if len(files) > MAX_FILES:
        stop(f"more than {MAX_FILES} files")
    for kind, rel, ext, size, changed in files[:MAX_FILES]:
        if time.monotonic() > end or total > MAX_TOTAL:
            stop("time limit" if total <= MAX_TOTAL else "size limit")
            break
        if size > MAX_FILE:
            res["large"].append({"path": shown_path(rel), "check": kind})
            continue
        try:
            raw = share.read(f"{domain}\\{rel}")
        except Exception as ex:  # noqa: BLE001
            denied(rel, ex, kind)
            continue
        total += len(raw)
        res["files"] += 1
        g = _GUID.search(rel)
        where = {"path": shown_path(rel), "guid": g.group(0).lower() if g else "", "changed": changed}
        if kind == "gpp":
            res["gpp"] += [{**where, "account": x["account"], "changed": x["changed"] or changed} for x in gpp_accounts(raw, parse_xml)]
        else:
            text = decode(raw)
            res["scripts"] += [{**where, **h} for h in scan_text(text, ext)]
            other |= other_scripts(text)
        if len(res[kind]) > MAX_HITS:
            res[kind] = res[kind][:MAX_HITS]
            stop(f"more than {MAX_HITS} hits")
            if kind == "scripts":
                break
    own = domain.lower()
    res["elsewhere"] = sorted(x for x in other if not x.lower().startswith((f"\\\\{own}\\", f"\\\\{own.split('.')[0]}\\")))[:50]
    return res


def collect(r, cfg: dict, creds: dict, want, parse_xml, gpo_names: dict | None = None) -> dict | None:
    """One SMB logon at the DC, then search(). want("055") …: which of the two checks run."""
    gpp, scripts = want("055"), want("056")
    dc, dom = (cfg.get("ad") or {}).get("dc_ip"), (cfg.get("ad") or {}).get("domain", "")
    user, pw = creds.get("AUDIT_USER", ""), creds.get("AUDIT_PASS", "")
    if not (gpp or scripts) or not (dc and dom and user and pw):
        return None
    try:
        from impacket.smbconnection import SMBConnection
    except ImportError:
        r.log("  ! python3-impacket missing – SYSVOL (NWATCH-055, NWATCH-056) cannot be read")
        return {"error": "python3-impacket missing (apt install python3-impacket) – SYSVOL not readable", "not_checked": True}
    t0, conn = time.time(), None
    if r.ui:
        r.ui.cmd_start("sysvol", f"SYSVOL on {dc}: search for passwords in GPOs and scripts (read only) as {dom}\\{user}")
    try:
        conn = SMBConnection(str(dc), str(dc), timeout=SOCKET_SECONDS)
        conn.login(user, pw, dom)
        res = search(ReadOnlyShare(conn), dom, parse_xml, gpp, scripts)
        for x in res["gpp"] + res["scripts"]:
            x["gpo"] = _clean((gpo_names or {}).get(x["guid"], ""), 100)
    except Exception as ex:  # noqa: BLE001 – the other results stay valid
        why = _clean(f"{type(ex).__name__}: {str(ex)}", 160)
        r.log(f"  ! SYSVOL not readable ({why})")
        res = {"error": f"SYSVOL not readable: {why}"}
    finally:
        try:
            if conn:
                conn.close()
        except Exception:  # noqa: BLE001 – the connection may be gone already
            pass
    if r.ui:
        r.ui.cmd_end("sysvol", time.time() - t0, not res.get("error"), res.get("error", ""))
    return res
