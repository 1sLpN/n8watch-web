"""n8watch never writes to Active Directory or SYSVOL, and never keeps a password it finds.
Called by selftest.py; also runs alone. No network except an SMB server on 127.0.0.1 that this test starts itself.

1. Code:      no call in scripts/ that could write over LDAP, SMB or RPC; tools only with reading commands.
2. LDAP:      the connection refuses add, modify, delete, rename and password changes.
3. SMB:       a share where writing would be possible is the same after the search as before, and nothing was opened for writing.
4. Passwords: a whole run with passwords in GPOs, scripts and description fields leaves none of them in any file or output.
"""
from __future__ import annotations

import ast
import contextlib
import copy
import hashlib
import io
import json
import re
import sys
import tempfile
import threading
import types
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "tests"))
import yaml  # noqa: E402

import changes  # noqa: E402
import checks  # noqa: E402
import collectors as C  # noqa: E402
import n8watch as N  # noqa: E402
import report  # noqa: E402
import sysvol as V  # noqa: E402

DOM = "corp.local"
PW = "Canary-7391"                      # every password of this test starts like this and must not appear anywhere
GUID = "{11111111-2222-3333-4444-555555555555}"
CPW = "Q2FuYXJ5NzM5MUNhbmFyeTczOTE="    # stands for the encrypted value; must not appear either

# --- 1. code --------------------------------------------------------------------------------------------------------
# names of methods that write: ldap3 / Microsoft extensions, impacket SMB, impacket RPC (SAMR, SCMR, RRP, TSCH, SRVS)
WRITES = re.compile(
    r"^(modify|modify_dn|modify_password|add_members_to_groups|remove_members_from_groups|unlock_account|delete|"
    r"putFile|writeFile|writeNamedPipe|transactNamedPipe|createFile|createDirectory|createMountPoint|removeMountPoint|setInfo|"
    r"deleteFile|deleteFiles|deleteDirectory|storeFile|stor_file|rename|waitNamedPipe|"
    r"h\w*(Set|Create|Delete|Add|Remove|Change|Start|Control|Register|Save|Restore|Replace|Run)\w*)$")
IMPACKET = {"srvs", "transport", "SMBConnection", "FILE_NON_DIRECTORY_FILE", "FILE_OPEN", "FILE_READ_ATTRIBUTES", "FILE_READ_DATA",
            "FILE_SHARE_DELETE", "FILE_SHARE_READ", "FILE_SHARE_WRITE"}
SMBCLIENT = re.compile(r'^get "')
# options of NetExec, smbclient and rpcclient that execute something, write or change
OPTIONS = {"--put-file", "--delete-file", "-x", "-X", "--exec-method", "--add-computer", "--laps", "--sam", "--lsa", "--ntds"}


def writes_in(source: str) -> list[str]:
    """Everything in a module that could change something in the network -> ["line: what"]"""
    bad = []
    for n in ast.walk(ast.parse(source)):
        if isinstance(n, ast.ImportFrom) and (n.module or "").startswith("impacket"):
            bad += [f"{n.lineno}: import {a.name}" for a in n.names if a.name not in IMPACKET]
        elif isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute):
            name = n.func.attr
            if WRITES.match(name):
                bad.append(f"{n.lineno}: .{name}()")
            kw = {k.arg: k.value for k in n.keywords}
            if name == "Connection" and getattr(n.func.value, "id", "") == "ldap3" and \
                    not (isinstance(kw.get("read_only"), ast.Constant) and kw["read_only"].value is True):
                bad.append(f"{n.lineno}: ldap3.Connection without read_only=True")
            if name == "openFile":
                names = {x.id for k in ("desiredAccess", "creationDisposition") if k in kw for x in ast.walk(kw[k]) if isinstance(x, ast.Name)}
                if names != {"FILE_READ_DATA", "FILE_READ_ATTRIBUTES", "FILE_OPEN"}:
                    bad.append(f"{n.lineno}: openFile with {sorted(names) or 'the default access (read and write)'}")
        elif isinstance(n, (ast.List, ast.Tuple)):
            words = [x.value if isinstance(x, ast.Constant) and isinstance(x.value, str) else
                     "".join(str(v.value) if isinstance(v, ast.Constant) else "?" for v in x.values) if isinstance(x, ast.JoinedStr) else ""
                     for x in n.elts]
            if words and words[0] in ("smbclient", "rpcclient") and "-c" in words:
                cmd = words[words.index("-c") + 1]
                if not (SMBCLIENT.match(cmd) and ";" not in cmd if words[0] == "smbclient" else re.fullmatch(r"queryuser \w+", cmd)):
                    bad.append(f"{n.lineno}: {words[0]} -c {cmd}")
            if any(x in ("smb", "ldap") for x in words[1:2]):
                bad += [f"{n.lineno}: NetExec {x}" for x in words if x in OPTIONS]
                if "--shares" in words and "--no-write-check" not in words:
                    bad.append(f"{n.lineno}: NetExec --shares without --no-write-check")
    return bad


# --- fakes ----------------------------------------------------------------------------------------------------------
NOW = datetime.now(timezone.utc)


def _ft(days: int) -> bytes:
    return str(int(((NOW - timedelta(days=days)).timestamp()) * 1e7) + 116444736000000000).encode()


def _e(dn, **at):
    return {"type": "searchResEntry", "dn": f"{dn},DC=corp,DC=local",
            "raw_attributes": {k.replace("__", "-"): [x if isinstance(x, bytes) else str(x).encode() for x in (v if isinstance(v, list) else [v])]
                               for k, v in at.items()}}


DIRECTORY = {
    "domain": [_e("", ms__DS__MachineAccountQuota=0, minPwdLength=7, lockoutThreshold=0, pwdProperties=1, pwdHistoryLength=24)],
    "krbtgt": [_e("CN=krbtgt", pwdLastSet=_ft(10))],
    "asrep": [_e("CN=old app", sAMAccountName="svc_old")],
    "weakflags": [_e("CN=k", sAMAccountName="kiosk", userAccountControl=512 + 32), _e("CN=s", sAMAccountName="svc_des", userAccountControl=512 + 2097152 + 128)],
    "texts": [_e("CN=a", sAMAccountName="svc_scan", description=f"Scanner, Passwort: {PW}-desc"),
              _e("CN=b", sAMAccountName="PC-7$", info=f"local admin pw {PW}-info"),
              _e("CN=c", sAMAccountName="m.muster", description="Passwort läuft nie ab, siehe KeePass")],
    "laps": [_e("CN=PC-1", dNSHostName="pc-1.corp.local", operatingSystem="Windows 11 Pro", lastLogonTimestamp=_ft(3), msLAPS__PasswordExpirationTime=_ft(-20)),
             _e("CN=PC-2", dNSHostName="pc-2.corp.local", operatingSystem="Windows 10 Pro", lastLogonTimestamp=_ft(3), ms__Mcs__AdmPwdExpirationTime=_ft(-20)),
             _e("CN=PC-3", dNSHostName="pc-3.corp.local", operatingSystem="Windows 11 Pro", lastLogonTimestamp=_ft(3), userCertificate=b"\x30\x82"),
             _e("CN=PC-4", dNSHostName="pc-4.corp.local", operatingSystem="Windows 11 Pro", lastLogonTimestamp=_ft(3)),
             _e("CN=PC-5", dNSHostName="pc-5.corp.local", operatingSystem="Windows 7", lastLogonTimestamp=_ft(400)),
             _e("CN=CLU", dNSHostName="clu.corp.local", operatingSystem="Windows Server 2022", lastLogonTimestamp=_ft(3),
                servicePrincipalName=["MSClusterVirtualServer/clu"])],
    "groups": [_e("CN=Domain Admins", primaryGroupToken=512), _e("CN=Protected Users", primaryGroupToken=525)],
    "admins": [_e("CN=1", sAMAccountName="adm-ok", userAccountControl=512, memberOf="CN=Domain Admins,DC=corp,DC=local", pwdLastSet=_ft(30), lastLogonTimestamp=_ft(5)),
               _e("CN=2", sAMAccountName="adm-old", userAccountControl=512, memberOf="CN=Domain Admins,DC=corp,DC=local", pwdLastSet=_ft(900), lastLogonTimestamp=_ft(5)),
               _e("CN=3", sAMAccountName="adm-idle", userAccountControl=512, memberOf="CN=Domain Admins,DC=corp,DC=local", pwdLastSet=_ft(30), whenCreated="20200101000000.0Z")],
    "gpos": [_e(f"CN={GUID},CN=Policies", cn=GUID, displayName="Client (old) admin", flags=0)],
}


class FakeLdap:
    """Stands in for ldap3.Connection: answers searches from DIRECTORY, anything else is an error."""
    opened: list = []
    asked: list = []
    refuse = ""

    def __init__(self, server, **kw):
        FakeLdap.opened.append(kw)
        self.result, self.socket = {}, None
        self.server = types.SimpleNamespace(info=types.SimpleNamespace(other={"defaultNamingContext": ["DC=corp,DC=local"]}))
        self.extend = types.SimpleNamespace(standard=types.SimpleNamespace(paged_search=self._search))

    def _search(self, base, flt, attributes=(), **kw):
        FakeLdap.asked.append((flt, list(attributes)))
        name = next((k for k, v in C.LDAP_QUERIES.items() if v[0] == flt), None)
        self.result = {"result": 51, "description": "busy"} if name and name == self.refuse else {"result": 0, "description": "success"}
        return iter([] if self.result["result"] else DIRECTORY.get(name, []))

    def open(self):
        pass

    def unbind(self):
        pass

    def __getattr__(self, name):
        raise AssertionError(f"LDAP call {name} is not a search")


TREE = {
    f"Policies\\{GUID}\\Machine\\Preferences\\Groups\\Groups.xml":
        f'<?xml version="1.0"?><Groups><User name="Administrator" changed="2012-03-04 10:00:00"><Properties action="U" cpassword="{CPW}" '
        'userName="Administrator (built-in)"/></User><User name="x"><Properties cpassword="" userName="nobody"/></User></Groups>',
    f"Policies\\{GUID}\\User\\Preferences\\Drives\\Drives.xml": f'<Drives><Drive><Properties cpassword="{CPW}" userName="corp\\svc_map"></Drive',
    f"Policies\\{GUID}\\GPT.INI": "[General]\r\nVersion=3\r\n",
    "scripts\\map_drives.bat": f"@echo off\r\nnet use Y: /delete\r\nnet use Z: \\\\10.1.2.3\\daten /user:svc_backup {PW}-bat & echo {PW}-behind\r\n"
                               "call \\\\srv02\\deploy\\inst.cmd\r\n",
    "scripts\\sub\\setup.ps1": f'$p = ConvertTo-SecureString "{PW}-ps1" -AsPlainText -Force\r\n$password = Read-Host "Passwort"\r\n',
    "scripts\\app.ini": f"[db]\r\nPassword={PW}-ini\r\nMinPasswordLength=8\r\n",
    "scripts\\clean.cmd": "net use Z: \\\\srv01\\daten %PW%\r\nset /p PW=Passwort:\r\n",
    "scripts\\tool.exe": f"password={PW}-exe",
}


class FakeSmb:
    """impacket's SMBConnection as far as reading goes. Any other call – above all one that writes – is an error."""
    calls: list = []
    tree = TREE
    fail: dict = {}

    def __init__(self, *a, **kw):
        self._open = {}

    def login(self, *a):
        pass

    def close(self):
        pass

    def connectTree(self, share):
        assert share == "SYSVOL"
        return 1

    def _err(self, path):
        for k, v in self.fail.items():
            if path.lower().endswith(k.lower()):
                raise OSError(v)

    def listPath(self, share, path):
        FakeSmb.calls.append(("list", path))
        assert path.startswith(DOM) and path.endswith("\\*"), path
        folder = path[len(DOM):-2].strip("\\")
        self._err(folder or "?")
        out = {}
        for p, text in self.tree.items():
            if not folder or p.startswith(folder + "\\"):
                name, _, rest = p[len(folder) + 1 if folder else 0:].partition("\\")
                out[name] = (bool(rest), len(text.encode()))
        return [types.SimpleNamespace(get_longname=lambda n=n: n, get_attributes=lambda d=d: 16 if d else 32, is_directory=lambda d=d: d,
                                      get_filesize=lambda s=s: s, get_mtime_epoch=lambda: 1615500000)
                for n, (d, s) in {".": (True, 0), "..": (True, 0), **out}.items()]

    def openFile(self, tree, path, desiredAccess=3, shareMode=1, creationOption=0, creationDisposition=0):
        FakeSmb.calls.append(("open", path, desiredAccess, creationDisposition, shareMode))
        self._err(path)
        self._open[7] = self.tree[path[len(DOM) + 1:]].encode()
        return 7

    def readFile(self, tree, fid, offset=0, bytesToRead=0):
        return self._open[fid][offset:offset + bytesToRead]

    def closeFile(self, tree, fid):
        self._open.pop(fid)

    def __getattr__(self, name):
        raise AssertionError(f"SMB call {name} is not allowed")


@contextlib.contextmanager
def patched(pairs: dict):
    old = {k: getattr(*k) for k in pairs}
    try:
        for (o, n), v in pairs.items():
            setattr(o, n, v)
        yield
    finally:
        for (o, n), v in old.items():
            setattr(o, n, v)


_watch: dict = {"on": False, "writes": []}


def _audit(event, args):
    if _watch["on"] and event == "open" and isinstance(args[2], int) and args[2] & 3:       # O_WRONLY / O_RDWR
        _watch["writes"].append(str(args[0]))


def whole_run(tmp: Path) -> tuple[dict, str]:
    """`run --only ldap` against the fakes, with the passwords above -> (result, everything it printed)"""
    import ldap3
    from impacket import smbconnection
    cfg = yaml.safe_load((ROOT / "config" / "scope.example.yaml").read_text(encoding="utf-8"))
    (tmp / "out").mkdir(mode=0o700, exist_ok=True, parents=True)
    cfg.update(output_dir=str(tmp / "out"), catalog=str(ROOT / "catalog" / "findings.yaml"))
    cfg["scope"] = {"include": ["10.70.0.0/24"], "exclude": []}
    cfg["ad"].update(dc_ip="10.70.0.10", domain=DOM, ldap_insecure=True)
    cfg["ad"].pop("ldaps_ca", None)
    a = types.SimpleNamespace(profile="full", only=["ldap"], target=["10.70.0.10"], checks=None, label=None, force=True, max_rate=None,
                              timing=None, verbose=True)
    out = io.StringIO()
    FakeLdap.opened, FakeLdap.asked, FakeSmb.calls = [], [], []
    with patched({(ldap3, "Connection"): FakeLdap, (C, "ntlm_bind_with_cbt"): lambda *x: True, (smbconnection, "SMBConnection"): FakeSmb,
                  (C, "creds_gate"): lambda *x: {"ok": True}, (C, "sysvol_lmcompat"): lambda r, c, k, s: s, (C, "wsl_nat_mode"): lambda *x: "test",
                  (C, "tool_path"): lambda n: f"/usr/bin/{n}", (C, "nxc_bin"): lambda: None,
                  (N, "output_unprotected"): lambda c: False, (N, "central_log"): lambda *x: None, (N, "auth_plan"): lambda *x: (True, "", []),
                  (N, "load_creds"): lambda c: {"AUDIT_USER": "svc", "AUDIT_PASS": "pw-12345678"}}), \
            contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        rc = N.cmd_run(copy.deepcopy(cfg), a)
    run = sorted((tmp / "out" / "runs").glob("*/result.json"))
    assert rc == 0 and run, out.getvalue()[-2000:]
    return json.loads(run[-1].read_text()), out.getvalue()


def smb_server(folder: Path):
    """impacket's own SMB server on 127.0.0.1 with a share where everything may be written -> (port, stop)"""
    from impacket import smbserver
    s = smbserver.SimpleSMBServer(listenAddress="127.0.0.1", listenPort=0)
    s.addShare("SYSVOL", str(folder), readOnly="no")
    s.setSMB2Support(True)
    s.setLogFile("/dev/null")
    srv = s._SimpleSMBServer__server
    srv.daemon_threads, srv.block_on_close = True, False
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv.server_address[1], srv.shutdown


def snapshot(folder: Path) -> dict:
    return {str(p.relative_to(folder)): (p.stat().st_mtime_ns, p.stat().st_mode, p.is_file() and hashlib.sha256(p.read_bytes()).hexdigest())
            for p in sorted(folder.rglob("*"))}


def run_all() -> int:
    fails = 0

    def ok(cond, text):
        nonlocal fails
        fails += not cond
        print(f"[{'ok ' if cond else 'FAIL'}] {text}")

    # 1. code
    bad = {p.name: b for p in sorted((ROOT / "scripts").glob("*.py")) if (b := writes_in(p.read_text(encoding="utf-8")))}
    for p in (ROOT / "scripts").glob("*.py"):             # every connection also gets n8watch's own lock
        src = p.read_text(encoding="utf-8")
        if src.count("ldap3.Connection(") != len(re.findall(r"^\s+(?:C\.)?refuse_ldap_writes\(", src, re.M)):
            bad.setdefault(p.name, []).append("ldap3.Connection without refuse_ldap_writes")
    ok(not bad, f"read only: no call in scripts/ that writes to AD, a share or a service {bad or ''}")
    probes = ["import ldap3\nldap3.Connection(s, user=u)", "conn.modify(dn, {})", "conn.extend.microsoft.modify_password(dn, 'x')", "c.putFile('S', 'x', f)",
              "c.openFile(t, p)", "c.openFile(t, p, desiredAccess=FILE_READ_DATA | FILE_WRITE_DATA, creationDisposition=FILE_OPEN)",
              "from impacket.dcerpc.v5 import samr", "samr.hSamrSetInformationUser2(d)", "x = ['smbclient', s, '-c', 'del a.txt']",
              "x = ['smbclient', s, '-c', 'get \"a\" \"b\"; put c']", "x = [nxc, 'smb', h, '--shares']", "x = [nxc, 'smb', h, '-x', 'whoami']"]
    ok(all(writes_in(p) for p in probes), "read only: the check of the code recognises writing calls "
       f"{[p for p in probes if not writes_in(p)] or ''}")

    # 2. LDAP
    import ldap3
    refused = []
    for call in (lambda c: c.add("CN=x", "user"), lambda c: c.modify("CN=x", {"description": [(ldap3.MODIFY_REPLACE, ["x"])]}),
                 lambda c: c.delete("CN=x"), lambda c: c.modify_dn("CN=x", "CN=y"),
                 lambda c: c.extend.microsoft.modify_password("CN=x", "new"), lambda c: c.extend.standard.modify_password("CN=x", "a", "b")):
        c = ldap3.Connection(ldap3.Server("127.0.0.1", port=1), read_only=True, client_strategy=ldap3.MOCK_SYNC)
        C.refuse_ldap_writes(c)
        c.bind()
        try:
            call(c)
            refused.append(False)
        except C.ReadOnlyError:
            refused.append(True)
    ok(refused == [True] * 6, "LDAP: a connection of n8watch refuses add, modify, delete, rename and password changes")

    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        # 4. a whole run with passwords in every place (2. and 3. are looked at on the way)
        d, printed = whole_run(tmp)
        F = {f["id"]: f for f in d["findings"]}
        ok(len(FakeLdap.opened) == 1 and FakeLdap.opened[0].get("read_only") is True and len(FakeLdap.asked) >= 12,
           "LDAP: one read-only connection, only searches")
        attrs = {a.lower() for _f, at in FakeLdap.asked for a in at}
        ok(not attrs & {"ms-mcs-admpwd", "mslaps-password", "mslaps-encryptedpassword", "unicodepwd", "userpassword", "msds-managedpassword", "*"},
           "LDAP: no attribute that holds a password is requested, for LAPS only the expiry date")
        opens = [c for c in FakeSmb.calls if c[0] == "open"]
        ok(opens and all(c[2] == 0x81 and c[3] == 1 and c[4] == 7 for c in opens) and not any("tool.exe" in c[1] for c in opens),
           "SYSVOL: files are only opened for reading, never created, and stay usable for others")
        st = {k: F[f"NWATCH-{k}"]["status"] for k in ("055", "056", "057", "058", "059", "060", "061", "062", "063")}
        ok(st == {"055": "OPEN", "056": "REVIEW", "057": "OPEN", "058": "OPEN", "059": "REVIEW", "060": "OPEN", "061": "OPEN", "062": "OPEN", "063": "OPEN"},
           f"AD checks: all nine evaluated {st}")
        A = {k: F[f"NWATCH-{k}"]["affected"] for k in st}
        ok(len(A["055"]) == 2 and any("GPO Client [old] admin: account Administrator [built-in] (changed 2012-03-04)" in x for x in A["055"])
           and any("account ?" in x or "svc_map" in x for x in A["055"]), f"NWATCH-055: GPO, account and date; broken XML still counts, empty field not {A['055']}")
        ok(len(A["056"]) == 3 and "SYSVOL: NETLOGON\\map_drives.bat: net use Z: \\\\10.1.2.3\\daten /user:svc_backup ******** "
           "(line 3, almost certain, account svc_backup, changed 2021-03-11)" in A["056"] and "\\\\srv02\\deploy\\inst.cmd" in F["NWATCH-056"]["note"],
           f"NWATCH-056: masked line with account; variables, prompts and settings are no hits {A['056']}")
        ok(A["058"] == ["AD: kiosk (password not required)", "AD: svc_des (password stored with reversible encryption, Kerberos with DES only)"]
           and A["057"] == ["AD: svc_old"], "NWATCH-057/058: pre-authentication and weak flags")
        ok(A["059"] == ["AD: PC-7$ (possible password in info)", "AD: svc_scan (possible password in description)"], f"NWATCH-059: only account and field {A['059']}")
        ok([x.split(" (")[0] for x in A["060"]] == ["AD: pc-3.corp.local", "AD: pc-4.corp.local"] and "check Entra ID" in A["060"][0]
           and "2 of 4" in F["NWATCH-060"]["note"], f"NWATCH-060: old and new LAPS count, hybrid joined points to Entra ID, unused computers and clusters left out {A['060']}")
        only_hybrid = copy.deepcopy(d["ldap"])
        only_hybrid["laps"]["computers"] = [c for c in only_hybrid["laps"]["computers"] if "pc-4" not in c["name"]]
        ok(next(f for f in checks._ad_accounts(only_hybrid, {"ad": {}}) if f["id"] == "NWATCH-060")["status"] == "REVIEW",
           "NWATCH-060: only hybrid joined computers without LAPS in AD – review, not open")
        ok([x.split(" (")[0] for x in A["061"]] == ["AD: adm-idle", "AD: adm-old"] and "never logged on" in A["061"][0], f"NWATCH-061: idle and old admin accounts {A['061']}")
        def policy(**v):
            pol = {**d["ldap"], "pw_policy": {"min_length": 14, "lockout": 10, "properties": 1, "history": 24, **v}}
            return {f["id"][-3:]: f["status"] for f in checks._ad_accounts(pol, {"ad": {}}) if f["id"] in ("NWATCH-062", "NWATCH-063")}
        ok(A["062"] == ["minimum password length 7, at least 12 expected"] and A["063"] == ["no account lockout after wrong passwords"]
           and policy() == {"062": "RESOLVED", "063": "RESOLVED"} and policy(lockout=0) == {"062": "RESOLVED", "063": "OPEN"}
           and policy(min_length=7) == {"062": "OPEN", "063": "RESOLVED"} and policy(lockout=None) == {"062": "RESOLVED", "063": "ERROR"},
           f"NWATCH-062/063: password rules and account lockout are judged apart {A['062']} {A['063']}")

        files = [p for p in tmp.rglob("*") if p.is_file()]
        html = report.render(d, yaml.safe_load((ROOT / "catalog" / "findings.yaml").read_text(encoding="utf-8")), None, [d], {"ad": {}})
        blob = {str(p.relative_to(tmp)): p.read_bytes() for p in files} | {"output": printed.encode(), "report": html.encode()}
        leaks = [n for n, b in blob.items() for enc in ("utf-8", "utf-16-le") if PW.encode(enc) in b or CPW.encode(enc) in b]
        ok(len(files) >= 3 and "map_drives.bat" in html and not leaks,
           f"passwords: none in result, report, log, raw data or output ({len(blob)} looked at) {leaks or ''}")

        # nothing of a file may reach the disk of the scanner, not even for a moment
        sys.addaudithook(_audit)
        r = C.Runner(tmp, log=lambda *_: None)
        from impacket import smbconnection
        cfg = {"ad": {"dc_ip": "127.0.0.1", "domain": DOM}}
        creds = {"AUDIT_USER": "svc", "AUDIT_PASS": "pw-12345678"}

        def go(conn=FakeSmb):
            with patched({(smbconnection, "SMBConnection"): conn}):
                return C.sysvol_passwords(r, cfg, creds, None)
        _watch["on"] = True
        go()
        _watch["on"] = False
        ok(not _watch["writes"], f"SYSVOL: the scanner writes no file while reading {_watch['writes'] or ''}")

        # an incomplete search is no all-clear and closes nothing
        ev = lambda s: {f["id"]: f for f in checks._sysvol_passwords(s, "")}  # noqa: E731
        with patched({(FakeSmb, "tree"): {"scripts\\a.bat": "echo hi", f"Policies\\{GUID}\\x.txt": ""}}):
            clean = ev(go())
            with patched({(FakeSmb, "fail"): {"a.bat": "STATUS_ACCESS_DENIED"}}):
                denied = ev(go())
            with patched({(FakeSmb, "fail"): {"a.bat": "Connection reset by peer"}}):
                lost = ev(go())
            with patched({(V, "MAX_FILES"): 0}):
                part = go()
        ok([clean[x]["status"] for x in ("NWATCH-055", "NWATCH-056")] == ["RESOLVED"] * 2 and denied["NWATCH-056"]["status"] == "REVIEW"
           and denied["NWATCH-055"]["status"] == "RESOLVED" and lost["NWATCH-056"]["status"] == "ERROR"
           and ev(part)["NWATCH-056"]["status"] == "REVIEW" and not changes.ad_checked({"sysvol": part}, "NWATCH-056")
           and changes.ad_checked({"sysvol": {"complete": True}}, "NWATCH-056"),
           "SYSVOL: unreadable file → review, connection lost → error, search cut short closes nothing")

        # a file that was found and then could not be read again: its entry stays open
        one = {"scripts\\a.bat": "net use x: \\\\s\\y /user:adm Pw-1234x", f"Policies\\{GUID}\\Machine\\Preferences\\Groups\\Groups.xml": f'<Groups><Properties cpassword="{CPW}" userName="adm"/></Groups>'}
        run_ = lambda s: {"sysvol": s, "findings": checks._sysvol_passwords(s, "")}  # noqa: E731
        fixed = lambda cur, prev: sum(len(x["fix"]) for x in changes.compare(cur, prev)["rows"])  # noqa: E731
        with patched({(FakeSmb, "tree"): one}):
            found = run_(go())
            with patched({(V, "MAX_FILE"): 10}):
                big = run_(go())
            with patched({(FakeSmb, "fail"): {"a.bat": "STATUS_SHARING_VIOLATION", GUID: "STATUS_ACCESS_DENIED"}}):
                locked = run_(go())
        with patched({(FakeSmb, "tree"): {"scripts\\b.bat": "echo hi"}}):
            gone = run_(go())
        ok([len(f["affected"]) for f in found["findings"]] == [1, 1] and fixed(big, found) == fixed(locked, found) == 0 and fixed(gone, found) == 2
           and all(f["status"] == "REVIEW" for x in (big, locked) for f in x["findings"]) and len(locked["findings"][1]["affected"]) == 2,
           "SYSVOL: a locked, unreadable or too large file closes nothing and is listed, a deleted one closes its entry")

        # a second secret on the line of a password is masked too
        s2 = "Zw3ites-Geheimnis"
        lines = [("bat", f"call login.bat adm {s2} /password:Pw-1234x"), ("bat", f"tool http://adm:{s2}@host/ --password=Pw-1234x"), ("bat", f"set KEY={s2} PASSWORD=Pw-1234x"),
                 ("ps1", f'Connect-X -ClientSecret "{s2}" -Password "Pw-1234x"'), ("ps1", f'login("adm","{s2}",$pw="Pw-1234x")'), ("vbs", f'Login "adm", "{s2}", Password:="Pw-1234x"'),
                 ("txt", f"{s2} Passwort: Pw-1234x"), ("txt", f"Zugang admin / {s2} Passwort: Pw-1234x"), ("bat", f"mysql -uroot -p{s2} --password=Pw-1234x"),
                 ("bat", f'x "ab&cd {s2}" /password:Pw-1234x'), ("xml", f'<add key="x" value="{s2}" password="Pw-1234x"/>'), ("ps1", f'-Username {s2}! -Password "{s2}!"')]
        got = [V.scan_text(t, x) for x, t in lines]
        ok(all(got) and not any("Zw3" in repr(g) or "Geheimnis" in repr(g) or "Pw-1234x" in repr(g) for g in got),
           f"NWATCH-056: every other value in front of the password is masked too {[t for (_x, t), g in zip(lines, got) if not g or 'Zw3' in repr(g) or 'Geheimnis' in repr(g)] or ''}")
        ok([V.scan_text(t, x)[0]["text"] for x, t in (("bat", "schtasks /create /ru corp\\svc /rp Pw-1234x /tn y"), ("config", '<add name="DbPassword" value="Pw-1234x"/>'),
                                                      ("bat", r"reg add HKLM\x /v DefaultPassword /d Pw-1234x"))]
           == ["schtasks /create /ru corp\\svc /rp ********", 'add name="DbPassword" value= ********', "reg add ******** /v DefaultPassword /d ********"],
           "NWATCH-056: command, options, account and the name of the setting stay readable")

        # the DC refuses a query: an error, never an empty list
        for q, bad_ in (("asrep", {"NWATCH-057"}), ("laps", {"NWATCH-060"}), ("spn", {f"NWATCH-{n:03d}" for n in range(57, 64)})):
            with patched({(FakeLdap, "refuse"): q}):
                x, _o = whole_run(tmp / q)
            st_ = {f["id"]: f["status"] for f in x["findings"]}
            ok({k for k in st_ if "NWATCH-057" <= k <= "NWATCH-063" and st_[k] in ("ERROR", "NOT_CHECKED")} == bad_ and st_["NWATCH-013"] == ("RESOLVED" if q != "spn" else st_["NWATCH-013"])
               and (q != "spn" or st_["NWATCH-013"] in ("ERROR", "NOT_CHECKED")), f"LDAP: query {q} refused by the DC → no result instead of an all-clear")

        # a mark or a comparison follows the masked line, not its position; an address in it is not a device
        k = lambda e: changes._key(e, {"10.1.2.3": "FS01"})  # noqa: E731
        e1 = A["056"][0] if "map_drives" in A["056"][0] else next(x for x in A["056"] if "map_drives" in x)
        ok(k(e1).startswith("x:sysvol: netlogon\\map_drives.bat") and k(e1) == k(e1.replace("line 3", "line 9")) and k(e1) != k(e1.replace("svc_backup *", "other *"))
           and changes.entry_ip(e1) == "", "SYSVOL: an entry stays the same when lines move, and is a new one when the command changes")

        # 3. a real SMB server with a share where writing is allowed
        share = tmp / "share"
        for p, text in TREE.items():
            f = share / DOM / p.replace("\\", "/")
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text(text, encoding="utf-8")
        before = snapshot(share)
        port, stop = smb_server(share)
        real = smbconnection.SMBConnection
        try:
            res = go(lambda name, host, timeout=20: real(name, host, sess_port=port, timeout=timeout))
            probe = real("127.0.0.1", "127.0.0.1", sess_port=port, timeout=20)       # proof: here writing would have worked
            probe.login("svc", "pw-12345678", DOM)
            after = snapshot(share)
            probe.putFile("SYSVOL", "probe.txt", io.BytesIO(b"x").read)
            wrote = (share / "probe.txt").exists()
            probe.close()
        finally:
            stop()
        ok(not res.get("error") and len(res["gpp"]) == 2 and len(res["scripts"]) == 3, f"SMB server: search over the network finds the same {res.get('error') or ''}")
        ok(after == before and wrote, "SMB server: the share is unchanged after the search, although the account could have written")
    return fails


if __name__ == "__main__":
    n = run_all()
    print("Result:", "PASSED" if not n else f"{n} failures")
    sys.exit(1 if n else 0)
