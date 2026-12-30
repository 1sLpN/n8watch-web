#!/usr/bin/env python3
"""n8watch – recurring internal network audit (Kali Linux).

  sudo ./n8watch.py preflight                 check tools, permissions, configuration
  sudo ./n8watch.py check-creds               one test logon of the audit account (checks user/password)
  sudo ./n8watch.py run --profile full        all checks (respects the time windows, --force overrides)
  sudo ./n8watch.py run --profile discovery   host discovery + top 100 ports
  sudo ./n8watch.py run --only tcp --target 10.70.0.10   single step against a single target (test run)
  sudo ./n8watch.py report [--days 7]         weekly report (HTML) from the last runs
  sudo ./n8watch.py report --run all --reevaluate   re-evaluate all stored runs with the current checks
       ./n8watch.py status                    show the last runs
       ./n8watch.py compare --finding ID --list hosts.txt   compare with a reference list (validation)
  sudo ./n8watch.py install-schedule          create systemd timers from schedule.*

Configuration: --config (default /etc/n8watch/scope.yaml)
"""
from __future__ import annotations

import argparse
import fcntl
import ipaddress
import json
import time
import os
import shutil
import socket
import subprocess
import sys
from datetime import datetime, timedelta
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
SKILL_ROOT = HERE.parent
sys.path.insert(0, str(HERE))

import collectors as C
import passive as P  # noqa: E402
import trust  # noqa: E402
from ui import UI  # noqa: E402
import checks  # noqa: E402
import evidence  # noqa: E402
import report  # noqa: E402
import inventory  # noqa: E402
import selection  # noqa: E402

DEFAULT_CFG = "/etc/n8watch/scope.yaml"
LEGACY_CFG = "/etc/nightwatch/scope.yaml"          # installations before the rename (nightwatch -> n8watch)
LEGACY_OUT = "/var/lib/nightwatch"


# ---------------------------------------------------------------------------
def load_cfg(path: str) -> dict:
    with open(path, encoding="utf-8") as fh:
        cfg = yaml.safe_load(fh)
    # configs of older versions used German keys – still accepted
    for old, new in (("projekt", "project"), ("auftraggeber", "client"), ("katalog", "catalog")):
        if old in cfg and new not in cfg:
            cfg[new] = cfg.pop(old)
    if str(cfg.get("catalog", "")).startswith("katalog/"):
        cfg["catalog"] = "catalog/" + str(cfg["catalog"])[len("katalog/"):]
    import config_schema
    errs = config_schema.validate(cfg)
    if errs:
        raise config_schema.ConfigError(f"[-] configuration {path} refused:\n" + "\n".join("    " + e for e in errs[:30]))
    cfg.setdefault("scan", {})
    cfg.setdefault("ad", {})
    cfg.setdefault("checks", {})
    if "output_dir" not in cfg:                       # old installation: keep using the existing runs
        cfg["output_dir"] = LEGACY_OUT if (Path(LEGACY_OUT).is_dir() and not Path("/var/lib/n8watch").exists()) \
            else "/var/lib/n8watch"
    af = cfg["ad"].get("auth_scope_file")
    if af:                       # allowlist file: one IP/network per line, '#' comments; protected like the credentials
        cfg["ad"]["auth_scope"] = list(cfg["ad"].get("auth_scope") or []) + read_allowlist(af)
    for net in cfg["scope"]["include"] + (cfg["scope"].get("exclude") or []) + list(cfg["ad"].get("auth_scope") or []):
        ipaddress.ip_network(net, strict=False)  # raises on typos
    dc = cfg["ad"].get("dc_ip")
    if dc and not C.in_scope(str(dc), cfg["scope"]["include"], cfg["scope"].get("exclude") or []):
        raise SystemExit(f"[-] ad.dc_ip {dc} is outside the scope or excluded – n8watch does not contact it. "
                         "Add it to scope.include or fix ad.dc_ip.")
    return cfg


def read_allowlist(path: str) -> list[str]:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError as e:
        raise SystemExit(f"[-] ad.auth_scope_file {path}: {e.strerror} (no symlinks)")
    st = os.fstat(fd)
    if os.geteuid() == 0 and (st.st_uid != 0 or st.st_mode & 0o022):
        os.close(fd)
        raise SystemExit(f"[-] ad.auth_scope_file {path}: must belong to root and not be writable by others")
    with os.fdopen(fd, encoding="utf-8") as fh:
        return [ln.split("#", 1)[0].strip() for ln in fh if ln.split("#", 1)[0].strip()]


class CredsError(SystemExit):
    pass


def load_creds(cfg: dict) -> dict:
    """Audit account from ad.credentials_file. Refused (no scan with credentials) if the file is a symlink, not a
    regular file, not owned by the user running n8watch (root) or readable/writable by anyone else."""
    path = cfg["ad"].get("credentials_file")
    creds = {}
    if path and os.path.lexists(path):
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        except OSError as e:
            raise CredsError(f"[-] {path}: {e.strerror} (symlinks are not accepted) – scan stopped")
        st = os.fstat(fd)
        why = ("not a regular file" if not __import__("stat").S_ISREG(st.st_mode) else
               f"owned by uid {st.st_uid}, not by uid {os.geteuid()}" if st.st_uid != os.geteuid() else
               f"permissions {oct(st.st_mode & 0o777)} – others can read or change it" if st.st_mode & 0o077 else "")
        if why:
            os.close(fd)
            raise CredsError(f"[-] {path}: {why}. Fix: sudo chown root:root {path} && sudo chmod 600 {path} – scan stopped")
        for line in os.fdopen(fd, encoding="utf-8"):
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                creds[k.strip()] = v.strip().strip('"').strip("'")
    return creds


def load_catalog(cfg: dict) -> dict:
    """Finding catalogue (IDs, titles, order) – no results."""
    b = cfg.get("catalog") or "catalog/findings.yaml"
    p = Path(b)
    if not p.is_absolute():
        p = SKILL_ROOT / p
    if not p.exists():
        return {"findings": []}
    return yaml.safe_load(open(p, encoding="utf-8"))


def in_window(cfg: dict) -> bool:
    wins = cfg.get("schedule", {}).get("windows") or []
    if not wins:
        return True
    now = datetime.now().strftime("%H:%M")
    for start, end in wins:
        if start <= end and start <= now <= end:
            return True
        if start > end and (now >= start or now <= end):
            return True
    return False


def runs_dir(cfg: dict) -> Path:
    p = Path(cfg["output_dir"]) / "runs"
    p.mkdir(parents=True, exist_ok=True)
    return p


def list_runs(cfg: dict, profile: str | None = None) -> list[dict]:
    res = []
    for d in sorted(runs_dir(cfg).iterdir()):
        f = d / "result.json"
        if f.exists():
            r = C.load_json_limited(f, max_bytes=256 * 1024 * 1024, max_depth=64, expect=(dict,))
            if r is None:
                continue
            if profile is None or r.get("profile") == profile:
                r["_dir"] = str(d)
                res.append(r)
    return res


def write_list(path: Path, items) -> Path:
    C.write_private(path, "".join(f"{i}\n" for i in items))
    return path


# ---------------------------------------------------------------------------
def cmd_check_creds(cfg: dict, args) -> int:
    """Exactly one logon of the audit account at the DC (SMB via NetExec, otherwise LDAP) – checks user and password."""
    creds = load_creds(cfg)
    user, pw = creds.get("AUDIT_USER", ""), creds.get("AUDIT_PASS", "")
    dc, dom = cfg["ad"].get("dc_ip"), cfg["ad"].get("domain", "")
    if not (user and pw and dc):
        print("[-] AUDIT_USER/AUDIT_PASS or ad.dc_ip missing")
        return 1
    nxc = C.nxc_bin()
    if nxc:
        # SMB logon: independent of LDAP signing/channel binding; the password is masked in the output
        print(f"[*] One logon attempt via SMB: {dom}\\{user} at DC {dc}")
        import tempfile
        rt = C.make_runtime(cfg, prefix="chk-")             # tmpfs, removed below – no credentials in ~/.nxc
        try:
            home = str(rt)
            pf = C.secret_file(rt, pw)                       # the password never goes on the command line (ps)
            p = subprocess.run([nxc, "smb", dc, "-u", user, "-p", str(pf), "-d", dom], capture_output=True, text=True,
                               env=C.tool_env({"HOME": home}), timeout=120, start_new_session=True)
        except subprocess.TimeoutExpired:
            print("[-] NetExec did not answer within 120 s")
            return 1
        finally:
            shutil.rmtree(rt, ignore_errors=True)
        out = C.ANSI.sub("", (p.stdout or "") + (p.stderr or "")).replace(pw, "********")
        line = next((l.strip() for l in out.splitlines() if "[+]" in l or "[-]" in l), out.strip()[-200:])
        if "[+]" in line and "(Guest)" not in line:
            print(f"[+] Logon successful\n    {line}")
            return 0
        print(f"[-] Logon failed\n    {line}")
        print("    STATUS_LOGON_FAILURE = wrong user/password · STATUS_ACCOUNT_LOCKED_OUT = locked out")
        return 1
    try:
        import ldap3
    except ImportError:
        print("[-] python3-ldap3 missing (apt install python3-ldap3)")
        return 1
    netbios = dom.split(".")[0].upper()
    mode, why = C.ldap_transport(cfg)                        # the same rules as for the scan
    if mode == "refused":
        print(f"[-] {why}\n    Or install NetExec (apt install netexec): then the logon is tested via SMB.")
        return 1
    print(f"[*] One logon attempt: {netbios}\\{user} at DC {dc} ({why})")
    last = ""
    try:
        import ssl
        ca = cfg["ad"].get("ldaps_ca")
        tls = ldap3.Tls(validate=ssl.CERT_REQUIRED, ca_certs_file=ca, valid_names=[cfg["ad"]["dc_name"]],
                        version=ssl.PROTOCOL_TLS_CLIENT) if ca else None
        srv = ldap3.Server(dc, port=636 if mode == "ldaps" else 389, use_ssl=mode == "ldaps", tls=tls, connect_timeout=10)
        c = ldap3.Connection(srv, user=f"{netbios}\\{user}", password=pw, authentication=ldap3.NTLM,
                             auto_bind=False, receive_timeout=30, read_only=True)
        C.refuse_ldap_writes(c)
        c.open()
        if mode == "starttls" and not c.start_tls():
            raise RuntimeError(f"StartTLS failed: {c.result.get('description')}")
        der = c.socket.getpeercert(binary_form=True) if mode in ("ldaps", "starttls") else None
        if C.ntlm_bind_with_cbt(c, der):
            print("[+] Logon successful")
            c.unbind()
            return 0
        last = f"{(c.result or {}).get('description')} {(c.result or {}).get('message', '')}".strip()
    except Exception as e:  # noqa: BLE001
        last = str(e)
    print(f"[-] Logon failed: {last}")
    print("    Username without domain? Password correct? ad.domain correct?")
    return 1


def cmd_preflight(cfg: dict, args) -> int:
    ok = True

    def line(state, text):
        nonlocal ok
        sym = {"ok": "[+]", "warn": "[!]", "fail": "[-]"}[state]
        if state == "fail":
            ok = False
        print(f"{sym} {text}")

    line("ok" if os.geteuid() == 0 else "fail", "running as root (needed for SYN/UDP scans)")
    for tool, need in (("nmap", "fail"), ("onesixtyone", "warn")):
        tp = C.tool_path(tool)
        line("ok" if tp else need, f"{tool} {tp or ('not protected: ' + C.UNTRUSTED_TOOLS[tool] if tool in C.UNTRUSTED_TOOLS else 'missing')}")
    nxc = C.nxc_bin()
    line("ok" if nxc else "warn", f"NetExec: {nxc or 'missing (apt install netexec)'}")
    if nxc:
        import tempfile
        with tempfile.TemporaryDirectory(prefix="n8watch-nxc-") as home:
            v = subprocess.run([nxc, "--version"], capture_output=True, text=True,
                               env=C.tool_env({"HOME": home})).stdout.strip()
        import re
        # the first call in a fresh HOME prints NetExec's set-up lines ("First time use detected …") – only the version
        v = next((ln.strip() for ln in reversed(v.splitlines()) if re.match(r"\s*\d+\.\d+", ln)), v.splitlines()[-1] if v else "")
        print(f"    version: {v or '?'}  (LDAP banner with signing/channel binding from nxc 1.3)")
    stale = [h for h in (Path("/root/.nxc"), Path(os.path.expanduser(f"~{os.environ.get('SUDO_USER', '')}")) / ".nxc")
             if (h / "workspaces").is_dir() and any((h / "workspaces").rglob("*.db"))]
    for h in dict.fromkeys(stale):
        line("warn", f"{h}: NetExec database from manual calls – may contain cleartext passwords. "
                     f"Check it and delete if needed: sudo rm -rf {h}/workspaces {h}/logs")
    cb = C.certipy_bin()
    line("ok" if cb else "warn", f"certipy: {cb or 'missing (apt install certipy-ad)'}")
    ri = C.relayinformer_cmd(cfg)
    if (cfg.get("mssql_epa") or {}).get("enabled", True):
        if not ri:
            line("warn", "RelayInformer: missing – the MSSQL EPA check is skipped")
        elif not C.tool_path(ri[0]):                         # never run as root what others can change
            line("warn", f"RelayInformer: not protected: {C.UNTRUSTED_TOOLS.get(ri[0], 'not executable')} – the check is skipped")
        else:
            try:
                t = subprocess.run(ri + ["--help"], capture_output=True, text=True, timeout=60, env=C.tool_env())
                txt = (t.stdout or "") + (t.stderr or "")
            except (OSError, subprocess.TimeoutExpired) as e:
                txt = f"Traceback (most recent call last)\nImportError: {e}"
            bad = C.relayinformer_broken(txt) or (None if "mssql" in txt.lower() else "RelayInformer --help without \"mssql\" – check the version")
            line("warn" if bad else "ok", f"RelayInformer: {bad or ' '.join(ri)}")
    try:
        import impacket  # noqa: F401
        line("ok", "python3-impacket available (session query NWATCH-009, SYSVOL NWATCH-055/056)")
    except ImportError:
        line("warn", "python3-impacket missing (apt install python3-impacket) – NWATCH-009, 055 and 056 are skipped")
    line("ok" if C.tool_path("rpcclient") else "warn",
         "rpcclient " + ("found" if C.tool_path("rpcclient") else "missing (apt install smbclient) – no krbtgt fallback"))
    line("ok" if C.tool_path("smbclient") else "warn",
         "smbclient " + ("found" if C.tool_path("smbclient") else "missing (apt install smbclient) – NTLMv1 check of the DCs (NWATCH-051) skipped"))
    try:
        import ldap3  # noqa: F401
        line("ok", "python3-ldap3 available")
    except ImportError:
        line("warn", "python3-ldap3 missing (apt install python3-ldap3) – AD checks are skipped")
    n = sum(ipaddress.ip_network(x, strict=False).num_addresses for x in cfg["scope"]["include"])
    line("ok", f"Scope: {len(cfg['scope']['include'])} networks, {n} addresses, "
               f"{len(cfg['scope'].get('exclude') or [])} exclusions")
    creds = load_creds(cfg)
    line("ok" if creds.get("AUDIT_USER") else "warn",
         "Audit credentials " + ("loaded" if creds.get("AUDIT_USER") else "missing – AD checks are skipped"))
    iface = cfg["scan"].get("interface", "eth0")
    line("ok" if os.path.exists(f"/sys/class/net/{iface}") else "fail", f"Interface {iface}")
    w = C.wsl_nat_mode(iface)
    if w:
        line("warn", f"{w}: scans go through the NAT of the Windows host (reachability/UDP less reliable). "
                     "listen and client isolation are skipped. For real runs: Kali VM with a bridged network or a dedicated device")
    if (cfg.get("passive") or {}).get("enabled", True) and not w:
        busy = []
        for proto, port, _ in P.LISTEN:
            try:
                so = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                so.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                if hasattr(socket, "SO_REUSEPORT"):
                    so.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
                so.bind(("", port))
                so.close()
            except OSError:
                busy.append(f"{proto} udp/{port}")
        line("warn" if busy else "ok", "listen: ports free (137/5355/5353)" if not busy
             else f"listen: in use {', '.join(busy)} – e.g. stop nmbd/avahi")
    ms = cfg.get("mitigations_status")
    line("ok" if ms and os.path.exists(ms) else "warn",
         f"mitigation planning status {ms}" if ms and os.path.exists(ms)
         else "mitigations_status missing in scope.yaml or file not there – the report shows no planning status")
    dc = cfg["ad"].get("dc_ip")
    if dc and C.tool_path("nmap"):
        r = subprocess.run([C.tool_path("nmap"), "-Pn", "-n", "-p", "88,389,445", "--open", dc], capture_output=True, text=True, env=C.tool_env())
        line("ok" if "open" in r.stdout else "warn", f"DC {dc} reachable (88/389/445)")
    line("ok" if in_window(cfg) else "warn", "now within the allowed time window" if in_window(cfg)
         else "outside the time window (run needs --force)")
    out = Path(cfg["output_dir"])
    try:
        out.mkdir(parents=True, exist_ok=True)
        line("ok", f"output folder {out} writable")
    except OSError as e:
        line("fail", f"output folder: {e}")
    return 0 if ok else 1


STEPS = ["listen", "discovery", "tcp", "udp", "smb", "snmp", "ldap", "certipy", "mssql", "wpad", "egress"]
CRED_STEPS = {"smb", "ldap", "certipy", "mssql"}


def _check_targets(cfg: dict, targets: list[str]) -> list[str]:
    """Targets for --target: only IPs/networks that lie completely within scope and are not excluded."""
    inc = [ipaddress.ip_network(n, strict=False) for n in cfg["scope"]["include"]]
    exc = [ipaddress.ip_network(n, strict=False) for n in (cfg["scope"].get("exclude") or [])]
    bad = []
    import config_schema
    if len(targets) > 1024:
        return [f"{len(targets)} targets (max 1024)"]
    for t in targets:
        try:
            net = ipaddress.ip_network(t, strict=False)
        except ValueError:
            bad.append(f"{t} (not an IP/network)")
            continue
        if config_schema.size_problems([t], cfg["scope"]):
            bad.append(f"{t} (larger than /{config_schema.MAX_PREFIX_DEFAULT})")
            continue
        # the network must be in scope; excluded addresses in it are filtered out later,
        # only a target that lies completely in an exclusion is rejected
        if not any(net.subnet_of(i) for i in inc if i.version == net.version) or \
                any(net.subnet_of(x) for x in exc if x.version == net.version):
            bad.append(t)
    return bad


def _summary(step: str, data: dict) -> list[str]:
    """Short summary per step for the console: what was found/parsed."""
    out = []
    if step == "listen":
        pv = data.get("passive") or {}
        for proto, src in (pv.get("sources") or {}).items():
            out.append(f"{proto}: {len(src)} senders – e.g. " + ", ".join(
                f"{ip} ({', '.join(v['names'][:2])})" for ip, v in list(src.items())[:4]))
        out.append(f"listened for {pv.get('seconds', 0)} s" + ("" if pv.get("sources") else " – no queries seen"))
    if step == "discovery":
        live = data.get("live", [])
        out.append(f"{len(data.get('live_ping', live))} hosts answer to ping/TCP"
                   + (f", {len(data.get('live_dns', []))} more only via a DNS record" if "live_dns" in data else "")
                   + (f" ({len(data['dns_silent'])} DNS records without an answer skipped)" if data.get("dns_silent") else ""))
        out.append(f"{len(live)} hosts will be checked: {', '.join(live[:12])}{' …' if len(live) > 12 else ''}")
    elif step == "tcp":
        ghost = report.phantom_ports(data.get("hosts") or {})
        for ip, h in list((data.get("hosts") or {}).items())[:15]:
            ps = [p for p in h.get("ports", {}) if p not in ghost]
            if ps:
                out.append(f"{ip:15} {', '.join(sorted(ps, key=lambda p: int(p.split('/')[0])))}")
        if ghost:
            out.append(f"{', '.join(sorted(ghost))} open on almost all hosts – answer of the firewall (SIP/SCCP helper), hidden")
        out.append(f"{sum(len(h.get('ports', {})) for h in (data.get('hosts') or {}).values())} open TCP ports in total")
        w = data.get("web")
        if w:
            out.append(f"web versions: {w['asked']} hosts asked – {len(w['exchange'])} Exchange, {len(w['vcenter'])} vCenter, "
                       f"{sum(x['aspnet'] == 'yes' for x in w['iis'])} IIS port(s) with ASP.NET")
    elif step == "udp":
        # show real answers only; with UDP "open|filtered" only means "no answer" (firewall) and does not count
        uh = data.get("udp_hosts") or {}
        real = {ip: sorted((p for p, v in h["ports"].items() if v.get("state") == "open"), key=lambda p: int(p.split("/")[0]))
                for ip, h in uh.items()}
        real = {ip: ps for ip, ps in real.items() if ps}
        for ip, ps in list(real.items())[:15]:
            out.append(f"{ip:15} {', '.join(ps)}" + ("  nbstat" if "nbstat" in uh[ip].get("hostscripts", {}) else ""))
        unk = sum(1 for h in uh.values() for v in h["ports"].values() if v.get("state") != "open")
        out.append(f"{sum(len(v) for v in real.values())} UDP ports with an answer on {len(real)} hosts"
                   + (f" · {unk} without an answer (open|filtered, not counted)" if unk else ""))
    elif step == "smb":
        n = data.get("nxc") or {}
        if not n.get("available"):
            out.append("NetExec not found")
        for ip, v in (n.get("smb") or {}).items():
            out.append(f"SMB  {ip:15} {v.get('name', ''):15} signing:{v.get('signing')} SMBv1:{v.get('smbv1')} {v.get('os', '')}")
        for ip, v in (n.get("ldap") or {}).items():
            out.append(f"LDAP {ip:15} signing:{v.get('signing')} channel binding:{v.get('channel_binding')}")
        if "anon_shares" in n:
            sh = n["anon_shares"] or {}
            out.append("anonymously readable shares: " + ("; ".join(f"{ip} {', '.join(v)}" for ip, v in sh.items()) if sh else "none"))
        if n.get("shares_skipped"):
            out.append(n["shares_skipped"])
        if "ntlm_auth_ok" in n:
            out.append(f"NTLM logon of the audit account at the DC: {'successful' if n['ntlm_auth_ok'] else 'rejected'}")
        if "sessions" in n:
            out.append(f"sessions visible on: {', '.join(n['sessions']) or 'no host'}")
    elif step == "snmp":
        sn = data.get("snmp")
        if sn is None:
            out.append("skipped (onesixtyone missing or no host with UDP 161)")
        elif not sn:
            out.append("no answer to the default communities")
        for ip, v in (sn or {}).items():
            out.append(f"{ip:15} answers to: {', '.join(v)}")
    elif step == "ldap":
        l = data.get("ldap")
        if l is None:
            out.append("skipped (no DC among the targets, no credentials or no dc_ip)")
            return out
        out.append(l.get("error") or f"MAQ={l.get('maq')} · krbtgt pwdLastSet {str(l.get('krbtgt_pwdlastset'))[:10]} · "
                   f"{len(l.get('kerberoastable', []))} accounts with SPN · {len(l.get('unconstrained', []))} unconstrained · "
                   f"{len(l.get('mssql_spns', []))} MSSQL SPNs")
        if not l.get("error"):
            t0 = l.get("tier0") or {}
            acc = t0.get("accounts") or []
            out.append(t0.get("error") or f"Tier 0: {len(acc)} active admin account(s), "
                       f"{sum(1 for a in acc if a.get('protected'))} in Protected Users"
                       + ("" if t0.get("protected_users_found", True) else " (group Protected Users not found)"))
            l = {k: [] if k in ("asrep", "weak_flags") and isinstance(v, dict) else v for k, v in l.items()}      # query refused by the DC
            if l.get("asrep") is not None or l.get("weak_flags") is not None:
                out.append(f"{len(l.get('asrep') or [])} accounts without pre-authentication · {len(l.get('weak_flags') or [])} with weak flags · "
                           f"{len((l.get('text_passwords') or {}).get('accounts') or [])} with a possible password in a text field")
            nt = l.get("ntlmv1") or {}
            out.append(nt.get("error") or "DCs: " + ", ".join(
                f"{d.get('name')} ({len(d.get('gpos') or [])} GPOs)" for d in nt.get("dcs") or []))
        sv = data.get("sysvol")
        if sv:
            out.append(sv.get("error") or f"SYSVOL: {sv['files']} files read, {len(sv['gpp'])} passwords in GPOs, "
                       f"{len(sv['scripts'])} possible passwords in scripts" + ("" if sv["complete"] else f" – not complete ({sv['why']})"))
    elif step == "certipy":
        c = data.get("certipy")
        if c is None:
            out.append("skipped (certipy missing, no DC among the targets or no credentials)")
            return out
        if c.get("error"):
            out.append(c["error"])
        elif not c.get("vulns"):
            out.append("no vulnerable templates/CAs according to certipy")
        for esc, names in (c.get("vulns") or {}).items():
            out.append(f"{esc}: {', '.join(names)}")
    elif step == "mssql":
        m = data.get("mssql_epa") or {}
        if m.get("error"):
            out.append(m["error"])
        for x in m.get("results", []):
            out.append(f"{x['ip']}:{x['port']:<6} EPA={x.get('epa')} TLS={x.get('encryption')} {x.get('error') or ''}")
        if m.get("out_of_scope"):
            out.append(f"outside scope (not tested): {', '.join(m['out_of_scope'])}")
    elif step == "wpad":
        for name, ips in (data.get("wpad") or {}).items():
            out.append(f"{name:<22} {', '.join(ips) if ips else 'not resolvable'}")
    elif step == "egress":
        eg = data.get("egress")
        if not eg:
            out.append("off (scan.egress_test_host empty)")
        elif eg.get("open"):
            out.append(f"TCP 445 to {eg['host']}: reachable – outbound SMB is open")
        else:
            out.append(f"TCP 445 to {eg['host']}: not reachable ({eg.get('error', '')})")
    return out


def fmt_min(sec: float) -> str:
    m = int(round(sec / 60))
    return f"{m // 60} h {m % 60:02d} min" if m >= 60 else f"{m} min"


def estimate_tcp(cfg: dict, live: list, light: bool) -> float:
    """Duration of the TCP scan: from the last full run (seconds per host), otherwise roughly from ports × rate."""
    prev = [x for x in list_runs(cfg, "full") if (x.get("timing") or {}).get("tcp") and x.get("live")]
    if prev and not light:
        p = prev[-1]
        return p["timing"]["tcp"] / max(len(p["live"]), 1) * len(live)
    ports = 100 if light else int(cfg["scan"].get("tcp_top_ports", 1000)) + len(cfg["scan"].get("tcp_extra_ports", []))
    return len(live) * ports / max(int(cfg["scan"].get("max_rate", 300)), 1) * 2.5 + len(live) * 3


def output_unprotected(cfg: dict) -> bool:
    """Root writes into the output folder: nobody else may be able to swap files or folders there (symlinks).
    Checked before anything is created inside it. True = not protected (message printed)."""
    if os.geteuid() != 0:
        return False
    od = Path(cfg["output_dir"])
    od.mkdir(mode=0o700, parents=True, exist_ok=True)
    bad = trust.problems(od)
    if not bad:
        for sub in ("runs", "reports"):
            (od / sub).mkdir(mode=0o700, exist_ok=True)
            bad += trust.problems(od / sub)
    if bad:
        print("[-] output folder not protected – aborting:\n" + "\n".join("    " + x for x in bad[:10]))
        print(f"    Fix: sudo chown -R root:root {od} && sudo chmod -R go-w {od}")
    return bool(bad)


def cmd_run(cfg: dict, args) -> int:
    if output_unprotected(cfg):
        return 3
    # one-off override for this run (the configuration file stays unchanged)
    if getattr(args, "max_rate", None):
        cfg["scan"]["max_rate"] = args.max_rate
    if getattr(args, "timing", None):
        cfg["scan"]["timing"] = args.timing
    if not args.force and not in_window(cfg):
        print("[-] outside the time window – aborting (--force to override)")
        return 2
    if args.target:
        bad = _check_targets(cfg, args.target)
        if bad:
            print(f"[-] target refused (outside the scope, excluded or too large): {', '.join(bad)} – aborting")
            return 2
    if not C.tool_path("nmap"):
        print("[-] nmap missing" + (f" or not protected ({C.UNTRUSTED_TOOLS['nmap']})" if "nmap" in C.UNTRUSTED_TOOLS else ""))
        return 1
    known = [f["id"] for f in load_catalog(cfg).get("findings", [])]
    sel = selection.for_run(cfg, known, args.checks, args.label or "")
    active = selection.runs(sel)
    test = bool(args.only or args.target or args.checks)
    if args.checks and not active:
        print("[-] none of these checks is switched on – nothing to scan")
        return 2
    if args.only:
        unknown = [s for s in args.only if s not in STEPS]
        if unknown:
            print(f"[-] unknown steps: {', '.join(unknown)}. Possible: {', '.join(STEPS)}")
            return 2
        steps = [s for s in STEPS if s in args.only]
        idle = [s for s in steps if s not in {"discovery", "tcp", "smb", *selection.steps(active)}]
        if idle:
            print(f"[i] steps left out, all their checks are switched off: {', '.join(idle)}")
            steps = [s for s in steps if s not in idle]
            if not steps:
                print("[-] nothing left to scan")
                return 2
    elif args.checks:
        steps = selection.steps(active, hosts=bool(args.target))
    elif args.profile == "discovery":
        steps = ["discovery", "tcp"]
    else:
        steps = selection.steps(active, full=True)
    if (args.target and "discovery" not in steps and steps != ["listen"]
            and any(ipaddress.ip_network(t, strict=False).num_addresses > 4 for t in args.target)):
        # otherwise all addresses of the network would count as "alive" (e.g. 254× RelayInformer)
        add = ["discovery"] + (["tcp"] if "mssql" in steps and "tcp" not in steps else [])
        steps = [x for x in STEPS if x in set(steps) | set(add)]
        print(f"[i] --target contains a network – added automatically: {', '.join(add)}")
    if "discovery" not in steps and not args.target and steps != ["listen"]:
        print("[-] without step discovery please specify --target")
        return 2

    lockf = os.fdopen(os.open(Path(cfg["output_dir"]) / ".lock", os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600), "w")
    try:
        fcntl.flock(lockf, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        print("[-] a scan is already running – aborting")
        return 3

    profile = "test" if test else args.profile
    light = profile == "discovery"
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    rd = runs_dir(cfg) / f"{stamp}_{profile}"
    n = 2
    while rd.exists():
        rd = runs_dir(cfg) / f"{stamp}-{n}_{profile}"
        n += 1
    raw = rd / "raw"
    raw.mkdir(parents=True)
    logf = open(rd / "run.log", "a", encoding="utf-8")

    ui = UI(logf, rd, verbose=getattr(args, "verbose", False))
    log = ui.log

    t_step: dict = {}
    when: dict = {}                     # step -> [start, end], for the evidence of what n8watch asks itself

    def step_head(name, what):
        t_step[name] = time.time()
        when[name] = [C.now_iso()] * 2
        ui.step(name, what)

    def step_done(name):
        when[name] = [when.get(name, [C.now_iso()])[0], C.now_iso()]
        data.setdefault("timing", {})[name] = round(time.time() - t_step.get(name, time.time()))
        ui.step_end(_summary(name, data))

    # leftovers of earlier runs that were killed hard (kill -9, power cut): NetExec DB / password files.
    # Today they live in the tmpfs folder /run/n8watch (gone after a reboot); older versions used the run folder.
    for old in [*runs_dir(cfg).glob("*/.nxc-home"), *runs_dir(cfg).glob("*/.rpc")]:
        shutil.rmtree(old, ignore_errors=True)
        log(f"  removed the credential work folder of an aborted run: {old}")
    for old in C.purge_runtime(cfg):
        log(f"  removed the runtime folder of an aborted run: {old}")
    # treat SIGTERM/SIGHUP (systemctl stop, terminal closed) like Ctrl+C so the cleanup (atexit) runs
    import signal
    for _sig in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(_sig, lambda n, f: sys.exit(128 + n))

    C.PARSE_ERRORS.clear()
    r = C.Runner(raw, log, ui=ui, runtime=C.make_runtime(cfg))
    r.nxc_timeout = int(cfg["scan"].get("nxc_timeout", 30))
    r.nxc_max = int(cfg["scan"].get("nxc_max_minutes", 15)) * 60
    log(f"  nmap: --max-rate {cfg['scan'].get('max_rate', 300)}, -{cfg['scan'].get('timing', 'T3')}"
        + (" (overridden for this run)" if (args.max_rate or args.timing) else ""))
    logon = bool(CRED_STEPS & set(steps)) and any(f in selection.LOGON for f in active)
    creds = load_creds(cfg) if logon else {}
    if creds.get("AUDIT_PASS"):          # masked everywhere: terminal, run.log, raw output, result, report
        r.add_secret(creds["AUDIT_PASS"])
        UI.secrets = [creds["AUDIT_PASS"]]
    cfg["_audit_user"] = creds.get("AUDIT_USER", "")
    creds_rejected = None
    # AUD-007: the effective scope of this run is fixed before the first logon. With --target only the targets get
    # credentialed access; the DC outside the targets is an infrastructure exception (only the logon check), which
    # must be allowed (ad.dc_creds_check_outside_targets) and is recorded in run.log, the central log and the result.
    auth_exc: list[dict] = []
    if creds and CRED_STEPS & set(steps):
        ok_, why_, auth_exc = auth_plan(cfg, args.target)
        for e in auth_exc:
            log(f"  · infrastructure exception: one logon check at DC {e['host']} (not a target) – "
                "no other access to it in this run")
            central_log(cfg, f"run={rd.name} event=auth_exception host={e['host']} role=dc access=creds_check "
                             f"allowed_by={e['allowed_by']}")
        if not ok_:
            log(f"  ! {why_}")
            creds_rejected, creds = why_, {}
    if creds and CRED_STEPS & set(steps):
        # one logon at the DC first: with a wrong password or a locked account there is no further logon in this run
        gate = C.creds_gate(r, cfg, creds)
        if not gate["ok"]:
            creds_rejected = gate["reason"]
            log("  ! " + gate["reason"])
            creds = {}
    try:
        import supplychain
        tools_used = supplychain.short(cfg)
    except Exception as ex:  # noqa: BLE001 – the inventory must not stop a scan
        tools_used = {"error": str(ex)}
    data = {"profile": profile, "started": C.now_iso(), "project": cfg.get("project", ""), "tools": tools_used,
            "scope": cfg["scope"], "scanner": os.uname().nodename, "have_creds": bool(creds.get("AUDIT_USER")),
            "steps": steps, "targets": args.target or [], "selection": sel}
    if not logon:
        data["no_logon"] = "no check of this run signs in"
    if sel["off"]:
        log(f"  checks: {len(sel['active'])} of {sel['total']} active – switched off: {', '.join(x[-3:] for x in sel['off'])}")
    if "only" in sel:
        log(f"  scan profile{' ' + sel['name'] if sel.get('name') else ''}: {len(active)} checks"
            + (f" – switched off and left out: {', '.join(x[-3:] for x in sel['skipped'])}" if sel["skipped"] else ""))
    if creds_rejected:
        data["creds_rejected"] = creds_rejected
    if auth_exc:
        data["auth_exceptions"] = auth_exc
    ui.banner(rd.name, steps, args.target or [], test, len(cfg["scope"]["include"]))
    central_log(cfg, f"run={rd.name} event=start profile={profile} steps={','.join(steps)} "
                     f"targets={len(args.target or [])} creds={'yes' if creds.get('AUDIT_USER') else 'no'} "
                     f"user={os.environ.get('SUDO_USER') or ('systemd' if os.environ.get('INVOCATION_ID') else 'root')}")
    pcfg = cfg.get("passive") or {}
    listener = None
    wsl = C.wsl_nat_mode(cfg["scan"].get("interface", "eth0")) if "listen" in steps else None
    if "listen" in steps and wsl:
        ui.step_skipped("listen", f"{wsl}: broadcasts/multicasts from the LAN do not arrive here")
        data["passive"] = {"skipped": f"skipped, {wsl}"}
    if "listen" in steps and not pcfg.get("enabled", True):
        ui.step_skipped("listen", "passive.enabled: false")
    if "listen" in steps and pcfg.get("enabled", True) and not wsl:
        first = str(ipaddress.ip_network(cfg["scope"]["include"][0], strict=False).network_address)
        me = C.scanner_ip(cfg["ad"].get("dc_ip") or first)
        step_head("listen", "passive listening for NBT-NS/LLMNR/mDNS queries (sends nothing, runs in parallel)")
        listener = P.Listener({me} if me else set(), log)
        listener.start()
        log(f"   listening on: {', '.join(listener.bound) or '–'}" + (f" · errors: {'; '.join(listener.errors)}" if listener.errors else ""))

    def stop_listener():
        if listener is not None and "passive" not in data:
            data["passive"] = listener.finish(int(pcfg.get("min_seconds", 300)))
            when["listen"] = [when["listen"][0], C.now_iso()]
            ui.result("listen", _summary("listen", data))
    if test:
        ui.file("test run: does not count as a previous run and does not appear in the weekly report")

    tgt_list = args.target or cfg["scope"]["include"]
    targets = write_list(raw / "targets.txt", tgt_list)
    excl = write_list(raw / "exclude.txt", cfg["scope"].get("exclude") or [])

    if "discovery" in steps:
        step_head("discovery", "nmap ping sweep (ICMP, TCP SYN/ACK) + reverse DNS over the scope")
        live = C.nmap_discovery(r, cfg, targets, excl)
        data["live_ping"] = list(live)
        if cfg["scan"].get("dns_discovery", True):
            # additionally all addresses with a DNS record – also hosts that do not answer to ping
            rdns = C.nmap_rdns(r, cfg, targets, excl)
            dns_only = sorted(set(rdns) - set(live), key=ipaddress.ip_address)
            dns_only = [ip for ip in dns_only if C.in_scope(ip, cfg["scope"]["include"], cfg["scope"].get("exclude") or [])]
            # knock briefly on hosts known only from DNS first: silent records (off, stale, firewall) would extend
            # the full TCP scan by hours – nmap waits for retries on every port there
            answered = C.nmap_quickprobe(r, cfg, dns_only) if dns_only else []
            data["live_dns"] = answered
            data["dns_silent"] = sorted(set(dns_only) - set(answered), key=ipaddress.ip_address)
            data["rdns"] = rdns
            live = sorted(set(live) | set(answered), key=ipaddress.ip_address)
        live = [ip for ip in live if C.in_scope(ip, cfg["scope"]["include"], cfg["scope"].get("exclude") or [])]
        if args.target:
            live = [ip for ip in live if C.in_scope(ip, args.target, cfg["scope"].get("exclude") or [])]
    else:
        live = sorted({str(h) for t in (args.target or []) for h in (ipaddress.ip_network(t, strict=False).hosts()
                       if ipaddress.ip_network(t, strict=False).num_addresses > 1 else [ipaddress.ip_network(t).network_address])},
                      key=ipaddress.ip_address)
        live = [ip for ip in live if C.in_scope(ip, cfg["scope"]["include"], cfg["scope"].get("exclude") or [])]
    data["live"] = live
    first = str(ipaddress.ip_network(cfg["scope"]["include"][0], strict=False).network_address)
    data["scanner_ip"] = C.scanner_ip(cfg["ad"].get("dc_ip") or first)
    if "discovery" in steps:
        step_done("discovery")
    if not live and steps == ["listen"]:
        pass
    elif not live:
        stop_listener()
        data["error"] = "No active hosts found – check the scanner's network connection/routing. No evaluation."
        data["findings"] = []
        data["finished"] = C.now_iso()
        C.write_private(rd / "result.json", r.redact(json.dumps(data, indent=2, default=str)))
        log(data["error"])
        return 4
    dns_set = set(data.get("live_dns") or [])
    live_f = write_list(raw / "live.txt", [ip for ip in live if ip not in dns_set] + [ip for ip in live if ip in dns_set])

    data["hosts"] = {}
    if "tcp" in steps:
        step_head("tcp", "nmap SYN scan" + (" top 100" if light else
                                              f" top {cfg['scan'].get('tcp_top_ports', 1000)} + extra ports, versions, scripts"))
        est = estimate_tcp(cfg, live, light)
        bud = C.budget_seconds(cfg, "tcp")
        log(f"   estimate: {len(live)} hosts, about {fmt_min(est)} (budget {fmt_min(bud)})")
        if est > bud:
            log(f"  ! estimate above the budget – the TCP scan stops after {fmt_min(bud)}, "
                f"finished hosts count, the rest is listed in the report as not scanned")
        r.progress_total = len(live)
        data["hosts"] = {ip: h for ip, h in C.nmap_tcp(r, cfg, live_f, light=light).items() if ip in set(live)}
        done = C.nmap_done_hosts(raw / "nmap_tcp.xml")
        data["tcp_done"] = sorted(set(done) & set(live), key=ipaddress.ip_address)
        missing = [ip for ip in live if ip not in done]
        if missing:
            took = time.time() - t_step.get("tcp", time.time())
            reason = (f"time budget {fmt_min(bud)} reached" if took >= bud - 5 else
                      f"single hosts aborted after {cfg['scan'].get('host_timeout_minutes', 20)} min (host-timeout)"
                      if len(done) >= len(live) * 0.5 else
                      "nmap ended without a result (error, see raw/nmap_tcp.txt)" if not done else
                      "nmap ended early (see raw/nmap_tcp.txt)")
            data.setdefault("incomplete", {})["tcp"] = {"reason": reason, "done": len(done), "total": len(live),
                                                       "missing": missing}
            log(f"  ! TCP scan stopped by the budget: {len(done)}/{len(live)} hosts finished, {len(missing)} not scanned")
        data["tcp_scanned"] = True
        if not light and selection.want(cfg, "052", "053", "054"):
            data["web"] = C.web_versions(r, data["hosts"])
        step_done("tcp")
    for ip in live:
        data["hosts"].setdefault(ip, {"hostname": "", "status": "up", "mac": "", "vendor": "", "ports": {}, "hostscripts": {}})
        if not data["hosts"][ip].get("hostname") and (data.get("rdns") or {}).get(ip):
            data["hosts"][ip]["hostname"] = data["rdns"][ip]

    H = data["hosts"]
    if "tcp" in steps:
        smb_ips = [ip for ip, h in H.items() if "445/tcp" in h["ports"]]
        ssh_ips = [ip for ip, h in H.items() if "22/tcp" in h["ports"]]
        dcs = {ip for ip, h in H.items() if "88/tcp" in h["ports"] and "389/tcp" in h["ports"]}
    else:
        smb_ips, ssh_ips, dcs = list(live), list(live), set()
    dc_ip = cfg["ad"].get("dc_ip")
    if args.target and dc_ip and dc_ip not in live:
        # test run: touch nothing outside the targets -> DC queries only if the DC itself is a target
        cfg = {**cfg, "ad": {**cfg["ad"], "dc_ip": None}}
        data["dc_skipped"] = True
        if CRED_STEPS & set(steps):
            log(f"   DC {dc_ip} is not among the targets – NTLM logon, LDAP and certipy are skipped")
    elif dc_ip:
        dcs.add(dc_ip)
    data["dcs"] = sorted(dcs, key=ipaddress.ip_address)

    if "udp" in steps:
        step_head("udp", "nmap UDP " + "/".join(map(str, cfg["scan"].get("udp_ports", [53, 111, 123, 137, 161, 623, 1434, 1900])))
                  + " with dns-recursion, nbstat, ms-sql-info, rpcinfo")
        r.progress_total = len(live)
        data["udp_hosts"] = C.nmap_udp(r, cfg, live_f)
        data["udp_done"] = sorted(C.nmap_done_hosts(raw / "nmap_udp.xml") & set(live), key=ipaddress.ip_address)
        step_done("udp")
    if "smb" in steps:
        step_head("smb", "NetExec: SMB/LDAP banners, null/guest session, NTLM logon, sessions")
        data["nxc"] = C.nxc_collect(r, cfg, write_list(raw / "smb_hosts.txt", smb_ips),
                                    write_list(raw / "dc_hosts.txt", data["dcs"]),
                                    write_list(raw / "ssh_hosts.txt", ssh_ips), creds)
        unclear = checks.smb_unclear(data, [f for f in checks.SMB_CHECKS if selection.want(cfg, f[-3:])])
        if unclear:
            log(f"   {len(unclear)} host(s) without a usable answer about SMBv1 or signing – nmap asks them")
            data["smb_asked"] = C.nmap_smb(r, cfg, unclear)
            for ip, scripts in data["smb_asked"].items():
                if ip in H:
                    H[ip]["hostscripts"] = {**H[ip].get("hostscripts", {}), **scripts}
            data["smb_asked"] = sorted(data["smb_asked"])
        step_done("smb")
    if "snmp" in steps:
        step_head("snmp", "onesixtyone with " + ", ".join(cfg["scan"].get("snmp_communities", [])))
        data["snmp"] = C.snmp_communities(r, cfg, live_f)
        step_done("snmp")
    if "ldap" in steps:
        step_head("ldap", f"LDAP queries at DC {cfg['ad'].get('dc_ip') or '–'} (read only)")
        data["ldap"] = C.ldap_collect(r, cfg, creds)
        data["sysvol"] = C.sysvol_passwords(r, cfg, creds, data["ldap"])
        step_done("ldap")
    if "certipy" in steps:
        step_head("certipy", "certipy find -vulnerable (read only)")
        data["certipy"] = C.certipy_collect(r, cfg, creds)
        step_done("certipy")
    if "mssql" in steps:
        step_head("mssql", "instances from ports, SQL Browser (UDP 1434) and SPNs, RelayInformer per instance (up to 3 logons)")
        if "tcp" not in steps and args.target:
            for ip in live:
                H[ip]["ports"].setdefault("1433/tcp", {"state": "open", "service": "ms-sql-s", "product": "", "scripts": {}})
        win = [ip for ip in live if any(p in H.get(ip, {}).get("ports", {}) for p in ("135/tcp", "445/tcp", "1433/tcp"))]
        if selection.want(cfg, "017", "021", "047"):
            data["sql_browser"] = C.sql_browser(r, win if "tcp" in steps and win else list(live))
        inst = C.mssql_instances(data, cfg)
        if args.target:
            inst["targets"] = [t for t in inst["targets"] if t["ip"] in set(live)]
        log(f"   {len(inst['targets'])} instance(s) found, {len(inst['out_of_scope'])} SPN target(s) outside scope")
        if selection.want(cfg, "047"):
            data["mssql_epa"] = C.mssql_epa(r, cfg, creds, inst, (data.get("nxc") or {}).get("smb"))
        elif selection.want(cfg, "021"):
            data["mssql_open"] = C.mssql_open(r, inst)
        step_done("mssql")
    if "wpad" in steps:
        step_head("wpad", "DNS resolution of wpad")
        data["wpad"] = C.wpad_lookup(cfg)
        step_done("wpad")
    if "egress" in steps:
        step_head("egress", f"TCP connect on 445 to {cfg['scan'].get('egress_test_host') or '(off)'}")
        data["egress"] = C.egress_smb(cfg)
        step_done("egress")

    stop_listener()
    # AUD-001: which tools failed or whose output could not be read – their hosts do not count as checked
    data["step_errors"] = sorted({k for k, v in r.status.items() if v.get("error") or v.get("timeout") or v.get("truncated")}
                                 | {e.split(":", 1)[0].rsplit(".", 1)[0] for e in C.PARSE_ERRORS})
    data["findings"] = checks.evaluate(data, cfg)
    try:   # what the console shows as evidence of an entry
        data["evidence"] = evidence.keep(data, raw, r.calls, when, cfg, {k: q[0] for k, q in C.LDAP_QUERIES.items()}, C.load_json_limited)
    except Exception as ex:  # noqa: BLE001 – the findings must not fail because of it
        log(f"  ! evidence not kept: {type(ex).__name__}: {ex}")
    try:   # device history (inventory.json): when was which device seen first
        st = inventory.update(cfg, list_runs(cfg), data, rd.name)
        data["inventory"] = inventory.for_run(st, data, rd.name)
    except Exception as ex:  # noqa: BLE001 – the report must not fail because of it
        log(f"  ! device history not updated: {ex}")
    data["finished"] = C.now_iso()
    # exit codes, timeouts, output limits of the tools; refused/broken tool output
    errs = {k: v for k, v in r.status.items() if v.get("error") or v.get("timeout") or v.get("truncated")}
    if errs:
        data["tool_errors"] = errs
    if C.PARSE_ERRORS:
        data["parse_errors"] = list(C.PARSE_ERRORS)
    r.cleanup()                          # tmpfs folder: password files, NetExec database
    ui.file("removed the runtime folder of this run (password files, NetExec database)")
    leaked = scrub_secrets(rd, r.secrets)
    if leaked:
        log(f"  ! a credential appeared in {len(leaked)} tool file(s) – masked: {', '.join(leaked[:5])}")
    C.write_private(rd / "result.json", r.redact(json.dumps(data, indent=2, default=str)))
    ui.file(f"raw output: {raw}")
    ui.file(f"result:     {rd / 'result.json'}")
    rep = None

    if profile in ("full", "test"):
        prev = [x for x in list_runs(cfg, "full") if x["_dir"] != str(rd)]
        html = report.render(data, load_catalog(cfg), None if test else (prev[-1] if prev else None), [], cfg,
                             title=(f"{sel['name']} – " if sel.get("name") else "Test run " if test else "Run ") + rd.name, history=prev[-5:-1] if prev else [])
        C.write_private(rd / "report.html", r.redact(html))
        rep = str(rd / "report.html")
        ui.file(f"report:     {rep}")
    central_log(cfg, f"run={rd.name} event=end live={len(data.get('live', []))} "
                     f"open={sum(1 for f in data['findings'] if f.get('status') == 'OPEN')} "
                     f"tool_errors={len(data.get('tool_errors') or {})} parse_errors={len(data.get('parse_errors') or [])}")
    titles = {b["id"]: b["title"] for b in load_catalog(cfg).get("findings", [])}
    ui.finish(data["findings"], len(data.get("live", [])), rep, str(raw), titles)
    return 0


LOG_DIR = "/var/log/n8watch"


def auth_plan(cfg: dict, targets: list[str] | None) -> tuple[bool, str, list[dict]]:
    """AUD-007: fixes the scope for credentialed access before the first logon (sets cfg['_job_scope']).
    -> (logons allowed, reason if not, infrastructure exceptions). With targets only the targets get credentialed
    access; the DC outside the targets gets exactly the logon check, if ad.dc_creds_check_outside_targets allows it."""
    cfg["_job_scope"] = list(targets or cfg["scope"]["include"])
    dc = str((cfg.get("ad") or {}).get("dc_ip") or "")
    if dc and not C.in_scope(dc, cfg["scope"]["include"], cfg["scope"].get("exclude") or []):
        return False, f"DC {dc} is outside the scan scope or excluded – no logons in this run", []
    if dc and targets and not C.in_scope(dc, targets, []):
        if not cfg["ad"].get("dc_creds_check_outside_targets", True):
            return False, (f"DC {dc} is not a target and ad.dc_creds_check_outside_targets is off – "
                           "no logons in this run"), []
        return True, "", [{"host": dc, "role": "dc", "access": "logon check (one SMB logon)",
                           "reason": "verify the audit account before logons on the targets",
                           "allowed_by": "ad.dc_creds_check_outside_targets"}]
    return True, "", []


def central_log(cfg: dict, msg: str) -> None:
    """One line per run start/end in /var/log/n8watch/n8watch.log (root, 0600, append, no symlink) – for the SIEM
    (read in by its agent) and as a record outside the run folders. Silently skipped if not root or not protected."""
    if os.geteuid() != 0:
        return
    d = Path(((cfg.get("paths") or {}).get("log")) or LOG_DIR)
    try:
        d.mkdir(mode=0o700, parents=True, exist_ok=True)
        if trust.problems(d):
            return
        fd = os.open(d / "n8watch.log", os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as fh:
            fh.write(f"{datetime.now().isoformat(timespec='seconds')} {msg}\n")
        if (cfg.get("siem") or {}).get("host"):             # AUD-008: the same line to the SIEM (queued if unreachable)
            import siem
            ev = {"app": "n8watch", "scanner": os.uname().nodename,
                  **dict(kv.split("=", 1) for kv in msg.split() if "=" in kv)}
            siem.Forwarder(cfg["siem"], d / "siem-spool.jsonl", app="n8watch").send(ev)
    except OSError:
        pass


def scrub_secrets(rd: Path, secrets: list[str]) -> list[str]:
    """Last line of defence: no file of the run may contain a credential (tools sometimes write their own files,
    e.g. certipy). Every hit is masked in place (atomic, owner-only) and listed."""
    hits = []
    secs = [x for x in secrets if x and len(x) >= 4]
    if not secs:
        return hits
    for p in rd.rglob("*"):
        if not p.is_file() or p.is_symlink() or p.stat().st_size > C.MAX_XML:
            continue
        try:
            txt = p.read_bytes().decode("utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        new = txt
        for sec in secs:
            new = new.replace(sec, "********").replace(json.dumps(sec)[1:-1], "********")
        if new != txt:
            C.write_private(p, new)
            hits.append(str(p.relative_to(rd)))
    return hits


def _rerender(cfg: dict, sel: dict, reevaluate: bool, save: bool = False) -> Path:
    rd = Path(sel["_dir"])
    data = {k: v for k, v in sel.items() if k != "_dir"}
    if reevaluate:
        # evaluate with the current checks.py (the collected data stays as it is)
        data["findings"] = checks.evaluate(data, cfg)
        if save:
            res = rd / "result.json"
            shutil.copyfile(res, rd / f"result.{datetime.now():%Y%m%d-%H%M%S}.bak.json")
            C.write_private(res, json.dumps(data, indent=2, default=str))
            sel["findings"] = data["findings"]
    if not data.get("inventory"):
        try:
            data["inventory"] = inventory.for_run(inventory.load(cfg, list_runs(cfg)), data, rd.name)
        except Exception:  # noqa: BLE001
            pass
    test = data.get("profile") == "test"
    prev = [x for x in list_runs(cfg, "full") if x["_dir"] != str(rd) and x.get("started", "") < data.get("started", "")]
    html = report.render(data, load_catalog(cfg), None if test else (prev[-1] if prev else None), [], cfg,
                         title=("Test run " if test else "Run ") + rd.name, history=prev[-5:-1] if prev else [])
    out = rd / "report.html"
    if out.exists():
        shutil.copyfile(out, rd / f"report.{datetime.now():%Y%m%d-%H%M%S}.bak.html")
    C.write_private(out, html)
    return out


def cmd_report_run(cfg: dict, args) -> int:
    if output_unprotected(cfg):
        return 3
    """Rebuild the report of an existing run – no scan, only from result.json.
    --run all --reevaluate re-evaluates every stored run and saves the new findings into its result.json
    (the old file is kept as result.<time>.bak.json) – e.g. after an update, so comparisons use the same logic."""
    runs = list_runs(cfg)
    if not runs:
        print(f"[-] no runs in {runs_dir(cfg)}")
        return 1
    want = args.run
    if want == "all":
        if not args.reevaluate:
            print("[-] --run all only together with --reevaluate")
            return 2
        for sel in runs:
            if sel.get("findings"):
                print(f"[+] {Path(sel['_dir']).name}: re-evaluated, report rebuilt "
                      f"({_rerender(cfg, sel, True, save=True)})")
        return 0
    if want == "latest":
        sel = runs[-1]
    else:
        sel = next((x for x in runs if Path(x["_dir"]).name == want or x["_dir"] == str(Path(want).resolve())
                    or Path(x["_dir"]).name.startswith(want)), None)
    if not sel:
        print(f"[-] run \"{want}\" not found. Available:")
        for x in runs[-10:]:
            print(f"    {Path(x['_dir']).name}")
        return 1
    out = _rerender(cfg, sel, args.reevaluate)
    print(f"[+] report rebuilt: {out}" + ("  (re-evaluated)" if args.reevaluate else "")
          + "  – the previous report was kept as report.<time>.bak.html")
    return 0


def cmd_report(cfg: dict, args) -> int:
    if output_unprotected(cfg):
        return 3
    if getattr(args, "run", None):
        return cmd_report_run(cfg, args)
    fulls = list_runs(cfg, "full")
    fulls = [f for f in fulls if f.get("findings")]
    if not fulls:
        print("[-] no evaluable 'full' run yet")
        return 1
    cur = fulls[-1]
    t_cur = datetime.fromisoformat(cur["started"])
    cutoff = t_cur - timedelta(days=args.days - 1)
    older = [f for f in fulls[:-1] if datetime.fromisoformat(f["started"]) <= cutoff]
    prev = older[-1] if older else (fulls[-2] if len(fulls) > 1 else None)
    since = t_cur - timedelta(days=args.days)
    period = [x for x in list_runs(cfg) if datetime.fromisoformat(x["started"]) >= since]
    trend = fulls[-8:]
    html = report.render(cur, load_catalog(cfg), prev, period, cfg, trend=trend, history=fulls[-8:-1],
                         title=f"Weekly report, week {t_cur.isocalendar()[1]}/{t_cur.isocalendar()[0]}")
    outdir = Path(cfg["output_dir"]) / "reports"
    outdir.mkdir(parents=True, exist_ok=True)
    out = Path(args.out) if args.out else outdir / f"n8watch-W{t_cur.isocalendar()[1]:02d}-{t_cur:%Y-%m-%d}.html"
    C.write_private(out, html)
    shutil.copyfile(out, outdir / "latest.html")
    print(f"[+] Report: {out}")
    return 0


def cmd_compare(cfg: dict, args) -> int:
    if output_unprotected(cfg):
        return 3
    """Compare a finding with a host list (one IP per line, e.g. from an earlier penetration test)."""
    import re
    runs = [r for r in list_runs(cfg, "full") if r.get("findings")]
    if not runs:
        print("[-] no 'full' run available")
        return 1
    f = next((x for x in runs[-1]["findings"] if x["id"] == args.finding), None)
    if not f:
        print(f"[-] {args.finding} not in the last run")
        return 1
    ip_re = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}")
    ref = {m for line in open(args.list, encoding="utf-8", errors="ignore") for m in ip_re.findall(line)}
    got = {m for a in f["affected"] for m in ip_re.findall(a)}
    print(f"{args.finding}: status {f['status']} · tool {len(got)} hosts · reference {len(ref)} hosts")
    print(f"  matching        : {len(got & ref)}")
    print(f"  reference only  : {', '.join(sorted(ref - got)) or '–'}   <- check: fixed, off, not reached?")
    print(f"  tool only       : {', '.join(sorted(got - ref)) or '–'}   <- check: new or false positive?")
    return 0


def cmd_status(cfg: dict, args) -> int:
    for r in list_runs(cfg)[-15:]:
        cnt = {}
        for f in r.get("findings", []):
            cnt[f["status"]] = cnt.get(f["status"], 0) + 1
        print(f"{Path(r['_dir']).name:32} {len(r.get('live', [])):4} hosts  "
              + "  ".join(f"{k}:{v}" for k, v in sorted(cnt.items())) + ("  ERROR" if r.get("error") else ""))
    return 0


UNIT = """[Unit]
Description=n8watch {name}
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart={py} -I {script} --config {cfg} {args}
# refuses to start if the code or the configuration can be changed by anyone but root
Environment=N8WATCH_STRICT=1
Environment=HOME=/run/n8watch/{name}
Nice=10
UMask=0077
# /run/n8watch/{name}: tmpfs for password files and the NetExec work folder – removed by systemd when the run ends,
# also after a crash or kill. One folder per unit: systemd deletes it whenever the unit ends, so a shared one would
# take the files of a run that is still active with it.
RuntimeDirectory=n8watch/{name}
RuntimeDirectoryMode=0700
LogsDirectory=n8watch
LogsDirectoryMode=0700
# file system read-only except the output folder, the log folder (/var/log/n8watch) and /run/n8watch
ProtectSystem=strict
ReadWritePaths={out} -/run/n8watch
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
NoNewPrivileges=yes
# root, but only the capabilities a scanner needs: raw sockets (nmap), interfaces, ports < 1024 (passive listening)
CapabilityBoundingSet=CAP_NET_RAW CAP_NET_ADMIN CAP_NET_BIND_SERVICE
AmbientCapabilities=
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK AF_PACKET
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictSUIDSGID=yes
RestrictRealtime=yes
RestrictNamespaces=yes
LockPersonality=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
"""
SYSTEMD_DIR = Path("/etc/systemd/system")
TIMER = """[Unit]
Description=n8watch {name} schedule

[Timer]
OnCalendar={cal}
Persistent=false
RandomizedDelaySec=300

[Install]
WantedBy=timers.target
"""


_UNIT_VALUE = __import__("re").compile(r"/[A-Za-z0-9_./@+-]{1,250}")


def unit_value(v) -> str:
    """A path that goes into a systemd unit: absolute, one line, no spaces, no %, $, quotes, semicolons or
    backslashes – nothing systemd would expand or split, so no extra directive or argument can be smuggled in."""
    v = str(v)
    if not _UNIT_VALUE.fullmatch(v) or "/../" in v or v.endswith("/.."):
        raise ValueError(f"not allowed in a systemd unit: {v!r}")
    return v


def render_unit(name: str, args: str, config: str, cfg: dict) -> str:
    """UNIT with every interpolated value validated (SEC-040). name/args come from n8watch itself."""
    if name not in ("discovery", "full", "report") or args not in ("run --profile discovery", "run --profile full",
                                                                       "report --days 7"):
        raise ValueError("unknown job")
    return UNIT.format(name=name, py=unit_value(sys.executable), script=unit_value(HERE / "n8watch.py"),
                       cfg=unit_value(os.path.abspath(config)), args=args,
                       out=unit_value(os.path.abspath(cfg["output_dir"])))


def valid_calendar(cal: str) -> bool:
    """One line, harmless characters, and systemd accepts it (if systemd-analyze is there)."""
    import re
    if not re.fullmatch(r"[A-Za-z0-9 ,:*./~+-]{1,100}", cal):
        return False
    sa = shutil.which("systemd-analyze")
    if not sa:
        return True
    return subprocess.run([sa, "calendar", cal], capture_output=True, env=C.tool_env()).returncode == 0


def trusted_problems(config_path: str, cfg: dict) -> list[str]:
    """What a root run depends on: the n8watch code tree, the Python interpreter, the configuration, the
    credentials file and the catalog."""
    out = trust.runtime_problems() + trust.problems(SKILL_ROOT, tree=True) + trust.problems(sys.executable) \
        + trust.problems(config_path)
    cf = (cfg.get("ad") or {}).get("credentials_file")
    if cf and os.path.lexists(cf):
        out += trust.problems(cf)
    cat = Path(cfg.get("catalog") or "catalog/findings.yaml")
    out += trust.problems(cat if cat.is_absolute() else SKILL_ROOT / cat)
    return list(dict.fromkeys(out))


def cmd_inventory(cfg: dict, args) -> int:
    """Installed tools with versions and integrity -> CycloneDX SBOM (SEC-015/037)."""
    import supplychain as S
    comps = S.collect(cfg, verify=not args.no_verify)
    for c in comps:
        print(f"  {c['name']:16} {str(c.get('version', '–'))[:28]:28} {c.get('integrity', c['status'])}")
    if args.json:
        C.write_private(Path(args.json), json.dumps(S.cyclonedx(comps), indent=2))
        print(f"[+] SBOM: {args.json}")
    v = S.verdict(comps)
    print({0: "[+] all components present and verified", 1: "[-] integrity check failed",
           2: "[!] components missing"}[v])
    return v


def cmd_install_schedule(cfg: dict, args) -> int:
    if os.geteuid() != 0:
        print("[-] root required")
        return 1
    bad = trusted_problems(args.config, cfg)
    if bad:
        print("[-] the timers would run code or configuration that is not protected (root-owned, not writable by others):")
        print("\n".join("    " + x for x in bad[:20]))
        print("    Install n8watch to a root-owned folder (install.sh offers /opt/n8watch) and keep the config in /etc.")
        return 1
    sched = cfg.get("schedule", {})
    jobs = {"discovery": "run --profile discovery", "full": "run --profile full", "report": "report --days 7"}
    for name, cal in list(sched.items()):
        if name in jobs and cal and not valid_calendar(str(cal)):
            print(f"[-] schedule.{name}: not a valid systemd calendar expression: {cal!r}")
            return 1
    refresh = getattr(args, "refresh", False)
    for name, a in jobs.items():
        cal = sched.get(name)
        if refresh:
            # after an update: bring installed services to this version; timers and what is enabled stay as they are
            if not (SYSTEMD_DIR / f"n8watch-{name}.service").is_file():
                continue
        elif not cal:
            continue
        unit = f"n8watch-{name}"
        try:
            svc = render_unit(name, a, args.config, cfg)
        except ValueError as ex:
            print(f"[-] {ex}")
            return 1
        files = [(f"{unit}.service", svc)]
        if not refresh:
            files.append((f"{unit}.timer", TIMER.format(name=name, cal=cal)))
        for fn, txt in files:
            dst = SYSTEMD_DIR / fn
            C.write_private(dst, txt)
            os.chmod(dst, 0o644)
        print(f"[+] {unit}.service" if refresh else f"[+] {unit}.timer  ({cal})")
    subprocess.run(["systemctl", "daemon-reload"], check=False, env=C.tool_env())
    if refresh:
        return 0
    for name in jobs:
        if sched.get(name):
            subprocess.run(["systemctl", "enable", "--now", f"n8watch-{name}.timer"], check=False, env=C.tool_env())
    subprocess.run(["systemctl", "list-timers", "n8watch-*", "--no-pager"], check=False, env=C.tool_env())
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="n8watch")
    _dc = DEFAULT_CFG if (Path(DEFAULT_CFG).exists() or not Path(LEGACY_CFG).exists()) else LEGACY_CFG
    ap.add_argument("--config", default=os.environ.get("N8WATCH_CONFIG", _dc))
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("preflight")
    p_inv = sub.add_parser("inventory", help="installed tools, versions, integrity -> CycloneDX SBOM")
    p_inv.add_argument("--json", metavar="FILE", help="write the SBOM to FILE")
    p_inv.add_argument("--no-verify", action="store_true", help="skip dpkg --verify (faster)")
    sub.add_parser("check-creds", help="single test login of the audit account against the DC")
    p = sub.add_parser("run")
    p.add_argument("--profile", choices=["full", "discovery"], default="full")
    p.add_argument("--force", action="store_true", help="ignore scan time windows")
    p.add_argument("--only", nargs="+", metavar="STEP", help="only these steps: " + ", ".join(STEPS))
    p.add_argument("--target", nargs="+", metavar="IP/NET", help="only these targets (must be in scope)")
    p.add_argument("--checks", nargs="+", metavar="NWATCH-ID",
                   help="only these checks (a scan profile): the steps follow from them, switched-off checks stay off")
    p.add_argument("--label", metavar="NAME", help="with --checks: name of the scan profile, shown in the result")
    p.add_argument("--max-rate", type=int, metavar="PPS",
                   help="nmap --max-rate for this run only (default: scan.max_rate, e.g. 300)")
    p.add_argument("--timing", choices=["T2", "T3", "T4"], help="nmap timing for this run only (default: scan.timing)")
    p.add_argument("-v", "--verbose", action="store_true", help="show full commands in the terminal (run.log always has them)")
    p = sub.add_parser("report")
    p.add_argument("--days", type=int, default=7)
    p.add_argument("--out")
    p.add_argument("--run", metavar="RUN", help="rebuild the report of an existing run (folder name, its prefix, "
                                               "'latest' or 'all') - no scan")
    p.add_argument("--reevaluate", action="store_true",
                   help="with --run: re-evaluate findings with the current checks.py (collected data stays unchanged); "
                        "with --run all the new findings are saved into each result.json")
    sub.add_parser("status")
    p = sub.add_parser("compare")
    p.add_argument("--finding", required=True)
    p.add_argument("--list", required=True, help="text file with IPs (one IP per line)")
    p = sub.add_parser("install-schedule")
    p.add_argument("--refresh", action="store_true",
                   help="only rewrite the installed n8watch services for this version (after an update); timers stay")
    args = ap.parse_args()
    os.umask(0o077)                     # results, raw output and logs: owner only
    cfg = load_cfg(args.config)
    if os.geteuid() == 0 and args.cmd in ("run", "preflight", "check-creds", "report"):
        bad = trusted_problems(args.config, cfg)
        if bad and trust.strict():
            print("[-] refusing to run as root: code or configuration can be changed by other users")
            print("\n".join("    " + x for x in bad[:20]))
            return 3
        if bad and args.cmd in ("run", "preflight"):
            print(f"[!] runs as root from a folder other users can change ({bad[0]}"
                  f"{f' and {len(bad) - 1} more' if len(bad) > 1 else ''}) – see install.sh (/opt/n8watch)", file=sys.stderr)
    return {"preflight": cmd_preflight, "inventory": cmd_inventory, "check-creds": cmd_check_creds, "run": cmd_run, "report": cmd_report, "status": cmd_status,
            "compare": cmd_compare, "install-schedule": cmd_install_schedule}[args.cmd](cfg, args)


if __name__ == "__main__":
    sys.exit(main())
