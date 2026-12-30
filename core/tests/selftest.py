#!/usr/bin/env python3
"""Parser and evaluation self-test with sample outputs (no network access).

  python3 tests/selftest.py [--html /tmp/selftest.html]

On Kali additionally: copy real outputs from runs/<run>/raw/ into tests/fixtures/
to check the parsers against the installed tool versions (see references/kali-validation.md).
"""
import argparse
from datetime import datetime, timezone
import copy
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "tests")]      # also with python3 -I
import yaml  # noqa: E402

import checks  # noqa: E402
import collectors as C  # noqa: E402
import report  # noqa: E402

FX = ROOT / "tests" / "fixtures"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--html", default="/tmp/n8watch-selftest.html")
    args = ap.parse_args()
    cfg = yaml.safe_load(open(ROOT / "config" / "scope.example.yaml"))
    cfg["scope"]["include"] = ["10.70.0.0/24", "10.71.0.0/24", "10.72.0.0/24", "10.73.0.0/24", "10.80.0.0/24"]   # test scope, independent of the example
    base = yaml.safe_load(open(ROOT / "catalog" / "findings.yaml"))

    hosts = C.parse_nmap_xml(FX / "nmap_tcp.xml")
    udp = C.parse_nmap_xml(FX / "nmap_udp.xml")
    smb = C.parse_nxc_banner((FX / "nxc_smb_banner.txt").read_text(), "SMB")
    ldapb = C.parse_nxc_banner((FX / "nxc_ldap_banner.txt").read_text(), "LDAP")
    shares = C.parse_nxc_shares((FX / "nxc_shares.txt").read_text())
    snmp = {}
    import re
    for m in re.finditer(r"^(\d+\.\d+\.\d+\.\d+)\s+\[([^\]]+)\]", (FX / "onesixtyone.txt").read_text(), re.M):
        snmp.setdefault(m.group(1), []).append(m.group(2))

    data = {"profile": "full", "started": "2026-12-06T01:00:00+01:00", "project": cfg["project"],
            "scanner": "kali-selftest", "live": sorted(hosts), "hosts": hosts, "tcp_scanned": True,
            "udp_hosts": udp, "have_creds": True,
            "nxc": {"available": True, "smb": smb, "ldap": ldapb, "anon_shares": shares, "anon_users": {},
                    "ntlm_auth_ok": True, "sessions": {}, "ntlm_reflection": []},
            "snmp": snmp, "ldap": {"maq": 0, "krbtgt_pwdlastset": "2026-09-01T10:00:00+00:00",
                     "kerberoastable": [], "unconstrained": []},
            "certipy": {"vulns": {}}, "wpad": {"wpad.corp.local": [], "wpad": []},
            "egress": {"host": "portquiz.net", "open": False, "error": "timed out"}}
    # --- MSSQL EPA: instance list + RelayInformer parser ------------------------
    data["udp_hosts"].update(C.parse_nmap_xml(FX / "nmap_udp_mssql.xml"))
    data["ldap"]["mssql_spns"] = ["MSSQLSvc/10.73.0.8:1433", "MSSQLSvc/10.99.1.1:1433",
                                  "MSSQLSvc/10.73.0.8:SQLEXPRESS"]
    inst = C.mssql_instances(data, cfg)
    got = {(t["ip"], t["port"]) for t in inst["targets"]}
    want = {("10.80.0.23", 1433), ("10.70.0.20", 50211), ("10.73.0.8", 1433)}
    fails_pre = 0
    if got != want or not any("10.99.1.1" in o for o in inst["out_of_scope"]):
        print(f"[FAIL] MSSQL instances: {sorted(got)} / outside: {inst['out_of_scope']}")
        fails_pre += 1
    else:
        print(f"[ok ] MSSQL instances: {len(got)} in scope, SPN outside scope detected")
    ri = {("10.80.0.23", 1433): "relayinformer_off.txt", ("10.70.0.20", 50211): "relayinformer_required.txt",
          ("10.73.0.8", 1433): "relayinformer_prereq.txt"}
    results = [{**t, **C.parse_relayinformer((FX / ri[(t["ip"], t["port"])]).read_text())} for t in inst["targets"]]
    data["mssql_epa"] = {**inst, "results": results}
    epa = checks.evaluate_mssql_epa(data["mssql_epa"], cfg)
    ok_epa = (epa["status"] == "OPEN" and any("10.80.0.23:1433 – EPA off" in a for a in epa["affected"])
              and not any("10.73.0.8" in a for a in epa["affected"]) and "not testable" in epa["note"]
              and not any("50211" in a for a in epa["affected"]))
    cfg_v = {**cfg, "mssql_epa": {"verified": [{"target": "10.80.0.23:1433", "date": "2026-12-10", "note": "test"}]}}
    epa_v = checks.evaluate_mssql_epa(data["mssql_epa"], cfg_v)
    # AUD-001: the untestable instance 10.73.0.8 is not hidden by the verified one – REVIEW, not RESOLVED
    ok_epa = ok_epa and epa_v["status"] == "REVIEW" and "verified 2026-12-10: test" in epa_v["note"] \
        and any("10.73.0.8" in a for a in epa_v["affected"])
    cfg_o = {**cfg, "mssql_epa": {"verified": [{"target": "10.80.0.23:1433", "datum": "2026-12-10", "notiz": "legacy"}]}}
    ok_epa = ok_epa and "verified 2026-12-10: legacy" in checks.evaluate_mssql_epa(data["mssql_epa"], cfg_o)["note"]
    print(f"[{'ok ' if ok_epa else 'FAIL'}] MSSQL EPA rating (Off→open, Required+TLS→ok, error→not verified, never RESOLVED beside ok, verified, old keys)")
    fails_pre += not ok_epa

    # --- nxc ldap --query (LDAP with signing/channel binding) -----------------------------
    k = C.parse_nxc_query((FX / "nxc_ldap_query_krbtgt.txt").read_text())
    sp = C.parse_nxc_query((FX / "nxc_ldap_query_spn.txt").read_text())
    ok_q = (k and C._filetime(k[0]["attrs"]["pwdLastSet"][0]).startswith("2025-10-25")
            and sp and sp[0]["attrs"]["sAMAccountName"] == ["svc-sql"]
            and "MSSQLSvc/sql01.corp.local:1433" in sp[0]["attrs"]["servicePrincipalName"])
    print(f"[{'ok ' if ok_q else 'FAIL'}] nxc ldap --query parser (krbtgt pwdLastSet, multi-value SPN)")
    fails_pre += not ok_q

    # --- krbtgt via rpcclient, English and German locale ----------
    en = "\tPassword last set Time   :\tTue, 12 May 2026 10:00:00 CEST\n"
    de = "\tPassword last set Time   :\tDi, 12 Mai 2026 10:00:00 CEST\n"
    ok_r = (str(C.parse_rpc_time(en)).startswith("2026-05-12") and str(C.parse_rpc_time(de)).startswith("2026-05-12")
            and C.parse_rpc_time("Password last set Time : Thu, 01 Jan 1970 01:00:00 CET") is None)
    meta = ("LDAP 10.0.0.1 389 DC01 msDS-ReplAttributeMetaData <DS_REPL_ATTR_META_DATA>\n"
            "<pszAttributeName>unicodePwd</pszAttributeName>\n<dwVersion>4</dwVersion>\n"
            "<ftimeLastOriginatingChange>2024-01-15T08:00:00Z</ftimeLastOriginatingChange>\n</DS_REPL_ATTR_META_DATA>")
    mm = re.search(r"<pszAttributeName>unicodePwd</pszAttributeName>.*?<ftimeLastOriginatingChange>([^<]+)<", meta, re.S)
    ok_r = ok_r and bool(mm) and mm.group(1).startswith("2024-01-15")
    ok_r = ok_r and bool(C.relayinformer_broken(open(FX / "relayinformer_broken.txt").read()))
    ok_r = ok_r and C.parse_nxc_shares(open(FX / "nxc_shares_samba_list.txt").read()) == {"10.0.9.15": ["public (visible only)"]}
    ok_r = ok_r and C.parse_nxc_reg_sessions(open(FX / "nxc_reg_sessions.txt").read()) == {"10.0.9.11": ["CORP\\admin1"]}
    _q = C.parse_nxc_query("LDAP 10.0.0.1 389 DC [+] Response for object: CN=PC1,DC=x\nLDAP 10.0.0.1 389 DC operatingSystem      Windows 10 Pro\nLDAP 10.0.0.1 389 DC operatingSystemVersion 10.0 (19045)")
    ok_r = ok_r and _q[0]["raw"]["operatingSystem"] == "Windows 10 Pro" and _q[0]["raw"]["operatingSystemVersion"] == "10.0 (19045)"
    import inventory as I, tempfile
    _cfg = {"output_dir": tempfile.mkdtemp()}
    _r1 = {"_dir": "/x/r1", "started": "2026-12-01T01:00", "live": ["10.0.0.5"], "hosts": {}, "nxc": {"smb": {"10.0.0.5": {"name": "LT-1"}}}}
    _r2 = {"started": "2026-12-08T01:00", "live": ["10.0.0.9", "10.0.0.7"], "hosts": {},
           "nxc": {"smb": {"10.0.0.9": {"name": "LT-1"}, "10.0.0.7": {"name": "PC-NEW"}}}}
    _iv = I.for_run(I.update(_cfg, [_r1], _r2, "r2"), _r2, "r2")
    ok_r = ok_r and _iv["10.0.0.9"] == {"first": "2026-12-01", "new": False, "other_ips": ["10.0.0.5"]} and _iv["10.0.0.7"]["new"]
    _tx = Path(tempfile.mkdtemp()) / "t.xml"
    _tx.write_text('<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="10.0.0.1" addrtype="ipv4"/>'
                   '<ports><port protocol="tcp" portid="22"><state state="open"/></port></ports></host>'
                   '<host><status state="up"/><address addr="10.0.0.2" addrtype="ipv4"/><ports></ports></host>'
                   '<host><status state="up"/><address addr="10.0.0.3" addrtype="ipv4"/><ports><port prot')
    ok_r = ok_r and list(C.parse_nmap_xml(_tx)) == ["10.0.0.1", "10.0.0.2"] and C.nmap_done_hosts(_tx) == {"10.0.0.1", "10.0.0.2"}
    import changes as CH
    _pv = {"live": ["10.0.0.5", "10.0.0.6", "10.0.0.7"], "hosts": {"10.0.0.5": {"mac": "AA:BB:CC:00:00:0A"}},
           "nxc": {"smb": {"10.0.0.5": {"name": "LT-A", "domain": "corp.local", "os": "Windows 11 Build 26100"},
                           "10.0.0.7": {"name": "LT-B"}}},
           "findings": [{"id": "X", "status": "OPEN", "affected": ["10.0.0.5 (LT-A)", "10.0.0.6 [public]", "10.0.0.7 (LT-B)"]},
                        {"id": "Y", "status": "OPEN", "affected": ["10.0.0.5:111"]},
                        {"id": "W", "status": "OPEN", "affected": ["10.0.0.5 (LT-A)"]}]}
    _cu = {"live": ["10.0.0.5", "10.0.0.6", "10.0.0.8"], "hosts": {"10.0.0.6": {"mac": "aa:bb:cc:00:00:0a"}},
           "nxc": {"smb": {"10.0.0.5": {"name": "LT-C"}, "10.0.0.6": {"name": "LT-A", "domain": "corp.local",
                                                                       "os": "Windows 11 Build 26100"},
                           "10.0.0.8": {"name": "LT-D"}}},
           "inventory": {"10.0.0.5": {"new": True}, "10.0.0.6": {"new": False}, "10.0.0.8": {"new": True}},
           "findings": [{"id": "X", "status": "OPEN", "affected": ["10.0.0.6 (LT-A)", "10.0.0.5 (LT-C)"]},
                        {"id": "Y", "status": "OPEN", "v": 2, "affected": ["10.0.0.6:111 (TCP+UDP)"]},
                        {"id": "W", "status": "RESOLVED", "affected": []}]}
    _c = CH.compare(_cu, _pv)
    _rx = {r["id"]: r for r in _c["rows"]}
    ok_r = ok_r and _rx["X"]["added"] == [] and _rx["X"]["fix"] == [] and _rx["X"]["newdev"] == ["10.0.0.5 (LT-C)"] \
        and sorted(_rx["X"]["unseen"]) == ["10.0.0.6 [public]", "10.0.0.7 (LT-B)"] \
        and _rx["W"]["fix"] == ["10.0.0.5 (LT-A) – now 10.0.0.6"] and [m["id"] for m in _c["meth"]] == ["Y"] \
        and {u["label"]: u["taken_by"] for u in _c["unseen_devices"]} == {"10.0.0.6": "LT-A", "LT-B (10.0.0.7)": ""}
    _c2 = CH.compare({"live": ["10.0.0.5"], "hosts": {"10.0.0.5": {"hostname": "bmc01.corp.local"}}, "findings": []},
                     {"live": ["10.0.0.5"], "hosts": {}, "findings": []})
    ok_r = ok_r and _c2["new_devices"] == [] and _c2["unseen_devices"] == []      # name only got added: the same device
    # entries without an IP: old German texts and the growing krbtgt age are not a change; another template is
    _c3 = CH.compare({"hosts": {}, "findings": [
                          {"id": "E", "status": "OPEN", "affected": ["TCP 445 -> portquiz.net reachable"]},
                          {"id": "K", "status": "OPEN", "affected": ["krbtgt: 230 days old"]},
                          {"id": "T", "status": "OPEN", "affected": ["template User2 (ESC1)"]}]},
                     {"hosts": {}, "findings": [
                          {"id": "E", "status": "OPEN", "affected": ["TCP 445 -> portquiz.net erreichbar"]},
                          {"id": "K", "status": "OPEN", "affected": ["krbtgt: 223 Tage alt"]},
                          {"id": "T", "status": "OPEN", "affected": ["Vorlage User3 (ESC1)"]}]})
    ok_r = ok_r and [(r["id"], r["added"], r["fix"]) for r in _c3["rows"]] == \
        [("T", ["template User2 (ESC1)"], ["template User3 (ESC1)"])]
    import history as HI
    _h = HI.build([{"started": "2026-12-08T01:00", "live": ["10.0.0.5", "10.0.0.6"], "hosts": {},
                    "nxc": {"smb": {"10.0.0.5": {"name": "LT-A"}}},
                    "findings": [{"id": "F", "status": "OPEN", "affected": ["10.0.0.5", "10.0.0.6"]}]},
                   {"started": "2026-12-09T01:00", "live": ["10.0.0.9"], "hosts": {},
                    "nxc": {"smb": {"10.0.0.9": {"name": "LT-A"}}},
                    "findings": [{"id": "F", "status": "OPEN", "affected": []}]}])
    ok_r = ok_r and sorted(r[2] for r in _h["f"]["F"]) == ["OB", "ON"] and _h["runs"] == ["08 Dec", "09 Dec"] \
        and HI.build([{"started": "2026-12-10T01:00"}, {"started": "2026-12-10T11:37"}])["runs"] == ["10 Dec 01:00", "10 Dec 11:37"]
    # reverse DNS: two PTR records in changing order -> always the same, sorted result
    import socket as _so, threading as _th, struct as _st
    _srv = _so.socket(_so.AF_INET, _so.SOCK_DGRAM); _srv.bind(("127.0.0.1", 0)); _port = _srv.getsockname()[1]

    def _dns_srv():
        for order in (("VM-Old", "vm-apptest"), ("vm-apptest", "VM-Old")):
            q, a = _srv.recvfrom(512)
            qend = 12 + q[12:].index(b"\x00") + 5
            ans = b"".join(b"\xc0\x0c" + _st.pack(">HHIH", 12, 1, 60, len(n) + 7) + bytes([len(n)]) + n.encode()
                           + b"\x04corp\x00" for n in order)
            _srv.sendto(q[:2] + _st.pack(">HHHHH", 0x8580, 1, 2, 0, 0) + q[12:qend] + ans, a)
    _th.Thread(target=_dns_srv, daemon=True).start()
    _p1 = C._ptr_query("10.0.9.120", "127.0.0.1", port=_port)
    _p2 = C._ptr_query("10.0.9.120", "127.0.0.1", port=_port)
    _srv.close()
    ok_r = ok_r and _p1 == _p2 == "vm-apptest.corp / VM-Old.corp"
    # the DNS name is not a key: a device without SMB stays the same via its IP, even if the PTR changes
    _d1 = {"started": "2026-12-08T01:00", "live": ["10.0.0.20"], "hosts": {"10.0.0.20": {"hostname": "vm-old.corp"}},
           "findings": [{"id": "F", "status": "OPEN", "affected": ["10.0.0.20"]}]}
    _d2 = {"started": "2026-12-09T01:00", "live": ["10.0.0.20"], "hosts": {"10.0.0.20": {"hostname": "vm-app.corp"}},
           "findings": [{"id": "F", "status": "OPEN", "affected": ["10.0.0.20"]}]}
    _cd = CH.compare(_d2, _d1)
    _hd = HI.build([_d1, _d2])
    ok_r = ok_r and _cd["new_devices"] == [] and _cd["unseen_devices"] == [] and _hd["f"]["F"] == [["10.0.0.20", "", "OO"]]
    # an old inventory.json (keys from DNS) is backed up and rebuilt
    _cfg2 = {"output_dir": tempfile.mkdtemp()}
    (Path(_cfg2["output_dir"]) / "inventory.json").write_text('{"n:vm-old": {"first": "2026-01-01", "ips": ["10.0.0.20"]}}')
    _st2 = I.update(_cfg2, [dict(_d1, _dir="/x/d1")], _d2, "d2")
    ok_r = ok_r and "n:vm-old" not in _st2 and _st2["ip:10.0.0.20"]["first"] == "2026-12-08" \
        and len(list(Path(_cfg2["output_dir"]).glob("inventory.bak-*.json"))) == 1
    # name chain: SMB (unique/not generic) -> certificate with the IP in the SAN -> IP
    _cert = ("Subject: commonName=vm-apptest.corp.local/organizationName=X\n"
             "Subject Alternative Name: DNS:vm-apptest.corp.local, IP Address:10.80.1.120\nIssuer: commonName=CA")
    _s1 = {"live": ["10.80.1.120", "10.80.1.121", "10.80.1.7", "10.80.1.8", "10.71.1.5", "10.71.1.6", "10.80.1.9", "10.80.1.10"],
           "hosts": {"10.80.1.120": {"hostname": "vm-old.corp.local", "ports": {"443/tcp": {"scripts": {"ssl-cert": _cert}}}},
                     "10.80.1.121": {"ports": {"443/tcp": {"scripts": {"ssl-cert": _cert}}}},          # another IP in the SAN
                     "10.80.1.9": {"ports": {"443/tcp": {"scripts": {"ssl-cert": "Subject: commonName=*.corp.local\n"
                                                                     "Subject Alternative Name: DNS:*.corp.local, IP Address:10.80.1.9"}}}},
                     "10.80.1.10": {"ports": {"8443/tcp": {"scripts": {"ssl-cert": "Subject: organizationName=Fortinet\n"
                                                                     "Subject Alternative Name: IP Address:10.80.1.10\nIssuer: commonName=CORP-CA"}}}}},
           "nxc": {"smb": {"10.80.1.7": {"name": "DISKSTATION", "os": "Unix - Samba"},
                           "10.80.1.8": {"name": "DISKSTATION", "os": "Unix - Samba"},
                           "10.71.1.5": {"name": "LT-1", "os": "Windows 11"}, "10.71.1.6": {"name": "LT-1", "os": "Windows 11"}}}}
    ok_r = ok_r and CH._names(_s1) == {"10.80.1.120": "VM-APPTEST", "10.80.1.121": "", "10.80.1.7": "", "10.80.1.8": "",
                                       "10.71.1.5": "LT-1", "10.71.1.6": "LT-1", "10.80.1.9": "", "10.80.1.10": ""}
    import scoring as S
    _k = {"findings": [{"id": "A", "group": "ad", "severity": "critical", "count": "domain"},
                       {"id": "B", "group": "ad", "severity": "high", "count": "hosts"},
                       {"id": "C", "group": "relay", "severity": "high", "count": "hosts"}]}
    _fs = [{"id": "A", "status": "OPEN", "affected": ["x", "y"]}, {"id": "B", "status": "REVIEW", "affected": ["1", "2", "3"]},
           {"id": "C", "status": "NOT_CHECKED", "affected": []}]
    _s = S.score(_fs, _k, {})
    ok_r = ok_r and _s["findings"]["A"]["points"] == 40 and _s["findings"]["B"]["points"] == 12 and _s["overall"] == 52 \
        and _s["incomplete"] == ["Relay & man-in-the-middle"] and [g["score"] for g in _s["groups"]] == [None, 52]
    # catalogue and scoring config of older versions with German keys/values give the same result
    _ko = {"findings": [{"id": "A", "gruppe": "ad", "schwere": "kritisch", "zaehlung": "domaene"},
                        {"id": "B", "gruppe": "ad", "schwere": "hoch", "zaehlung": "hosts"},
                        {"id": "C", "gruppe": "relay", "schwere": "hoch", "zaehlung": "hosts"}]}
    ok_r = ok_r and S.score(_fs, _ko, {})["overall"] == 52 \
        and S.score(_fs, _k, {"scoring": {"severity": {"kritisch": 10}}})["findings"]["A"]["points"] == 10
    _req = C.parse_relayinformer(open(FX / "relayinformer_de_required.txt").read())
    ok_r = ok_r and _req["epa"] == "required" and _req["encryption"] == "required" and not _req["error"]
    ok_r = ok_r and "German SQL error message" in (C.parse_relayinformer(open(FX / "relayinformer_de.txt").read())["error"] or "")
    print(f"[{'ok ' if ok_r else 'FAIL'}] krbtgt: rpcclient (en/de, 1970 = unset), replication metadata; RelayInformer start error detected; changes, history, inventory, scoring")
    fails_pre += not ok_r

    # --- EoL from AD (operatingSystem) and client isolation (scanner in a scope segment) ----
    data["ldap"]["computers"] = [
        {"name": "pc-old.corp.local", "os": "Windows 10 Pro", "version": "10.0 (19045)",
         "lastlogon": datetime.now(timezone.utc).isoformat()},
        {"name": "pc-legacy.corp.local", "os": "Windows 7 Professional", "version": "6.1 (7601)",
         "lastlogon": "2024-01-01T00:00:00+00:00"},
        {"name": "pc-new.corp.local", "os": "Windows 11 Enterprise", "version": "10.0 (26100)",
         "lastlogon": datetime.now(timezone.utc).isoformat()}]
    data["scanner_ip"] = "10.80.0.50"

    # --- passive listening: parser + evaluation ---------------------------------------
    import struct
    import passive as P
    q = b"\x06PC-007\x00\x00\x01\x00\x01"
    enc = "".join(chr(65 + (b >> 4)) + chr(65 + (b & 15)) for b in b"FILESRV01".ljust(15) + b" ")
    nb = bytes([32]) + enc.encode() + b"\x00\x00\x20\x00\x01"
    ok_p = (P.parse("LLMNR", struct.pack("!HHHHHH", 1, 0, 1, 0, 0, 0) + q)["name"] == "PC-007"
            and P.parse("LLMNR", struct.pack("!HHHHHH", 1, 0x8000, 1, 0, 0, 0) + q) is None
            and P.parse("NBT-NS", struct.pack("!HHHHHH", 1, 0x0110, 1, 0, 0, 0) + nb)["name"] == "FILESRV01")
    data["passive"] = {"seconds": 900, "errors": [], "bound": ["NBT-NS udp/137", "LLMNR udp/5355", "mDNS udp/5353"],
                       "sources": {"LLMNR": {"10.80.0.60": {"count": 3, "names": ["PC-007"], "kinds": ["query"]}}}}
    pf = {f["id"]: f for f in checks.evaluate(data, cfg)}
    ok_p = ok_p and pf["NWATCH-006"]["status"] == "OPEN" and pf["NWATCH-005"]["status"] == "REVIEW"
    print(f"[{'ok ' if ok_p else 'FAIL'}] passive listening: parser LLMNR/NBT-NS, LLMNR seen→open, NBT-NS empty→review")
    fails_pre += not ok_p
    data["scanner_ip"] = "172.31.0.6"   # e.g. WSL NAT: not in scope -> listening is not meaningful
    pf2 = {f["id"]: f for f in checks.evaluate(data, cfg)}
    ok_w = pf2["NWATCH-006"]["status"] == "MANUAL" and pf2["NWATCH-034"]["status"] == "MANUAL"
    print(f"[{'ok ' if ok_w else 'FAIL'}] scanner outside scope (WSL NAT): 005–007 and 034 → manual")
    fails_pre += not ok_w
    data["scanner_ip"] = "10.80.0.50"
    del data["passive"]

    # AD CS: ESC1 (template) and ESC6/ESC16 (CA) separately
    _cv = data["certipy"]
    data["certipy"] = {"vulns": {"ESC6": ["CORP-CA"]}}
    _e = {f["id"]: f for f in checks.evaluate(data, cfg)}
    ok_e = _e["NWATCH-029"]["status"] == "RESOLVED" and _e["NWATCH-049"]["status"] == "REVIEW"
    data["certipy"] = {"vulns": {"ESC6": ["CORP-CA"], "ESC16": ["CORP-CA"], "ESC1": ["User2"]}}
    _e = {f["id"]: f for f in checks.evaluate(data, cfg)}
    ok_e = ok_e and _e["NWATCH-029"]["status"] == "OPEN" and _e["NWATCH-049"]["status"] == "OPEN" \
        and len(_e["NWATCH-049"]["affected"]) == 2
    data["certipy"] = _cv
    print(f"[{'ok ' if ok_e else 'FAIL'}] AD CS: ESC6 alone → 049 review; ESC6+ESC16 → 049 open; ESC1 → 029 open")
    fails_pre += not ok_e

    # NWATCH-050: Tier-0 accounts not in Protected Users (nested groups, disabled and stale adminCount ignored)
    def _o(dn, **at):
        return {"dn": dn, "attrs": {k: (v if isinstance(v, list) else [str(v)]) for k, v in at.items()}, "raw": {}}
    D = "DC=corp,DC=local"
    res_t = {
        "groups": [_o(f"CN=Domain Admins,CN=Users,{D}", primaryGroupToken=512, memberOf=[f"CN=Administrators,CN=Builtin,{D}"]),
                   _o(f"CN=Administrators,CN=Builtin,{D}", primaryGroupToken=544),
                   _o(f"CN=Geschützte Benutzer,CN=Users,{D}", primaryGroupToken=525),
                   _o(f"CN=T0-Admins,OU=Groups,{D}", primaryGroupToken=1601, memberOf=[f"CN=Domain Admins,CN=Users,{D}"]),
                   _o(f"CN=T0-Protected,OU=Groups,{D}", primaryGroupToken=1602, memberOf=[f"CN=Geschützte Benutzer,CN=Users,{D}"]),
                   _o(f"CN=Backup,OU=Groups,{D}", primaryGroupToken=1603)],
        "admins": [_o(f"CN=adm-a,OU=Admins,{D}", sAMAccountName="adm-a", userAccountControl=512,
                      memberOf=[f"CN=T0-Admins,OU=Groups,{D}"]),                          # nested DA, not protected
                   _o(f"CN=adm-b,OU=Admins,{D}", sAMAccountName="adm-b", userAccountControl=512,
                      memberOf=[f"CN=Domain Admins,CN=Users,{D}", f"CN=T0-Protected,OU=Groups,{D}"]),   # protected (nested)
                   _o(f"CN=adm-old,OU=Admins,{D}", sAMAccountName="adm-old", userAccountControl=512,
                      memberOf=[f"CN=Backup,OU=Groups,{D}"]),                             # stale adminCount
                   _o(f"CN=adm-off,OU=Admins,{D}", sAMAccountName="adm-off", userAccountControl=514,
                      memberOf=[f"CN=Domain Admins,CN=Users,{D}"])],                       # disabled
    }
    t0 = C.tier0_shape(res_t)
    f50 = checks._tier0_protected(t0)
    ok_t0 = (f50["status"] == "OPEN" and len(f50["affected"]) == 1 and f50["affected"][0].startswith("adm-a (")
             and "Domain Admins" in f50["affected"][0] and "Administrators" in f50["affected"][0]
             and [a["user"] for a in t0["accounts"]] == ["adm-a", "adm-b"])
    print(f"[{'ok ' if ok_t0 else 'FAIL'}] NWATCH-050: nested Tier-0 admin outside Protected Users open; nested protection, "
          f"disabled and stale adminCount ignored ({f50['affected']})")
    fails_pre += not ok_t0

    # NWATCH-051: NTLMv1 on DCs from the GPOs that apply to them (precedence chain, disabled links, blocked inheritance)
    G1, G2, G3 = "{11111111-1111-1111-1111-111111111111}", "{22222222-2222-2222-2222-222222222222}", "{33333333-3333-3333-3333-333333333333}"
    def _l(*gs):
        return "".join(f"[LDAP://cn={g},cn=policies,cn=system,{D};{n}]" for g, n in gs)
    res_n = {
        "domain": [_o(D, gPLink=_l((G1, 0)))],
        "gpo_ous": [_o(f"OU=Domain Controllers,{D}", gPLink=_l((G2, 0), (G3, 1)))],
        "gpos": [_o(f"CN={g},CN=Policies,CN=System,{D}", cn=g, displayName=n, flags=0)
                 for g, n in ((G1, "Default Domain Policy"), (G2, "Default Domain Controllers Policy"), (G3, "Old"))],
        "dcs": [_o(f"CN=DC01,OU=Domain Controllers,{D}", dNSHostName="dc01.corp.local", operatingSystem="Windows Server 2022 Standard"),
                _o(f"CN=DC02,OU=Domain Controllers,{D}", dNSHostName="dc02.corp.local", operatingSystem="Windows Server 2025 Standard")],
    }
    for g in res_n["dcs"]:
        g["raw"]["operatingSystem"] = g["attrs"]["operatingSystem"][0] + " " + " ".join(g["attrs"]["operatingSystem"][1:])
    shp = C.dc_gpo_shape(res_n)
    chain = [g["name"] for g in shp["dcs"][0]["gpos"]]
    inf = lambda lv: ("[Unicode]\r\nUnicode=yes\r\n[Registry Values]\r\n"
                      f"MACHINE\\System\\CurrentControlSet\\Control\\Lsa\\LmCompatibilityLevel=4,{lv}\r\n").encode("utf-16")
    ok_n = chain == ["Default Domain Controllers Policy", "Default Domain Policy"] and C.parse_gpttmpl(inf(5)) == 5 \
        and C.parse_gpttmpl("[Unicode]\nUnicode=yes\n".encode("utf-16")) is None
    def _lv(vals):
        sh = __import__("copy").deepcopy(shp)
        for d in sh["dcs"]:
            for g in d["gpos"]:
                g["level"] = vals.get(g["name"])
        return checks._ntlmv1_dcs(sh)
    f_unset = _lv({})
    f_ok = _lv({"Default Domain Controllers Policy": 5})
    f_bad = _lv({"Default Domain Policy": 3})
    f_mix = _lv({"Default Domain Controllers Policy": 5, "Default Domain Policy": 3})
    ok_n = ok_n and f_unset["status"] == "OPEN" and "default 3" in f_unset["affected"][0] and len(f_unset["affected"]) == 1 \
        and f_ok["status"] == "RESOLVED" and f_bad["status"] == "OPEN" and "Default Domain Policy" in f_bad["affected"][0] \
        and f_mix["status"] == "REVIEW" and "2025" in f_ok["note"]
    res_n["gpo_ous"][0]["attrs"]["gPOptions"] = ["1"]                  # DC OU blocks inheritance
    blocked = [g["name"] for g in C.dc_gpo_shape(res_n)["dcs"][0]["gpos"]]
    ok_n = ok_n and blocked == ["Default Domain Controllers Policy"]
    print(f"[{'ok ' if ok_n else 'FAIL'}] NWATCH-051: GPO chain of the DCs, not set = default 3 open, level 5 fixed, "
          f"disagreeing GPOs review, Server 2025 without NTLMv1, blocked inheritance ({chain} / {blocked})")
    fails_pre += not ok_n

    cfg.setdefault("scan", {})["segment_type"] = "client"
    data["findings"] = checks.evaluate(data, cfg)
    F0 = {f["id"]: f for f in data["findings"]}
    eol = F0["NWATCH-038"]
    ok_eol = (any("pc-old" in a for a in eol["affected"]) and not any("pc-legacy" in a or "pc-new" in a for a in eol["affected"])
              and "hidden" in eol["note"])
    print(f"[{'ok ' if ok_eol else 'FAIL'}] EoL from AD: active Win10 reported, stale account hidden, Win11 ok")
    fails_pre += not ok_eol
    ci = F0["NWATCH-034"]
    ok_ci = ci["status"] == "OPEN" and all(a.startswith("10.80.0.") for a in ci["affected"])
    print(f"[{'ok ' if ok_ci else 'FAIL'}] client isolation derived from the scan: {ci['status']} {ci['affected'][:2]}")
    fails_pre += not ok_ci
    st_of = lambda t: next(f for f in checks.evaluate(data, {**cfg, "scan": {**cfg["scan"], "segment_type": t}} if t
                                                       else {**cfg, "scan": {k: v for k, v in cfg["scan"].items() if k != "segment_type"}})
                           if f["id"] == "NWATCH-034")["status"]
    ok_seg = st_of("server") == "NOT_CHECKED" and st_of(None) == "MANUAL"
    print(f"[{'ok ' if ok_seg else 'FAIL'}] client isolation: server segment not applicable, without segment_type manual")
    fails_pre += not ok_seg
    F = {f["id"]: f for f in data["findings"]}

    expect = {
        "NWATCH-001": "OPEN", "NWATCH-002": "OPEN", "NWATCH-003": "RESOLVED",
        "NWATCH-004": "OPEN", "NWATCH-007": "MANUAL", "NWATCH-006": "MANUAL", "NWATCH-005": "MANUAL",
        "NWATCH-008": "OPEN", "NWATCH-015": "OPEN", "NWATCH-016": "OPEN",
        "NWATCH-017": "OPEN", "NWATCH-018": "OPEN", "NWATCH-019": "OPEN",
        "NWATCH-021": "OPEN", "NWATCH-022": "RESOLVED", "NWATCH-023": "OPEN",
        "NWATCH-025": "OPEN", "NWATCH-030": "REVIEW", "NWATCH-032": "OPEN",
        "NWATCH-035": "OPEN", "NWATCH-038": "OPEN", "NWATCH-040": "INFO",
        "NWATCH-041": "OPEN", "NWATCH-042": "OPEN", "NWATCH-048": "OPEN",
        "NWATCH-012": "RESOLVED", "NWATCH-010": "NOT_CHECKED", "NWATCH-045": "REVIEW",
        "NWATCH-046": "RESOLVED", "NWATCH-036": "MANUAL",
    }
    expect["NWATCH-047"] = "OPEN"
    fails = fails_pre
    for fid, st in expect.items():
        got = F.get(fid, {}).get("status")
        mark = "ok " if got == st else "FAIL"
        fails += got != st
        print(f"[{mark}] {fid:16} expected {st:12} got {got}")
    missing = [b["id"] for b in base["findings"] if b["id"] not in F]
    if missing:
        print("[FAIL] without evaluation:", missing)
        fails += 1

    prev = copy.deepcopy(data)
    prev["started"] = "2026-11-29T01:00:00+01:00"
    for f in prev["findings"]:
        if f["id"] == "NWATCH-001":
            f["affected"] = [a for a in f["affected"] if "CL-0815" not in a]
        if f["id"] == "NWATCH-022":
            f["status"], f["affected"] = "OPEN", ["10.73.0.5:5432"]
    prev["hosts"].pop("10.80.0.23")
    older = []
    for d, drop in (("2026-11-15T01:00:00+01:00", True), ("2026-11-22T01:00:00+01:00", False)):
        o = copy.deepcopy(prev)
        o["started"] = d
        for f in o["findings"]:
            if f["id"] == "NWATCH-047" and drop:
                f["status"], f["affected"] = "NOT_CHECKED", []
        older.append(o)
    html = report.render(data, base, prev, [prev, data], cfg, trend=[prev, data], title="Self-test, week 49/2026",
                         history=older)
    Path(args.html).write_text(html, encoding="utf-8")
    # ---- AUD-001: failed or partial scans never close findings ------------------------------------------
    import copy as _cp
    import changes as _chg
    dA = _cp.deepcopy(data)
    dA.pop("findings", None)
    dA["step_errors"], dA["tcp_done"] = ["nmap_tcp"], list(dA["live"])        # nmap output unusable
    FA = [f for f in checks.evaluate(dA, cfg) if f["id"] in checks.SOURCE["tcp"]]
    okA = FA and all(f.get("checked") == [] and f["status"] != "RESOLVED" for f in FA)
    dB = _cp.deepcopy(dA)
    half = sorted(dB["live"])[: max(1, len(dB["live"]) // 2)]
    dB["step_errors"], dB["tcp_done"] = [], half                              # time budget hit: half finished
    FB = [f for f in checks.evaluate(dB, cfg) if f["id"] in checks.SOURCE["tcp"] and f["status"] not in ("NOT_CHECKED", "MANUAL")]
    okB = FB and all(set(f.get("checked") or []) <= set(half) for f in FB)
    skip = checks.evaluate_mssql_epa({"targets": [{"ip": "10.1.1.1", "port": 1433}], "results": [],
                                      "auth_skipped": ["10.1.1.1"], "out_of_scope": []}, cfg)
    okC = skip["status"] == "NOT_CHECKED"
    pv = {"live": ["10.0.0.5"], "hosts": {"10.0.0.5": {"ports": {}}},
          "findings": [{"id": "NWATCH-015", "status": "OPEN", "affected": ["10.0.0.5:23 – telnet"]}]}
    cu = {"live": ["10.0.0.5"], "hosts": {"10.0.0.5": {"ports": {}}},
          "findings": [{"id": "NWATCH-015", "status": "RESOLVED", "affected": [], "checked": []}]}
    r1 = (_chg.compare(cu, pv) or {}).get("rows") or [{}]
    cu["findings"][0]["checked"] = ["10.0.0.5"]
    r2 = (_chg.compare(cu, pv) or {}).get("rows") or [{}]
    okD = (not r1[0].get("fix") and any("not verified" in x for x in r1[0].get("unseen", []))
           and r2[0].get("fix") == ["10.0.0.5:23 – telnet"])
    for ok_, txt_ in ((okA, "AUD-001: TCP output unusable → no host counts as checked, nothing RESOLVED"),
                      (okB, "AUD-001: partial TCP scan → only finished hosts count as checked"),
                      (okC, "AUD-001: MSSQL instances found but all skipped → NOT_CHECKED, not RESOLVED"),
                      (okD, "AUD-001: report compare – not covered = 'not verified', covered = fixed")):
        print(f"[{'ok ' if ok_ else 'FAIL'}] {txt_}")
        fails += not ok_

    # ---- AUD-001 (retest): coverage per finding, host, service and instance --------------------------------
    def _run1(**kw):
        d_ = {"profile": "test", "tcp_scanned": True, "step_errors": [], "live": ["10.0.1.1", "10.0.1.2"],
              "tcp_done": ["10.0.1.1", "10.0.1.2"], "steps": ["tcp", "smb"],
              "hosts": {"10.0.1.1": {"ports": {"3389/tcp": {"state": "open", "service": "ms-wbt-server",
                                                            "scripts": {"rdp-enum-encryption": "CredSSP (NLA): SUCCESS"}},
                                               "445/tcp": {"state": "open", "service": "microsoft-ds", "scripts": {}}},
                                     "hostscripts": {}},
                        "10.0.1.2": {"ports": {"3389/tcp": {"state": "open", "service": "ms-wbt-server", "scripts": {}},
                                               "445/tcp": {"state": "open", "service": "microsoft-ds", "scripts": {}},
                                               "80/tcp": {"state": "open", "service": "http", "scripts": {}}},
                                     "hostscripts": {}}},
              "nxc": {"smb": {"10.0.1.1": {"name": "SRV1", "signing": "True", "smbv1": "False"},
                              "10.0.1.2": {"name": "SRV2", "signing": "", "smbv1": "False"}}}}
        d_.update(kw)
        return {f["id"]: f for f in checks.evaluate(d_, cfg)}
    R1 = _run1()
    f3, f1, f25 = R1["NWATCH-003"], R1["NWATCH-001"], R1["NWATCH-025"]
    okN = (f3["status"] == "REVIEW" and f3["checked"] == ["10.0.1.1"] and any("10.0.1.2:3389" in a for a in f3["affected"])
           and f25["status"] == "REVIEW" and "10.0.1.2" not in f25["checked"])
    okS = (f1["status"] == "REVIEW" and f1["checked"] == ["10.0.1.1"] and any("10.0.1.2:445" in a for a in f1["affected"]))
    R2 = _run1(step_errors=["nmap_tcp"])                         # parser error / unusable XML
    R3 = _run1(step_errors=["nxc_smb_banner"])                    # nxc output cut off (truncated) or failed
    okP = (all(R2[x]["checked"] == [] and R2[x]["status"] != "RESOLVED" for x in ("NWATCH-003", "NWATCH-015", "NWATCH-025"))
           and R3["NWATCH-001"]["status"] != "RESOLVED" and "10.0.1.2" not in R3["NWATCH-001"]["checked"])
    ms = {"targets": [{"ip": "10.0.1.1", "port": 1433}, {"ip": "10.0.1.1", "port": 50000}, {"ip": "10.0.1.2", "port": 1433}],
          "results": [{"ip": "10.0.1.1", "port": 1433, "epa": "required", "encryption": "required"},
                      {"ip": "10.0.1.1", "port": 50000, "epa": None, "encryption": None, "error": "timeout"},
                      {"ip": "10.0.1.2", "port": 1433, "epa": "required", "encryption": "required"}],
          "auth_skipped": [], "out_of_scope": []}
    R4 = _run1(mssql_epa=ms)["NWATCH-047"]
    okM = (R4["status"] != "RESOLVED" and "10.0.1.1" not in R4["checked"] and "10.0.1.2" in R4["checked"]
           and any("10.0.1.1:50000" in a for a in R4["affected"]))
    pv1 = {"live": ["10.0.1.2"], "hosts": {"10.0.1.2": {"ports": {}}}, "nxc": {"smb": {"10.0.1.2": {"name": "SRV2"}}},
           "findings": [{"id": "NWATCH-003", "status": "OPEN", "affected": ["10.0.1.2"]}]}
    cu1 = {"live": ["10.0.1.2"], "hosts": {"10.0.1.2": {"ports": {}}}, "nxc": {"smb": {"10.0.1.2": {"name": "SRV2"}}},
           "findings": [dict(f3)]}
    row1 = ((_chg.compare(cu1, pv1) or {}).get("rows") or [{}])[0]
    okK = (not row1.get("fix") and row1.get("s") != "RESOLVED"
           and any("10.0.1.2" in x and "not verified" in x for x in f3["affected"] + row1.get("unseen", [])))
    for ok_, txt_ in ((okN, "AUD-001: missing NSE result (rdp-enum-encryption, http-title) → that host not checked, REVIEW not RESOLVED"),
                      (okS, "AUD-001: missing SMB signing value → host not checked, REVIEW not RESOLVED"),
                      (okP, "AUD-001: parser error or cut-off tool output → nothing RESOLVED from that source"),
                      (okM, "AUD-001: MSSQL – an ok instance does not hide a failed one on the same host"),
                      (okK, "AUD-001: known open finding stays when the recheck could not verify the host")):
        print(f"[{'ok ' if ok_ else 'FAIL'}] {txt_}")
        fails += not ok_

    # ---- AUD-001 (retest 3): script output is checked for a usable result, not only for being there ---------
    def _smbrun(out, **kw):
        d_ = {"profile": "test", "tcp_scanned": True, "live": ["192.0.2.10"], "tcp_done": ["192.0.2.10"],
              "hosts": {"192.0.2.10": {"ports": {"445/tcp": {"state": "open", "service": "microsoft-ds",
                                                             "scripts": {"smb2-security-mode": out}}},
                                       "hostscripts": {}}}, "nxc": {}}
        d_.update(kw)
        return {f["id"]: f for f in checks.evaluate(d_, cfg)}["NWATCH-001"]
    e_new = _smbrun("ERROR: Script execution failed (use -d to debug)", step_errors=[])
    e_old = _smbrun("ERROR: Script execution failed (use -d to debug)")            # result without step_errors
    e_empty = _smbrun("", step_errors=[])
    e_good = _smbrun("\n  3:1:1: \n    Message signing enabled and required", step_errors=[])
    e_bad = _smbrun("\n  3:1:1: \n    Message signing enabled but not required", step_errors=[])
    okE = (e_new["status"] != "RESOLVED" and e_old["status"] != "RESOLVED" and e_empty["status"] != "RESOLVED"
           and e_good["status"] == "RESOLVED" and e_bad["status"] == "OPEN"
           and checks.nse_ok("http-title", "Site doesn't have a title (text/html).")
           and not checks.nse_ok("rdp-enum-encryption", "ERROR: Script execution failed")
           and not checks.nse_ok("ssh2-enum-algos", "  TIMEOUT"))
    print(f"[{'ok ' if okE else 'FAIL'}] AUD-001: NSE output validated – 'ERROR: Script execution failed' or empty output "
          f"never RESOLVED, valid output still decides ({e_new['status']}/{e_old['status']}/{e_empty['status']}/"
          f"{e_good['status']}/{e_bad['status']})")
    fails += not okE

    # ---- NWATCH-001/002: banner of NetExec 1.5 (SMBv1:None, signing:True without meaning) and the scripts of nmap ----
    off_, on_ = "\n  dialects: \n    2:0:2\n    3:1:1", "\n  dialects: \n    NT LM 0.12 (SMBv1) [dangerous, but default]\n    2:0:2"
    req_, opt_ = "\n  3:1:1: \n    Message signing enabled and required", "\n  3:1:1: \n    Message signing enabled but not required"
    def _smb2(sign, v1, dial=None, sec=None, where="hostscripts", **kw):
        scr = {k: v for k, v in (("smb-protocols", dial), ("smb2-security-mode", sec)) if v is not None}
        port = {"state": "open", "service": "microsoft-ds", "scripts": scr if where == "scripts" else {}}
        d_ = {"profile": "full", "tcp_scanned": True, "step_errors": [], "live": ["192.0.2.10"], "tcp_done": ["192.0.2.10"],
              "hosts": {"192.0.2.10": {"ports": {"445/tcp": port}, "hostscripts": scr if where == "hostscripts" else {}}},
              "nxc": {"smb": {"192.0.2.10": {"name": "SRV1", "signing": sign, "smbv1": v1, "raw": f"(signing:{sign}) (SMBv1:{v1})"}}} if sign else {}}
        d_.update(kw)
        r_ = {f["id"]: f for f in checks.evaluate(d_, cfg)}
        return d_, r_["NWATCH-001"], r_["NWATCH-002"]
    R_, O_, V_ = "RESOLVED", "OPEN", "REVIEW"
    bad_smb = []
    for case_, want1, want2 in ((("True", "None"), V_, V_), (("True", "None", off_, req_), R_, R_), (("True", "None", off_, opt_), O_, R_),
                               (("True", "None", on_, req_), R_, O_), (("False", "None"), O_, V_), (("True", "False"), R_, R_),
                               (("True", "False", on_, opt_), O_, O_), (("False", "True"), O_, O_), (("True", "None", "ERROR: x", ""), V_, V_),
                               ((None, None, off_, opt_), O_, R_), ((None, None, on_, req_, "scripts"), R_, O_), ((None, None), V_, V_)):
        d_, f1_, f2_ = _smb2(*case_)
        for f_, w_ in ((f1_, want1), (f2_, want2)):
            sure = w_ != V_
            text = report.why(f_["id"], (f_["affected"] or ["-"])[0], "192.0.2.10", d_)
            if f_["status"] != w_ or f_["checked"] != (["192.0.2.10"] if sure else []) or any(map(checks.unverified, f_["affected"])) == sure \
                    or (not sure and ("does not settle it" if case_[0] else "usable answer") not in text):
                bad_smb.append((case_, f_["id"], f_["status"], f_["checked"], text))
    import evidence as _ev
    d_, f1_, f2_ = _smb2("True", "None", off_, opt_)
    e1_ = _ev.Evidence(d_).of("NWATCH-001", f1_["affected"][0])
    d_, _, f2_ = _smb2("True", "None")
    e2_ = _ev.Evidence(d_).of("NWATCH-002", f2_["affected"][0])
    okV = (not bad_smb and checks.smb_unclear(d_) == ["192.0.2.10"] and not checks.smb_unclear(_smb2("True", "None", off_, req_)[0])
           and ("not required", True) in e1_["rows"][-1] and e1_["src"] == "nmap"
           and ("(SMBv1:None)", True) in e2_["rows"][0] and "no proof" in e2_["note"] and "smb-protocols" in e2_["again"]
           and checks.unverified("192.0.2.10:445 – x (not verified) · not seen since 2026-12-01") and not checks.unverified("192.0.2.10 (SRV1) · not verified in this run")
           and _smb2(None, None, on_, None, step_errors=["nmap_tcp"])[2]["checked"] == [])
    print(f"[{'ok ' if okV else 'FAIL'}] NWATCH-001/002: SMBv1:None and an unreliable signing:True are neither a hit nor an all-clear, nmap decides {bad_smb or ''}")
    fails += not okV

    # ---- AUD-001 (coverage of the remaining per-host checks), data limits of untrusted answers --------------
    import history as _hist
    def _by(d_, c_=cfg):
        return {f["id"]: f for f in checks.evaluate(d_, c_)}
    two_ = ["10.0.1.1", "10.0.1.2"]
    p445 = {"445/tcp": {"state": "open", "service": "microsoft-ds", "scripts": {}}}
    cfg_c = {**cfg, "scope": {**cfg["scope"], "include": ["10.0.1.0/24"]}, "scan": {**(cfg.get("scan") or {}), "segment_type": "client"}}
    def _cov(**kw):
        d_ = {"profile": "full", "tcp_scanned": True, "step_errors": [], "live": two_, "tcp_done": two_, "scanner_ip": "10.0.1.200",
              "dcs": two_, "hosts": {ip: {"ports": dict(p445), "hostscripts": {}} for ip in two_},
              "nxc": {"smb": {ip: {"name": n, "signing": "True", "smbv1": "False", "os": "Windows Server 2022 Build 20348"}
                              for ip, n in zip(two_, ("SRV1", "SRV2"))},
                      "ldap": {"10.0.1.1": {"name": "SRV1", "signing": "Enforced", "channel_binding": "Always"},
                               "10.0.1.2": {"name": "SRV2", "signing": "Enforced", "channel_binding": "Always"}},
                      "sessions": {}, "sessions_checked": two_},
              "ldap": {"computers": []}}
        d_.update(kw)
        return d_
    good = _by(_cov(), cfg_c)
    part = _cov(tcp_done=two_[:1])
    part["nxc"]["smb"]["10.0.1.2"]["os"] = ""
    part["nxc"]["sessions_checked"] = two_[:1]
    part["nxc"]["ldap"] = {"10.0.1.1": {"name": "SRV1", "signing": "Enforced", "channel_binding": "Always"}}
    bad_ = _by(part, cfg_c)
    ids_ = ("NWATCH-009", "NWATCH-034", "NWATCH-038", "NWATCH-041", "NWATCH-042")
    okF = (all(good[x].get("checked") == two_ for x in ids_) and all(bad_[x].get("checked") == two_[:1] for x in ids_)
           and all(good[x]["status"] == "RESOLVED" and bad_[x]["status"] == "REVIEW" for x in ids_[3:]))
    def _x(ad, aff, **kw):
        return {"started": "2026-12-01T01:00:00", "live": two_, "hosts": {}, "nxc": {}, "ldap": ad,
                "findings": [{"id": "NWATCH-038", "status": "OPEN" if aff else "RESOLVED", "affected": aff, "checked": two_}], **kw}
    eol = ["AD: OLD01 – Windows 7 6.1 (7601)"]
    was, no_ad, with_ad = _x({"computers": []}, eol), _x({"error": "no answer"}, []), _x({"computers": []}, [])
    c_no = _chg.compare(no_ad, was)["rows"][0]
    c_yes = _chg.compare(with_ad, was)["rows"][0]
    okX = (not c_no["fix"] and any("not verified" in x for x in c_no["unseen"]) and c_yes["fix"] == eol
           and not any(x["added"] for x in (_chg.compare(was, no_ad) or {}).get("rows", [])))
    h_ = _hist.build([was, no_ad, with_ad])
    un = [_x({}, a_, live=["10.0.0.5"], hosts={"10.0.0.5": {"ports": {}}}) for a_ in (["10.0.0.5 (Windows 7)"], [], [])]
    un[1]["findings"][0]["checked"], un[2]["findings"][0]["checked"] = [], ["10.0.0.5"]
    okH = h_["f"]["NWATCH-038"][0][2] == "OXB" and _hist.build(un)["f"]["NWATCH-038"][0][2] == "OXB"
    blank = _cp.deepcopy(data)
    n_blank = 0
    for h__ in blank["hosts"].values():
        for p__ in h__["ports"].values():
            if "http-title" in p__.get("scripts", {}):
                p__["scripts"]["http-title"] = "   "
                n_blank += 1
    okR = n_blank > 0 and "</html>" in report.render(blank, base, None, [blank], cfg)
    many = {"hosts": {"10.70.0.20": {"ports": {"1433/tcp": {"state": "open", "service": "ms-sql-s", "scripts": {}}}, "hostscripts": {}}},
            "sql_browser": {"10.70.0.20": [{"instance": f"I{i}", "port": i} for i in (0, 1433, 70000, *range(2000, 2400))]}}
    im = C.mssql_instances(many, cfg)
    okI = (len(im["targets"]) == 1 + C.MSSQL_MAX_REPORTED and im["capped"] == {"10.70.0.20": 400 - C.MSSQL_MAX_REPORTED}
           and all(1 <= t["port"] <= 65535 for t in im["targets"]))
    ms_ = {**im, "results": [{**t, "epa": "required", "encryption": "required"} for t in im["targets"]], "auth_skipped": []}
    f47 = _run1(mssql_epa=ms_)["NWATCH-047"]
    okI = okI and f47["status"] == "REVIEW" and "10.70.0.20" not in f47["checked"]
    for ok_, txt_ in ((okF, "AUD-001: sessions, client isolation, end of life, LDAP signing/channel binding – only covered hosts count as checked"),
                      (okX, "AUD-001: end-of-life computers from AD – a run without AD data does not close them"),
                      (okH, "AUD-001: history – a run that did not cover the device shows 'not checked', not 'not affected'"),
                      (okR, f"report: blank page titles ({n_blank}) do not stop the report"),
                      (okI, "MSSQL: reported instances limited per host, invalid ports dropped, the rest counts as not tested")):
        print(f"[{'ok ' if ok_ else 'FAIL'}] {txt_}")
        fails += not ok_

    # ---- AUD-002 (architecture decision): SMB name + domain is the identity; conflicts are shown -------------
    def _rn(ips, dom="EXAMPLE", **extra):
        return {"live": list(ips), "hosts": {},
                "nxc": {"smb": {ip: {"name": "TEST-PC", "domain": dom, "os": "Windows 10.0 Build 19045"} for ip in ips}},
                **extra}
    two = _rn(["192.0.2.10", "192.0.2.20"])
    okD = (_chg._names(two) == {"192.0.2.10": "TEST-PC", "192.0.2.20": "TEST-PC"}
           and _chg.identity_conflicts(two) == {"TEST-PC": ["192.0.2.10", "192.0.2.20"]})
    twodom = {"live": ["192.0.2.10", "192.0.2.20"], "hosts": {},
              "nxc": {"smb": {"192.0.2.10": {"name": "TEST-PC", "domain": "EXAMPLE"},
                              "192.0.2.20": {"name": "TEST-PC", "domain": "OTHER"}}}}
    okDD = _chg._names(twodom) == {"192.0.2.10": "", "192.0.2.20": ""} and not _chg.identity_conflicts(twodom)
    def _row(prev, cur):
        return ((_chg.compare(cur, prev) or {}).get("rows") or [{}])[0]
    p_open = lambda ips, dom="EXAMPLE": _rn(ips, dom, findings=[{"id": "NWATCH-015", "status": "OPEN", "affected": ["192.0.2.10:23"]}])
    c_clean = lambda ips, chk, dom="EXAMPLE": _rn(ips, dom, findings=[{"id": "NWATCH-015", "status": "RESOLVED",
                                                                       "affected": [], "checked": chk}])
    moved = _row(p_open(["192.0.2.10"]), c_clean(["192.0.2.20"], ["192.0.2.20"]))           # e.g. now in the Wi-Fi
    otherdom = _row(p_open(["192.0.2.10"]), c_clean(["192.0.2.20"], ["192.0.2.20"], dom="OTHER"))
    both_one = _row(p_open(["192.0.2.10"]), c_clean(["192.0.2.10", "192.0.2.20"], ["192.0.2.20"]))
    both_all = _row(p_open(["192.0.2.10"]), c_clean(["192.0.2.10", "192.0.2.20"], ["192.0.2.10", "192.0.2.20"]))
    conf_prev = _row(_rn(["192.0.2.10", "192.0.2.20"], findings=[{"id": "NWATCH-015", "status": "OPEN", "affected": ["192.0.2.10:23"]}]),
                     c_clean(["192.0.2.20"], ["192.0.2.20"]))
    pos = _rn(["192.0.2.10", "192.0.2.20"], findings=[{"id": "NWATCH-015", "status": "OPEN", "affected": ["192.0.2.10:23"],
                                                       "checked": ["192.0.2.10", "192.0.2.20"]}])
    still = _row(p_open(["192.0.2.10"]), pos)
    okM = (bool(moved.get("fix")) and not otherdom.get("fix") and not both_one.get("fix") and bool(both_all.get("fix"))
           and not conf_prev.get("fix") and not still.get("fix")
           and _chg.compare(c_clean(["192.0.2.10", "192.0.2.20"], []), p_open(["192.0.2.10"]))["identity_conflicts"])
    for ok_, txt_ in ((okD, "AUD-002: same name + domain on two IPs at once = one asset with an identity conflict"),
                      (okDD, "AUD-002: same name in two domains = two devices (tracked by IP)"),
                      (okM, "AUD-002: name moved to a new IP (Wi-Fi) → findings carry over and close after a successful check; "
                            "other domain → no; conflict → closes only once every IP of the name is checked")):
        print(f"[{'ok ' if ok_ else 'FAIL'}] {txt_}")
        fails += not ok_

    # ---- AUD-008: run events of the core (central log) also go to the SIEM --------------------------------
    import os as _o8
    if _o8.geteuid() == 0:
        import socket as _s8, threading as _t8, time as _tm8, tempfile as _tf8
        _got8: list = []
        _srv8 = _s8.socket(); _srv8.bind(("127.0.0.1", 0)); _srv8.listen(2)
        def _acc8():
            c, _ = _srv8.accept(); b = b""
            while True:
                d_ = c.recv(65536)
                if not d_:
                    break
                b += d_
            _got8.append(b.decode()); c.close()
        _t8.Thread(target=_acc8, daemon=True).start()
        _ld = Path(_tf8.mkdtemp()); _o8.chmod(_ld, 0o700)
        _nw8 = __import__("n8watch")
        _nw8.central_log({"paths": {"log": str(_ld)}, "siem": {"host": "127.0.0.1", "port": _srv8.getsockname()[1]}},
                         "run=20261217-0100_full event=auth_exception host=10.30.0.10 role=dc")
        _tm8.sleep(0.3)
        ok8 = bool(_got8) and '"event":"auth_exception"' in _got8[0] and " n8watch[" in _got8[0] \
            and (_ld / "n8watch.log").exists()
        print(f"[{'ok ' if ok8 else 'FAIL'}] AUD-008: core run events (start/end, auth exceptions) go to the SIEM as well")
        fails += not ok8

    # ---- a slow SIEM receiver holds up neither the caller nor other events ----------------------------------
    import siem as _si9, socket as _s9, threading as _t9, time as _tm9, tempfile as _tf9
    _got9, _go9 = [], _t9.Event()
    _srv9 = _s9.create_server(("127.0.0.1", 0))
    def _acc9():
        while True:
            c, _ = _srv9.accept(); b = b""
            c.settimeout(0.2)
            _go9.set()
            try:
                while True:
                    try:
                        d_ = c.recv(65536)
                        b += d_
                        if not d_ and b:
                            _got9.append(b); b = b""
                    except TimeoutError:
                        pass
                    c.sendall(b"x"); _tm9.sleep(0.2)          # never closes, always has something to say
            except OSError:
                c.close()
    _t9.Thread(target=_acc9, daemon=True).start()
    _keep9 = _si9.DRAIN
    _si9.DRAIN = 1
    _fw9 = _si9.Forwarder({"host": "127.0.0.1", "port": _srv9.getsockname()[1]}, Path(_tf9.mkdtemp()) / "spool.jsonl")
    _a9 = _t9.Thread(target=_fw9.send, args=({"n": 1},)); _a9.start(); _go9.wait(5)
    _t0 = _tm9.time(); _fw9.send({"n": 2}, background=True); _w9 = _tm9.time() - _t0
    _a9.join(15)
    _end9 = _tm9.time() + 10
    while (_si9.status(_fw9.spool).get("sent") != 2 or _fw9.spool.stat().st_size) and _tm9.time() < _end9:
        _tm9.sleep(0.05)
    _all9 = b"".join(_got9)
    ok9 = _w9 < 0.5 and not _a9.is_alive() and _all9.count(b'{"n":1}') == 1 and _all9.count(b'{"n":2}') == 1 and not _fw9.spool.stat().st_size
    _si9.DRAIN = _keep9
    print(f"[{'ok ' if ok9 else 'FAIL'}] SIEM receiver that never finishes: events are queued at once ({_w9:.2f} s), each one sent once")
    fails += not ok9

    # ---- AUD-007: the scope for credentialed access is fixed before the first logon --------------------------
    import importlib as _il
    import collectors as _C
    _nw = _il.import_module("n8watch")
    def _c7(**ad):
        return {"scope": {"include": ["10.30.0.0/16"], "exclude": ["10.30.9.0/24"]},
                "ad": {"dc_ip": "10.30.0.10", "domain": "corp.local", "auth_scope": ["10.30.0.0/16"],
                       "auth_members_only": False, **ad}}
    c1 = _c7(); ok1, _w1, ex1 = _nw.auth_plan(c1, ["10.30.1.5"])
    c2 = _c7(dc_creds_check_outside_targets=False); ok2, w2, ex2 = _nw.auth_plan(c2, ["10.30.1.5"])
    c3 = _c7(dc_ip="10.30.9.10"); ok3, _w3, _ = _nw.auth_plan(c3, None)
    c4 = _c7(); ok4, _w4, ex4 = _nw.auth_plan(c4, ["10.30.0.10", "10.30.1.5"])
    c5 = _c7(); _nw.auth_plan(c5, None)
    okE = (ok1 and len(ex1) == 1 and ex1[0]["host"] == "10.30.0.10" and ex1[0]["allowed_by"]
           and not ok2 and "off" in w2 and not ex2 and not ok3 and ok4 and not ex4)
    okS = (_C.auth_allowed("10.30.1.5", c1) and not _C.auth_allowed("10.30.1.6", c1)
           and not _C.auth_allowed("10.30.0.10", c1)             # DC outside the targets: only the logon check
           and _C.auth_allowed("10.30.0.10", c4) and _C.auth_allowed("10.30.2.7", c5))
    _calls = []
    class _R7:
        def run(self, *a, **k):
            _calls.append(a)
            return ""
    _old = _C.nxc_bin
    _C.nxc_bin = lambda: "/usr/bin/nxc"
    try:
        g = _C.creds_gate(_R7(), _c7(dc_ip="10.30.9.10"), {"AUDIT_USER": "u", "AUDIT_PASS": "p"})
    finally:
        _C.nxc_bin = _old
    okG = not g["ok"] and not _calls
    for ok_, txt_ in ((okE, "AUD-007: DC outside the targets = logged infrastructure exception (or no logons if not allowed); excluded DC = no logons"),
                      (okS, "AUD-007: credentialed access only to the run's targets (full run: whole allowlist)"),
                      (okG, "AUD-007: logon check refuses a DC outside the scope before any logon")):
        print(f"[{'ok ' if ok_ else 'FAIL'}] {txt_}")
        fails += not ok_

    # ---- NWATCH-052/053/054: versions of Exchange, vCenter and ASP.NET without a logon ---------------------
    import socket as _so
    import threading as _th
    import webversions as W
    okV = all(checks.exchange_state(b)[0] == st for b, st in (
        ("15.1.2507.69", "RESOLVED"), ("15.1.2507.68", "OPEN"), ("15.1.2375.7", "OPEN"), ("15.2.1544.41", "RESOLVED"),
        ("15.2.1748.45", "OPEN"), ("15.2.2562.43", "RESOLVED"), ("15.2.2562.41", "OPEN"), ("15.2.2562", "REVIEW"),
        ("15.2.3000.5", "RESOLVED"), ("15.0.1497.48", "REVIEW"), ("", "REVIEW")))
    okV = okV and all(checks.vcenter_state(v, b)[0] == st for v, b, st in (
        ("8.0.3", "25934264", "RESOLVED"), ("8.0.3", "25600417", "OPEN"), ("8.0.2", "25624321", "OPEN"),
        ("9.0.2.0", "25937208", "RESOLVED"), ("9.0.2.0", "25901331", "OPEN"), ("9.1.1.0", "25901347", "OPEN"),
        ("9.1.2.0", "25946533", "RESOLVED"), ("7.0.3", "24322018", "OPEN"), ("6.7.0", "20504362", "REVIEW"), ("8.0.3", "", "REVIEW")))
    okV = (okV and "59310" in checks.vcenter_state("8.0.2", "24321653")[1] and "59310" not in checks.vcenter_state("8.0.2", "25624321")[1]
           and "59310" not in checks.vcenter_state("8.0.3", "25600417")[1])
    okV = okV and all(checks.aspnet_state(b)[0] == st for b, st in (
        ("4.8.4813.0", "RESOLVED"), ("4.8.4797.0", "OPEN"), ("4.8.9366.0", "RESOLVED"), ("4.8.9344.0", "OPEN"), ("4.7.4152.0", "RESOLVED"),
        ("4.7.3062.0", "OPEN"), ("4.0.30319", "REVIEW"), ("4.0.30319.42000", "REVIEW"), ("2.0.50727.8900", "OPEN"),
        ("2.0.50727.9100", "REVIEW"), ("2.0.50727.9192", "RESOLVED"), ("", "REVIEW"), ("4.8.10011.0", "RESOLVED"), ("4.8.10005.0", "OPEN")))
    okV = okV and [checks.aspnet_state(b, d)[0] for b, d in (("", "2026-11-30"), ("", "2026-12-03"), ("4.8.4813.0", "2026-11-01"))] == \
        ["OPEN", "REVIEW", "RESOLVED"]
    print(f"[{'ok ' if okV else 'FAIL'}] NWATCH-052/053/054: fixed builds per product line (limits exactly at the vendor builds)")
    fails += not okV

    def _about(line, ver, build):
        return ("<returnval><about><name>x</name><fullName>x</fullName><vendor>x</vendor><version>" + ver + "</version><build>"
                + build + "</build><productLineId>" + line + "</productLineId></about></returnval>")
    _page = ("<html><head><title>{t}</title></head><body><span><H1>Server Error in '/' Application.<hr width=100%></H1>"
             "{v}</body></html>")
    _ver = "<b>Version Information:</b>&nbsp;Microsoft .NET Framework Version:4.0.30319; ASP.NET Version:4.8.4797.0"
    _verde = "<b>Versionsinformationen:</b>&nbsp;Microsoft .NET Framework-Version:4.0.30319; ASP.NET-Version:4.8.4813.0"
    _iis = {"server": "Microsoft-IIS/10.0", "x-powered-by": "ASP.NET"}

    def _fake(ip, port, tls, path, body=None, headers=None, name=""):
        a = lambda st, b="", **h: {"status": st, "headers": {**_iis, **{k.replace("_", "-"): v for k, v in h.items()}}, "body": b}  # noqa: E731
        n = ip.rsplit(".", 1)[1]
        if path.startswith("/sdk"):
            line = {"1": "vpx", "2": "embeddedEsx"}.get(n)
            if n == "9":
                raise TimeoutError
            if not line:
                return {"status": 404, "headers": {"server": "nginx"}, "body": ""}
            return {"status": 200, "headers": {}, "body": _about(line, "8.0.3", "25413364") if body else "<name>urn:vim25</name>"}
        if path.startswith("/owa") and n == "3":
            return a(302, location="https://x/owa/auth/logon.aspx?url=x") if path == "/owa/" else a(200, x_owa_version="15.2.2562.41")
        if path == W.PROBE_PATH:
            return {"4": a(404, _page.format(t="x", v=_ver)), "5": a(404, _page.format(t="x", v="")), "6": a(404, "404 - File not found"),
                    "7": a(404, _page.format(t="x", v=_verde)), "8": a(401)}.get(n, a(404))
        return a(404)
    _p = lambda num, prod: {f"{num}/tcp": {"state": "open", "service": "http", "product": prod, "scripts": {"http-title": "x"}}}  # noqa: E731
    _hosts = {f"10.0.2.{i}": {"ports": _p(443, "") if i in (1, 2, 9) else _p(443 if i == 3 else 80, "Microsoft IIS httpd 10.0"),
                              "hostscripts": {}} for i in range(1, 10)}
    _hosts["10.0.2.10"] = {"ports": {}, "hostscripts": {}}
    _of, W.fetch = W.fetch, _fake
    try:
        web, _ = W.collect(_hosts)
        late, _ = W.collect(_hosts, budget=-1)
    finally:
        W.fetch = _of
    _kw = {"hosts": _hosts, "live": sorted(_hosts), "tcp_done": sorted(_hosts), "nxc": {}}
    RW = _run1(web=web, **_kw)
    w2, w3, w4 = (RW[f"NWATCH-05{i}"] for i in (2, 3, 4))
    okW = (w2["status"] == "OPEN" and len(w2["affected"]) == 1 and w2["affected"][0].startswith("10.0.2.3:443")
           and w3["status"] == "OPEN" and len(w3["affected"]) == 1 and w3["affected"][0].startswith("10.0.2.1:443")
           and w4["status"] == "OPEN" and {a.split(":")[0].rsplit(".", 1)[1] for a in w4["affected"]} == {"3", "4", "5", "8"}
           and "4.8.4813.0" in w4["note"] and "105519" in w4["note"])
    print(f"[{'ok ' if okW else 'FAIL'}] NWATCH-052/053/054: vCenter (not ESXi), Exchange and ASP.NET recognised, IIS without ASP.NET is no finding")
    okC = ("10.0.2.9" not in w3["checked"] and "10.0.2.10" in w3["checked"]
           and not {ip for ip in late["not_asked"]} & set(_run1(web=late, **_kw)["NWATCH-053"]["checked"])
           and _run1(**_kw)["NWATCH-052"]["status"] == "NOT_CHECKED")
    print(f"[{'ok ' if okC else 'FAIL'}] NWATCH-052/053/054: a device without an answer is not checked – it closes nothing")
    okY = all(report.why(f, a, a.split(":")[0], {"hosts": _hosts, "web": web}) for f, x in
              (("NWATCH-052", w2), ("NWATCH-053", w3), ("NWATCH-054", w4)) for a in x["affected"])
    print(f"[{'ok ' if okY else 'FAIL'}] NWATCH-052/053/054: evidence in the report")

    # more ways to find ASP.NET and its patch level: links, folders, host names, file date of System.Web.dll, colon in the path
    from datetime import datetime as _dt
    _tick = lambda y, m, d: str((_dt(y, m, d) - _dt(1, 1, 1)).days * 864_000_000_000)      # noqa: E731
    _res = lambda t: f'<script src="/app/WebResource.axd?d=abcDEF_-1234567&amp;t={t}" type="text/javascript"></script>'  # noqa: E731
    _seen = []

    def _site(ip, port, tls, path, body=None, headers=None, name=""):
        _seen.append((ip, name, path))
        a = lambda st, b="", **h: {"status": st, "headers": {**_iis, **{k.replace("_", "-"): v for k, v in h.items()}}, "body": b}  # noqa: E731
        n, js = ip.rsplit(".", 1)[1], "WebResource.axd?d=" in path
        if n == "1":                                            # ASP.NET only in a linked folder, details on
            return a(200, '<a href="/shop/start.aspx">x</a>') if path == "/" else \
                a(404, _page.format(t="x", v=_ver)) if path == f"/shop/{W.PROBE}.aspx" else a(404)
        if n in ("2", "3", "7"):                                # script link: old DLL, new DLL, third-party control
            if js:
                return a(200, "function WebForm_PostBackOptions(a){}" if n != "7" else "function OtherControl(){}")
            return a(302, location="/app/login.aspx") if path == "/" else \
                a(200, _res(_tick(*((2026, 10, 14) if n != "3" else (2026, 12, 9))))) if path == "/app/login.aspx" else a(404)
        if n == "4":                                            # http.sys knows the site only by its certificate name
            if name != "portal.corp.local":
                return {"status": 404, "headers": {"server": "Microsoft-HTTPAPI/2.0"}, "body": ""}
            return a(404, _page.format(t="x", v="")) if path.endswith(".aspx") else a(200)
        if n == "5":                                            # own error pages: only the colon tells
            return a(400) if path.endswith(":") else a(404)
        if n == "6":                                            # redirect to the real name
            return a(302, location="http://intranet.corp.local/") if not name else a(200, x_aspnet_version="4.0.30319")
        return a(404)
    _h2 = {f"10.0.3.{i}": {"ports": _p(80, "Microsoft IIS httpd 10.0"), "hostscripts": {}} for i in (1, 2, 3, 5, 6, 7, 8)}
    _h2["10.0.3.4"] = {"ports": {"8443/tcp": {"state": "open", "service": "http", "tunnel": "ssl", "product": "Microsoft HTTPAPI httpd 2.0",
                       "scripts": {"ssl-cert": "Subject: commonName=portal.corp.local\nSubject Alternative Name: DNS:portal.corp.local, DNS:*.corp.local"}},
                                 "5985/tcp": {"state": "open", "service": "http", "product": "Microsoft HTTPAPI httpd 2.0", "scripts": {}}},
                       "hostscripts": {}}
    _of, W.fetch = W.fetch, _site
    try:
        w5, _ = W.collect(_h2)
    finally:
        W.fetch = _of
    g_ = {x["ip"].rsplit(".", 1)[1]: x for x in w5["iis"]}
    f54 = _run1(web=w5, hosts=_h2, live=sorted(_h2), tcp_done=sorted(_h2), nxc={})["NWATCH-054"]
    st_ = {n: checks.aspnet_state(x["build"], x["date"])[0] if x["aspnet"] == "yes" else x["aspnet"] for n, x in g_.items()}
    okD = (st_ == {"1": "OPEN", "2": "OPEN", "3": "REVIEW", "4": "REVIEW", "5": "REVIEW", "6": "REVIEW", "7": "REVIEW", "8": "no"}
           and g_["2"]["date"] == "2026-10-14" and not g_["7"]["date"] and g_["4"]["name"] == "portal.corp.local"
           and g_["6"]["name"] == "intranet.corp.local" and "10.0.3.8:80" in f54["note"] and f54["status"] == "OPEN"
           and not any("*" in n for _, n, _ in _seen) and all(re.fullmatch(r"/[\w./?=&:-]*", p) for *_, p in _seen))
    print(f"[{'ok ' if okD else 'FAIL'}] NWATCH-054: ASP.NET in folders and behind host names, file date of System.Web.dll (third-party scripts ignored)")
    fails += not okD

    def _serve(parts, wait=0.0, tls=None):                   # one answer from a real socket
        srv = _so.create_server(("127.0.0.1", 0))

        def go():
            c, _ = srv.accept()
            if tls:
                c = tls.wrap_socket(c, server_side=True)
            with c:
                c.recv(4096)
                try:
                    for x in parts:
                        c.sendall(x)
                        time.sleep(wait)
                except OSError:
                    pass
            srv.close()
        import time
        _th.Thread(target=go, daemon=True).start()
        return srv.getsockname()[1]
    import time as _ti
    g1 = W.fetch("127.0.0.1", _serve([b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nX-A: b\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n"]), False, "/")
    g2 = W.fetch("127.0.0.1", _serve([b"HTTP/1.1 200 OK\r\n\r\n" + b"x" * (W.MAX_ANSWER * 2)]), False, "/")
    _ot, W.TIMEOUT = W.TIMEOUT, 0.5
    _t0 = _ti.monotonic()
    try:
        W.fetch("127.0.0.1", _serve([b"H"] * 40, wait=0.1), False, "/")
        g3 = False
    except (OSError, ValueError):
        g3 = _ti.monotonic() - _t0 < 1.5
    finally:
        W.TIMEOUT = _ot
    import certs as _ce                                      # self-signed server, as usual for vCenter
    import ssl as _ssl
    import tempfile as _tf
    with _tf.TemporaryDirectory() as _td:
        _ce.make(Path(_td), "vc.corp.local")
        _cx = _ssl.SSLContext(_ssl.PROTOCOL_TLS_SERVER)
        _cx.load_cert_chain(f"{_td}/selfsigned.pem", f"{_td}/selfsigned.key")
    g4 = W.parse_vcenter(W.fetch("127.0.0.1", _serve([b"HTTP/1.1 200 OK\r\n\r\n" + _about("vpx", "8.0.3", "25600417").encode()], tls=_cx),
                                 True, "/sdk", body=W.SOAP)["body"])
    okF = g4 == {"version": "8.0.3", "build": "25600417"} and g1["body"] == "abcde" and g1["headers"]["x-a"] == "b" and len(g2["body"]) <= W.MAX_ANSWER and g3
    print(f"[{'ok ' if okF else 'FAIL'}] web versions: answers limited in size and total time (also when sent byte by byte), TLS with a self-signed certificate")
    fails += (not okW) + (not okC) + (not okY) + (not okF)

    # optional live mode (web console): merged state header, re-check markers, own comparison label, extra links
    lv = report.render(data, base, prev, [prev, data], cfg, title="Current state",
                       live={"as_of": "2026-12-06T14:58:00", "base": prev["started"], "rechecks": ["06 Dec 14:58"],
                             "prev_label": "Full run 29 Nov", "rc": {"NWATCH-002": ["06 Dec 14:58 · re-check: FS-OLD fixed"]},
                             "links": [("Runs & trend", "/trend")]})
    ok_l = ("State as of" in lv and "FS-OLD fixed" in lv and "Full run 29 Nov" in lv and 'href="/trend"' in lv
            and "State as of" not in html and "FS-OLD fixed" not in html)
    print(f"[{'ok ' if ok_l else 'FAIL'}] report live mode (web console) – default report unchanged")
    fails += not ok_l
    import selection_test                                    # which checks run (selection.py)
    fails += selection_test.run_all()
    import readonly_test                                     # nothing is written, no password is kept
    fails += readonly_test.run_all()
    import hostile_test                                      # input that devices and AD objects control
    fails += hostile_test.run_all()
    import evidence_test                                     # what is kept and shown as evidence of an entry
    fails += evidence_test.run_all()
    print(f"\nReport: {args.html}")
    print("Result:", "PASSED" if not fails else f"{fails} failures")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
