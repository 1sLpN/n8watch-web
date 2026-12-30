#!/usr/bin/env python3
"""n8watch-web self-test: demo runs -> import -> every page renders. No network, no root.

  python3 tests/selftest.py [--n8watch core]      (default: core/ of this repository; works from any folder)
"""
import argparse
import json
import shutil
import subprocess
import sqlite3
import sys
import tempfile
from datetime import date, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))



def _csrf(client):
    """CSRF cookie: __Host-n8csrf with sign-in, n8csrf in local mode (AUD-011)."""
    return client.cookies.get("__Host-n8csrf") or client.cookies.get("n8csrf")

def _raises(fn, exc) -> bool:
    try:
        fn()
    except exc:
        return True
    except Exception:  # noqa: BLE001
        return False
    return False



def _core_dir(arg: str) -> Path:
    """The n8watch core folder: absolute, relative to the current folder, or relative to this repository."""
    p = Path(arg).expanduser()
    cands = [p] if p.is_absolute() else [Path.cwd() / p, ROOT / p]
    for c in cands:
        if (c / "scripts" / "report.py").is_file():
            return c.resolve()
    raise SystemExit(f"[-] no n8watch core at {arg} (looked in: {', '.join(str(c) for c in cands)})")

def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--n8watch", default="core")
    a = ap.parse_args()
    a.n8watch = str(_core_dir(a.n8watch))
    tmp = Path(tempfile.mkdtemp(prefix="n8web-test-"))
    fails = 0

    def check(ok, text):
        nonlocal fails
        fails += not ok
        print(f"[{'ok ' if ok else 'FAIL'}] {text}")

    r = subprocess.run([sys.executable, str(ROOT / "tools" / "make-demo.py"), "--n8watch", a.n8watch, "--out", str(tmp)],
                       capture_output=True, text=True)
    check(r.returncode == 0, "demo runs built from the n8watch self-test")
    if r.returncode:
        print(r.stdout, r.stderr)
        return 1
    cfgf = tmp / "web.yaml"
    cfgf.write_text(f"n8watch_dir: {Path(a.n8watch).expanduser()}\nruns_dir: {tmp / 'runs'}\ndb: {tmp / 'db' / 'n8web.db'}\n"
                    f"audit_log: {tmp / 'audit.jsonl'}\nuser: selftest\nallowed_hosts: [testserver, 127.0.0.1, localhost]\n")

    from n8web import config, db, importer
    cfg = config.load(str(cfgf))
    cat = config.catalog(cfg)
    con = db.connect(cfg["db"])
    c1 = importer.run_import(con, tmp / "runs", cat, {}, log=lambda *_: None)
    c2 = importer.run_import(con, tmp / "runs", cat, {}, log=lambda *_: None)
    check(c1.get("new") == 7 and c2.get("unchanged") == 7, f"import: {c1} / again: {c2}")
    mode = oct(cfg["db"].stat().st_mode & 0o777), oct(cfg["db"].parent.stat().st_mode & 0o777)
    check(mode == ("0o600", "0o700"), f"database owner-only: {mode}")

    # a re-evaluated run (changed result.json) replaces the old rows
    last = sorted(p for p in (tmp / "runs").iterdir() if p.name.endswith("_full"))[-1] / "result.json"
    d = json.loads(last.read_text())
    for f in d["findings"]:
        if f["id"] == "NWATCH-015":
            f["status"], f["affected"] = "RESOLVED", []
    last.write_text(json.dumps(d))
    c3 = importer.run_import(con, tmp / "runs", cat, {}, log=lambda *_: None)
    st = con.execute("SELECT status FROM findings WHERE run_id=? AND fid='NWATCH-015'", (last.parent.name,)).fetchone()[0]
    na = con.execute("SELECT COUNT(*) FROM affected WHERE run_id=? AND fid='NWATCH-015'", (last.parent.name,)).fetchone()[0]
    check(c3.get("updated") == 1 and st == "RESOLVED" and na == 0, "changed run is replaced (no leftover rows)")

    # a broken run folder (older) must not block newer runs; it is reported, not fatal
    bad = tmp / "runs" / "20200101-000000_full"
    bad.mkdir()
    (bad / "result.json").write_text(json.dumps({"profile": "full", "findings": [{"status": "OPEN"}]}))   # no "id"
    newer = tmp / "runs" / "20991231-235959_discovery"
    shutil.copytree(last.parent, newer)
    nd = json.loads((newer / "result.json").read_text())
    nd["profile"] = "discovery"
    nd["hosts"] = {**(nd.get("hosts") or {}), "10.30.0.250": {"ports": {"abc/tcp": {"state": "open"}}}}
    (newer / "result.json").write_text(json.dumps(nd))
    c4 = importer.run_import(con, tmp / "runs", cat, {}, log=lambda *_: None)
    sk = json.loads(con.execute("SELECT value FROM meta WHERE key='import_skipped'").fetchone()[0])
    got = con.execute("SELECT COUNT(*) FROM runs WHERE id=?", (newer.name,)).fetchone()[0]
    check(got == 1 and "20200101-000000_full" in sk and "KeyError" in sk["20200101-000000_full"] and c4.get("skipped") == 1,
          f"import: a broken older run is skipped and reported, the newer run is imported anyway ({c4})")
    shutil.rmtree(bad)
    shutil.rmtree(newer)
    with con:
        con.execute("DELETE FROM runs WHERE id=?", (newer.name,))
        con.execute("DELETE FROM run_hosts WHERE run_id=?", (newer.name,))
        con.execute("DELETE FROM findings WHERE run_id=?", (newer.name,))
        con.execute("DELETE FROM affected WHERE run_id=?", (newer.name,))
    importer.run_import(con, tmp / "runs", cat, {}, log=lambda *_: None)

    dv = {r["key"]: dict(r) for r in con.execute("SELECT * FROM devices")}
    p7 = dv.get("n:PC-0107") or {}
    check(json.loads(p7.get("ips", "[]")) == ["10.30.0.107", "10.30.0.207"] and "ip:10.30.0.207" not in dv,
          "DHCP change: same device, both IPs recorded")
    check(dv.get("n:PC-0125", {}).get("first_run") == last.parent.name, "new device: first seen in the latest run")
    con.close()

    ro = db.connect(cfg["db"], readonly=True)
    try:
        ro.execute("DELETE FROM runs")
        check(False, "web connection is read-only")
    except sqlite3.OperationalError:
        check(True, "web connection is read-only")

    from n8web import state
    cat_f = [{"id": "A", "group": "relay", "severity": "high", "count": "hosts"},
             {"id": "D", "group": "ad", "severity": "high", "count": "domain"}]
    base = {"started": "2026-12-14T01:00", "live": ["10.0.0.1", "10.0.0.2"], "hosts": {},
            "nxc": {"smb": {"10.0.0.1": {"name": "PC-A"}, "10.0.0.2": {"name": "PC-B"}}},
            "findings": [{"id": "A", "status": "OPEN", "affected": ["10.0.0.1 (PC-A)", "10.0.0.2 (PC-B)"]},
                         {"id": "D", "status": "OPEN", "affected": ["krbtgt: 400 days old"]}]}
    rc1 = {"started": "2026-12-14T10:00", "profile": "test", "targets": ["10.0.0.1", "10.0.0.9"], "live": ["10.0.0.1"],
           "steps": ["smb"], "hosts": {}, "nxc": {"smb": {"10.0.0.1": {"name": "PC-A"}}},
           "findings": [{"id": "A", "status": "RESOLVED", "affected": []}, {"id": "D", "status": "NOT_CHECKED", "affected": []}]}
    rc2 = {"started": "2026-12-14T11:00", "profile": "test", "targets": ["10.0.0.2"], "live": [], "steps": ["smb"],
           "findings": [{"id": "A", "status": "RESOLVED", "affected": []}]}
    rc3 = {"started": "2026-12-14T12:00", "profile": "test", "targets": ["10.0.0.5"], "live": ["10.0.0.5"], "steps": ["ldap"],
           "findings": [{"id": "D", "status": "RESOLVED", "affected": []}]}
    m = state.merge(base, [rc2, rc1, rc3], cat_f)
    fm = {f["id"]: f for f in m["data"]["findings"]}
    check(fm["A"]["affected"] == ["10.0.0.2 (PC-B)"] and fm["A"]["status"] == "OPEN",
          "merge: re-checked device fixed, unreachable/untouched device stays open")
    check(fm["D"]["status"] == "RESOLVED" and [e["unreachable"] for e in m["events"]] == [["10.0.0.9"], ["10.0.0.2"], []] and m["as_of"] == rc3["started"],
          "merge: domain check replaced only by a re-check that evaluated it; unreachable target reported")
    m2 = state.merge(base, [dict(rc1, findings=[{"id": "A", "status": "RESOLVED", "affected": []}], live=["10.0.0.1"]),
                            dict(rc1, started="2026-12-14T10:30", targets=["10.0.0.2"], live=["10.0.0.2"],
                                 nxc={"smb": {"10.0.0.2": {"name": "PC-B"}}})], cat_f)
    check({f["id"]: f for f in m2["data"]["findings"]}["A"]["status"] == "RESOLVED", "merge: last device fixed -> no finding")

    from fastapi.testclient import TestClient
    from n8web.web import create_app
    cl = TestClient(create_app(cfg), raise_server_exceptions=False)
    rid = last.parent.name
    urls = ["/", "/trend", "/trend?p=4w", "/trend?p=all", f"/report/{rid}", "/report/20261214-145800_test", f"/runs/{rid}", "/findings", f"/findings?run={rid}", "/findings/NWATCH-001",
            "/findings/NWATCH-024", "/findings/NWATCH-024/window", "/devices", "/devices?f=all&g=os&v=list", "/devices?f=rc&sel=n%3AFS-OLD",
            "/devices?g=sev&q=smb", "/devices/n%3APC-0107", "/devices/ip%3A10.80.0.77", "/devices/n%3APC-0123?f=NWATCH-001&tab=others",
            "/devices/n%3APC-0123?f=NWATCH-001&tab=fix", "/devices/n%3APC-0123?f=NWATCH-001&tab=history",
            "/devices/n%3APC-0123?all=1", "/fixes", "/api/runs"]
    bad = [(u, cl.get(u).status_code) for u in urls if cl.get(u).status_code != 200]
    check(not bad, f"{len(urls)} pages render" + (f" – failed: {bad}" if bad else ""))
    check(cl.get("/findings/NOPE").status_code == 404 and cl.get("/runs/x").status_code == 404, "unknown IDs give 404")
    h = cl.get("/findings").headers
    check("script-src 'self'" in h.get("content-security-policy", "") and h.get("x-frame-options") == "DENY",
          "security headers set")
    now = cl.get("/")
    csp = now.headers.get("content-security-policy", "")
    nonce = csp.split("'nonce-")[1].split("'")[0] if "'nonce-" in csp else ""
    check(nonce and f'<script nonce="{nonce}">' in now.text and "<script>" not in now.text and "X-Report-Nonce" not in now.headers,
          "report pages: inline scripts only with a per-request nonce")
    check("1 fixed (FS-OLD)" in now.text and "1 fixed (PC-0122)" in now.text and "State as of" in now.text,
          "Now: re-check closes NWATCH-002 on FS-OLD and NWATCH-001 on PC-0122 (one line per re-check run)")
    w1, p1 = cl.get("/findings/NWATCH-001/window"), cl.get("/findings/NWATCH-001").text
    n_win = int(w1.text.split('id="winparts" data-n="')[1].split('"')[0])
    check(w1.status_code == 200 and f"Affected ({n_win})" in p1 and w1.text.count("data-pick=") == w1.text.count("<article data-ev=") == n_win and "<script" not in w1.text
          and all(f'data-pane="{x}"' in w1.text for x in "fg"), f"large window: the same {n_win} entries as on the page of the finding")
    ab_ = w1.text.split('<p class="lead">')[1].split("</p>")[0]
    check(ab_ and ab_ in p1 and w1.text.count("<pre class=\"cmd\">") == p1.count("<pre class=\"cmd\">"), "large window: description and evidence are those of the page")
    wn = cl.get("/findings/NWATCH-001/window?net=10.72.0.0/24").text
    check("CL-0815" in wn and "PC-0123" not in wn.split('data-pane="g"')[1] and cl.get("/findings/NWATCH-001/window?net=x").status_code == 400
          and cl.get("/findings/NOPE/window").status_code == 404, "large window: only the networks of the view, bad input refused")
    check("/static/window.js" in now.text and "/static/window.css" in now.text and "/static/window.js" not in cl.get(f"/report/{rid}").text
          and all(cl.get(f"/static/window.{x}").status_code == 200 for x in ("js", "css")), "large window: in the current state, not in the report of a run")
    check("function miti(mid)" in now.text and "sv,miti,mitiHtml," in now.text and "panel.miti(" in cl.get("/static/window.js").text,
          "large window: the fix comes from the same parts as in the side panel")
    w38, p38 = (cl.get(f"/findings/NWATCH-038{x}").text for x in ("/window", ""))
    check(w38.count('<span class="n">pc-old.corp.local</span>') == 2 and "<h3>pc-old.corp.local</h3>" in w38 and "pc-old.corp.local (" not in w38.split("<article")[0]
          and "Same for all" not in w38 and w1.text.count("Same for all") == 1, "large window: name and reason of an entry apart, a reason all share stands once")
    from concurrent.futures import ThreadPoolExecutor
    many = ["/findings/NWATCH-001/window", "/findings", "/", "/devices", "/findings/NWATCH-002/window"] * 12
    with ThreadPoolExecutor(12) as ex:                       # e.g. several tabs that load together
        codes = list(ex.map(lambda u: cl.get(u).status_code, many))
    check(set(codes) == {200}, f"many pages at the same moment: every one loads ({sorted(set(codes))})")
    lst_ = cl.get("/devices?f=all&v=list").text
    til_ = cl.get("/devices?f=all&v=tiles").text
    check('name="g" data-autosubmit' not in lst_ and 'name="g" data-autosubmit' in til_,
          "hosts: the group choice shows only in the tile view, where it has an effect")
    # ---- sorting by a click on a heading: app.js sorts, the pages give the values
    import re as _re
    def _cells(html, col):
        """data-s of one column (counted without the tick column), one per row"""
        body = html.split("<tbody>", 1)[1].split("</tbody>", 1)[0]
        out = []
        for tr in _re.findall(r"<tr.*?</tr>", body, _re.S):
            tds = [x for x in _re.findall(r"<t[dh][^>]*>", tr)]
            out.append(_re.search(r'data-s="([^"]*)"', tds[col])[1])
        return out
    fl_, fr_ = cl.get("/findings").text, cl.get(f"/findings?run={rid}").text
    for n_, t_ in (("current state", fl_), ("stored run", fr_)):
        check('data-sortable="findings"' in t_ and t_.count("data-sort=") == 7 and set(_cells(t_, 2)) <= {"", "1", "2", "3", "4", "5"}
              and "9" in _cells(t_, 6) and all(_re.fullmatch(r"-?\d*", x) for x in _cells(t_, 4)), f"findings, {n_}: sort values for severity, Δ and status")
    off_ = 1 if "data-checkall" in lst_ else 0
    check('data-sortable="hosts"' in lst_ and lst_.count("data-sort=") == 8 and all(_re.fullmatch(r"(20\d{12})?", x) for x in _cells(lst_, 7 + off_))
          and all(_re.fullmatch(r"[\d.]*", x) for x in _cells(lst_, 1 + off_)) and any(int(x or 0) >= 1000 for x in _cells(lst_, 5 + off_)),
          "hosts: sort values for address, findings and date")
    # ---- AUD-001 in the console: re-checks and the base run only close what the check covered ------------
    import yaml as _y
    from n8web import state as _S
    _catf = _y.safe_load(open(ROOT / "core" / "catalog" / "findings.yaml"))["findings"]
    _open = {"id": "NWATCH-015", "status": "OPEN", "affected": ["10.0.0.5:23 – telnet"]}
    _base = {"started": "2026-12-01T01:00:00", "live": ["10.0.0.5"], "hosts": {"10.0.0.5": {"ports": {}}}, "findings": [dict(_open)]}
    def _rc(checked):
        f_ = {"id": "NWATCH-015", "status": "RESOLVED", "affected": []}
        if checked is not None:
            f_["checked"] = checked
        return {"started": "2026-12-02T10:00:00", "live": ["10.0.0.5"], "targets": ["10.0.0.5"],
                "hosts": {"10.0.0.5": {"ports": {}}}, "findings": [f_]}
    def _st(m_):
        return next(f_ for f_ in m_["data"]["findings"] if f_["id"] == "NWATCH-015")
    m_no = _S.merge(_base, [_rc([])], _catf)
    m_ok = _S.merge(_base, [_rc(["10.0.0.5"])], _catf)
    m_old = _S.merge(_base, [_rc(None)], _catf)
    check(_st(m_no)["status"] == "OPEN" and _st(m_no)["affected"] == _open["affected"]
          and _st(m_ok)["status"] == "RESOLVED" and _st(m_old)["status"] == "RESOLVED",
          "AUD-001: a re-check closes only hosts its check covered (failed check keeps the finding; older runs unchanged)")
    _new = {"started": "2026-12-08T01:00:00", "live": ["10.0.0.5"], "hosts": {"10.0.0.5": {"ports": {}}},
            "findings": [{"id": "NWATCH-015", "status": "RESOLVED", "affected": [], "checked": []}]}
    _part = _S.unchecked(_new, {"ip:10.0.0.5": "old"}, set())
    _cb = _S.carry(_new, {}, {"old": _base}, _catf, _part)
    _cf = next(f_ for f_ in _cb["data"]["findings"] if f_["id"] == "NWATCH-015")
    _new2 = _y.safe_load(_y.safe_dump(_new))
    _new2["findings"][0]["checked"] = ["10.0.0.5"]
    _cb2 = _S.carry(_new2, {}, {"old": _base}, _catf, _S.unchecked(_new2, {"ip:10.0.0.5": "old"}, set()))
    _cf2 = next(f_ for f_ in _cb2["data"]["findings"] if f_["id"] == "NWATCH-015")
    check(_cf["status"] == "OPEN" and any("not verified in this run" in e for e in _cf["affected"])
          and _cf2["status"] == "RESOLVED" and not _cf2["affected"],
          "AUD-001: full run – a host that answered but was not covered keeps its last state ('not verified')")
    # AUD-001: end-of-life computers from AD (entries without an address) need the AD data to be closed
    _eol = "AD: OLD01 – Windows 7 6.1 (7601)"
    def _adr(started, ad, aff):
        return {"started": started, "live": ["10.0.0.5"], "targets": ["10.0.0.5"], "hosts": {"10.0.0.5": {"ports": {}}}, "ldap": ad,
                "findings": [{"id": "NWATCH-038", "status": "OPEN" if aff else "RESOLVED", "affected": aff, "checked": ["10.0.0.5"]}]}
    def _f38(m_):
        return next(f_ for f_ in m_["data"]["findings"] if f_["id"] == "NWATCH-038")
    _ab = _adr("2026-12-01T01:00:00", {"computers": []}, [_eol])
    _m1 = _f38(_S.merge(_ab, [_adr("2026-12-02T10:00:00", None, [])], _catf))
    _m2 = _f38(_S.merge(_ab, [_adr("2026-12-02T10:00:00", {"computers": []}, [])], _catf))
    _an = _adr("2026-12-08T01:00:00", {"error": "no answer"}, [])
    _cc = _S.carry(_an, {}, {"old": _ab}, _catf, {}, {"NWATCH-038": [("old", None, [])]})
    _c3 = _f38(_cc)
    _m3 = _f38(_S.merge(_cc["data"], [_adr("2026-12-09T10:00:00", {"computers": []}, [])], _catf, ckey=_cc["ckey"]))
    check(_m1["affected"] == [_eol] and _m1["status"] == "OPEN" and _m2["status"] == "RESOLVED"
          and _c3["status"] == "OPEN" and _c3["affected"] == [_eol + " · not verified in this run"]
          and _m3["status"] == "RESOLVED" and not _m3["affected"],
          "AUD-001: end-of-life computers from AD stay until a run with AD data closes them (re-check and full run)")
    # AUD-001 (retest): incomplete recheck (REVIEW, host not verified) keeps the known open entry
    _rv = _rc([])
    _rv["findings"][0].update(status="REVIEW", affected=["10.0.0.5:23 – no result (not verified)"], checked=[])
    m_rv = _S.merge(_base, [_rv], _catf)
    check(_st(m_rv)["status"] in ("OPEN", "REVIEW") and "10.0.0.5:23 – telnet" in _st(m_rv)["affected"],
          "AUD-001: incomplete re-check (service result missing) keeps the known open finding")
    # AUD-001 (retest 3): EPA off on 1433 + timeout on the second instance → the console shows OPEN with 1433
    sys.path.insert(0, str(ROOT / "core" / "scripts"))
    import checks as _CK
    _ms = {"targets": [{"ip": "192.0.2.10", "port": 1433}, {"ip": "192.0.2.10", "port": 1434}],
           "results": [{"ip": "192.0.2.10", "port": 1433, "epa": "off", "encryption": "optional"},
                       {"ip": "192.0.2.10", "port": 1434, "epa": None, "encryption": None, "error": "timeout"}],
           "auth_skipped": [], "out_of_scope": []}
    _rd = {"profile": "test", "tcp_scanned": True, "step_errors": [], "live": ["192.0.2.10"], "tcp_done": ["192.0.2.10"],
           "targets": ["192.0.2.10"], "started": "2026-12-02T10:00:00",
           "hosts": {"192.0.2.10": {"ports": {"1433/tcp": {"state": "open", "service": "ms-sql-s", "scripts": {}}}}},
           "nxc": {}, "mssql_epa": _ms}
    _rf = [f_ for f_ in _CK.evaluate(_rd, {"scope": {"include": ["192.0.2.0/24"]}, "ad": {}}) if f_["id"] == "NWATCH-047"]
    _rd["findings"] = _rf
    _bm = {"started": "2026-12-01T01:00:00", "live": ["192.0.2.10"], "hosts": {"192.0.2.10": {"ports": {}}},
           "findings": [{"id": "NWATCH-047", "status": "RESOLVED", "affected": []}]}
    _m47 = next(f_ for f_ in _S.merge(_bm, [_rd], _catf)["data"]["findings"] if f_["id"] == "NWATCH-047")
    check(_rf and _rf[0]["status"] == "OPEN" and _m47["status"] == "OPEN"
          and any(a_.startswith("192.0.2.10:1433") for a_ in _m47["affected"]),
          f"AUD-001: EPA off on one instance + timeout on the other – scanner and console both OPEN with 192.0.2.10:1433 "
          f"({_m47['status']}, {_m47['affected']})")
    # AUD-002: same host name, other IP – closes only with a confirmed identity
    def _b2(fp):
        return {"started": "2026-12-01T01:00:00", "live": ["10.0.0.5"], "hosts": {"10.0.0.5": {"ports": {}, "mac": fp.get("mac", "")}},
                "nxc": {"smb": {"10.0.0.5": {"name": "PC-Z", **{k: v for k, v in fp.items() if k != "mac"}}}},
                "findings": [{"id": "NWATCH-015", "status": "OPEN", "affected": ["10.0.0.5:23 – telnet"]}]}
    def _t2(fp):
        return {"started": "2026-12-02T10:00:00", "live": ["10.0.0.9"], "targets": ["10.0.0.9"],
                "hosts": {"10.0.0.9": {"ports": {}, "mac": fp.get("mac", "")}},
                "nxc": {"smb": {"10.0.0.9": {"name": "PC-Z", **{k: v for k, v in fp.items() if k != "mac"}}}},
                "findings": [{"id": "NWATCH-015", "status": "RESOLVED", "affected": [], "checked": ["10.0.0.9"]}]}
    m_move = _S.merge(_b2({"domain": "EXAMPLE"}), [_t2({"domain": "EXAMPLE"})], _catf)
    m_hw = _S.merge(_b2({"mac": "AA:BB:CC:00:00:01", "domain": "EXAMPLE"}),
                    [_t2({"mac": "AA:BB:CC:00:00:02", "domain": "EXAMPLE"})], _catf)     # hardware replaced
    m_odom = _S.merge(_b2({"domain": "EXAMPLE"}), [_t2({"domain": "OTHER"})], _catf)
    check(_st(m_move)["status"] == "RESOLVED" and _st(m_hw)["status"] == "RESOLVED" and _st(m_odom)["status"] == "OPEN",
          "AUD-002: same SMB name + domain at a new IP (Wi-Fi) or on new hardware = same asset – a successful re-check "
          "closes; another domain does not")
    _base2 = {"started": "2026-12-01T01:00:00", "live": ["10.0.0.5", "10.0.0.6"], "hosts": {},
              "nxc": {"smb": {"10.0.0.5": {"name": "PC-D", "domain": "EXAMPLE"}, "10.0.0.6": {"name": "PC-D", "domain": "EXAMPLE"}}},
              "findings": [{"id": "NWATCH-015", "status": "OPEN", "affected": ["10.0.0.5:23 – telnet"]}]}
    def _t3(ips, chk, st="RESOLVED", aff=()):
        return {"started": "2026-12-02T10:00:00", "live": list(ips), "targets": list(ips), "hosts": {},
                "nxc": {"smb": {ip: {"name": "PC-D", "domain": "EXAMPLE"} for ip in ips}},
                "findings": [{"id": "NWATCH-015", "status": st, "affected": list(aff), "checked": list(chk)}]}
    c_one = _st(_S.merge(_base2, [_t3(["10.0.0.6"], ["10.0.0.6"])], _catf))["status"]
    c_part = _st(_S.merge(_base2, [_t3(["10.0.0.5", "10.0.0.6"], ["10.0.0.6"])], _catf))["status"]
    c_all = _st(_S.merge(_base2, [_t3(["10.0.0.5", "10.0.0.6"], ["10.0.0.5", "10.0.0.6"])], _catf))["status"]
    c_pos = _st(_S.merge(_base2, [_t3(["10.0.0.5", "10.0.0.6"], ["10.0.0.5", "10.0.0.6"], "OPEN", ["10.0.0.5:23 – telnet"])], _catf))["status"]
    check(c_one == "OPEN" and c_part == "OPEN" and c_all == "RESOLVED" and c_pos == "OPEN",
          f"AUD-002: identity conflict (one name on two IPs) – a finding closes only when every IP of the name was "
          f"checked without it ({c_one}/{c_part}/{c_all}/{c_pos})")
    from n8web import hosts as _HO
    _cd = {"live": ["10.0.0.5", "10.0.0.6"], "hosts": {}, "findings": [],
           "nxc": {"smb": {"10.0.0.5": {"name": "LT-W", "domain": "EXAMPLE"}, "10.0.0.6": {"name": "LT-W", "domain": "EXAMPLE"}}}}
    _hb = _HO.build({"data": _cd, "events": [], "base": "2026-12-01T01:00:00", "as_of": "2026-12-01T01:00:00", "ckey": {}}, {"findings": {}}, [], {})
    check(_hb.get("n:LT-W", {}).get("conflict") == ["10.0.0.5", "10.0.0.6"],
          "AUD-002: identity conflict (LAN + Wi-Fi at once) is marked on the host in the console")
    from n8web import marks as _M
    cmp_ = _M.compact(["✓ WS-1 reviewed by a: x", "✓ WS-2 reviewed by a: x", "⚑ WS-3 accepted until 2027-01-01 (b): y",
                       "16 Dec 12:10 · r1: WS-1 fixed", "16 Dec 12:10 · r1: WS-2 still open", "16 Dec 12:10 · r1: WS-4 fixed",
                       "◌ WS-9 not seen since 01 Dec – last known state counts", "something else"])
    check(cmp_ == ["something else", "16 Dec 12:10 · r1: 2 fixed (WS-1, WS-4) · 1 still open (WS-2)",
                   "✓ reviewed by a: x – 2 hosts: WS-1, WS-2", "⚑ accepted until 2027-01-01 (b): y – 1 host: WS-3",
                   "◌ 1 host not seen since 01 Dec – last known state counts: WS-9"],
          "notes grouped: one line per mark and per re-check run" + ("" if cmp_ else f" – {cmp_}"))
    check(cl.get("/runs", follow_redirects=False).status_code == 307, "/runs redirects to /trend")
    # ---- marks (delivery 2) -------------------------------------------------------------------------
    cl.get("/devices/n%3APC-0123?f=NWATCH-001&tab=mark")
    tok = _csrf(cl)
    def post(url, **form):
        return cl.post(url, data={"csrf": tok, "back": "/audit", **form}, follow_redirects=False)
    n_open0 = current_open = cl.get("/devices/n%3APC-0123").text.count('class="ftile"')
    r1 = post("/marks", target="NWATCH-001|n:PC-0123", kind="reviewed", reason="test client without logons")
    check(r1.status_code == 303 and "msg=saved" in r1.headers["location"], "mark: reviewed saved")
    check(cl.post("/marks", data={"csrf": "x", "target": "NWATCH-001|*", "kind": "reviewed", "reason": "xxxxxx"},
                  follow_redirects=False).status_code == 403, "mark: wrong CSRF token refused")
    check(cl.post("/marks", headers={"origin": "http://evil.example"}, data={"csrf": tok, "target": "NWATCH-001|*",
                  "kind": "reviewed", "reason": "xxxxxx"}, follow_redirects=False).status_code == 403, "mark: cross-site POST refused")
    check("err=" in post("/marks", target="NWATCH-015|*", kind="accepted", reason="legacy switches").headers["location"],
          "mark: accepted risk without expiry refused")
    check("err=" in post("/marks", target="NWATCH-015|*", kind="accepted", reason="legacy switches", expires="2099-01-01").headers["location"],
          "mark: expiry beyond max_accept_days refused")
    check("err=" in post("/marks", target="NWATCH-999|*", kind="reviewed", reason="xxxxxx").headers["location"]
          and "err=" in post("/marks", target="NWATCH-001|n:NOPE", kind="reviewed", reason="xxxxxx").headers["location"],
          "mark: unknown finding / device refused")
    rb = cl.post("/marks", data={"csrf": tok, "back": "https://evil.example/", "target": "NWATCH-038|*", "kind": "accepted",
                                 "reason": "legacy switches", "expires": (date.today() + timedelta(days=30)).isoformat()},
                 follow_redirects=False)
    check(rb.headers["location"].startswith("/?"), "mark: accepted on all hosts saved, no open redirect")
    h3 = cl.get("/devices/n%3APC-0123").text
    now = cl.get("/").text
    check("✓" in h3 and "reviewed by" in now and "accepted until" in now, "marks visible on host page and in Now")
    import sqlite3 as _sq
    _c = _sq.connect(cfg["db"])
    mid = _c.execute("SELECT id FROM marks WHERE fid='NWATCH-001' AND revoked_at IS NULL").fetchone()[0]
    rv = post(f"/marks/{mid}/revoke", reason="done")
    n_audit = _c.execute("SELECT COUNT(*) FROM audit").fetchone()[0]
    check("revoked" in rv.headers["location"] and n_audit == 3, f"mark revoked, audit log has {n_audit} entries")
    _c.execute("UPDATE marks SET expires='2020-01-01' WHERE revoked_at IS NULL"); _c.commit()
    from n8web import marks as _M
    _ro = db.connect(cfg["db"], readonly=True)
    check(len(_M.active(_ro)) == 0 and len(_M.expired(_ro)) == 1 and "accepted until" not in cl.get("/").text,
          "expired acceptance has no effect and is listed as expired")
    check(cl.get("/audit").status_code == 200 and "Expired" in cl.get("/audit").text, "audit page lists expired marks")
    alog = (tmp / "audit.jsonl")
    check(alog.exists() and len(alog.read_text().splitlines()) == 3 and oct(alog.stat().st_mode & 0o777) == "0o600",
          "audit log file: one JSON line per change, owner-only")
    # ---- scans on demand (delivery 3) ------------------------------------------------------------------
    import os as _os
    from n8web import jobs as _J
    scope = tmp / "scope.yaml"
    scope.write_text(f"project: test\nscope:\n  include: [10.0.0.0/8]\n  exclude: [10.99.0.0/16]\n  allow_large: true\noutput_dir: {tmp}\n")
    cfg.update(n8watch_config=str(scope), n8watch_cmd=[sys.executable, str(ROOT / "tests" / "fake_n8watch.py")])
    _os.environ["FAKE_RUNS"] = str(tmp / "runs")
    _wc = db.connect(cfg["db"])
    importer.run_import(_wc, tmp / "runs", cat, config.n8watch_cfg(cfg), log=lambda *_: None)
    check(cl.get("/scans").status_code == 200 and "never seen" in cl.get("/scans").text, "scans page: worker not running yet")
    def scan(**form):
        return cl.post("/scans", data={"csrf": tok, **form}, follow_redirects=False)
    from urllib.parse import urlencode as _ue
    def scanl(pairs):
        return cl.post("/scans", content=_ue([("csrf", tok)] + pairs), follow_redirects=False,
                       headers={"content-type": "application/x-www-form-urlencoded"})
    check("err=" in scan(kind="recheck", targets="10.99.1.5", step="smb").headers["location"], "scan: target outside the scope refused")
    check("err=" in scan(kind="recheck", targets="10.30.0.124", step="listen").headers["location"], "scan: step not offered (listen) refused")
    check("err=" in scan(kind="recheck", targets="NO-SUCH-HOST", step="smb").headers["location"], "scan: unknown host name refused")
    check("err=" in scan(kind="recheck", targets="10.0.0.0/16", step="smb").headers["location"], "scan: too many addresses refused")
    r = scanl([("kind", "recheck"), ("targets", "10.30.0.124\nPC-0123\n10.30.0.199"), ("step", "tcp"), ("step", "smb"),
               ("note", "verify M01")])
    check("job+%231+queued" in r.headers["location"], "scan: re-check queued (IP, host name, unreachable IP)")
    r2 = scanl([("kind", "recheck"), ("targets", "10.30.0.124\nPC-0123\n10.30.0.199"), ("step", "tcp"), ("step", "smb")])
    check("err=" in r2.headers["location"], "scan: the same scan twice is refused")
    scanl([("kind", "recheck"), ("targets", "10.30.0.101"), ("step", "smb")])
    check("cancelled" in cl.post("/scans/2/cancel", data={"csrf": tok}, follow_redirects=False).headers["location"],
          "scan: queued job cancelled")
    rc = _J.worker(cfg, once=True, log=lambda *_: None, _selftest=True)
    j1 = _wc.execute("SELECT * FROM jobs WHERE id=1").fetchone()
    lg = cl.get("/scans/1/log").json()
    check(rc == 0 and j1["status"] == "done" and j1["run_id"] and "Result" in lg["text"],
          f"worker: job ran, result imported ({j1['status']}, {j1['run_id']})")
    sp = cl.get("/scans").text
    h124 = cl.get("/devices/n%3APC-0124").text
    check("No open findings on this host" in h124 and "unreachable" in sp and "fixed" in sp,
          "current state updated by the job; Scans shows fixed and unreachable")
    acts = [r_["action"] for r_ in _wc.execute("SELECT action FROM audit WHERE action LIKE 'scan.%' ORDER BY id")]
    check(acts == ["scan.request", "scan.request", "scan.cancel", "scan.start", "scan.done"], f"audit: {acts}")
    # the worker finds the run also when the core prints only its header line "Output <run folder>" (no "result:")
    _os.environ["FAKE_OUT"] = "header"
    scanl([("kind", "recheck"), ("targets", "10.30.0.104"), ("step", "smb")])
    _jh = _wc.execute("SELECT max(id) FROM jobs").fetchone()[0]
    _J.worker(cfg, once=True, log=lambda *_: None, _selftest=True)
    jh = _wc.execute("SELECT status, run_id, error FROM jobs WHERE id=?", (_jh,)).fetchone()
    _os.environ.pop("FAKE_OUT")
    check(jh["status"] == "done" and jh["run_id"], f"worker: run found from the core's header line too ({jh['status']}, {jh['error']})")
    # scheduled scans: systemctl show output -> state; shown on the Scans page (running, next, last)
    _show = ("Id=n8watch-discovery.timer\nLoadState=loaded\nUnitFileState=enabled\nActiveState=active\n"
             "NextElapseUSecRealtime=@1797846728\nLastTriggerUSec=@1797843128\nInactiveExitTimestamp=@1797000000\n\n"
             "Id=n8watch-discovery.service\nLoadState=loaded\nUnitFileState=static\nActiveState=inactive\n"
             "NextElapseUSecRealtime=\nLastTriggerUSec=\nInactiveExitTimestamp=@1797843128\n\n"
             "Id=n8watch-full.timer\nLoadState=loaded\nUnitFileState=enabled\nActiveState=active\n"
             "NextElapseUSecRealtime=@1798016000\nLastTriggerUSec=0\nInactiveExitTimestamp=@1797000000\n\n"
             "Id=n8watch-full.service\nLoadState=loaded\nUnitFileState=static\nActiveState=activating\n"
             "NextElapseUSecRealtime=\nLastTriggerUSec=\nInactiveExitTimestamp=@1797843600\n\n"
             "Id=n8watch-report.timer\nLoadState=not-found\nUnitFileState=\nActiveState=inactive\n")
    _st = _J.parse_schedule(_show)
    with _wc:
        _wc.execute("INSERT OR REPLACE INTO meta VALUES ('schedule', ?)",
                    (json.dumps({"checked": "2026-12-21T09:00:00+00:00", "available": True, "timers": _st}),))
    _sp = cl.get("/scans").text
    check([t["name"] for t in _st] == ["discovery", "full"] and _st[1]["running"] and not _st[0]["running"]
          and _st[0]["next"] and _st[1]["last"] is None
          and "Scheduled scans" in _sp and "Full scan running since" in _sp and "● running since" in _sp
          and _st[1]["since"] == "2026-12-21T09:00:00+00:00" and "running since ?" not in _sp,
          "Scans page: scheduled scans – the running full scan, next and last runs; missing timers left out")
    with _wc:
        _wc.execute("INSERT OR REPLACE INTO meta VALUES ('schedule', ?)", (json.dumps({"checked": "x", "available": True, "timers": []}),))
    check("No schedule set up" in cl.get("/scans").text, "Scans page: without timers it says how to set up a schedule")
    # the worker also applies the console's limits (web.yaml) – the stricter value wins
    _cw = tmp / "console-web.yaml"
    _cw.write_text("scan_steps: [tcp]\nscan_max_addresses: 8\n")
    cfg["web_config"] = str(_cw)
    scanl([("kind", "recheck"), ("targets", "10.30.0.103"), ("step", "smb")])
    _jr = _wc.execute("SELECT max(id) FROM jobs").fetchone()[0]
    _J.worker(cfg, once=True, log=lambda *_: None, _selftest=True)
    jr = _wc.execute("SELECT status, error FROM jobs WHERE id=?", (_jr,)).fetchone()
    lim_ = _J.effective_limits({"scan_steps": ["tcp", "smb"], "scan_max_addresses": 1024, "allow_full_scan": True},
                               {"scan_steps": ["tcp", "smb", "listen"], "scan_max_addresses": 99999, "allow_full_scan": True})
    check(jr["status"] == "rejected" and "smb" in (jr["error"] or "") and lim_["scan_steps"] == ["tcp", "smb"]
          and lim_["scan_max_addresses"] == 1024,
          f"worker: checks jobs against the console's limits too; web.yaml can only tighten them ({jr['status']}: {jr['error']})")
    cfg.pop("web_config")
    _cw.unlink()
    # AUD-003: cancelling a running job stops every process it started (also own sessions), then removes secrets
    import threading as _th, time, re
    _rt = tmp / "rt"; _rt.mkdir(mode=0o700)
    scope.write_text(scope.read_text() + f"paths:\n  runtime: {_rt}\n")
    _pidf = tmp / "child.pid"
    _os.environ.update(FAKE_CHILD=str(_pidf), FAKE_RT=str(_rt))
    cfg.update(job_isolation="process", stop_wait_s=3)
    scanl([("kind", "recheck"), ("targets", "10.30.0.102"), ("step", "smb")])
    _jid = _wc.execute("SELECT max(id) FROM jobs").fetchone()[0]
    def _canceller():
        end = time.time() + 30
        while time.time() < end and not _pidf.exists():
            time.sleep(0.2)
        time.sleep(0.5)
        c2 = db.connect(cfg["db"])
        _J.cancel(c2, cfg, "test.admin", _jid)
        c2.close()
    _thr = _th.Thread(target=_canceller); _thr.start()
    _J.worker(cfg, once=True, log=lambda *_: None, _selftest=True)
    _thr.join()
    _cpid = int(_pidf.read_text()) if _pidf.exists() else 0
    _jr = _wc.execute("SELECT status, error FROM jobs WHERE id=?", (_jid,)).fetchone()
    check(_cpid and not _J._alive(_cpid) and _jr["status"] == "cancelled" and not list(_rt.iterdir()),
          f"AUD-003: cancel stops the tool in its own session, status cancelled afterwards, runtime secrets removed ({_jr['status']})")
    for k_ in ("FAKE_CHILD", "FAKE_RT"):
        _os.environ.pop(k_, None)
    # AUD-003 (retest): systemd path – empty vs. unknown cgroup, failing systemctl, never "cancelled" unconfirmed
    _sv = {k: getattr(_J, k) for k in ("unit_cgroup", "_cg_pids", "_proc_scan", "_systemctl", "systemd_ok",
                                        "scope_cmd", "stop_unit")}
    def _mock(**kw):
        for k_, v_ in kw.items():
            setattr(_J, k_, v_)
    try:
        _mock(unit_cgroup=lambda u: ("gone", ""), _proc_scan=lambda u: [])
        e1 = _J.unit_state("u1")[0]
        _mock(unit_cgroup=lambda u: ("active", "/system.slice/u1.scope"), _cg_pids=lambda cg: None)
        e2 = _J.unit_state("u1")[0]
        _mock(_cg_pids=lambda cg: [4242])
        e3 = _J.unit_state("u1")[0]
        _mock(_cg_pids=lambda cg: [], _proc_scan=lambda u: None)
        e4 = _J.unit_state("u1")[0]
        _mock(_proc_scan=lambda u: [4243], _cg_pids=lambda cg: [])
        e5 = _J.unit_state("u1")[0]
        _mock(unit_cgroup=lambda u: ("unknown", ""), _proc_scan=lambda u: [], _systemctl=lambda *a: (1, ""))
        s6 = _J.stop_unit("u1", wait=1)
        check(e1 is True and e2 is None and e3 is False and e4 is None and e5 is False and s6[0] is False and "exit 1" in s6[1],
              f"AUD-003: scope state – removed/empty confirmed, unreadable cgroup or /proc = unknown, leftovers seen in "
              f"/proc even if the cgroup looks empty, failing systemctl reported ({e1}/{e2}/{e3}/{e4}/{e5}/{s6})")
        # retest 3: unreadable /proc/<pid>/cgroup of an existing process = unknown, not "no processes"
        _mock(**{k: _sv[k] for k in ("unit_cgroup", "_cg_pids", "_proc_scan")})
        _real_read = Path.read_text
        _me = str(_os.getpid())
        def _deny(self, *a, **k):
            if str(self) == f"/proc/{_me}/cgroup" or str(self) == f"/proc/{_me}/stat":
                raise PermissionError(13, "Permission denied")
            return _real_read(self, *a, **k)
        Path.read_text = _deny
        try:
            ps = _J._proc_scan("n8web-job-1-abcdef")
            _mock(unit_cgroup=lambda u: ("gone", ""))
            gone_but_unreadable = _J.unit_state("n8web-job-1-abcdef")[0]
            alive_unreadable = _J._alive(_os.getpid())
            _J._children()
            tree_flag = _J._SCAN["unreadable"]
        finally:
            Path.read_text = _real_read
        gone_ok = _J._proc_scan("n8web-job-1-abcdef") == [] and _J._alive(2 ** 22 + 7) is False
        check(ps is None and gone_but_unreadable is None and alive_unreadable is True and tree_flag and gone_ok,
              f"AUD-003: unreadable /proc entries of existing processes → state unknown (never 'stopped'); "
              f"vanished processes count as gone ({ps}/{gone_but_unreadable}/{alive_unreadable}/{tree_flag}/{gone_ok})")
        # whole job through the systemd branch: stop not confirmed -> failed, secrets kept
        def _fake_stop(unit, wait=20):
            c3 = db.connect(cfg["db"])
            pid_ = c3.execute("SELECT pid FROM jobs WHERE status='running'").fetchone()[0]
            c3.close()
            try:
                _os.kill(pid_, 9)
            except ProcessLookupError:
                pass
            return False, "cgroup of the scope not readable"
        _mock(systemd_ok=lambda c: True, scope_cmd=lambda jid, cmd: (f"n8web-job-{jid}-abcdef", cmd), stop_unit=_fake_stop)
        _pidf.unlink(missing_ok=True)
        (_rt / "run-fake01").exists() and None
        _os.environ.update(FAKE_CHILD=str(_pidf), FAKE_RT=str(_rt))
        cfg.pop("job_isolation", None)
        scanl([("kind", "recheck"), ("targets", "10.30.0.103"), ("step", "smb")])
        _jid2 = _wc.execute("SELECT max(id) FROM jobs").fetchone()[0]
        _thr2 = _th.Thread(target=lambda: (time.sleep(0.1), [time.sleep(0.2) for _ in range(100) if not _pidf.exists()],
                                           time.sleep(0.5), _J.cancel(db.connect(cfg["db"]), cfg, "test.admin", _jid2)))
        _thr2.start()
        _J.worker(cfg, once=True, log=lambda *_: None, _selftest=True)
        _thr2.join()
        _jr2 = _wc.execute("SELECT status, error FROM jobs WHERE id=?", (_jid2,)).fetchone()
        _left = int(_pidf.read_text()) if _pidf.exists() else 0
        secret_kept = (_rt / "run-fake01").exists()
        check(_jr2["status"] == "failed" and "not confirmed" in (_jr2["error"] or "") and secret_kept,
              f"AUD-003: systemd stop not confirmed → job 'failed' (not cancelled), runtime secrets kept ({_jr2['status']}: {_jr2['error']})")
    finally:
        _mock(**_sv)
        for k_ in ("FAKE_CHILD", "FAKE_RT"):
            _os.environ.pop(k_, None)
        cfg.update(job_isolation="process")
        if "_left" in dir() and _left:
            try:
                _os.kill(_left, 9)
            except ProcessLookupError:
                pass
        import shutil as _sh
        _sh.rmtree(_rt / "run-fake01", ignore_errors=True)
    u_, cmd_ = _J.scope_cmd(7, ["/usr/bin/python3", "-I", "x.py"])
    check(re.fullmatch(r"n8web-job-7-[0-9a-f]{6}", u_) and "--scope" in cmd_ and "--property=KillMode=control-group" in cmd_
          and cmd_[cmd_.index("--") + 1:] == ["/usr/bin/python3", "-I", "x.py"],
          "AUD-003: with systemd every job gets its own scope (cgroup), the command unchanged inside")
    rurl = cl.get("/devices/n%3APC-0125").text
    check("/scans?t=10.30.0.125" in rurl and "s=tcp%2Csmb" in rurl, "host page: re-check button prefilled (IP, steps)")
    hv = cl.get("/devices?f=all").text
    hd = cl.get("/devices/n%3APC-0122").text
    h3 = cl.get("/devices/n%3APC-0123").text
    check("re-check" in hv and "NWATCH-001" in h3 and "No open findings on this host" in hd and "re-check" in hd,
          "hosts: current state per host – PC-0123 still open, PC-0122 fixed by the re-check")
    page = cl.get("/findings/NWATCH-001").text
    check("PC-0125" in page and "SMB banner" in page, "finding page shows devices and evidence (n8watch why())")
    xss = cl.get("/findings/%3Cscript%3Ealert(1)%3C%2Fscript%3E")
    check("<script>alert(1)" not in xss.text, "output is escaped")

    # ---- last known state (carry) and retired devices ------------------------------------------------
    # demo: PC-0124 was off during the latest full run, PC-0120 during the last two – both still unsigned (NWATCH-001)
    f1 = cl.get("/findings/NWATCH-001").text
    check("(PC-0120) · not seen since" in f1 and "◌ not seen" in f1,
          "carry: a host the full run did not reach keeps its last known finding (not 'fixed')")
    check("10.30.0.124 (PC-0124) · not seen" not in f1, "carry: a re-check that reached the host replaces the carried entry")
    fl = cl.get("/findings").text
    check("◌ 1" in fl and "last known state counts" in fl, "findings list counts the carried entries (◌)")
    hg = cl.get("/devices?f=gone").text
    check("◌ PC-0120" in hg and "Remove selected" in hg, "hosts: not seen hosts listed with bulk remove")
    check("PC-0120" in cl.get("/").text and "last known state counts" in cl.get("/").text, "current state report shows the carried entry")
    # remove a device that is seen right now: it leaves the current state; a later scan that finds it brings it back
    from n8web import retired as _R
    _orig_seen = _R._last_seen_at
    dp = cl.get("/devices/n%3APC-0125").text
    had25 = "10.30.0.125 (PC-0125)" in cl.get("/findings/NWATCH-001").text
    rr = post("/retire", dev="n:PC-0125", reason="test removal")
    f25 = cl.get("/findings/NWATCH-001").text
    h25 = cl.get("/devices?f=all").text
    check(had25 and "Remove device" in dp and "removed" in rr.headers["location"] and "10.30.0.125 (PC-0125)" not in f25
          and "PC-0125" not in h25 and "PC-0125" in cl.get("/devices?f=retired").text
          and "Undo removal" in cl.get("/devices/n%3APC-0125").text,
          "remove: a device seen now can be removed on its page – it leaves findings and host list, listed under Removed")
    import datetime as _dtm
    _rc25 = _wc.execute("SELECT created_at FROM retired WHERE device='n:PC-0125' AND revoked_at IS NULL").fetchone()[0]
    _later = _dtm.datetime.fromisoformat(_rc25) + _dtm.timedelta(minutes=30)      # same day, later scan
    _R._last_seen_at = lambda con_: {**_orig_seen(con_), "n:PC-0125": _later}
    try:
        back = _R.lift_seen(_wc, cfg)
    finally:
        _R._last_seen_at = _orig_seen
    check(back == ["n:PC-0125"] and "10.30.0.125 (PC-0125)" in cl.get("/findings/NWATCH-001").text
          and "PC-0125" not in cl.get("/devices?f=retired").text,
          "remove: found again by a scan after the removal (also the same day) → back automatically (retire.lifted)")
    rr = post("/retire", dev=["n:PC-0120", "n:NO-SUCH-PC"], reason="scrapped")
    check("err=" in rr.headers["location"] and "NO-SUCH-PC" in rr.headers["location"], "remove: unknown device in the selection – nothing changed")
    check("err=" in post("/retire", dev="n:PC-0120", reason="").headers["location"], "remove: reason required")
    hall, htiles, hret = cl.get("/devices?f=all").text, cl.get("/devices?f=all&v=tiles").text, cl.get("/devices?f=retired").text
    check('form="bulkretire"' in hall and "Remove selected" in hall and 'form="bulkretire"' not in htiles
          and 'form="bulkretire"' not in hret and "Remove devices from a list" not in cl.get("/devices?f=gone").text,
          "remove: bulk selection in every list filter (not tiles, not Removed); no paste-list form any more")
    rr = post("/retire", dev="n:PC-0120", reason="scrapped – ticket 4711")
    check("msg=1+device" in rr.headers["location"], "remove: selected device removed")
    f2 = cl.get("/findings/NWATCH-001").text
    hr = cl.get("/devices?f=retired").text
    check("(PC-0120) · not seen" not in f2 and "PC-0120" in hr and "◌ PC-0120" not in cl.get("/devices?f=gone").text,
          "retired host leaves the current state and the host list, listed under Retired")
    _R._last_seen_at = lambda con_: {**_orig_seen(con_), "n:PC-0120": _dtm.datetime(2099, 1, 1, tzinfo=_dtm.timezone.utc)}
    try:
        lifted = _R.lift_seen(_wc, cfg)
    finally:
        _R._last_seen_at = _orig_seen
    check(lifted == ["n:PC-0120"], "retire: ends automatically when the device is seen again")
    post("/retire", dev="n:PC-0120", reason="scrapped again")
    rid = _wc.execute("SELECT id FROM retired WHERE revoked_at IS NULL").fetchone()[0]
    rv = post(f"/retire/{rid}/revoke", reason="mistake")
    check("counts+again" in rv.headers["location"] and "(PC-0120) · not seen" in cl.get("/findings/NWATCH-001").text, "retire: revoked by hand – counts again")
    acts = [r_["action"] for r_ in _wc.execute("SELECT action FROM audit WHERE action LIKE 'retire.%' ORDER BY id")]
    check(acts == ["retire.create", "retire.lifted", "retire.create", "retire.lifted", "retire.create", "retire.revoke"],
          f"audit: {acts} (remove PC-0125 + back, remove PC-0120 + back, remove again + undo)")

    # ---- request hardening (audit SEC-007/008/010) --------------------------------------------------
    big = cl.post("/marks", content=b"x" * (300 * 1024), headers={"content-type": "application/x-www-form-urlencoded"})
    check(big.status_code == 413, "ST-018 oversized request: 413")
    from fastapi.testclient import TestClient as _TC
    from n8web.web import create_app as _ca
    ev = _TC(_ca(cfg), base_url="http://evil.example")
    check(ev.get("/").status_code == 400, "foreign Host header refused (DNS rebinding)")
    cfg["max_queue"] = 2
    import n8web.jobs as _JJ
    ok1 = scanl([("kind", "recheck"), ("targets", "10.30.0.110"), ("step", "smb")])
    ok2 = scanl([("kind", "recheck"), ("targets", "10.30.0.111"), ("step", "smb")])
    r3 = scanl([("kind", "recheck"), ("targets", "10.30.0.112"), ("step", "smb")])
    check("queued" in ok1.headers["location"] and "queue+full" in r3.headers["location"], "ST-019 queue flooding refused")
    _wc.execute("UPDATE jobs SET status='cancelled' WHERE status='queued'"); _wc.commit()
    cfg["max_queue"], cfg["max_jobs_per_hour"] = 10, 3
    r4 = scanl([("kind", "recheck"), ("targets", "10.30.0.113"), ("step", "smb")])
    check("too+many" in r4.headers["location"], "scan requests per user and hour limited")
    _wc.execute("UPDATE jobs SET status='cancelled' WHERE status='queued'"); _wc.commit()

    # ---- HTML archive --------------------------------------------------------------------------------
    out = _J.archive(cfg, force=True)
    arch = cfg["db"].parent / "archive"
    wk = sorted((arch / "weekly").glob("*.html"))
    check(len(list((arch / "runs").glob("*.html"))) == 6 and len(wk) == 1, f"archive: 6 run reports + 1 weekly snapshot ({len(out)} files)")
    wtxt = wk[0].read_text()
    check("Current state" in wtxt and "data:image/png" in wtxt and 'href="/trend"' not in wtxt,
          "archive: snapshot is self-contained (embedded logo, no console links)")
    check(oct(arch.stat().st_mode & 0o777) == "0o700" and oct(wk[0].stat().st_mode & 0o777) == "0o600", "archive: owner-only")
    check(_J.archive(cfg, force=True) == [], "archive: existing files are not rewritten")
    ap_ = cl.get("/archive").text
    af = cl.get(f"/archive/weekly/{wk[0].name}")
    check(wk[0].stem in ap_ and af.status_code == 200 and "nonce=" in af.text, "archive page lists the files, served with a script nonce")
    check(cl.get("/archive/../db/n8web.db").status_code == 404 and cl.get("/archive/weekly/x.db").status_code == 404,
          "archive: only archive file names are served")

    # ---- SSO (auth: entra): ID token from Apache, verified by the console, roles decide ----------------
    import time as _t
    import jwt as _jwt
    from cryptography.hazmat.primitives.asymmetric import rsa as _rsa
    from n8web import auth as _A
    TEN, CLI = "11111111-2222-3333-4444-555555555555", "66666666-7777-8888-9999-aaaaaaaaaaaa"
    k_ok, k_bad = (_rsa.generate_private_key(public_exponent=65537, key_size=2048) for _ in range(2))
    ver = _A.EntraVerifier(TEN, CLI, key_for=lambda tok: k_ok.public_key())

    def idt(roles=("n8watch.viewer",), key=k_ok, **over):
        now = int(_t.time())
        c = {"iss": f"https://login.microsoftonline.com/{TEN}/v2.0", "aud": CLI, "tid": TEN, "iat": now, "nbf": now,
             "exp": now + 3600, "preferred_username": "alice@corp.local", "oid": "0b1c2d3e-0000-4000-8000-00000000a11c", "roles": list(roles), "nonce": "nonce-default"}
        c.update(over)
        return _jwt.encode({k_: v_ for k_, v_ in c.items() if v_ is not None}, key, algorithm="RS256")
    bad = {"wrong signature": idt(key=k_bad), "expired": idt(exp=int(_t.time()) - 600),
           "other audience": idt(aud="00000000-0000-0000-0000-000000000000"),
           "other issuer": idt(iss="https://login.microsoftonline.com/00000000-0000-0000-0000-000000000000/v2.0"),
           "other tenant": idt(tid="00000000-0000-0000-0000-000000000000"), "no exp": idt(exp=None),
           "alg none": _jwt.encode({"aud": CLI}, None, algorithm="none"), "empty": ""}
    rej = [n_ for n_, t_ in bad.items() if not _raises(lambda t_=t_: ver.identity(t_), _A.AuthError)]
    check(not rej, "SSO: ID tokens with a wrong signature, audience, issuer, tenant, expiry or alg=none are refused"
          + (f" – accepted: {rej}" if rej else ""))
    norole = _raises(lambda: ver.identity(idt(roles=())), _A.Forbidden)
    lv = [ver.identity(idt(roles=(r_,))).role for r_ in ("n8watch.viewer", "n8watch.analyst", "n8watch.operator")]
    check(norole and lv == ["viewer", "analyst", "operator"], "SSO: app roles -> viewer/analyst/operator; no role -> refused")
    scfg = dict(cfg, auth="entra", entra={"tenant_id": TEN, "client_id": CLI}, _verifier=ver, trusted_proxies=["testclient"])
    sc = TestClient(create_app(scfg), raise_server_exceptions=False, base_url="https://testserver")
    hv = {"Authorization": "Bearer " + idt()}
    r1 = sc.get("/findings?x=1", follow_redirects=False)
    r2 = sc.get("/", headers={"Authorization": "Bearer " + idt(key=k_bad)}, follow_redirects=False)
    r3 = sc.post("/marks", data={"csrf": "x"}, follow_redirects=False)
    lp0 = sc.get("/login")
    check(r1.status_code == 303 and r1.headers["location"] == "/login?next=%2Ffindings%3Fx%3D1" and r2.status_code == 303
          and r3.status_code == 401 and lp0.status_code == 200 and "Sign in with Microsoft" in lp0.text
          and 'name="password"' not in lp0.text and sc.post("/login", data={}).status_code in (403, 404),
          "SSO: without a valid ID token pages lead to the sign-in page (Entra only: no local form, no local sign-in)")
    # the sign-in check goes by the routed path; the second check in front of every page holds on its own
    from starlette.requests import Request as _Rq
    crafted = [sc.get(u_, headers={"Host": h_}, follow_redirects=False).status_code for u_ in ("/findings", "/audit", "/api/runs")
               for h_ in ("testserver:/login?", "testserver:443/static/?", "testserver/login?")]
    _url = _Rq.url
    _Rq.url = property(lambda s_: type("U", (), {"path": "/login", "query": "", "scheme": "https"})())     # as if the Host header decided
    try:
        forged = sc.get("/findings", follow_redirects=False).status_code
    finally:
        _Rq.url = _url
    import inspect as _insp
    from fastapi.routing import APIRoute as _AR
    app_ = create_app(scfg)
    anon = _A.Identity("", 0, ["anonymous"])
    opened = []
    for rt_ in [x for x in app_.routes if isinstance(x, _AR)]:
        gate_ = next(d_.call for d_ in rt_.dependant.dependencies if d_.call.__name__ == "signed_in")
        rq_ = _Rq({"type": "http", "route": rt_, "state": {"ident": anon}, "headers": []})
        try:
            _co = gate_(rq_)
            if _insp.iscoroutine(_co):
                _co.send(None)
        except StopIteration:
            opened.append(rt_.path)
        except _A.Forbidden:
            pass
    check(all(c_ in (303, 400) for c_ in crafted) and forged == 303
          and set(opened) == {"/login", "/logo.png", "/favicon.ico", "/oauth2/login", "/logout"},
          f"sign-in: crafted Host headers open nothing ({sorted(set(crafted))}, {forged}); only {len(set(opened))} routes are open by name")
    page = sc.get("/findings", headers=hv)
    check(page.status_code == 200 and "alice@corp.local" in page.text and "viewer" in page.text, "SSO: viewer reads, name and role shown")
    sc.get("/devices/n%3APC-0123?f=NWATCH-001&tab=mark", headers=hv)
    stok = _csrf(sc)
    def spost(url, roles, **form):
        return sc.post(url, data={"csrf": stok, "back": "/audit", **form}, follow_redirects=False,
                       headers={"Authorization": "Bearer " + idt(roles=roles)})
    mk = dict(fid="NWATCH-001", device="n:PC-0123", kind="reviewed", reason="checked by hand")
    fpage_v = sc.get("/findings/NWATCH-001", headers=hv)
    check(fpage_v.status_code == 200 and "data-markhosts" not in fpage_v.text and "Re-check affected" not in fpage_v.text
          and "Revoke" not in fpage_v.text, "viewer: no mark form, no re-check button, no revoke on the finding page")
    win_v = sc.get("/findings/NWATCH-001/window", headers=hv)
    check(win_v.status_code == 200 and "Re-check affected" not in win_v.text and "#mark" not in win_v.text and 'id="winparts"' not in TestClient(sc.app, base_url=str(sc.base_url)).get("/findings/NWATCH-001/window").text,
          "large window: a viewer gets no re-check and no mark, without sign-in nothing")
    fpage_o = sc.get("/findings/NWATCH-001", headers={"Authorization": "Bearer " + idt(roles=("n8watch.operator",))})
    check("data-markhosts" in fpage_o.text and fpage_o.text.count('name="device" value=') >= 2,
          "operator: mark form lists the affected hosts to choose from")
    # host inventory of the current state: the same filters and numbers as the Hosts page, each host once
    import report as _R_                                  # n8watch
    now_, dev_ = sc.get("/?v=all", headers=hv).text, sc.get("/devices", headers=hv).text
    lab_ = [x[0] for x in _R_.HOST_FILTERS]
    page_ = {k_: int(n_) for k_, n_ in re.findall(r'class="chip[^"]*" href="\?f=(\w+)&[^>]*>(?:<i[^>]*></i>)?[^<]*? (\d+)</a>', dev_)}
    bar_ = {k_: int(n_) for k_, n_ in re.findall(r'data-st="(\w+)"[^>]*>(?:<i[^>]*></i>)?[^<]*<span class="n">(\d+)</span>', now_)}
    rows_ = [set(x.split()) for x in re.findall(r'<tr data-q=[^>]* data-st=" ([^"]*) "', now_)]
    check(list(page_) == lab_ == list(bar_) and page_ == bar_ and all(bar_[k_] == sum(k_ in r_ for r_ in rows_) for k_ in lab_) and bar_["open"] and bar_["all"],
          f"current state: hosts filter with the numbers of the Hosts page {bar_} / {page_}")
    # the bar over the checks: every number fits the tiles and the table rows it shows
    fbar_ = {k_: int(n_) for k_, n_ in re.findall(r'data-f="(\w+)"[^>]*>(?:<span class="c[^>]*></span>)?[^<]*<span class="n">(\d+)</span>', now_)}
    tl_, tr_ = ([x.split() for x in re.findall(r'<' + t_ + r'[^>]* data-fl=" ([^"]*) "', now_)] for t_ in ('a class="tile', 'tr id="f-'))
    check({"all", "OPEN", "CRIT", "REVIEW", "RESOLVED", "NEW", "RC"} <= set(fbar_) and fbar_["CRIT"] and fbar_["RC"] and fbar_["all"] == len(tl_) == len(tr_)
          and all(n_ == sum(k_ in x for x in tl_) == sum(k_ in x for x in tr_) for k_, n_ in fbar_.items()), f"current state: filters of the checks {fbar_}")
    arch_ = sc.get("/archive", headers=hv).text
    import re as _re_n
    check('<a href="/archive" class="on"><b>Archive</b>' in arch_ and 'href="/archive"' in sc.get("/", headers=hv).text
          and 'href="/archive"' in sc.get("/findings", headers=hv).text,
          "navigation: Archive is its own entry (marked on the archive page, present on report and console pages)")
    rep_ = sc.get("/", headers=hv)
    nc_ = re.search(r"nonce-([\w-]+)", rep_.headers["content-security-policy"])
    groups_ = [x for x in ("Results", "Scans", "History") if f'aria-expanded="false">{x} ' in rep_.text]
    check(len(groups_) == 3 and nc_ and f'<script nonce="{nc_[1]}" src="/static/nav.js">' in rep_.text
          and "/static/nav.css" in rep_.text and 'class="nl on"' in arch_ and "/static/nav.js" in arch_,
          "navigation: fold-out groups on console and report pages, the area of the open page is marked")
    # nav.css is also loaded in the report: a rule outside .topbar can hide parts of it (it hid the names in the side panel)
    css_ = re.sub(r"/\*.*?\*/|@media[^{]*\{", "", (ROOT / "n8web" / "static" / "nav.css").read_text(), flags=re.S)
    sels_ = [x.strip() for r_ in re.findall(r"([^{}]+)\{", css_) for x in r_.split(",")]
    out_ = [x for x in sels_ if not re.match(r"(html:not\(\.navjs\) )?\.topbar ", x)]
    check(len(sels_) > 15 and not out_, f"navigation: its styles touch only the menu, not the report below {out_ or ''}")
    src_ = sc.get("/findings", headers=hv).text
    check('<footer class="srcnote">' in src_ and 'href="https://github.com/1sLpN/n8watch-web"' in src_,
          "AGPL-3.0: console pages link the source code")

    # version: one file for the wizard and the console footer; never visible without signing in
    ver_ = (ROOT / "VERSION").read_text().strip()
    rel_ = re.findall(r"^## \[(\d+\.\d+\.\d+)\]", (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"), re.M)
    num_ = lambda s: tuple(int(x) for x in s.split("."))
    check(re.fullmatch(r"\d+\.\d+\.\d+", ver_) and rel_ and num_(ver_) >= num_(rel_[0]),
          f"version: VERSION is X.Y.Z and not older than the newest release in the changelog ({ver_})")
    rid_ = sc.get("/api/runs", headers=hv).json()[0]["id"]
    root_ = config.ROOT
    try:
        config.ROOT = tmp / "rel"
        config.ROOT.mkdir()
        (config.ROOT / "VERSION").write_text(ver_ + "\n")
        for bd_, want_ in ((None, ver_), ("0a1b2c3", f"{ver_} · build 0a1b2c3"), ("0a1b2c3-dev\n", f"{ver_} · build 0a1b2c3-dev"), ("<b>x</b>", ver_)):
            if bd_ is not None:
                (config.ROOT / "BUILD").write_text(bd_)
            vc_ = TestClient(create_app(scfg), raise_server_exceptions=False, base_url="https://testserver")   # own client: /login renews the CSRF token
            check(f'<footer class="srcnote">n8watch {want_} · <a' in vc_.get("/findings", headers=hv).text
                  and all(f"· n8watch {want_} · read-only audit" in vc_.get(u_, headers=hv).text for u_ in ("/", f"/report/{rid_}")),
                  f"version: footer of console and report pages, file BUILD {bd_!r}: n8watch {want_}")
            lpv_ = vc_.get("/login").text
            check(ver_ not in lpv_ and "0a1b2c3" not in lpv_ and 'class="srcnote"' in lpv_, "version: neither version nor build on the sign-in page")
    finally:
        config.ROOT = root_
    fn_ = re.search(r"^c\(\) \{.*?^rule\(\)[^\n]*$", (ROOT / "setup.sh").read_text(encoding="utf-8"), re.M | re.S).group(0)
    vl_ = re.search(r"^VERSION=.*$", (ROOT / "setup.sh").read_text(encoding="utf-8"), re.M).group(0)
    wz_ = [subprocess.run(["bash", "-c", f'set -Eeuo pipefail; E= R= B= D=; HERE=$1\n{vl_}\n{fn_}\nbanner', "_", str(h_)],
                          capture_output=True, text=True) for h_ in (ROOT, tmp)]
    check(all(w_.returncode == 0 for w_ in wz_) and f"Setup wizard {ver_}  ·" in wz_[0].stdout and "Setup wizard  ·" in wz_[1].stdout,
          "version: shown in the header of the setup wizard (left out if the file is missing)")
    ic_ = sc.get("/", headers=hv).text, sc.get("/findings", headers=hv).text
    check('rel="icon" type="image/svg+xml" href="data:image/svg+xml,' in ic_[0] and 'href="/static/favicon.svg"' in ic_[1],
          "favicon: report pages carry it inline (also as standalone file), console pages link it")
    css_ = (ROOT / "n8web" / "static" / "app.css").read_text()
    check("textarea{resize:vertical;max-width:100%" in css_ and "[data-recheck-only]{display:flex;flex-direction:column;gap:18px}" in css_,
          "scan form: text fields only grow downwards (never over the card), steps set apart from the targets")
    v_mark = spost("/marks", ("n8watch.viewer",), **mk)
    a_mark = spost("/marks", ("n8watch.analyst",), **mk)
    import re as _re0
    devs_ = _re0.findall(r'name="device" value="([^"]+)"', fpage_o.text)[:3]
    an_h = {"Authorization": "Bearer " + idt(roles=("n8watch.analyst",))}
    n_before = _wc.execute("SELECT COUNT(*) FROM marks").fetchone()[0]
    multi = sc.post("/marks", data={"csrf": stok, "back": "/audit", "fid": "NWATCH-001", "scope": "hosts", "device": devs_,
                                    "kind": "reviewed", "reason": "several at once"}, headers=an_h, follow_redirects=False)
    n_after = _wc.execute("SELECT COUNT(*) FROM marks").fetchone()[0]
    none_ = sc.post("/marks", data={"csrf": stok, "back": "/audit", "fid": "NWATCH-001", "scope": "hosts",
                                    "kind": "reviewed", "reason": "nothing chosen"}, headers=an_h, follow_redirects=False)
    bogus = sc.post("/marks", data={"csrf": stok, "back": "/audit", "fid": "NWATCH-001", "scope": "hosts", "device": [devs_[0], "n:NOPE"],
                                    "kind": "reviewed", "reason": "one unknown"}, headers=an_h, follow_redirects=False)
    n_end = _wc.execute("SELECT COUNT(*) FROM marks").fetchone()[0]
    check(len(devs_) >= 2 and multi.status_code == 303 and f"saved for {len(devs_)} hosts" in multi.headers["location"].replace("+", " ")
          and n_after - n_before == len(devs_) and "err=" in none_.headers["location"] and "err=" in bogus.headers["location"]
          and n_end == n_after, f"marks: several hosts at once ({len(devs_)}); none chosen or an unknown host saves nothing")
    a_scan = spost("/scans", ("n8watch.analyst",), kind="recheck", targets="10.30.0.120", step="smb")
    o_scan = spost("/scans", ("n8watch.operator",), kind="recheck", targets="10.30.0.120", step="smb")
    who_ = _wc.execute("SELECT user FROM audit ORDER BY id DESC LIMIT 1").fetchone()[0]
    check(v_mark.status_code == 403 and a_mark.status_code == 303 and a_scan.status_code == 403 and o_scan.status_code == 303
          and who_ == f"entra:{TEN.lower()}/0b1c2d3e-0000-4000-8000-00000000a11c"
          and "alice@corp.local" in sc.get("/audit", headers=hv).text
          and f">entra:{TEN.lower()}/" not in sc.get("/audit", headers=hv).text,
          f"SSO: marks need analyst, scans need operator; audit keys on tenant+object ID (AUD-010), shows the UPN ({v_mark.status_code}/{a_mark.status_code}/"
          f"{a_scan.status_code}/{o_scan.status_code}, {who_})")
    fpage_n = sc.get("/", headers=hv).text
    check("reviewed by alice@corp.local" in fpage_n and "reviewed by entra:" not in fpage_n,
          "re-check notes show the display name of the Entra user, not tenant + object ID")
    import re as _re_t
    tiles_ = " ".join(_re_t.findall(r'<a class="tile[^>]*>.*?<div class="rc">([^<]*)</div></a>', sc.get("/", headers=hv).text))
    check("✓ reviewed" in tiles_ and "reviewed by" not in tiles_ and "hosts:" not in tiles_,
          f"overview tiles: short note only (✓ reviewed), no name, reason or host list ({tiles_[:60]})")
    _wc.execute("UPDATE jobs SET status='cancelled' WHERE status='queued'"); _wc.commit()
    far = TestClient(create_app(dict(scfg, trusted_proxies=["127.0.0.1"])), raise_server_exceptions=False)
    check(far.get("/", headers=hv).status_code == 403, "SSO: tokens are accepted only from the local sign-in proxy")
    check(_raises(lambda: _A.EntraVerifier("x", CLI), ValueError), "SSO: tenant/client must be GUIDs")

    # ---- local accounts (auth signin, accounts): password + mandatory TOTP, roles, lockout, sessions ------
    from n8web import accounts as AC
    check(AC.totp("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 1) == "287082", "accounts: TOTP matches the RFC 6238 test vector")
    h_ = AC.hash_password("correct horse battery")
    check(AC.check_password("correct horse battery", h_) and not AC.check_password("correct horse batterY", h_)
          and AC.password_problem("short") and AC.password_problem("aaaaaaaaaaaaaaaa"), "accounts: scrypt hash, password rules")
    acs = AC.store_path(scfg)
    sec_a, sec_b = AC.new_totp_secret(), AC.new_totp_secret()
    check(_raises(lambda: AC.add_user(acs, "Bad Name", "a-long-pass-phrase-1", sec_a, "viewer"), ValueError)
          and _raises(lambda: AC.add_user(acs, "bob", "short", sec_a, "viewer"), ValueError)
          and _raises(lambda: AC.add_user(acs, "bob", "a-long-pass-phrase-1", sec_a, "admin"), ValueError),
          "accounts: name, password and role checked on add")
    AC.LIMITER.reset()
    AC.add_user(acs, "bob", "a-long-pass-phrase-1", sec_a, "viewer")
    AC.add_user(acs, "olga", "another-long-phrase-2", sec_b, "operator")
    check(oct(acs.stat().st_mode & 0o777) == "0o600", "accounts: account file is 0600")
    both = dict(scfg, auth="signin", signin={"entra": True, "accounts": True})
    lc = TestClient(create_app(both), raise_server_exceptions=False, base_url="https://testserver")
    lp = lc.get("/login?next=/findings")
    check(lp.status_code == 200 and "Sign in with Microsoft" in lp.text and 'name="password"' in lp.text
          and lc.get("/findings", follow_redirects=False).status_code == 303,
          "sign-in page offers Microsoft and local accounts; without a session every page leads there")
    fi_ = lc.get("/favicon.ico", follow_redirects=False)
    fs_ = lc.get("/static/favicon.svg", follow_redirects=False)
    check(fi_.status_code == 200 and fi_.headers["content-type"] == "image/x-icon" and fs_.status_code == 200
          and 'rel="icon"' in lp.text and 'href="/static/favicon.svg"' in lp.text and 'class="srcnote"' in lp.text,
          f"favicon: reachable without signing in (/favicon.ico, /static/favicon.svg) and linked on the sign-in page "
          f"({fi_.status_code} {fi_.headers.get('content-type')} {fs_.status_code})")
    ltok = _csrf(lc)
    import re as _re
    def two(cl_, tok_, user, password, code, nxt="/findings"):
        s1 = cl_.post("/login", data={"csrf": tok_, "next": nxt, "user": user, "password": password}, follow_redirects=False)
        m_ = _re.search(r'name="ref" value="([^"]+)"', s1.text)
        s2 = cl_.post("/login", data={"csrf": tok_, "next": nxt, "ref": m_.group(1) if m_ else "", "code": code},
                      follow_redirects=False)
        return s1, s2, (m_.group(1) if m_ else "")
    def lpost(user, password, code):
        return two(lc, ltok, user, password, code)[1]
    st_ = int(_t.time() // 30)
    bad_code = lpost(user="bob", password="a-long-pass-phrase-1", code=str((int(AC.totp(sec_a, st_)) + 1) % 1000000).zfill(6))
    bad_pw = lpost(user="bob", password="a-long-pass-phrase-X", code=AC.totp(sec_a, st_))
    nobody = lpost(user="eve", password="a-long-pass-phrase-1", code=AC.totp(sec_a, st_))
    good = lpost(user="bob", password="a-long-pass-phrase-1", code=AC.totp(sec_a, st_))
    check(bad_code.status_code == bad_pw.status_code == nobody.status_code == 401 and "Sign-in failed." in nobody.text
          and good.status_code == 303 and good.headers["location"] == "/findings" and lc.cookies.get(AC.COOKIE),
          "accounts: wrong code / wrong password / unknown user refused alike; password + code signs in, back to the page")
    rp = TestClient(create_app(both), raise_server_exceptions=False, base_url="https://testserver")
    rp.get("/login")
    replay = two(rp, _csrf(rp), "bob", "a-long-pass-phrase-1", AC.totp(sec_a, st_))[1]
    check(replay.status_code == 401, "accounts: a code works only once")
    st_ok, _, ref_ok = two(rp, _csrf(rp), "bob", "a-long-pass-phrase-1", "000000")
    st_bad = rp.post("/login", data={"csrf": _csrf(rp), "next": "/findings", "user": "bob", "password": "wrong-wrong-wrong"})
    st_none = rp.post("/login", data={"csrf": _csrf(rp), "next": "/findings", "user": "nobody", "password": "wrong-wrong-wrong"})
    strip = lambda t: _re.sub(r'value="[^"]+"', "", t).replace("bob", "X").replace("nobody", "X")
    reuse = rp.post("/login", data={"csrf": _csrf(rp), "ref": ref_ok, "code": AC.totp(sec_a, st_ + 1)},
                    follow_redirects=False)
    check(st_ok.status_code == st_bad.status_code == st_none.status_code == 200 and "Code for" in st_bad.text
          and strip(st_ok.text) == strip(st_bad.text) == strip(st_none.text) and reuse.status_code == 401,
          "accounts: step 1 looks the same for right, wrong and unknown – only the code step decides; a step reference works once")
    AC.unlock_user(acs, "bob")
    pgb = lc.get("/findings")
    ltok = _csrf(lc)                                  # AUD-011: a new token after signing in
    v_mark2 = lc.post("/marks", data={"csrf": ltok, "back": "/audit", **mk}, follow_redirects=False)
    check(pgb.status_code == 200 and "local:bob" in pgb.text and "viewer" in pgb.text and v_mark2.status_code == 403,
          "accounts: local viewer reads, may not mark; name local:<user> shown")
    oc = TestClient(create_app(both), raise_server_exceptions=False, base_url="https://testserver")
    oc.get("/login")
    otok = _csrf(oc)
    two(oc, otok, "olga", "another-long-phrase-2", AC.totp(sec_b, st_))
    oc.get("/findings")
    otok = _csrf(oc)
    o_scan3 = oc.post("/scans", data={"csrf": otok, "back": "/audit", "kind": "recheck", "targets": "10.30.0.120", "step": "smb"},
                      follow_redirects=False)
    acts = [tuple(x) for x in _wc.execute("SELECT user, action FROM audit WHERE user LIKE 'local:%' ORDER BY id")]
    check(o_scan3.status_code == 303 and ("local:olga", "scan.request") in acts and ("local:bob", "signin") in acts
          and ("local:eve", "signin.failed") in acts, "accounts: operator may scan; sign-ins, failures and actions in the audit log")
    i_a = ver.identity(idt(roles=("n8watch.operator",)))
    i_b = ver.identity(idt(roles=("n8watch.operator",), preferred_username="alice.renamed@corp.local"))
    i_c = ver.identity(idt(roles=("n8watch.operator",), oid="0b1c2d3e-0000-4000-8000-0000000000bb"))
    no_oid = _raises(lambda: ver.identity(idt(roles=("n8watch.operator",), oid=None)), _A.AuthError)
    check(i_a.uid == i_b.uid != i_c.uid and i_a.name != i_b.name and i_a.uid.startswith("entra:") and no_oid
          and i_a.require("operate") == i_a.uid,
          "AUD-010: identity = tenant + object ID (a renamed UPN stays the same person, the same UPN on another "
          "object is someone else); token without oid refused")
    # AUD-011 (retest): two Entra sessions of the same user – CSRF tokens bound to the sign-in, revoked at sign-out
    hA = {"Authorization": "Bearer " + idt(roles=("n8watch.analyst",), nonce="nonce-A")}
    hB = {"Authorization": "Bearer " + idt(roles=("n8watch.analyst",), nonce="nonce-B")}
    cA = TestClient(create_app(scfg), raise_server_exceptions=False, base_url="https://testserver")
    cB = TestClient(create_app(scfg), raise_server_exceptions=False, base_url="https://testserver")
    cA.get("/findings", headers=hA); cB.get("/findings", headers=hB)
    tA, tB = _csrf(cA), _csrf(cB)
    mkA = dict(fid="NWATCH-001", device="n:PC-0123", kind="reviewed", reason="session test A")
    okA = cA.post("/marks", data={"csrf": tA, "back": "/audit", **mkA}, headers=hA, follow_redirects=False).status_code
    cB.cookies.set("__Host-n8csrf", tA)                  # A's token used in B's session (same person)
    crossB = cB.post("/marks", data={"csrf": tA, "back": "/audit", **mkA}, headers=hB, follow_redirects=False).status_code
    cB.cookies.set("__Host-n8csrf", tB)
    outA = cA.post("/logout", data={"csrf": tA}, headers=hA, follow_redirects=False).status_code
    afterA = cA.get("/findings", headers=hA, follow_redirects=False).status_code
    postA = cA.post("/marks", data={"csrf": tA, "back": "/audit", **mkA}, headers=hA, follow_redirects=False).status_code
    stillB = cB.get("/findings", headers=hB).status_code
    okB = cB.post("/marks", data={"csrf": tB, "back": "/audit", **mkA}, headers=hB, follow_redirects=False).status_code
    check(tA != tB and okA == 303 and crossB == 403 and outA == 303 and afterA == 303 and postA in (401, 403)
          and stillB == 200 and okB == 303,
          f"AUD-011: two Entra sessions of one user – A's token refused in B; after A signs out A's token and session are "
          f"dead, B keeps working ({okA}/{crossB}/{outA}/{afterA}/{postA}/{stillB}/{okB})")
    _wc.execute("UPDATE jobs SET status='cancelled' WHERE status='queued'"); _wc.commit()
    AC.set_role(acs, "bob", "analyst")
    check(lc.post("/marks", data={"csrf": ltok, "back": "/audit", **mk}, follow_redirects=False).status_code == 303,
          "accounts: a role change applies to running sessions")
    forged = lc.get("/findings", headers={"Authorization": "Bearer " + idt(roles=("n8watch.operator",), key=k_bad)})
    ent = TestClient(create_app(both), raise_server_exceptions=False, base_url="https://testserver")
    ent_page = ent.get("/findings", headers=hv)
    done = ent.get("/oauth2/login?next=/devices", headers=hv, follow_redirects=False)
    check(forged.status_code == 200 and "local:bob" in forged.text and ent_page.status_code == 200 and "alice@corp.local" in ent_page.text
          and done.status_code == 303 and done.headers["location"] == "/devices" and ent.cookies.get("n8last") == "entra",
          "sign-in with both: Entra token works beside local sessions; a forged token changes nothing; /oauth2/login returns to the page")
    acc_only = TestClient(create_app(dict(scfg, auth="signin", signin={"accounts": True}, _verifier=None)),
                          raise_server_exceptions=False, base_url="https://testserver")
    ao = acc_only.get("/login")
    check("Sign in with Microsoft" not in ao.text and acc_only.get("/findings", headers=hv, follow_redirects=False).status_code == 303
          and acc_only.get("/oauth2/login", follow_redirects=False).status_code == 303,
          "accounts only: no Microsoft button, Entra tokens are ignored")
    lo = lc.post("/logout", data={"csrf": ltok}, follow_redirects=False)
    check(lo.status_code == 303 and lo.headers["location"] == "/login"
          and lc.get("/findings", follow_redirects=False).status_code == 303, "accounts: sign-out ends the session on the server")
    t0 = _t.time() + 300
    AC.LIMITER.reset()
    for i_ in range(AC.MAX_FAILS + 2):                  # someone who only knows the name: no lockout
        _raises(lambda: AC.login(acs, "bob", "wrong-password-xyz", "000000", now=t0), AC.SignInError)
    not_locked = not _raises(lambda: AC.login(acs, "bob", "a-long-pass-phrase-1", AC.totp(sec_a, int((t0 + 30) // 30)), now=t0 + 30), AC.SignInError)
    check(not_locked, "accounts: wrong passwords do not lock the account (anyone knowing a name could lock it)")
    AC.LIMITER.reset()
    for i_ in range(AC.MAX_FAILS):                      # right password, wrong code: the second factor is being guessed
        _raises(lambda: AC.login(acs, "bob", "a-long-pass-phrase-1", "000000", now=t0 + 40), AC.SignInError)
    locked = _raises(lambda: AC.login(acs, "bob", "a-long-pass-phrase-1", AC.totp(sec_a, int((t0 + 60) // 30)), now=t0 + 60), AC.SignInError)
    AC.unlock_user(acs, "bob")
    tok2 = AC.login(acs, "bob", "a-long-pass-phrase-1", AC.totp(sec_a, int((t0 + 120) // 30)), now=t0 + 120)[0]
    idle_end = AC.session_user(acs, tok2, now=t0 + 120 + AC.IDLE_SECONDS + 1) is None
    check(locked and idle_end, "accounts: 5 wrong codes after the right password lock the account (even with the right code), unlock works, idle sessions end")
    # ---- AUD-012: only six ASCII digits count as a code; nothing else raises ------------------------------
    AC.LIMITER.reset()
    t12 = _t.time()
    weird = ["١٢٣٤٥٦", "１２３４５６", "12345６", "\x00" * 6, "12 34 56x", "9" * 5000]
    no_raise = True
    for w_ in weird:
        try:
            r_ = AC.totp_step(sec_a, w_, 0, t12)
            no_raise = no_raise and r_ is None
        except Exception:  # noqa: BLE001
            no_raise = False
    lc12 = TestClient(create_app(both), raise_server_exceptions=False, base_url="https://testserver")
    lc12.get("/login")
    w2 = two(lc12, _csrf(lc12), "olga", "another-long-phrase-2", "١٢٣٤٥٦")[1]
    check(no_raise and w2.status_code == 401 and AC.totp_step(sec_b, "123 456", 0, t12) in (None, int(t12 // 30) - 1, int(t12 // 30), int(t12 // 30) + 1),
          "AUD-012: Unicode/full-width digits or junk as code → refused (401), no exception")
    # ---- AUD-009: a sign-in step started before a reset / role change / removal does not complete ------------
    AC.LIMITER.reset()
    t9 = _t.time()
    AC.unlock_user(acs, "olga")
    ref9, _ = AC.begin(acs, "olga", "another-long-phrase-2", t9)
    AC.set_role(acs, "olga", "viewer")
    r9a = _raises(lambda: AC.finish(acs, ref9, AC.totp(sec_b, int(t9 // 30) + 1), t9 + 31), AC.SignInError)
    ref9b, _ = AC.begin(acs, "olga", "another-long-phrase-2", t9 + 40)
    sec_c = AC.new_totp_secret()
    AC.add_user(acs, "olga", "another-long-phrase-2", sec_c, "operator")       # reset: new password + authenticator
    r9b = _raises(lambda: AC.finish(acs, ref9b, AC.totp(sec_b, int((t9 + 61) // 30)), t9 + 61), AC.SignInError)
    ref9c, _ = AC.begin(acs, "olga", "another-long-phrase-2", t9 + 70)
    ok9 = AC.finish(acs, ref9c, AC.totp(sec_c, int((t9 + 91) // 30)), t9 + 91)[1] == "olga"
    ref9d, _ = AC.begin(acs, "olga", "another-long-phrase-2", t9 + 100)
    AC.remove_user(acs, "olga")
    AC.add_user(acs, "olga", "another-long-phrase-2", sec_c, "operator")       # same name, new account
    r9d = _raises(lambda: AC.finish(acs, ref9d, AC.totp(sec_c, int((t9 + 151) // 30)), t9 + 151), AC.SignInError)
    check(r9a and r9b and ok9 and r9d,
          "AUD-009: role change, reset or removal invalidates sign-in steps already started (new start works)")
    # ---- AUD-006: limits at step 1, capped open steps, no enumeration ---------------------------------------
    AC.LIMITER.reset()
    t6 = _t.time()
    n_name = AC.LIMITS["name"][0]
    lim_known = [_raises(lambda: AC.begin(acs, "olga", "wrong-wrong-wrong-1", t6), AC.RateLimited) for _ in range(n_name + 1)]
    lim_unknown = [_raises(lambda: AC.begin(acs, "nobody-here", "wrong-wrong-wrong-1", t6), AC.RateLimited) for _ in range(n_name + 1)]
    same = lim_known == lim_unknown and lim_known[-1] and not any(lim_known[:-1])
    elsewhere = not _raises(lambda: AC.begin(acs, "olga", "wrong-wrong-wrong-1", t6, "10.5.5.5"), AC.RateLimited)
    check(elsewhere, "AUD-006: a client that hit the limit for a name does not block that name for other clients")
    AC.LIMITER.reset()
    n_ip = AC.LIMITS["ip"][0]
    by_ip = [_raises(lambda i=i: AC.begin(acs, f"u{i}x", "pw-pw-pw-pw-pw-1", t6, "10.9.9.9"), AC.RateLimited)
             for i in range(n_ip + 1)]
    other_ip = not _raises(lambda: AC.begin(acs, "zz-other", "pw-pw-pw-pw-pw-1", t6, "10.9.9.8"), AC.RateLimited)
    import json as _js
    pend = _js.loads(acs.read_text())["pending"]
    from collections import Counter as _Cn
    per_name = max(_Cn(v["who"] for v in pend.values() if v.get("user") == "olga").values())      # per name and client
    AC.LIMITER.reset()
    lc6 = TestClient(create_app(both), raise_server_exceptions=False, base_url="https://testserver")
    lc6.get("/login")
    codes6 = [lc6.post("/login", data={"csrf": _csrf(lc6), "user": "olga", "password": "x" * 20}).status_code
              for _ in range(n_name + 1)]
    lim_txt = lc6.post("/login", data={"csrf": _csrf(lc6), "user": "olga", "password": "x" * 20}).text
    AC.LIMITER.reset()
    import threading as _th6
    lock_held = {"ok": False}
    def _slow():
        AC.begin(acs, "slow-one", "pw-pw-pw-pw-pw-1", t6)
    th6 = _th6.Thread(target=_slow); th6.start()
    t_l = _t.time()
    AC.list_users(acs)                                 # the account file is not locked while scrypt runs
    lock_held["ok"] = _t.time() - t_l < 0.5
    th6.join()
    check(same and by_ip[-1] and not any(by_ip[:-1]) and other_ip and per_name <= AC.MAX_PENDING_PER_NAME
          and codes6[-1] == 429 and codes6[0] == 200 and "Too many sign-in attempts" in lim_txt and lock_held["ok"],
          f"AUD-006: per-name and per-client limits at step 1 (known = unknown name), open steps capped "
          f"({per_name}), 429 page, no file lock during the password check")
    AC.LIMITER.reset()
    # ---- AUD-011: CSRF cookie __Host-, Secure, bound to the session, new after sign-in and sign-out ----------
    lc11 = TestClient(create_app(both), raise_server_exceptions=False, base_url="https://testserver")
    lr = lc11.get("/login")
    sc_hdr = lr.headers.get("set-cookie", "")
    anon_tok = _csrf(lc11)
    two(lc11, anon_tok, "olga", "another-long-phrase-2", AC.totp(sec_c, int(_t.time() // 30) + 1))
    old_after_login = lc11.post("/marks", data={"csrf": anon_tok, "back": "/audit", **mk}, follow_redirects=False).status_code
    lc11.get("/findings")
    sess_tok = _csrf(lc11)
    ok_after = lc11.post("/marks", data={"csrf": sess_tok, "back": "/audit", **mk}, follow_redirects=False).status_code
    other = TestClient(create_app(both), raise_server_exceptions=False, base_url="https://testserver")
    other.cookies.set("__Host-n8csrf", sess_tok)
    other.cookies.set(AC.COOKIE, lc11.cookies.get(AC.COOKIE))
    lc11.post("/logout", data={"csrf": sess_tok}, follow_redirects=False)
    after_out = _csrf(lc11)
    check("__Host-n8csrf=" in sc_hdr and "secure" in sc_hdr.lower() and "domain=" not in sc_hdr.lower()
          and old_after_login == 403 and ok_after == 303 and sess_tok != anon_tok and after_out != sess_tok,
          f"AUD-011: CSRF cookie __Host-/Secure; the pre-sign-in token stops working after sign-in, rotated at sign-out "
          f"({old_after_login}/{ok_after})")
    lt = TestClient(create_app(both), raise_server_exceptions=False, base_url="https://testserver")
    lt.get("/login")
    planted = lt.post("/login", data={"csrf": "abc.def", "user": "olga", "password": "x" * 20})
    lt.cookies.set("__Host-n8csrf", "abc.def")
    planted2 = lt.post("/login", data={"csrf": "abc.def", "user": "olga", "password": "x" * 20})
    check(planted.status_code == 403 and planted2.status_code == 403,
          "AUD-011: a planted/unsigned CSRF value is refused even if cookie and form match")
    AC.remove_user(acs, "bob"); AC.remove_user(acs, "olga")
    check(cl.get("/login").status_code == 404, "no sign-in page with auth: local (SSH tunnel)")

    r = subprocess.run([sys.executable, str(ROOT / "n8web.py"), "-c", str(cfgf), "serve", "--host", "0.0.0.0"],
                       capture_output=True, text=True, timeout=30)
    check(r.returncode == 2, "serve refuses a non-loopback address without --allow-remote")

    # active checks and scan profiles: own file, own data
    r = subprocess.run([sys.executable, "-B", str(ROOT / "tests" / "checks_test.py"), "--n8watch", a.n8watch], capture_output=True, text=True)
    print(r.stdout, end="")
    check(r.returncode == 0, "active checks and scan profiles" + ("" if r.returncode == 0 else f": {r.stderr[-800:]}"))

    # own views and weekly reports: the same way
    r = subprocess.run([sys.executable, "-B", str(ROOT / "tests" / "views_reports_test.py"), "--n8watch", a.n8watch], capture_output=True, text=True)
    print(r.stdout, end="")
    check(r.returncode == 0, "own views and weekly reports" + ("" if r.returncode == 0 else f": {r.stderr[-800:]}"))

    # checks of Active Directory with passwords in the data: the same way
    r = subprocess.run([sys.executable, "-B", str(ROOT / "tests" / "ad_checks_test.py"), "--n8watch", a.n8watch], capture_output=True, text=True)
    print(r.stdout, end="")
    check(r.returncode == 0, "Active Directory checks, no password stored" + ("" if r.returncode == 0 else f": {r.stderr[-800:]}"))

    # limits and clean-up around the sign-in, the audit log and the worker: the same way
    r = subprocess.run([sys.executable, "-B", str(ROOT / "tests" / "limits_test.py"), "--n8watch", a.n8watch], capture_output=True, text=True)
    print(r.stdout, end="")
    check(r.returncode == 0, "limits of sign-in, audit log and worker" + ("" if r.returncode == 0 else f": {r.stderr[-800:]}"))

    print("Result:", "PASSED" if not fails else f"{fails} failures")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
