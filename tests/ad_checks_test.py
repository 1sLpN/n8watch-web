#!/usr/bin/env python3
"""Self-test of the Active Directory checks NWATCH-055 to 063 in the console: a run with passwords in GPOs, scripts and
description fields goes through import, pages, marks and the report (also the attachment of the e-mail). No network, no root.

  python3 tests/ad_checks_test.py [--n8watch core]      (also run by tests/selftest.py)
"""
import argparse
import copy
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from urllib.parse import unquote_plus, urlencode

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--n8watch", default=str(ROOT / "core"))
    a = ap.parse_args()
    fails = 0

    def check(ok, text):
        nonlocal fails
        fails += not ok
        print(f"[{'ok ' if ok else 'FAIL'}] {text}")

    tmp = Path(tempfile.mkdtemp(prefix="n8web-ad-"))
    subprocess.run([sys.executable, "-B", str(ROOT / "tools" / "make-demo.py"), "--n8watch", a.n8watch, "--out", str(tmp)],
                   check=True, capture_output=True)
    sys.path[:0] = [str(Path(a.n8watch).resolve() / "tests"), str(Path(a.n8watch).resolve() / "scripts")]
    import readonly_test as RT
    with tempfile.TemporaryDirectory() as td:
        ad, _out = RT.whole_run(Path(td))
    runs, new = tmp / "runs", {f"NWATCH-{n:03d}" for n in range(55, 64)}
    last = json.loads(sorted(runs.glob("*_full"))[-1].joinpath("result.json").read_text())
    for p in runs.glob("*/result.json"):                       # runs from before the update do not know the new checks
        d = json.loads(p.read_text())
        d["findings"] = [f for f in d["findings"] if f["id"] not in new]
        p.write_text(json.dumps(d))
    by = {f["id"]: f for f in ad["findings"]}

    def full(day, **sysvol):
        d = copy.deepcopy(last)
        d.update(started=f"2026-12-{day}T01:00:00+01:00", finished=f"2026-12-{day}T02:00:00+01:00", ldap={**d["ldap"], **ad["ldap"]},
                 sysvol={**ad["sysvol"], **sysvol}, dcs=["10.70.0.10"], evidence=ad["evidence"])
        d["findings"] = [copy.deepcopy(by[f["id"]]) if f["id"] in new else f for f in d["findings"]]
        (runs / f"202612{day}-010000_full").mkdir()
        return d, runs / f"202612{day}-010000_full" / "result.json"
    d, p = full(27)
    p.write_text(json.dumps(d))
    (tmp / "scope.yaml").write_text(f"project: test\nscope:\n  include: [10.0.0.0/8]\n  allow_large: true\noutput_dir: {tmp}\n")
    (tmp / "web.yaml").write_text(f"n8watch_dir: {a.n8watch}\nruns_dir: {runs}\ndb: {tmp / 'db' / 'n8web.db'}\n"
                                  f"audit_log: {tmp / 'audit.jsonl'}\nuser: selftest\nallowed_hosts: [testserver]\n")
    from n8web import config, db, importer
    cfg = config.load(str(tmp / "web.yaml"))
    cfg.update(n8watch_config=str(tmp / "scope.yaml"))
    con = db.connect(cfg["db"])

    def imp():
        importer.run_import(con, runs, config.catalog(cfg), config.n8watch_cfg(cfg), log=lambda *_: None)
    imp()
    from fastapi.testclient import TestClient
    from n8web.web import create_app
    cl = TestClient(create_app(cfg))

    def post(url, pairs):
        cl.get("/findings/NWATCH-056")
        tok = cl.cookies.get("__Host-n8csrf") or cl.cookies.get("n8csrf")
        r = cl.post(url, content=urlencode([("csrf", tok), *pairs]), follow_redirects=False, headers={"content-type": "application/x-www-form-urlencoded"})
        return unquote_plus(r.headers.get("location", str(r.status_code)))

    pages = {u: cl.get(u) for u in ["/", "/findings", "/trend", "/checks", "/fixes", "/devices", f"/report/{p.parent.name}", *(f"/findings/{x}" for x in sorted(new))]}
    check(all(r.status_code == 200 for r in pages.values()), f"pages with the new checks {[u for u, r in pages.items() if r.status_code != 200] or ''}")
    s56 = pages["/findings/NWATCH-056"].text
    check("map_drives.bat" in s56 and "********" in s56 and "every domain user can read this file" in s56 and "Choose entries" in s56, "finding page: file, masked line, entries to choose from")
    from n8web import marks as M_
    many = [f"30 Dec 08:59 · re-check: ad: pc-{i}.corp.local new" for i in range(218)] + ["30 Dec 08:59 · re-check: sysvol: a b.bat: net use new"]
    one, two = M_.compact(many), M_.compact(many, split=True)
    check(len(one) == 1 and "219 new (pc-0.corp.local" in one[0] and one[0].endswith("+215)") and [x["text"] for x in two] == ["30 Dec 08:59 · re-check: 219 new"]
          and len(two[0]["names"][0][1]) == 219, f"re-check of many entries without a device: one line {one}")
    s60, s58 = pages["/findings/NWATCH-060"].text, pages["/findings/NWATCH-058"].text
    check(">pc-3.corp.local</" in s60 and ">kiosk</" in s58 and "Name in AD" in s58 and 'data-cap="20"' in s60, "finding page: names of accounts and computers in the first column")
    check("10.1.2.3" not in con.execute("SELECT group_concat(key) FROM devices").fetchone()[0], "an address inside a script line does not become a device")
    check("9 new checks in n8watch: NWATCH-055 to 063" in pages["/trend"].text and "9 checks are new in this version" in pages[f"/report/{p.parent.name}"].text, "trend and report say since when the new checks count")
    check("/scans?t=10.70.0.10" in s56.replace("&amp;", "&"), "re-check of an entry from SYSVOL goes to the domain controller")

    # evidence below each entry; a check from a run of an older version has it without command and time
    s2 = cl.get("/findings/NWATCH-002").text
    check(s58.count('class="evrow"') == s58.count('aria-expanded="false" aria-controls="ev') == 2 and "<mark>  0x000020  PASSWD_NOTREQD</mark>" in s58
          and "ldapsearch -LLL -H ldaps://" in s58 and "not recorded" not in s58, "finding page: evidence with value, flags and a command to repeat")
    check(s56.count('class="evrow"') == 3 and "Check it yourself" not in s56 and "<mark>********</mark>" in s56, "finding page: evidence of a password is masked and has no command")
    d0 = json.loads(p.read_text())
    d0.pop("evidence")
    d0["nxc"]["smb"]["10.71.0.44"]["raw"] += "<script>alert(1)</script>"
    p.write_text(json.dumps(d0))
    imp()
    o2, o58 = cl.get("/findings/NWATCH-002").text, cl.get("/findings/NWATCH-058").text
    check("<mark>(SMBv1:True)</mark>" in s2 and "command and time not recorded" in o2 and "command and time not recorded" in o58 and "Check it yourself" not in o58,
          "finding page: a run without kept evidence opens and says what is missing")
    check("<script>alert" not in o2 and "&lt;script&gt;alert" in o2, "finding page: evidence is shown as text")
    check("evrow" not in pages["/"].text and "evrow" not in pages[f"/report/{p.parent.name}"].text and "ldapsearch" not in pages[f"/report/{p.parent.name}"].text,
          "evidence only on the page of a finding, not in reports")
    p.write_text(json.dumps(d))
    imp()

    # one entry reviewed: only this one leaves the score, the others and a changed line stay
    keys = [k for (k,) in con.execute("SELECT DISTINCT device FROM affected WHERE fid='NWATCH-056' AND device LIKE '%map_drives%'")]
    r = post("/marks", [("fid", "NWATCH-056"), ("scope", "hosts"), ("device", keys[0]), ("kind", "reviewed"), ("reason", "old share, account deleted")])
    s = cl.get("/findings/NWATCH-056").text
    check("saved for 1 entry" in r and s.count('class="mbadge reviewed"') == 1 and "2 affected (counted)" in s, f"mark: a single entry can be reviewed ({r[:80]})")
    check("err=" in post("/marks", [("fid", "NWATCH-056"), ("scope", "hosts"), ("device", "x:made up"), ("kind", "reviewed"), ("reason", "long enough")])
          and "err=" in post("/marks", [("fid", "NWATCH-055"), ("scope", "hosts"), ("device", keys[0]), ("kind", "reviewed"), ("reason", "long enough")]),
          "mark: only entries of this finding are accepted")
    d2, p2 = full(28, complete=False, why="time limit")               # search cut short: one hit missing, one line changed
    f = next(x for x in d2["findings"] if x["id"] == "NWATCH-056")
    f["affected"] = [x.replace("svc_backup", "svc_new") for x in f["affected"] if "app.ini" not in x]
    p2.write_text(json.dumps(d2))
    imp()
    s = cl.get("/findings/NWATCH-056").text
    check("svc_new ********" in s and s.count('class="mbadge reviewed"') <= 1 and "app.ini" in s and "not verified in this run" in s,
          "a changed line shows up again; a search cut short does not close what it did not see")

    # full runs that cannot read one file, two in a row: its entry stays with the last known state; a deleted file closes it
    def without(day, unread):
        d3, p3 = full(day, unreadable=[{"path": "NETLOGON\\app.ini", "check": "scripts"}] if unread else [])
        f3 = next(x for x in d3["findings"] if x["id"] == "NWATCH-056")
        f3["affected"] = [x for x in f3["affected"] if "app.ini" not in x] + (["SYSVOL: NETLOGON\\app.ini – not readable for the audit account"] if unread else [])
        p3.write_text(json.dumps(d3))
        imp()
        return cl.get("/findings/NWATCH-056").text
    a1, a2, a3 = without(29, True), without(30, True), without(31, False)
    check(all("Password= ********" in x and "not verified in this run" in x and "not readable for the audit account" in x for x in (a1, a2)) and r"<b>NETLOGON\app.ini" in a2
          and r"<b>NETLOGON\app.ini" not in a3, "a file that could not be read keeps its entry, also in the second run; once it was read, the entry closes")

    # the same with a re-check: it closes only what it read itself
    import changes
    from n8web import state
    e = "SYSVOL: NETLOGON\\a.bat: set PW= ******** (line 1, possible)"

    def one(aff, *unread, **kw):
        return {"started": "2026-12-01T01:00:00+01:00", "hosts": {}, "steps": ["ldap"], "sysvol": {"complete": True, "unreadable": [{"path": x, "check": "scripts"} for x in unread]},
                "findings": [{"id": "NWATCH-056", "status": "REVIEW" if aff else "RESOLVED", "affected": aff}], **kw}
    cat = [{"id": "NWATCH-056", "count": "hosts", "severity": "high", "group": "ad"}]
    aff = lambda b, t: state.merge(b, [t], cat)["data"]  # noqa: E731
    m1, m2, m3 = aff(one([e]), one([], "NETLOGON\\a.bat")), aff(one([e]), one([], "NETLOGON")), aff(one([e], "NETLOGON\\a.bat"), one([]))
    k = changes._key(e, {})
    check(m1["findings"][0]["affected"] == m2["findings"][0]["affected"] == [e] and not m3["findings"][0]["affected"]
          and not changes.entry_checked(m1, "NWATCH-056", k) and changes.entry_checked(m3, "NWATCH-056", k), "re-check: a file or folder it could not read closes nothing")

    # evidence comes from the run that found the entry: base, re-check, or an earlier run that is carried on
    def smb(rid, day, name, raw):
        return {"_run": rid, "started": f"2026-12-{day}T01:00:00+01:00", "live": ["10.0.0.5"], "hosts": {"10.0.0.5": {"ports": {}}}, "steps": ["smb"], "targets": ["10.0.0.5"],
                "nxc": {"smb": {"10.0.0.5": {"name": name, "raw": raw}}}, "findings": [{"id": "NWATCH-001", "status": "OPEN", "affected": [f"10.0.0.5 ({name})"]}]}
    cat1 = [{"id": "NWATCH-001", "count": "hosts", "severity": "high", "group": "relay"}]
    b1, t1, n1 = smb("r1", "01", "PC1", "one"), smb("r2", "02", "PC1", "two"), {**smb("r3", "03", "PC2", "three"), "live": ["10.0.0.9"], "hosts": {}, "nxc": {}, "findings": [
        {"id": "NWATCH-001", "status": "RESOLVED", "affected": []}]}
    m0, m1_ = state.merge(b1, [], cat1)["data"], state.merge(b1, [t1], cat1)["data"]
    ca = state.carry(n1, {"n:PC1": {"state": "s", "since": "2026-12-02"}}, {"s": m1_}, cat1)["data"]
    ent = ca["findings"][0]["affected"][0]
    check(state.origin(m0, "NWATCH-001", "10.0.0.5 (PC1)")[0] == "r1" and state.origin(m1_, "NWATCH-001", "10.0.0.5 (PC1)")[0] == "r2"
          and "not seen since" in ent and state.origin(state.merge(ca, [], cat1)["data"], "NWATCH-001", ent) == ("r2", "10.0.0.5 (PC1)"),
          "evidence: from the base run, the re-check or the earlier run that found the entry")

    # a missing answer is shown as such, not as a hit; an old placeholder is no last known state
    d3 = copy.deepcopy(last)
    def unv(day, entries):
        d3.update(started=f"2027-01-{day}T01:00:00+01:00", finished=f"2027-01-{day}T02:00:00+01:00")
        next(f for f in d3["findings"] if f["id"] == "NWATCH-002").update(status="OPEN" if any("not v" not in x for x in entries) else "REVIEW", affected=entries, checked=sorted(set(d3["live"]) - set({x.split(":")[0] for x in entries if "not verified" in x})))
        (runs / f"202701{day}-010000_full").mkdir(exist_ok=True)
        (runs / f"202701{day}-010000_full" / "result.json").write_text(json.dumps(d3))
        imp()
        return cl.get("/findings/NWATCH-002").text, cl.get("/findings/NWATCH-002/window").text, cl.get("/").text
    for h in ("10.30.0.101", "10.30.0.102"):
        d3["nxc"]["smb"][h]["smbv1"] = "None"
    gap = [f"{h}:445 – no usable answer about SMBv1 (not verified)" for h in ("10.30.0.101", "10.30.0.102")]
    pg, wi, st_ = unv("02", gap)
    pg2, wi2, _st2 = unv("03", ["10.30.0.103 (PC-0103)", *gap])
    clock, importer._now = importer._now, lambda: "2027-01-04T00:00:00+00:00"       # a run that changes twice within one second
    unv("04", gap)
    pg3, wi3, _st3 = unv("04", ["10.30.0.103 (PC-0103)", *gap])
    importer._now = clock
    check("Affected (1), not verified (" in pg3 and "1 affected, " in wi3, "a run imported again within the same second: the pages show the new result")
    old_ = {"findings": [{"id": "NWATCH-001", "status": "REVIEW", "affected": ["10.0.0.5:445 – x (not verified)"]}], "live": ["10.0.0.5"], "hosts": {}, "nxc": {}}
    now_ = {"findings": [{"id": "NWATCH-001", "status": "RESOLVED", "affected": [], "checked": []}], "live": ["10.0.0.5"], "hosts": {}, "nxc": {}}
    ca = state.carry(now_, {}, {"s": old_}, cat1, {"ip:10.0.0.5": {"state": "s", "fids": {"NWATCH-001"}}})["data"]["findings"][0]
    check("No device is shown to be affected" in pg and "Not verified (" in pg and "Affected (" not in pg and "No device is shown to be affected" in wi and '<p class="lead">' not in wi and "Re-check these hosts" in wi
          and 'data-label="Not verified (' in wi and "SMBv1:None, which does not settle it" in wi and '"u": true' in st_
          and "Affected (1), not verified (" in pg2 and "No device is shown" not in pg2 and "1 affected, " in wi2 and not ca["affected"],
          "entries without a usable answer: page, window and panel say not verified instead of affected")

    # nothing of the passwords in anything the console stores or sends
    con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    blob = {str(x.relative_to(tmp)): x.read_bytes() for x in tmp.rglob("*") if x.is_file()}
    blob.update({u: r.content for u, r in pages.items()}, page=s.encode())
    leaks = [n for n, b in blob.items() if RT.PW.encode() in b or RT.CPW.encode() in b]
    check(any(n.endswith("n8web.db") for n in blob) and not leaks, f"passwords: none in database, audit log, runs, report or pages ({len(blob)} looked at) {leaks or ''}")
    print("Result:", "PASSED" if not fails else f"{fails} failures")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
