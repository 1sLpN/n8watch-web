#!/usr/bin/env python3
"""Self-test of the active checks (base selection) and the scan profiles – console, worker and trend. No network, no root.

  python3 tests/checks_test.py [--n8watch core]      (also run by tests/selftest.py)
"""
import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from datetime import datetime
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

    tmp = Path(tempfile.mkdtemp(prefix="n8web-checks-"))
    subprocess.run([sys.executable, "-B", str(ROOT / "tools" / "make-demo.py"), "--n8watch", a.n8watch, "--out", str(tmp)],
                   check=True, capture_output=True)
    (tmp / "scope.yaml").write_text("project: test\nscope:\n  include: [10.0.0.0/8]\n  exclude: [10.99.0.0/16]\n  allow_large: true\n"
                                    f"output_dir: {tmp}\n")
    (tmp / "web.yaml").write_text(f"n8watch_dir: {a.n8watch}\nruns_dir: {tmp / 'runs'}\ndb: {tmp / 'db' / 'n8web.db'}\n"
                                  f"audit_log: {tmp / 'audit.jsonl'}\nuser: selftest\nallowed_hosts: [testserver]\n")
    from n8web import config, db, importer
    cfg = config.load(str(tmp / "web.yaml"))
    cfg.update(n8watch_config=str(tmp / "scope.yaml"), n8watch_cmd=[sys.executable, str(ROOT / "tests" / "fake_n8watch.py")],
               job_isolation="process")
    os.environ["FAKE_RUNS"] = str(tmp / "runs")
    con = db.connect(cfg["db"])
    cat = config.catalog(cfg)
    runs = tmp / "runs"

    def imp():
        importer.run_import(con, runs, cat, config.n8watch_cfg(cfg), log=lambda *_: None)

    imp()
    from fastapi.testclient import TestClient
    from n8web import checksel as CS, jobs as J
    from n8web.web import create_app
    import selection as S
    cl = TestClient(create_app(cfg))
    order = [f["id"] for f in cat["findings"]]

    def token():
        cl.get("/checks")
        return cl.cookies.get("__Host-n8csrf") or cl.cookies.get("n8csrf")

    def post(url, pairs):
        r = cl.post(url, content=urlencode([("csrf", token())] + pairs), follow_redirects=False,
                    headers={"content-type": "application/x-www-form-urlencoded"})
        return unquote_plus(r.headers.get("location", "")), r

    def active():
        return CS.state(con, order)["active"]

    def save(on, *more):
        return post("/checks", [("sig", CS.signature(con))] + [("on", f) for f in on] + list(more))[0]

    def worker():
        out = []
        J.worker(cfg, once=True, log=out.append, _selftest=True)
        return "\n".join(map(str, out))

    def last_job():
        return dict(con.execute("SELECT * FROM jobs ORDER BY id DESC LIMIT 1").fetchone())

    def cell(fid):
        m = re.search(rf'<tr[^>]*>(?:(?!</tr>).)*?href="/findings/{fid}[^"]*".*?</tr>', cl.get("/findings").text, re.S)
        return m[0] if m else ""

    # ---- pages before anything was chosen
    for u in ("/checks", "/profiles", "/profiles?p=full", "/profiles?p=new&ex=ad", "/scans", "/findings", "/trend", "/"):
        r = cl.get(u)
        check(r.status_code == 200, f"{u}: {r.status_code}")
        check(not re.search(r"\son(click|change|input)=", r.text), f"{u}: no inline handlers (CSP)")
    worker()
    base = active()
    check("NWATCH-043" not in base and "NWATCH-044" not in base and not set(S.MANUAL) & set(base),
          f"default: everything on except the checks that need care ({len(base)} of {len(order)})")
    check(not (tmp / "checks.json").exists(), "without a selection the scanner's folder stays untouched")
    page = cl.get("/checks").text
    check(page.count('name="on"') == len(order) - len(S.MANUAL) and page.count("by hand</span>") == len(S.MANUAL), "every check on the page, manual ones without a switch")

    # ---- refused
    opened = [f["id"] for f in json.loads(sorted(runs.glob("*_full"))[-1].joinpath("result.json").read_text())["findings"]
              if f["status"] == "OPEN" and f["id"] in base]
    victim = "NWATCH-001"
    check(victim in opened, "demo data: NWATCH-001 is open")
    score0 = report_score(cl)
    less = [f for f in base if f != victim]
    n0 = CS.signature(con)
    for name, loc in (("no reason", save(less)), ("reason too short", save(less, ("reason", "no"))), ("unknown check", save(less + ["NWATCH-999"], ("reason", "long enough"))),
                      ("manual check", save(less + ["NWATCH-010"], ("reason", "long enough"))), ("nothing left", save([], ("reason", "long enough"))),
                      ("nothing changed", save(base)), ("needs care without the confirmation", save(base + ["NWATCH-043"])),
                      ("old page", post("/checks", [("sig", "77"), ("reason", "long enough")] + [("on", f) for f in less])[0])):
        check("err=" in loc and CS.signature(con) == n0, f"selection refused: {name}")
    r = cl.post("/checks", data={"sig": n0, "reason": "long enough", "on": less[0]}, follow_redirects=False)
    check(r.status_code == 403 and CS.signature(con) == n0, f"selection refused without the CSRF token ({r.status_code})")

    # ---- switching off: never "fixed", not in the score, everywhere visible
    loc = save(less, ("reason", 'not our <b>job</b>\nhere'))
    check("1 switched off" in loc and victim not in active(), "selection saved")
    check("The worker hands the selection" in cl.get("/checks").text, "page says that the scanner does not use it yet")
    c = cell(victim)
    check("Off, was open" in c and "No finding" not in c and "&lt;b&gt;job" in c, "findings: “Off, was open” with the reason (escaped), not fixed")
    fp = cl.get(f"/findings/{victim}").text
    check("This check is switched off" in fp and "Not counted does not mean fixed" in fp and "Re-check affected" not in fp, "finding page: off, last result, no re-check")
    rep = cl.get("/").text
    n = len(active())
    check(f"{n} of {len(order)}" in rep and "not our &lt;b&gt;job&lt;/b&gt; here" in rep and "<b>job</b>" not in rep, "report: number of active checks and the reason (escaped)")
    check(victim not in "".join(re.findall(r'<div class="rl-gt">.*?</ul>', rep)), "score: a switched-off check drives no group any more")
    check(0 <= report_score(cl) <= score0, f"score without the check: {score0} -> {report_score(cl)}")
    a_ = con.execute("SELECT detail FROM audit WHERE action='checks.off'").fetchall() if "detail" in cols(con, "audit") else \
        con.execute("SELECT * FROM audit WHERE action='checks.off'").fetchall()
    check(len(a_) == 1 and "not our" in str([tuple(x) for x in a_]), "audit log: who switched off what and why")
    worker()
    doc = json.loads((tmp / "checks.json").read_text())
    check(list(doc["off"]) == [victim] and oct((tmp / "checks.json").stat().st_mode & 0o777) == "0o600"
          and "The worker hands the selection" not in cl.get("/checks").text, "worker: checks.json written (owner only), hint gone")
    (tmp / "checks.json").write_text("{broken")
    worker()
    check(json.loads((tmp / "checks.json").read_text())["off"].keys() == {victim}, "worker: a damaged checks.json is written again")

    # ---- a job must not start with an old selection
    post("/scans", [("kind", "recheck"), ("targets", "10.30.0.124"), ("step", "smb")])
    real, S.write = S.write, lambda *_a, **_k: (_ for _ in ()).throw(OSError(28, "No space left"))
    (tmp / "checks.json").unlink()
    try:
        out = worker()
    finally:
        S.write = real
    check(last_job()["status"] == "queued" and "not written" in out and "could not take over" in cl.get("/checks").text,
          "selection not writable: the job waits, the page says why")
    worker()
    res = json.loads((runs / last_job()["run_id"] / "result.json").read_text())
    f = {x["id"]: x for x in res["findings"]}
    check(last_job()["status"] == "done" and f[victim]["status"] == "NOT_CHECKED" and "Off, was open" in cell(victim),
          "re-check of a host: the switched-off check does not run and stays off")

    # ---- profiles
    P = [("name", "AD daily"), ("where", "all"), ("schedule", "none")]
    for name, extra in (("no check", []), ("unknown check", [("check", "NWATCH-999")]), ("manual check", [("check", "NWATCH-010")] if "NWATCH-010" in S.MANUAL else [("check", "x")]),
                        ("network outside the scope", [("check", "NWATCH-011"), ("where", "hosts"), ("targets", "192.0.2.0/24")]),
                        ("excluded network", [("check", "NWATCH-011"), ("where", "hosts"), ("targets", "10.99.1.0/24")]),
                        ("bad time", [("check", "NWATCH-011"), ("schedule", "daily"), ("time", "25:00")]),
                        ("name with control characters or options", [("check", "NWATCH-011"), ("name", "--force")])):
        d = dict(P) | {k: v for k, v in extra}
        r = post("/profiles", list(d.items()))[1]
        check(r.status_code == 400 and not CS.profiles(con), f"profile refused: {name} ({r.status_code})")
    loc, _ = post("/profiles", P + [("check", "NWATCH-011"), ("check", victim), ("note", "<i>x</i>")])
    p = CS.profiles(con)
    check(len(p) == 1 and p[0]["checks"] == [victim, "NWATCH-011"], f"profile saved ({loc})")
    pid = p[0]["id"]
    pg = cl.get(f"/profiles?p={pid}").text
    row = re.search(r'<label class="mh-row[^>]*data-text="NWATCH-001 .*?</label>', pg, re.S)[0]
    check(" dis" in row and "disabled" in row and "off in the active checks" in row and f'<input type="hidden" name="check" value="{victim}">' in pg,
          "profile: a switched-off check is greyed out, but stays in the profile")
    check("err=" in post("/scans", [("kind", "profile"), ("profile", "999")])[0], "unknown profile refused")
    loc, _ = post("/scans", [("kind", "profile"), ("profile", str(pid))])
    j = last_job()
    check("AD daily" in loc and j["kind"] == "profile" and j["label"] == "AD daily" and "smb" not in json.loads(j["steps"]) or "ldap" in json.loads(j["steps"]),
          f"profile queued, steps worked out: {j['steps']}")
    before = {x: cell(x) for x in opened if x not in (victim, "NWATCH-011")}
    worker()
    j = last_job()
    res = json.loads((runs / j["run_id"] / "result.json").read_text())
    check(j["status"] == "done" and res["selection"]["name"] == "AD daily" and res["selection"]["skipped"] == [victim],
          f"worker: profile ran, the switched-off check was skipped ({j['status']}, {j['error']})")
    check(all("No finding" not in cell(x) for x in before if "No finding" not in before[x]), "a profile closes only its own findings")
    check("AD daily" in cl.get("/scans").text and "AD daily" in cl.get("/trend").text, "profile name in the list of scans and in the runs")
    fl = cl.get(f"/findings?profile={pid}").text
    check("/findings/NWATCH-011" in fl and "/findings/NWATCH-015" not in fl, "findings filtered by profile")

    # the worker trusts nothing in the database
    for col, val in (("checks", '["NWATCH-011", "--config"]'), ("label", "--force"), ("targets", '["192.0.2.1"]'), ("checks", "7")):
        post("/scans", [("kind", "profile"), ("profile", str(pid))])
        with con:
            con.execute(f"UPDATE jobs SET {col}=? WHERE id=?", (val, last_job()["id"]))
        worker()
        check(last_job()["status"] == "rejected", f"worker: manipulated job refused ({col} = {val}: {last_job()['error']})")
    with con:                                            # nor what a manipulated selection would put into the file
        con.execute("INSERT INTO check_selection (fid, active, reason, created_by, created_at) VALUES ('../../x',0,'r','x','x')")
    worker()
    check("../../x" not in (tmp / "checks.json").read_text() and victim in (tmp / "checks.json").read_text()
          and cl.get("/checks").status_code == 200 and not json.loads(con.execute("SELECT value FROM meta WHERE key='selection_applied'").fetchone()[0])["error"], "worker: unknown IDs do not reach checks.json")
    with con:
        con.execute("DELETE FROM check_selection WHERE fid='../../x'")

    # ---- schedule
    scope = {"include": ["10.0.0.0/8"], "exclude": []}
    post("/profiles", [("id", str(pid)), ("name", "AD daily"), ("where", "all"), ("schedule", "weekdays"), ("time", "07:00"), ("check", "NWATCH-011")])
    D = lambda d, h, m: datetime(2026, 12, d, h, m)      # noqa: E731  (28.12. = Monday)
    p = CS.profile(con, pid)
    check(CS.due(p, D(28, 6, 59), D(28, 7, 0)) and not CS.due(p, D(28, 7, 0), D(28, 7, 1)) and not CS.due(p, D(27, 6, 59), D(27, 7, 1))
          and not CS.due(p, D(25, 6, 0), D(26, 9, 0)), "schedule: once at its time, not at the weekend, a missed day is not caught up")
    check(CS.next_run(p, D(25, 8, 0)) == "2026-12-28T07:00:00", "schedule: next start skips the weekend")
    k = CS.tick(con, cfg, scope, D(28, 6, 59), D(28, 7, 0), lambda *_: None)
    j = last_job()
    check(k == 1 and j["created_by"] == "schedule" and "--force" not in J.command(cfg, j) and J.command(cfg, j)[-1] == "AD daily",
          "schedule: job queued; the scan windows of scope.yaml stay in force")
    check(CS.tick(con, cfg, scope, D(28, 6, 59), D(28, 7, 0), lambda *_: None) == 0, "schedule: not queued twice")
    sp = cl.get("/scans").text
    check(re.search(r'<td><a href="/profiles\?p=\d+">AD daily</a></td>', sp) is not None, "scans page: the profile is a row of the scheduled scans")
    J.cancel(con, cfg, "x", j["id"])

    # ---- somebody else scans: wait, no failed job
    import fcntl
    post("/scans", [("kind", "profile"), ("profile", str(pid))])
    with open(tmp / ".lock", "w") as fh:
        fcntl.flock(fh, fcntl.LOCK_EX)
        worker()
        check(last_job()["status"] == "queued" and "another scan is running" in cl.get("/scans").text, "another scan is running: the job waits for it")
    worker()
    check(last_job()["status"] == "done", "… and runs afterwards")

    # ---- a full run with the selection: trend, then switched on again
    src = sorted(runs.glob("*_full"))[-1]
    d = json.loads((src / "result.json").read_text())
    d["started"], d["finished"] = "2026-12-20T01:00:00+01:00", "2026-12-20T02:00:00+01:00"
    sel = S.for_run({"output_dir": str(tmp)}, order)
    S.apply(d["findings"], sel)
    d["selection"] = sel
    nd = runs / "20261220-010000_full"
    nd.mkdir()
    (nd / "result.json").write_text(json.dumps(d))
    imp()
    tr = cl.get("/trend").text
    check("not directly comparable" in tr and f"{victim} off" in tr and 'stroke-dasharray="4 4"' in tr, "trend: dashed line where the selection changed")
    mv = re.search(r"Biggest improvements.*?Regressions", tr, re.S)[0]
    check(victim not in mv, "trend: a switched-off check is no improvement")
    check("Off, was open" in cell(victim), "still “was open” after a full scan without the check")
    check("2 switched" not in save(active() + [victim]) and victim in active(), "switched on again")
    c = cell(victim)
    check("Not checked" in c and "Off" not in c and "switched on again" in cl.get(f"/findings/{victim}").text, "switched on again: waits for the next scan, not “fixed”")
    worker()
    check(json.loads((tmp / "checks.json").read_text())["off"] == {}, "worker: checks.json follows")

    # ---- scope.yaml wins, care, suggestions
    sc = tmp / "scope.yaml"
    sc.write_text(sc.read_text() + "checks:\n  disabled: [NWATCH-015]\n")
    worker()
    check("NWATCH-015" not in active() and "err=" in save(active() + ["NWATCH-015"]) and "can only be changed there" in cl.get("/checks").text,
          "checks.disabled in scope.yaml cannot be switched on in the console")
    check("1 switched on" in save(active() + ["NWATCH-043"], ("care", "NWATCH-043")) and "NWATCH-043" in active(), "needs care: switched on after the confirmation")
    worker()
    check(json.loads((tmp / "checks.json").read_text())["on"] == ["NWATCH-043"], "needs care: handed to the scanner")
    for t in CS.templates(order):
        tp = cl.get(f"/checks?tpl={t['key']}")
        check(tp.status_code == 200 and not set(t["on"]) & (set(S.CARE) | set(S.MANUAL)) and t["on"], f"template {t['name']}: {len(t['on'])} checks")
    run = {"findings": [{"id": "NWATCH-052", "status": "RESOLVED"}, {"id": "NWATCH-053", "status": "RESOLVED"}], "web": {"asked": 5},
           "hosts": {"10.0.0.1": {"ports": {"1433/tcp": {"service": "ms-sql-s"}}}}}
    sg = CS.suggestions(con, run, CS.state(con, order))
    check({x["kind"] for x in sg} == {"vcenter", "exchange"}, f"suggestions: {[x['kind'] for x in sg]}")
    save([f for f in active() if f != "NWATCH-047"], ("why_NWATCH-047", "No MSSQL in this network"))
    sg = CS.suggestions(con, run, CS.state(con, order))
    check(any(x["kind"] == "mssql" and x["on"] for x in sg), "suggestion: MSSQL found, but NWATCH-047 is off")
    post("/checks/hint", [("kind", "mssql")])
    check(not any(x["kind"] == "mssql" for x in CS.suggestions(con, run, CS.state(con, order))), "“Keep as is” is remembered")
    del_, _ = post(f"/profiles/{pid}/delete", [])
    check("deleted" in del_ and not CS.profiles(con) and "err=" in post(f"/profiles/{pid}/delete", [])[0], "profile deleted, its results stay")

    print(f"Result: {fails} failures")
    return 1 if fails else 0


def cols(con, table) -> list:
    return [r["name"] for r in con.execute(f"PRAGMA table_info({table})")]


def report_score(cl) -> int:
    """Exposure score on the page Current state."""
    t = cl.get("/").text
    m = re.search(r'class="rl-v"[^>]*>(\d+)', t)
    return int(m[1]) if m else -1


if __name__ == "__main__":
    sys.exit(main())
