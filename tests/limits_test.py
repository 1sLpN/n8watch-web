#!/usr/bin/env python3
"""Limits and clean-up around the sign-in, the audit log, the worker and the setup scripts. No root, no network.

  python3 tests/limits_test.py [--n8watch core]      (also run by tests/selftest.py)
"""
import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import urlencode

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

    def raises(fn, ex):
        try:
            fn()
        except ex:
            return True
        return False

    tmp = Path(tempfile.mkdtemp(prefix="n8web-limits-"))
    subprocess.run([sys.executable, "-B", str(ROOT / "tools" / "make-demo.py"), "--n8watch", a.n8watch, "--out", str(tmp)],
                   check=True, capture_output=True)
    (tmp / "scope.yaml").write_text("project: test\nscope:\n  include: [10.0.0.0/8]\n  allow_large: true\n" f"output_dir: {tmp}\n")
    (tmp / "web.yaml").write_text(f"n8watch_dir: {a.n8watch}\nruns_dir: {tmp / 'runs'}\ndb: {tmp / 'db' / 'n8web.db'}\n"
                                  f"audit_log: {tmp / 'audit.jsonl'}\nuser: selftest\nallowed_hosts: [testserver]\n")
    from n8web import accounts as AC, config, db, importer, jobs as J, marks as M, privs as PV, reports as RP, views as V
    from n8web import web as W
    cfg = config.load(str(tmp / "web.yaml"))
    cfg.update(n8watch_config=str(tmp / "scope.yaml"), n8watch_cmd=[sys.executable, str(ROOT / "tests" / "fake_n8watch.py")], job_isolation="process")
    con = db.connect(cfg["db"])
    cat = config.catalog(cfg)
    importer.run_import(con, tmp / "runs", cat, config.n8watch_cfg(cfg), log=lambda *_: None)
    from fastapi.testclient import TestClient

    # ---- sign-in limits ----------------------------------------------------------------------------------------
    acs = AC.store_path(cfg)
    pw, sec = "correct horse battery staple", AC.new_totp_secret()
    AC.add_user(acs, "vera", pw, sec, "viewer")
    AC.add_user(acs, "otto", pw, sec, "operator")
    now = time.time()
    AC.login(acs, "vera", pw, AC.totp(sec, int(now // 30)), now, "10.1.1.1")
    old = dict(AC.LIMITS)
    AC.LIMITER.reset()
    AC.LIMITS.update(name_all=(3, 900), all=(5, 900))
    for i in range(6):
        raises(lambda i=i: AC.begin(acs, "vera", "x" * 20, now + 40, f"10.2.2.{i}"), AC.RateLimited)
    new_client = raises(lambda: AC.begin(acs, "vera", pw, now + 40, "10.3.3.3"), AC.RateLimited)
    ref, _n = AC.begin(acs, "vera", pw, now + 40, "10.1.1.1")
    known = AC.finish(acs, ref, AC.totp(sec, int((now + 40) // 30)), now + 40, "10.1.1.1")[1] == "vera"
    check(new_client and known, "sign-in: guesses from other clients do not keep out a client that signed in before")
    AC.LIMITS.clear()
    AC.LIMITS.update(old)
    AC.LIMITER.reset()
    for i in range(200):
        raises(lambda i=i: AC.LIMITER.take([("name", f"n{i}"), ("ip", "9.9.9.9")], now), ValueError)
    stored = len(AC.LIMITER.hits)
    k6 = AC.client_key("2001:db8:1:2:3::1") == AC.client_key("2001:db8:1:2:ffff::9") != AC.client_key("2001:db8:1:3::1")
    check(stored <= AC.LIMITS["ip"][0] + 1 and k6 and AC.client_key("::ffff:10.0.0.1") == "10.0.0.1",
          "sign-in: refused attempts take no memory, an IPv6 network counts as one client")
    AC.LIMITER.reset()
    mine = AC.begin(acs, "otto", pw, now, "10.1.1.1")[0]
    for i in range(5):
        AC.begin(acs, "otto", "y" * 20, now, "10.7.7.7")
    check(AC.finish(acs, mine, AC.totp(sec, int(now // 30)), now, "10.1.1.1")[1] == "otto", "sign-in: another client cannot push out a started sign-in")
    before = acs.stat().st_mtime_ns
    AC.LIMITER.reset()
    r_ = [raises(lambda: AC.finish(acs, "nothing", "000000", now, "10.6.6.6"), AC.UnknownStep) for _ in range(30)]
    lim = raises(lambda: AC.finish(acs, "nothing", "000000", now, "10.6.6.6"), AC.RateLimited)
    check(all(r_) and lim and acs.stat().st_mtime_ns == before, "code step: limited per client, an unknown reference writes nothing")

    # ---- console with sign-in ------------------------------------------------------------------------------------
    scfg = dict(cfg, auth="signin", signin={"accounts": True}, trusted_proxies=["testclient"])
    app = W.create_app(scfg)
    CS = "__Host-n8csrf"

    def client():
        return TestClient(app, base_url="https://testserver", raise_server_exceptions=False)

    def post(c, url, pairs, **kw):
        return c.post(url, content=urlencode([("csrf", c.cookies.get(CS) or "")] + pairs), follow_redirects=False,
                      headers={"content-type": "application/x-www-form-urlencoded", **kw})

    def signin(name):
        c = client()
        with AC._state(acs) as st:                       # every code counts once; the test does not wait 30 seconds
            st["users"][name]["last_step"] = 0
        c.get("/login")
        r = post(c, "/login", [("user", name), ("password", pw)])
        ref = re.search(r'name="ref" value="([^"]+)"', r.text)[1]
        r = post(c, "/login", [("ref", ref), ("code", AC.totp(sec, int(time.time() // 30)))])
        c.get("/audit")
        return c
    AC.LIMITER.reset()
    c = client()
    c.get("/login")
    n0 = con.execute("SELECT COUNT(*) FROM audit").fetchone()[0]
    codes = [post(c, "/login", [("ref", "zzz"), ("code", "1")]).status_code for _ in range(40)]
    n1 = con.execute("SELECT COUNT(*) FROM audit").fetchone()[0]
    check(codes[0] == 401 and codes[-1] == 429 and n1 - n0 == 1, "sign-in page: refused attempts of one client are one audit entry, not one each")
    AC.LIMITER.reset()
    r = c.get("/login", params={"msg": "FORGED"})
    e4 = post(c, "/login", [("csrf", "bad")])
    anon = c.post("/login", data={"csrf": "x"})
    check("FORGED" not in r.text and anon.status_code == 403 and "import " not in anon.text and config.version() not in anon.text and e4.status_code in (200, 403),
          "error page before the sign-in shows neither version nor last import")

    vera, otto = signin("vera"), signin("otto")
    f1 = "FORGED" not in vera.get("/audit", params={"msg": "FORGED"}).text and "FORGED" not in vera.get("/", params={"err": "FORGED"}).text
    r = post(vera, "/views", [("name", "secret view"), ("show", "nums")])
    loc = r.headers["location"]
    f2 = "view saved" in vera.get(loc).text
    check(f1 and f2, "messages in the address are only shown when the console wrote them")
    t_o, t_v = otto.get("/audit").text, vera.get("/audit").text
    check("secret view" not in t_o and "(private view)" in t_o and "secret view" in t_v, "audit page: the name of a private view only for its owner")
    x = client()
    x.get("/login")
    r = post(x, "/login", [("user", "vera"), ("password", "wrong" * 4)])
    post(x, "/login", [("ref", re.search(r'name="ref" value="([^"]+)"', r.text)[1]), ("code", "123456")])
    check("wrong password" in otto.get("/audit").text and "wrong password" not in vera.get("/audit").text, "audit page: reasons of failed sign-ins only for operators")

    n0 = con.execute("SELECT COUNT(*) FROM audit WHERE action LIKE 'view.%'").fetchone()[0]
    vid = V.visible(con, "local:vera")[0]["id"]
    for _ in range(3):
        post(vera, "/views", [("id", str(vid)), ("name", "secret view"), ("show", "nums")])
    same = con.execute("SELECT COUNT(*) FROM audit WHERE action LIKE 'view.%'").fetchone()[0] == n0
    M.MAX_CHANGES["view."] = n0 + 1
    post(vera, "/views", [("id", str(vid)), ("name", "changed once"), ("show", "nums")])
    r = post(vera, "/views", [("id", str(vid)), ("name", "changed twice"), ("show", "nums")])
    M.MAX_CHANGES["view."] = 100
    check(same and r.status_code == 400 and "too many changes" in r.text, "views: nothing changed is no entry, at most a set number of changes per hour")
    t0 = time.monotonic()
    many = "\n".join(f"10.{i // 256}.{i % 256}.0/24" for i in range(12000))
    r = post(vera, "/views", [("name", "big"), ("show", "nums"), ("nets", many)])
    check(r.status_code == 400 and time.monotonic() - t0 < 4, "views: a very long list of networks is refused quickly")

    tok = vera.cookies.get(AC.COOKIE)
    with AC._state(acs) as st:
        st["sessions"][AC._sid(tok)]["seen"] = time.time() - 600
    vera.get("/scans/999/log")
    s1 = json.loads(acs.read_text())["sessions"][AC._sid(tok)]["seen"] < time.time() - 500
    vera.get("/audit")
    s2 = json.loads(acs.read_text())["sessions"][AC._sid(tok)]["seen"] > time.time() - 100
    check(s1 and s2, "the job log that a page fetches by itself does not keep a session alive")
    old_tok = otto.cookies.get(AC.COOKIE)
    ref_ = AC.begin(acs, "otto", pw, None, "testclient")[0]
    with AC._state(acs) as st:
        st["users"]["otto"]["last_step"] = 0
    otto.get("/audit")
    r = post(otto, "/login", [("ref", ref_), ("code", AC.totp(sec, int(time.time() // 30)))])
    check(r.status_code == 303 and AC.session_user(acs, old_tok) is None and AC.session_user(acs, otto.cookies.get(AC.COOKIE)) is not None,
          "a new sign-in ends the session this browser had before")
    otto.get("/audit")

    # body still under way while the access ends
    import asyncio

    async def slow_post(c, path, body, then):
        parts = [body[:5], body[5:]]
        out = {}

        async def receive():
            if len(parts) == 1:
                then()
            return {"type": "http.request", "body": parts.pop(0), "more_body": bool(parts)} if parts else {"type": "http.disconnect"}

        async def send(m):
            if m["type"] == "http.response.start":
                out["status"] = m["status"]
        ck = "; ".join(f"{x.name}={x.value}" for x in c.cookies.jar)
        await app({"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "POST", "path": path, "raw_path": path.encode(),
                   "root_path": "", "scheme": "https", "query_string": b"", "client": ("testclient", 1), "server": ("testserver", 443),
                   "headers": [(b"host", b"testserver"), (b"cookie", ck.encode()), (b"content-type", b"application/x-www-form-urlencoded")]}, receive, send)
        return out["status"]
    body = urlencode([("csrf", otto.cookies.get(CS)), ("reason", "test reason"), ("on", "NWATCH-001")]).encode()
    st1 = asyncio.run(slow_post(otto, "/checks", body, lambda: AC.set_role(acs, "otto", "viewer")))
    AC.set_role(acs, "otto", "operator")
    st2 = asyncio.run(slow_post(otto, "/checks", body, lambda: AC.remove_user(acs, "otto")))
    check(st1 == 403 and st2 == 401, "a form whose body arrives late: role change and removal count at once")

    AC.add_user(acs, "vera", pw, sec, "viewer")
    V.retire_private(con, "local:vera")
    check(not V.visible(con, "local:vera") and con.execute("SELECT 1 FROM views WHERE id=?", (vid,)).fetchone() is not None,
          "a name given to a new account does not bring the private views of the old one")

    # ---- console without sign-in: marks ---------------------------------------------------------------------------
    a1 = M.create(con, cfg, "u", "NWATCH-001", "*", "reviewed", "same reason", valid_fids={"NWATCH-001"})
    a2 = M.create(con, cfg, "u", "NWATCH-001", "*", "reviewed", "same reason", valid_fids={"NWATCH-001"})
    M.MAX_CHANGES["mark."] = 1
    q = M.quota(con, "u", "mark.")
    M.MAX_CHANGES["mark."] = 3000
    lc = TestClient(W.create_app(cfg))
    d404 = lc.get("/devices/" + con.execute("SELECT key FROM devices").fetchone()[0], params={"f": "*"}).status_code
    check(a1 == a2 and not q and d404 == 404, "marks: the same mark again is no new entry, limit per person; unknown finding on a host page is 404")

    # ---- worker ---------------------------------------------------------------------------------------------------
    lim = J.effective_limits({"scan_any_time": True}, {"scan_any_time": False})
    job = {"kind": "recheck", "steps": '["tcp"]', "targets": '["10.0.0.1"]', "created_by": "x"}
    f_ = "--force" not in J.command({**cfg, **lim}, job) and "--force" in J.command(cfg, job)
    with con:
        for steps, tg in (("{broken", "[]"), ("[1", '["x"]'), ('["tcp"]', '[null]'), ('["tcp"]', '"abc"')):
            con.execute("INSERT INTO jobs (kind, targets, steps, note, created_by, created_at) VALUES ('recheck',?,?,'','x','2026-01-01')", (tg, steps))
    rc = J.worker(cfg, once=True, log=lambda *_: None, _selftest=True)
    bad = {r[0] for r in con.execute("SELECT status FROM jobs")}
    check(f_ and rc == 0 and bad == {"rejected"}, "worker: scan_any_time of the console counts, damaged jobs are rejected without ending the worker")
    check(M.QUEUE_ONLY, "worker: events for the SIEM are queued, no delivery thread beside a change of rights")
    M.QUEUE_ONLY = False

    # weekly report: recipients removed after it was queued
    sent = []
    orig = RP.mail_conf, RP.settings, RP.publish, RP.compose
    RP.mail_conf = lambda _c: {"domains": ["corp.example"], "url": ""}
    RP.settings = lambda _c, _p: {"active": state["on"], "recipients": ["b@corp.example"], "parts": [], "attach": False, "day": 0, "time": "07:00"}
    RP.compose = lambda *x: x[2]
    RP.publish = lambda *_x: None
    build = lambda *_x: {"data": {"name": "Full scan"}, "html": "", "env": None, "store": lambda n, _h: n}  # noqa: E731
    try:
        for i, on in enumerate((True, False)):
            state = {"on": on}
            with con:
                con.execute("DELETE FROM reports")
                con.execute("INSERT INTO report_log (profile_id, kind, day, status, recipients, created_by, created_at) VALUES (0,'weekly',?,'queued',?,'s','x')",
                            (f"2026-01-0{i + 1}", json.dumps(["a@corp.example", "b@corp.example"])))
            RP.tick(con, cfg, build, log=lambda *_: None, send=lambda m, *_x: sent.append(m) or "")
    finally:
        RP.mail_conf, RP.settings, RP.publish, RP.compose = orig
    check(sent == [["b@corp.example"]], "weekly report: removed recipients and a report switched off count for one that is already queued")

    # ---- rights and files ------------------------------------------------------------------------------------------
    (tmp / "real" / "db").mkdir(parents=True)
    (tmp / "link").symlink_to(tmp / "real")
    if os.getuid() == 0:
        os.lchown(tmp / "link", 65534, 65534)
        os.chown(tmp / "real" / "db", 65534, 65534)
        rootdir = tmp / "rootdb"
        rootdir.mkdir()
        ok = raises(lambda: PV.db_owner(rootdir / "x.db"), PV.PrivError) and PV.db_owner(tmp / "real" / "db" / "x.db")[0] == 65534
    else:
        ok = True
    check(ok and raises(lambda: PV.db_owner(tmp / "link" / "db" / "x.db"), PV.PrivError), "root commands refuse a database folder of root or behind a foreign link")
    b = db.backup(con, tmp / "copy.db")
    (tmp / "acl").mkdir()
    (tmp / "acl" / "accounts.json.lock").symlink_to(tmp / "victim")
    check(b.stat().st_mode & 0o077 == 0 and raises(lambda: AC.list_users(tmp / "acl" / "accounts.json"), OSError) and not (tmp / "victim").exists(),
          "backup only for the owner; the account file never follows a link")

    # ---- setup: limits set by hand survive ----------------------------------------------------------------------------
    o, n = tmp / "old.yaml", tmp / "new.yaml"
    o.write_text("auth: signin\nsignin: {entra: true}\nport: 1\nallow_full_scan: false   # not here\nscan_steps:\n  - tcp\n  # why\n  - smb\n"
                 "siem: {host: s, port: 514}\nuser: x\n")
    n.write_text("auth: local\nport: 8088\n")
    r = subprocess.run([sys.executable, "-I", str(ROOT / "deploy" / "keep-settings.py"), str(o), str(n)], capture_output=True, text=True)
    import yaml
    check(r.returncode == 0 and yaml.safe_load(n.read_text()) == {"auth": "local", "port": 8088, "allow_full_scan": False, "scan_steps": ["tcp", "smb"],
                                                                  "siem": {"host": "s", "port": 514}} and "# why" in n.read_text(),
          "setup again: scan limits and SIEM settings of web.yaml stay, the sign-in is the new one")

    # uninstall: links in the folder of the web user
    un = (ROOT / "uninstall.sh").read_text()
    fn = un[un.index("own_path()"):un.index("size() {")]
    (tmp / "u").mkdir()
    (tmp / "keep.txt").write_text("keep")
    (tmp / "u" / "accounts.json").symlink_to(tmp / "keep.txt")
    (tmp / "u" / "accounts.json.1").write_text("secret")
    r = subprocess.run(["bash", "-c", 'DRY=0; ok() { :; }; warn() { :; }; c() { :; }\n' + fn + '\nshred_rm "$1"/accounts.json "$1"/accounts.json.1', "_", str(tmp / "u")],
                       capture_output=True, text=True)
    check((tmp / "keep.txt").read_text() == "keep" and not list((tmp / "u").iterdir()), "uninstall: a link among the secrets is removed, its target stays")
    print(f"Result: {fails} failures")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
