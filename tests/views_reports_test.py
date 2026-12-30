#!/usr/bin/env python3
"""Self-test of the own views and the weekly reports by e-mail – console, worker and a small mail server on 127.0.0.1. No root.

  python3 tests/views_reports_test.py [--n8watch core]      (also run by tests/selftest.py)
"""
import argparse
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timedelta, timezone
from email import message_from_bytes, policy
from pathlib import Path
from urllib.parse import parse_qs, unquote_plus, urlencode

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


class MailServer(threading.Thread):
    """Just enough SMTP: EHLO, STARTTLS, AUTH, MAIL, RCPT, DATA."""
    def __init__(self, cert: Path, key: Path, starttls: bool = True):
        super().__init__(daemon=True)
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(cert, key)
        self.starttls, self.got, self.clear, self.auth, self.busy = starttls, [], [], [], 0
        self.s = socket.create_server(("127.0.0.1", 0))
        self.port = self.s.getsockname()[1]
        self.start()

    def run(self):
        while True:
            c, _a = self.s.accept()
            try:
                self.talk(c)
            except (OSError, ssl.SSLError):
                pass
            finally:
                c.close()

    def talk(self, c):
        f, tls, rcpt = c.makefile("rwb"), False, []

        def say(t):
            f.write(t.encode() + b"\r\n")
            f.flush()
        say("220 test")
        while True:
            ln = f.readline()
            if not ln:
                return
            cmd = ln.decode().strip()
            if not tls:
                self.clear.append(cmd)
            u = cmd.upper()
            if u.startswith("EHLO"):
                say("250-test\r\n250-AUTH PLAIN" + ("\r\n250-STARTTLS" if self.starttls and not tls else "") + "\r\n250 OK")
            elif u == "STARTTLS":
                say("220 go")
                c = self.ctx.wrap_socket(c, server_side=True)
                f, tls = c.makefile("rwb"), True
            elif u.startswith("AUTH"):
                self.auth.append((cmd, tls))
                say("235 ok")
            elif u.startswith("MAIL"):
                if self.busy:
                    self.busy -= 1
                    say("451 try later")
                else:
                    rcpt = []
                    say("250 ok")
            elif u.startswith("RCPT"):
                rcpt.append(re.search(r"<(.*?)>", cmd)[1])
                say("250 ok")
            elif u == "DATA":
                say("354 go")
                body = b""
                while not body.endswith(b"\r\n.\r\n"):
                    body += f.readline()
                self.got.append((rcpt, message_from_bytes(body[:-5], policy=policy.default), tls))
                say("250 ok")
            elif u == "QUIT":
                return say("221 bye")
            else:
                say("250 ok")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--n8watch", default=str(ROOT / "core"))
    a = ap.parse_args()
    fails = 0

    def check(ok, text):
        nonlocal fails
        fails += not ok
        print(f"[{'ok ' if ok else 'FAIL'}] {text}")

    tmp = Path(tempfile.mkdtemp(prefix="n8web-views-"))
    subprocess.run([sys.executable, "-B", str(ROOT / "tools" / "make-demo.py"), "--n8watch", a.n8watch, "--out", str(tmp)],
                   check=True, capture_output=True)
    (tmp / "scope.yaml").write_text("project: test\nscope:\n  include: [10.0.0.0/8]\n  allow_large: true\n" f"output_dir: {tmp}\n")
    (tmp / "web.yaml").write_text(f"n8watch_dir: {a.n8watch}\nruns_dir: {tmp / 'runs'}\ndb: {tmp / 'db' / 'n8web.db'}\n"
                                  f"audit_log: {tmp / 'audit.jsonl'}\nuser: selftest\nallowed_hosts: [testserver]\n")
    from n8web import config, db, importer
    cfg = config.load(str(tmp / "web.yaml"))
    cfg.update(n8watch_config=str(tmp / "scope.yaml"), n8watch_cmd=[sys.executable, str(ROOT / "tests" / "fake_n8watch.py")], job_isolation="process")
    con = db.connect(cfg["db"])
    cat = config.catalog(cfg)
    importer.run_import(con, tmp / "runs", cat, config.n8watch_cfg(cfg), log=lambda *_: None)
    from fastapi.testclient import TestClient
    from n8web import auth as A, checksel as CS, jobs as J, reports as RP, views as V
    from n8web import web as W
    app = W.create_app(cfg)
    cl = TestClient(app)
    order = [f["id"] for f in cat["findings"]]

    def post(url, pairs, c=cl):
        c.get("/checks")
        r = c.post(url, content=urlencode([("csrf", c.cookies.get("n8csrf"))] + pairs), follow_redirects=False,
                   headers={"content-type": "application/x-www-form-urlencoded"})
        return unquote_plus(r.headers.get("location", "")), r

    # ---- views ---------------------------------------------------------------------------------------------
    def tiles(t):
        return dict(re.findall(r'<a class="tile[^>]*data-id="([^"]+)" data-s="([^"]+)"', t))

    def score(t):
        return re.search(r'class="rl-v"[^>]*>(\d+)', t)[1]
    full = cl.get("/").text
    n_open = sum(v == "OPEN" for v in tiles(full).values())
    check(len(tiles(full)) == len(order) and "This view shows" not in full and "+ New view" in full, "no view: the complete page as before")
    ad = [("name", "AD team"), ("src", "topic"), ("topic", "ad"), ("sev", "all"), ("show", "over"), ("show", "nums"), ("pos_over", "1"), ("pos_nums", "2"), ("who", "me")]
    loc, _ = post("/views", ad)
    vid = V.visible(con, "selftest")[0]["id"]
    t = cl.get(f"/?v={vid}").text
    import selection as S
    check("view saved" in loc and set(tiles(t)) == set(S.TOPICS[0][2]), f"a view shows only its checks ({len(tiles(t))})")
    m = re.search(r"This view shows (\d+) of (\d+) open findings", t)
    check(score(t) == score(full) and m and int(m[2]) == n_open and f"{n_open - int(m[1])} more" in t and "not the complete report" in t,
          f"score stays the one of the whole network, the rest is named: {m[0] if m else '-'}")
    check(t.index('data-block="over"') < t.index('data-block="nums"') < t.index('data-block="finds" hidden'), "blocks in the chosen order, the others hidden")
    nets = re.findall(r'data-net="([^"]+)"', full)
    ips = sorted(set(nets), key=nets.count, reverse=True)          # the network with the most hosts first
    p1 = [("name", "Clients"), ("src", "topic"), ("sev", "all"), ("net", ips[0]), ("show", "over"), ("show", "hosts"), ("who", "all"), ("start", "1")]
    post("/views", p1)
    v2 = next(v for v in V.visible(con, "selftest") if v["name"] == "Clients")
    t2 = cl.get(f"/?v={v2['id']}").text
    st0, st2 = tiles(full), tiles(t2)
    gone = [f for f in st0 if st0[f] in ("OPEN", "REVIEW") and st2[f] == "ELSEWHERE"]
    check(gone and "OPEN" in st2.values() and not [f for f in st0 if st0[f] in ("OPEN", "REVIEW") and st2[f] not in (st0[f], "ELSEWHERE")] and "Open elsewhere" in t2,
          f"network filter: open in other networks is \"Open elsewhere\", never \"No finding\" ({len(gone)})")
    check(set(re.findall(r'data-net="([^"]+)"', t2)) == {ips[0]}, "network filter: only hosts of the network in the inventory")
    check("This view shows" in cl.get("/").text and "This view shows" not in cl.get("/?v=all").text, "the chosen view opens first, Everything stays one click away")
    d = cl.get("/?v=new&edit=1&name=%3Cscript%3Ealert(1)%3C/script%3E&src=topic&topic=db&sev=high&show=finds&nets=%22%3E%3Cb%3E")
    check(d.status_code == 200 and "<script>alert(1)" not in d.text and 'value=""><b>' not in d.text and len(V.visible(con, "selftest")) == 2, "draft: preview without saving, input is escaped")
    check(post("/views", [("name", "X"), ("show", "over")])[1].status_code == 400 and post("/views", [("name", "Nets"), ("nets", "10.0.0.0/99"), ("show", "over")])[1].status_code == 400
          and post("/views", [("name", "None")])[1].status_code == 400 and post("/views", [("name", "everything"), ("show", "over")])[1].status_code == 400,
          "refused: short name, broken network, no block, the name Everything")
    # other people: own identities by role
    real = A.local_identity
    W_app = {}
    for role, lvl in (("viewer", 1), ("analyst", 2)):
        A.local_identity = lambda _c, r=role, lv=lvl: A.Identity(r, lv, [])
        W_app[role] = TestClient(W.create_app(cfg))
    A.local_identity = real
    vw, an = W_app["viewer"], W_app["analyst"]
    check(vw.get(f"/?v={vid}").status_code == 404 and "AD team" not in vw.get("/?v=all").text and vw.get(f"/?v={v2['id']}").status_code == 200,
          "a private view is invisible to others, a shared one is not")
    check("This view shows" not in vw.get("/").text, "“opens first” counts only for the person who chose it")
    loc, r = post("/views", [("name", "Mine"), ("show", "over"), ("who", "all")], vw)
    check(r.status_code == 400 and "analyst role" in r.text and "view saved" in post("/views", [("name", "Mine"), ("show", "over"), ("who", "me")], vw)[0],
          "viewer: own private views only")
    post("/views", p1 + [("id", str(v2["id"]))], vw)
    check("err=" in post(f"/views/{v2['id']}/delete", [], vw)[0] and "err=" in post(f"/views/{vid}/delete", [], an)[0] and V.get(con, "x", v2["id"])["updated_by"] is None,
          "viewer cannot change or delete a shared view, nobody a foreign private one")
    check("deleted" in post(f"/views/{v2['id']}/delete", [], an)[0] and "This view shows" not in cl.get("/").text, "analyst deletes a shared view; whoever started with it gets the complete page")
    check(cl.post("/views", content="name=ab&show=over", headers={"content-type": "application/x-www-form-urlencoded"}).status_code == 403, "without the form token nothing is saved")

    # ---- weekly reports: mail settings ------------------------------------------------------------------------
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                    "-keyout", str(tmp / "k.pem"), "-out", str(tmp / "c.pem")], check=True, capture_output=True)
    srv = MailServer(tmp / "c.pem", tmp / "k.pem")
    (tmp / "pw").write_text("s3cret\n")
    os.chmod(tmp / "pw", 0o600)
    mail = {"host": "localhost", "port": srv.port, "ca": str(tmp / "c.pem"), "from": "n8watch@example.org", "user": "n8", "password_file": str(tmp / "pw"),
            "allowed_domains": ["example.org"], "console_url": "https://console.example.org/"}
    for bad, txt in (({"security": "none"}, "unencrypted"), ({"allowed_domains": []}, "allowed_domains"), ({"from": "x"}, "sender"), ({"console_url": "javascript:x"}, "console_url"), ({"x": 1}, "unknown")):
        try:
            RP.mail_conf({"mail": {**mail, **bad}})
            check(False, f"mail settings refused: {bad}")
        except RP.ReportError as ex:
            check(txt in str(ex), f"mail settings refused: {ex}")
    for x in ("a@other.org", "a@sub.example.org", "a@example.org\nBcc: b@other.org", "a@example.org.evil.com", "<a@example.org>", "@example.org", "a@@example.org"):
        try:
            RP.addresses([x], ["example.org"])
            check(False, f"address refused: {x!r}")
        except RP.ReportError:
            pass
    check(RP.addresses("a@example.org, B@Example.org; a@EXAMPLE.org", ["example.org"]) == ["a@example.org", "B@Example.org"], "addresses: only allowed domains, no duplicates")
    pid = CS.save_profile(con, cfg, "selftest", {"name": "Relay checks"}, ["NWATCH-001", "NWATCH-041", "NWATCH-006", "NWATCH-015"], [], order, {"include": ["10.0.0.0/8"], "exclude": []}, [])
    form = [("active", "1"), ("day", str(datetime.now().weekday())), ("time", "00:00"), ("recipients", "team@example.org"), ("part", "nums"), ("part", "diff"), ("part", "finds"), ("attach", "0")]
    check("not set up" in post(f"/reports/{pid}", form)[0] and "Not set up yet" in cl.get(f"/profiles?p={pid}").text, "without mail settings nothing can be switched on")
    t = cl.get(f"/profiles?p={pid}").text
    check("disabled title=\"Needs the mail setup" in t and "the preview</a> already shows" in t and "err=" in post(f"/reports/{pid}/test", form)[0], "test button is shown but off, with the reason")

    def worker():
        out = []
        J._APP.clear()
        J.worker(cfg, once=True, log=out.append, _selftest=True)
        return "\n".join(map(str, out))
    cfg["mail"] = mail
    worker()
    meta = con.execute("SELECT value FROM meta WHERE key='mail'").fetchone()[0]
    check("s3cret" not in meta and "password" not in meta and json.loads(meta)["on"], "the console learns server and domains, never the password")
    check("err=" in post(f"/reports/{pid}", [x if x[0] != "recipients" else ("recipients", "a@other.org") for x in form])[0], "console refuses a foreign domain")
    check(post(f"/reports/{pid}", form, vw)[1].status_code == 403 and post(f"/reports/{pid}/test", [], an)[1].status_code == 403, "settings and test e-mail need the operator role")
    check("disabled title=\"Needs the mail setup" not in cl.get(f"/profiles?p={pid}").text, "test button usable once mail is set up")
    check("report saved" in post(f"/reports/{pid}", form)[0] and "team@example.org" in cl.get(f"/profiles?p={pid}").text, "settings saved")
    worker()
    check(not srv.got, "saved after today's time: nothing before next week")

    # ---- sending -----------------------------------------------------------------------------------------------
    past = (datetime.now().astimezone() - timedelta(days=1)).isoformat(timespec="seconds")

    def set_(**kw):
        with con:
            for k, v in {"updated_at": past, **kw}.items():
                con.execute(f"UPDATE reports SET {k}=? WHERE profile_id=?", (v, pid))
    set_()
    worker()
    names = {n for r in con.execute("SELECT name FROM run_hosts WHERE name<>''") for n in [r[0]]}
    rcpt, msg, tls = srv.got[0] if srv.got else ([], None, False)
    text = msg.get_body(("plain",)).get_content() + msg.get_body(("html",)).get_content() if msg else ""
    check(len(srv.got) == 1 and rcpt == ["team@example.org"] and tls and msg["Subject"].startswith("n8watch weekly report: Relay checks"), f"sent over TLS: {msg and msg['Subject']}")
    check(text and not re.search(r"\b10\.\d+\.\d+\.\d+", text) and not [n for n in names if n in text] and not list(msg.iter_attachments()), "short e-mail: no addresses, no device names, no attachment")
    imgs = [x for x in msg.walk() if x["Content-ID"]]
    html = msg.get_body(("html",)).get_content()
    check(len(imgs) == 1 and imgs[0].get_payload(decode=True).startswith(b"\x89PNG") and re.findall(r'src="([^"]+)"', html) == ["cid:n8watch-logo"] and "<style" not in html
          and "url(" not in html, "logo is part of the e-mail; opening it loads nothing from the network")
    check(srv.auth and srv.auth[0][1] and not any(x.upper().startswith(("AUTH", "MAIL", "DATA")) for x in srv.clear), "nothing but EHLO and STARTTLS unencrypted, sign-in only after it")
    f = con.execute("SELECT * FROM report_log").fetchone()
    u = "https://console.example.org/archive/" + (f["file"] or "?")
    pg = cl.get("/archive/" + (f["file"] or "?"))
    check(u in text and pg.status_code == 200 and "Relay checks" in pg.text and "Relay checks" in cl.get("/archive").text, "the link opens the full report in the archive")
    check((os.stat(tmp / "db" / "archive" / f["file"]).st_mode & 0o777) == 0o600, "report file only readable by its owner")
    worker()
    check(len(srv.got) == 1, "at most once per profile and day")
    d0 = app.state.report_build(pid)["data"]
    check({x["fid"] for x in d0["open"]} <= {"NWATCH-001", "NWATCH-041", "NWATCH-006", "NWATCH-015"} and d0["open"], "only the checks of the profile")
    acts = [json.loads(x) for x in (tmp / "audit.jsonl").read_text().splitlines()]
    check(any(x["action"] == "report.sent" and x["recipients"] == ["team@example.org"] for x in acts), "every sent report is in the audit log")

    with con:
        con.execute("DELETE FROM report_log")
    set_(attach=1)
    srv.busy = 1
    out = worker()
    q1 = dict(con.execute("SELECT * FROM report_log").fetchone())
    check(q1["status"] == "queued" and q1["next_try"] and "next attempt later" in out and len(srv.got) == 1, "mail server busy: tried again later")
    worker()
    check(con.execute("SELECT tries FROM report_log").fetchone()[0] == 1, "not before the waiting time is over")
    with con:
        con.execute("UPDATE report_log SET next_try='2000-01-01T00:00:00+00:00'")
    worker()
    at = list(srv.got[-1][1].iter_attachments()) if len(srv.got) == 2 else []
    check(len(at) == 1 and at[0].get_filename().endswith(".html") and "rm" in at[0].get_content() and "<script" not in at[0].get_content() and not re.findall(r'src="(?!data:)', at[0].get_content()), "second attempt delivers; full report as attachment, no scripts")

    def last():
        return dict(con.execute("SELECT * FROM report_log ORDER BY id DESC LIMIT 1").fetchone())

    def test_mail():
        post(f"/reports/{pid}/test", [])
        worker()
        return last()
    x = test_mail()
    check(x["status"] == "sent" and srv.got[-1][1]["Subject"].startswith("Test: "), "test e-mail from the console")
    n_set = lambda: sum('"report.settings"' in ln for ln in (tmp / "audit.jsonl").read_text().splitlines())  # noqa: E731
    f2 = [x for x in form if x[0] != "active"] + [("cycle", "monthly"), ("test_to", "me@example.org")]
    k0 = n_set()
    loc, _ = post(f"/reports/{pid}/test", f2)
    worker()
    pg = cl.get(f"/profiles?p={pid}").text
    check("test e-mail queued" in loc and srv.got[-1][0] == ["me@example.org"] and "monthly report" in srv.got[-1][1]["Subject"]
          and RP.settings(con, pid)["recipients"] == ["team@example.org"], "test only to one address, with what was just entered")
    check("e-mail to me@example.org" in pg and 'formaction="/reports/' in pg and pg.index("Delete profile") < pg.index("Targets")
          and pg.index("Save report") < pg.index("Save and send test"), "Enter saves and sends nothing; the page shows the result; Delete profile stands at the top")
    post(f"/reports/{pid}/test", f2)
    check(n_set() == k0 + 1, "unchanged settings make no second audit entry")
    check("err=" in post(f"/reports/{pid}/test", [("test_to", "a@other.org")])[0] and "err=" in post(f"/reports/{pid}", form + [("cycle", "hourly")])[0], "refused: foreign test address, unknown cycle")
    check(post(f"/reports/{pid}/test", f2, an)[1].status_code == 403 and n_set() == k0 + 1, "analyst: no test, nothing saved")
    worker()
    post(f"/reports/{pid}", form + [("cycle", "weekly")])
    set_(attach=1)
    with con:                                                     # somebody changes the database directly
        con.execute("INSERT INTO report_log (profile_id, kind, day, status, recipients, created_by, created_at) VALUES (?,?,?,?,?,?,?)",
                    (pid, "test", "2026-01-01", "queued", '["spy@other.org"]', "x", RP._now()))
    n = len(srv.got)
    worker()
    check(last()["status"] == "failed" and "other.org" in last()["error"] and len(srv.got) == n, "the worker checks the domain again: nothing from the database is trusted")
    os.chmod(tmp / "pw", 0o644)
    x = test_mail()
    check(x["status"] == "failed" and "chmod 600" in x["error"] and len(srv.got) == n, "password file readable by others: refused")
    os.chmod(tmp / "pw", 0o600)
    cfg["mail"] = {**mail, "ca": ""}
    x = test_mail()
    check(x["status"] == "failed" and "CERTIFICATE" in x["error"].upper() and len(srv.got) == n, "unknown certificate: refused")
    plain = MailServer(tmp / "c.pem", tmp / "k.pem", starttls=False)
    cfg["mail"] = {**mail, "port": plain.port}
    x = test_mail()
    check(x["status"] == "failed" and not plain.got and not plain.auth, "server without STARTTLS: nothing is sent, no password either")
    cfg["mail"] = mail

    # ---- content ----------------------------------------------------------------------------------------------
    started = datetime.fromisoformat(con.execute("SELECT MAX(started) FROM runs WHERE profile='full'").fetchone()[0]).replace(tzinfo=None)
    b = app.state.report_build(0, None, started + timedelta(days=2))["data"]
    check(not b["old"] and b["diff"] is not None and b["nums"]["new"] is not None, f"changes since {b['since']}: {b['nums']['new']} new, {b['nums']['fixed']} fixed")
    late = app.state.report_build(0, None, started + timedelta(days=9))
    check(late["data"]["old"] and late["data"]["diff"] is None and "No scan in the last 7 days" in late["html"] and "Nothing changed" not in late["html"]
          and "no new scan" in RP.subject(late["data"]), "no scan for a week: said at the top, changes “not known”")
    first = app.state.report_build(0, None, datetime.fromisoformat(con.execute("SELECT MIN(started) FROM runs").fetchone()[0]).replace(tzinfo=None) - timedelta(days=30))
    check(first["data"]["diff"] is None and "not known" in RP.compose(first["data"], RP.mail_conf(cfg), ["a@example.org"], "", "", False, False, first["env"]).get_body(("plain",)).get_content(),
          "nothing to compare with: “not known” instead of 0")
    tgt = next(e for f_ in b["open"] for e in f_["aff"] if re.match(r"\d", e)).split()[0].split(":")[0]
    p2 = CS.save_profile(con, cfg, "selftest", {"name": "One host"}, [c for c in order if c not in S.MANUAL and not {"listen", "udp"} & set(S.NEEDS.get(c, ()))], [tgt + "/32"], order, {"include": ["10.0.0.0/8"], "exclude": []}, [])
    one = app.state.report_build(p2)["data"]
    ipsx = {i for f_ in one["open"] for e in f_["aff"] for i in re.findall(r"^\d+\.\d+\.\d+\.\d+", e)}
    check(ipsx == {tgt} and one["targets"] == tgt + "/32", f"only the targets of the profile: {ipsx}")
    check(cl.get(f"/reports/{p2}/preview").status_code == 200 and vw.get("/reports/0/preview").status_code == 200 and cl.get("/reports/999/preview").status_code == 404
          and cl.get("/archive/reports/..%2f..%2fn8web.db").status_code == 404, "preview; no other files through the archive address")
    s = {"active": 1, "cycle": "weekly", "day": 0, "time": "07:00", "updated_at": "2026-12-01T00:00:00+00:00"}
    mon = datetime(2026, 12, 28, 7, 0)
    check(RP.due_at(s, mon) and RP.due_at(s, mon + timedelta(hours=5)) and not RP.due_at(s, mon - timedelta(minutes=1)) and not RP.due_at(s, mon + timedelta(days=1))
          and not RP.due_at({**s, "active": 0}, mon), "due: from the time on, the same day, never on another day")
    def days(cycle, day=0, n=70):                            # every day on which it is sent, one after the other
        out, prev = [], None
        for i in range(n):
            t = datetime(2026, 12, 1, 7, 0) + timedelta(days=i)
            if RP.due_at({**s, "cycle": cycle, "day": day}, t, prev):
                prev = t.strftime("%Y-%m-%d")
                out.append(prev[2:])
        return out
    wd = [datetime.strptime(x, "%y-%m-%d").weekday() for x in days("weekdays")]
    check(len(days("daily")) == 70 and set(wd) == {0, 1, 2, 3, 4} and len(wd) == 50, "every day and Mon to Fri")
    check(days("biweekly") == ["26-12-07", "26-12-21", "27-01-04", "27-01-18", "27-02-01"] and days("monthly", 3) == ["26-12-03", "27-01-07", "27-02-04"],
          f"every 2 weeks also over New Year, monthly on the first chosen day: {days('monthly', 3)}")

    def logged(day, sent):
        with con:
            con.execute("DELETE FROM report_log")
            con.execute("INSERT INTO report_log (profile_id, kind, day, status, recipients, created_by, created_at, sent_at) VALUES (0,'weekly',?,?,'[]','x','x',?)",
                        (day, "sent" if sent else "failed", sent))
    runs_ = [datetime.fromisoformat(r[0]).replace(tzinfo=None) for r in con.execute("SELECT COALESCE(NULLIF(finished,''),started) FROM runs WHERE profile='full' ORDER BY started")]
    z = lambda t: t.astimezone(timezone.utc).isoformat(timespec="seconds")  # noqa: E731
    with con:
        con.execute("INSERT OR REPLACE INTO reports (profile_id, active, cycle, day, time, recipients, parts, attach, updated_by, updated_at) "
                    "VALUES (0,1,'daily',0,'07:00','[]','[\"nums\",\"diff\"]',0,'x','2026-01-01T00:00:00+00:00')")
    a_, b_ = runs_[-2] - timedelta(hours=1), runs_[-1] + timedelta(hours=30)
    logged(a_.strftime("%Y-%m-%d"), z(a_))
    r1 = app.state.report_build(0, None, b_)
    check(r1["data"]["diff"] is not None and r1["data"]["since"] == a_.strftime("%Y-%m-%d") and "New since" not in r1["html"] and f"new since {r1['data']['since']}" in r1["html"]
          and RP.subject(r1["data"]).startswith("n8watch daily report"), "counted since the last report that was sent, nothing in between is lost")
    logged(b_.strftime("%Y-%m-%d"), None)
    r2 = app.state.report_build(0, None, b_ + timedelta(days=1))["data"]
    check(r2["noscan"] and r2["nums"]["new"] is None and "no new scan" in RP.subject(r2) and not r2["old"], "daily report without a scan in between: “not known”, not 0")
    check(RP.next_at(con, RP.settings(con, 0), datetime(2026, 12, 28, 8, 0)) == datetime(2026, 12, 29, 7, 0), "the next report is shown")
    with con:
        con.execute("DELETE FROM reports WHERE profile_id=0")
    with con:
        con.execute("DELETE FROM report_log")
        con.execute("INSERT INTO jobs (kind, targets, steps, created_by, created_at, status, profile_id) VALUES ('profile','[]','[]','x','x','running',?)", (pid,))
    set_()
    now = datetime.now().replace(hour=8)
    n = len(srv.got)
    build = lambda i, parts: app.state.report_build(i, parts)  # noqa: E731
    RP.tick(con, cfg, build, now, log=lambda *_: None)
    w1 = len(srv.got)
    RP.tick(con, cfg, build, now.replace(hour=23), log=lambda *_: None)
    check(w1 == n and len(srv.got) == n + 1, "a running scan of the profile is waited for, but not past the evening")
    CS.delete_profile(con, cfg, "selftest", pid)
    with con:
        con.execute("DELETE FROM report_log")
    RP.tick(con, cfg, build, now, log=lambda *_: None)
    check(len(srv.got) == n + 1, "deleted profile: no report any more")

    # ---- limits ------------------------------------------------------------------------------------------------
    slow = socket.create_server(("127.0.0.1", 0))

    def drip():                                              # answers one line per 0.2 s and never finishes its greeting
        while True:
            c, _a = slow.accept()
            try:
                while True:
                    c.sendall(b"220-x\r\n")
                    time.sleep(0.2)
            except OSError:
                c.close()
    threading.Thread(target=drip, daemon=True).start()
    total, RP.TOTAL = RP.TOTAL, 1
    for sec in ("starttls", "tls"):
        t0 = time.time()
        try:
            RP.deliver(None, RP.mail_conf({"mail": {**mail, "port": slow.getsockname()[1], "security": sec}}), ["team@example.org"])
            err = ""
        except Exception as ex:  # noqa: BLE001
            err = str(ex)
        check(err and time.time() - t0 < 6, f"a mail server that never finishes its answer cannot hold up the worker ({sec}): {err}")
    RP.TOTAL = total

    def queue_(n):
        with con:
            con.execute("DELETE FROM report_log")
            for _ in range(n):
                con.execute("INSERT INTO report_log (profile_id, kind, day, status, recipients, created_by, created_at) VALUES (0,'test','2026-01-01','queued',?,'x','x')",
                            (json.dumps(["team@example.org"]),))
    queue_(3)
    n = len(srv.got)
    check(RP.tick(con, cfg, build, now, log=lambda *_: None, most=1) == 1 and len(srv.got) == n + 1, "during a scan: one e-mail per round")
    RP._SENT[:] = [time.time()] * RP.MAX_PER_DAY
    check(RP.tick(con, cfg, build, now, log=lambda *_: None) == 0 and
          "24 hours" in con.execute("SELECT error FROM report_log ORDER BY id DESC").fetchone()[0], "daily limit of the worker, whatever the database says")
    RP._SENT.clear()
    for u in ("/?v=²", "/?v=" + "9" * 5000, "/?v=new&edit=1&src=profile&profile=²", "/reports/" + "9" * 30 + "/preview", "/profiles?p=²", "/scans?job=" + "9" * 30):
        check(cl.get(u).status_code < 500, f"odd number in the address: {u[:44]}")
    import report
    page = report.render({"started": "2026-01-05T08:00:00", "finished": "2026-01-05T09:00:00", "profile": "full", "findings": [
        {"id": "NWATCH-001", "status": "OPEN", "affected": ["10.0.0.1 <!--<script>x"]}], "hosts": {"10.0.0.1": {"hostname": "<!--<script>", "ports": {}}}},
        {"findings": config.catalog(cfg)["findings"]}, None, [], {})
    payload = page.split('<script id="fdata" type="application/json">')[1].split("</script>")[0]
    check("<" not in payload and "<!--<script>" in json.dumps(json.loads(payload)), "scanned text cannot open a tag in the data of the report")

    # ---- Microsoft 365: app registration with a certificate ----------------------------------------------------
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    import base64
    import jwt
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from n8web import m365
    tid, cid = "11111111-2222-3333-4444-555555555555", "66666666-7777-8888-9999-aaaaaaaaaaaa"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "20", "-subj", "/CN=n8watch mail",
                    "-keyout", str(tmp / "m.key"), "-out", str(tmp / "m.cer")], check=True, capture_output=True)
    os.chmod(tmp / "m.key", 0o600)
    crt = x509.load_pem_x509_certificate((tmp / "m.cer").read_bytes())
    ms = {"roles": None, "allow": {"n8watch@example.org"}, "sent": [], "tried": [], "refuse": 0, "drip": False}

    class Microsoft(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def answer(self, st, d):
            b = json.dumps(d).encode() if d is not None else b""
            self.send_response(st)
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            if ms["drip"]:
                try:
                    while True:
                        self.wfile.write(b"HTTP/1.1 100 Continue\r\n\r\n")
                        time.sleep(0.2)
                except OSError:
                    return
            if self.path == f"/{tid}/oauth2/v2.0/token":
                f = {k: v[0] for k, v in parse_qs(body.decode()).items()}
                tok = f["client_assertion"]
                try:
                    c = jwt.decode(tok, crt.public_key(), algorithms=["PS256"], audience=f"https://localhost/{tid}/oauth2/v2.0/token")
                    thumb = base64.urlsafe_b64encode(crt.fingerprint(hashes.SHA256())).rstrip(b"=").decode()
                    good = c["iss"] == c["sub"] == cid == f["client_id"] and jwt.get_unverified_header(tok)["x5t#S256"] == thumb and c["exp"] - c["iat"] <= 600
                except jwt.PyJWTError:
                    good = False
                if not good or ms["refuse"]:
                    return self.answer(401, {"error": "invalid_client", "error_description": "AADSTS700027: certificate not registered.\r\nTrace ID: x"})
                return self.answer(200, {"access_token": jwt.encode({"aud": "graph", **({"roles": ms["roles"]} if ms["roles"] else {})}, "x" * 32)})
            who_ = self.path.split("/")[3]
            ms["tried"].append(who_)
            if who_ not in ms["allow"]:
                return self.answer(403, {"error": {"code": "ErrorAccessDenied", "message": "Access is denied."}})
            ms["sent"].append((who_, json.loads(body)))
            return self.answer(202, None)
    web_ = ThreadingHTTPServer(("127.0.0.1", 0), Microsoft)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(tmp / "c.pem", tmp / "k.pem")
    web_.socket = tls.wrap_socket(web_.socket, server_side=True)
    threading.Thread(target=web_.serve_forever, daemon=True).start()
    m365.LOGIN = m365.GRAPH = "localhost"
    m365.PORT = web_.server_port
    gm = {"via": "microsoft365", "tenant": tid, "client": cid, "certificate": str(tmp / "m.cer"), "key": str(tmp / "m.key"), "from": "n8watch@example.org",
          "allowed_domains": ["example.org"], "console_url": "https://console.example.org"}
    for bad, txt in (({"tenant": "common"}, "mail.tenant"), ({"client": ""}, "mail.client"), ({"key": "m.key"}, "mail.key"), ({"host": "x"}, "unknown"), ({"via": "x"}, "mail.via")):
        try:
            RP.mail_conf({"mail": {**gm, **bad}})
            check(False, f"Microsoft 365 settings refused: {bad}")
        except RP.ReportError as ex:
            check(txt in str(ex), f"Microsoft 365 settings refused: {ex}")
    cfg["mail"] = gm

    def one():
        queue_(1)
        RP.tick(con, cfg, build, now, log=lambda *_: None)
        return dict(con.execute("SELECT status, error FROM report_log").fetchone())
    r = one()
    check(r["status"] == "failed" and "SSL" in r["error"] and not ms["tried"], "Microsoft 365: an unknown server certificate is refused")
    os.environ["SSL_CERT_FILE"] = str(tmp / "c.pem")
    r = one()
    w_, m_ = ms["sent"][-1]
    check(r["status"] == "sent" and w_ == "n8watch@example.org" and [x["emailAddress"]["address"] for x in m_["message"]["toRecipients"]] == ["team@example.org"]
          and m_["saveToSentItems"] is False and "weekly report" in m_["message"]["subject"] and m_["message"]["body"]["contentType"] == "HTML"
          and [(x["contentId"], x["isInline"]) for x in m_["message"]["attachments"]] == [("n8watch-logo", True)], "Microsoft 365: signed in with the certificate, report sent, no copy kept in the mailbox")
    n = len(ms["tried"])
    ms["roles"] = ["Mail.Send"]
    r = one()
    check(r["status"] == "failed" and "every mailbox" in r["error"] and len(ms["tried"]) == n, "an app that could send as every mailbox is refused, nothing is sent")
    ms["roles"] = None
    ms["refuse"] = 1
    r = one()
    check("AADSTS700027" in r["error"] and "Trace" not in r["error"], f"sign-in refused: {r['error']}")
    ms["refuse"] = 0
    ms["allow"] = set()
    check("may not send as" in one()["error"], "role in Exchange Online missing: said in words")
    ms["allow"] = {"n8watch@example.org"}
    res = RP.check(cfg, ["team@example.org"], "boss@example.org")
    check([x for x, _t in res] == ["ok"] * 4 and "cannot send as boss@example.org" in res[-1][1], "test: sends as its mailbox and cannot send as another one")
    ms["allow"].add("boss@example.org")
    res = RP.check(cfg, ["team@example.org"], "boss@example.org")
    check(res[-1][0] == "fail" and [x["emailAddress"]["address"] for x in ms["sent"][-1][1]["message"]["toRecipients"]] == ["n8watch@example.org"],
          "test: a role without a limit is found; that e-mail goes only to the own mailbox")
    ms["roles"] = ["Mail.Send"]
    n = len(ms["tried"])
    check(RP.check(cfg, ["team@example.org"], "boss@example.org")[-1][0] == "fail" and len(ms["tried"]) == n, "test: right for every mailbox found before anything is sent")
    ms["roles"] = None
    try:
        RP.check(cfg, ["a@other.org"])
        check(False, "test e-mail only to allowed domains")
    except RP.ReportError as ex:
        check("allowed_domains" in str(ex), "test e-mail only to allowed domains")
    big = RP.compose(app.state.report_build(0)["data"], RP.mail_conf(cfg), ["team@example.org"], "x" * 3_500_000, "", True, False, app.state.report_build(0)["env"])
    try:
        RP.deliver(big, RP.mail_conf(cfg), ["team@example.org"])
        check(False, "attachment too large: said before anything is sent")
    except RP.ReportError as ex:
        check("too large" in str(ex), "attachment too large: said before anything is sent")
    ms["drip"] = True
    total, RP.TOTAL = RP.TOTAL, 1
    t0 = time.time()
    r = one()
    check("longer than 1 seconds" in (r["error"] or "") and time.time() - t0 < 6, f"Microsoft 365 answers too slowly: {r['error']}")
    RP.TOTAL, ms["drip"] = total, False
    os.chmod(tmp / "m.key", 0o644)
    check("chmod 600" in one()["error"], "private key readable by others: refused")
    os.chmod(tmp / "m.key", 0o600)
    worker()
    meta = con.execute("SELECT value FROM meta WHERE key='mail'").fetchone()[0]
    J._APP.clear()
    page = cl.get("/profiles?p=full").text
    check(cid not in meta and tid not in meta and "m.key" not in meta and "Microsoft 365, encrypted" in page and "the certificate ends in" in page,
          "the console shows Microsoft 365 and the end of the certificate, no IDs and no paths")

    shutil.rmtree(tmp, ignore_errors=True)
    print(f"Result: {fails} failures")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
