"""Report by e-mail, one per scan profile (and one for the full scan), daily to monthly.

The console only stores settings and test requests. The root worker sends: it alone reads the mail settings (worker.yaml), checks
every address again against mail.allowed_domains and always uses an encrypted connection with a checked certificate. Without
`mail:` in worker.yaml nothing is ever sent.

  mail:
    host: mail.example.org          # your own mail server
    port: 587
    security: starttls              # starttls | tls (port 465) – there is no unencrypted mode
    ca: /etc/n8watch-web/mail-ca.pem          # optional: CA of the server's certificate (default: the system's CAs)
    from: n8watch@example.org
    user: n8watch                             # optional: sign-in at the mail server …
    password_file: /etc/n8watch-web/mail-password   # … its password, file only readable by root
    allowed_domains: [example.org]            # reports go only to addresses in these domains
    console_url: https://n8watch.example.org  # optional: address of the console for the link in the e-mail

or through Microsoft 365 with an app registration instead of host … password_file (m365.py):

  mail:
    via: microsoft365
    tenant: 00000000-0000-0000-0000-000000000000
    client: 00000000-0000-0000-0000-000000000000
    certificate: /etc/n8watch-web/mail-m365.cer
    key: /etc/n8watch-web/mail-m365.key       # file only readable by root
    from: n8watch@example.org                 # the one mailbox the app may send as
    allowed_domains: [example.org]
"""
from __future__ import annotations

import json
import os
import re
import stat
import time
from contextlib import nullcontext
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from . import m365

PARTS = (("nums", "Key numbers"), ("diff", "Changes since the last report"), ("finds", "Open findings"), ("hosts", "Affected hosts"),
         ("fixes", "What to do next"))
CYCLES = (("daily", "Every day"), ("weekdays", "Mon to Fri"), ("weekly", "Weekly"), ("biweekly", "Every 2 weeks"), ("monthly", "Monthly"))
KIND = {"daily": "daily report", "weekdays": "daily report", "weekly": "weekly report", "biweekly": "two-week report", "monthly": "monthly report"}
DEFAULTS = {"active": 0, "cycle": "weekly", "day": 0, "time": "07:00", "recipients": [], "parts": ["nums", "diff", "finds", "fixes"], "attach": 0}
MAX_TO = 20
TESTS_PER_HOUR = 10
RETRY_MIN = (5, 15, 60)            # minutes until the next attempt; after the last one the report counts as failed
WAIT_UNTIL = 22                    # a running scan of the profile is waited for until this hour of the day
TIMEOUT = 20                       # seconds for one read or write
TOTAL = 60                         # seconds for one e-mail, however slowly the mail server answers
MAX_PER_DAY = 100                  # e-mails in 24 hours; counted in the worker, the database cannot change it
_SENT: list[float] = []
LOGO = Path(__file__).parent / "static" / "mail-logo.png"
HEAD = LOGO.with_name("mail-head.png")  # head of the e-mail
LOGO_ID = "n8watch-logo"               # part of the e-mail itself: nothing is loaded from the network when it is opened
_DOMAIN = r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]"
_ADDR = re.compile(rf"[A-Za-z0-9_%+=~-]+(?:\.[A-Za-z0-9_%+=~-]+)*@({_DOMAIN})", re.I | re.A)
_GUID = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", re.I | re.A)
_HOST = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?")


class ReportError(ValueError):
    pass


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# ---- mail settings (worker) ------------------------------------------------------------------------------------
def mail_conf(cfg: dict) -> dict | None:
    """Checked mail settings from worker.yaml; None = not set up. Raises ReportError when something is wrong."""
    m = cfg.get("mail")
    if not m:
        return None
    if not isinstance(m, dict):
        raise ReportError("mail: settings expected (host, from, allowed_domains …)")
    via = m.get("via") or "smtp"
    if via not in ("smtp", "microsoft365"):
        raise ReportError("mail.via: smtp or microsoft365")
    graph = via == "microsoft365"
    unknown = set(m) - {"via", "from", "allowed_domains", "console_url"} - \
        ({"tenant", "client", "certificate", "key"} if graph else {"host", "port", "security", "ca", "user", "password_file"})
    if unknown:
        raise ReportError(f"mail.{sorted(map(str, unknown))[0]}: unknown setting")
    host, sec = str(m.get("host") or ""), str(m.get("security") or "starttls")
    if graph:
        for k in ("tenant", "client"):
            if not _GUID.fullmatch(str(m.get(k) or "")):
                raise ReportError(f"mail.{k}: ID like 00000000-0000-0000-0000-000000000000 expected")
        for k in ("certificate", "key"):
            if not str(m.get(k) or "").startswith("/"):
                raise ReportError(f"mail.{k}: absolute path expected")
    elif not _HOST.fullmatch(host):
        raise ReportError("mail.host: host name expected")
    if sec not in ("starttls", "tls"):
        raise ReportError("mail.security: starttls or tls – reports are never sent unencrypted")
    port = m.get("port") or (465 if sec == "tls" else 587)
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ReportError("mail.port: 1 to 65535")
    sender = str(m.get("from") or "")
    if not _ADDR.fullmatch(sender):
        raise ReportError("mail.from: sender address expected")
    doms = m.get("allowed_domains")
    if not isinstance(doms, list) or not doms or not all(re.fullmatch(_DOMAIN, str(d), re.I | re.A) for d in doms):
        raise ReportError("mail.allowed_domains: list of domains expected, for example [example.org]")
    url = str(m.get("console_url") or "").rstrip("/")
    if url and not re.fullmatch(r"https?://[A-Za-z0-9.-]+(:\d{1,5})?", url):
        raise ReportError("mail.console_url: address like https://n8watch.example.org")
    for k in ("ca", "password_file"):
        if m.get(k) and not str(m[k]).startswith("/"):
            raise ReportError(f"mail.{k}: absolute path expected")
    if bool(m.get("user")) != bool(m.get("password_file")):
        raise ReportError("mail.user and mail.password_file belong together")
    out = {"via": via, "from": sender, "domains": sorted({str(d).lower() for d in doms}), "url": url}
    if graph:
        return {**out, "tenant": str(m["tenant"]).lower(), "client": str(m["client"]).lower(), "certificate": str(m["certificate"]), "key": str(m["key"])}
    return {**out, "host": host, "port": port, "security": sec, "ca": str(m.get("ca") or ""), "user": str(m.get("user") or ""),
            "password_file": str(m.get("password_file") or "")}


def public_state(cfg: dict) -> dict:
    """What the console may know about the mail settings – no password, no user."""
    try:
        c = mail_conf(cfg)
    except ReportError as ex:
        return {"on": False, "error": str(ex)}
    if not c:
        return {"on": False}
    out = {"on": True, "via": c["via"], "from": c["from"], "domains": c["domains"], "url": c["url"]}
    if c["via"] == "microsoft365":
        return {**out, "server": "Microsoft 365", "cert": m365.cert_state(c["certificate"])}
    return {**out, "server": f"{c['host']}:{c['port']}", "security": c["security"]}


def addresses(text, domains: list[str]) -> list[str]:
    """Addresses from a text or list, each checked against the allowed domains (exact domain, no subdomains)."""
    out: dict = {}
    for a in re.split(r"[\s,;]+", text) if isinstance(text, str) else list(text or []):
        if not a:
            continue
        m = _ADDR.fullmatch(str(a)) if len(str(a)) <= 200 else None
        if not m:
            raise ReportError(f"not an e-mail address: {re.sub(r'[^ -~]', '?', str(a))[:60]}")
        if m[1].lower() not in domains:
            raise ReportError(f"{a}: only addresses in {', '.join(domains)} are allowed (mail.allowed_domains on the scanner)")
        out.setdefault(str(a).lower(), str(a))
    if len(out) > MAX_TO:
        raise ReportError(f"at most {MAX_TO} recipients")
    return list(out.values())


# ---- settings (console) ----------------------------------------------------------------------------------------
def settings(con, pid: int) -> dict:
    r = con.execute("SELECT * FROM reports WHERE profile_id=?", (pid,)).fetchone()
    if not r:
        return {**DEFAULTS, "profile_id": pid, "saved": False}
    return {**dict(r), "recipients": json.loads(r["recipients"]), "parts": json.loads(r["parts"]), "saved": True}


def when(s: dict) -> str:
    from .checksel import DAYS
    d = DAYS[s["day"]]
    return {"daily": "every day", "weekdays": "Mon to Fri", "weekly": f"every {d}", "biweekly": f"every 2 weeks on {d}",
            "monthly": f"first {d} of the month"}[s["cycle"]] + f", {s['time']}"


def last_day(con, pid: int, before: str = "9999") -> str | None:
    """Day of the latest scheduled report of this profile, sent or not."""
    return con.execute("SELECT MAX(day) FROM report_log WHERE kind='weekly' AND profile_id=? AND day<?", (pid, before)).fetchone()[0]


def on_day(s: dict, d: date, prev: str | None) -> bool:
    """Is a report due on this day? prev: day of the one before (every 2 weeks counts from there; the first one comes at once)."""
    if s["cycle"] == "daily":
        return True
    if s["cycle"] == "weekdays":
        return d.weekday() < 5
    if d.weekday() != s["day"]:
        return False
    if s["cycle"] == "biweekly":
        return not prev or (d - date.fromisoformat(prev)).days >= 13
    return s["cycle"] == "weekly" or d.day <= 7


def next_at(con, s: dict, now: datetime | None = None) -> datetime | None:
    if not s["active"]:
        return None
    now = now or datetime.now()
    h, m = map(int, s["time"].split(":"))
    prev = last_day(con, s["profile_id"])
    for i in range(63):
        at = (now + timedelta(days=i)).replace(hour=h, minute=m, second=0, microsecond=0)
        if at > now and on_day(s, at.date(), prev):
            return at
    return None


def since(con, s: dict, now: datetime) -> datetime:
    """What counts as new: everything after the last scheduled report that was sent, otherwise after one cycle ago."""
    r = con.execute("SELECT MAX(sent_at) FROM report_log WHERE kind='weekly' AND status='sent' AND profile_id=? AND day<?",
                    (s["profile_id"], now.strftime("%Y-%m-%d"))).fetchone()[0]
    if r and datetime.fromisoformat(r) < now:
        return datetime.fromisoformat(r).astimezone()
    days = {"daily": 1, "weekdays": {0: 3, 6: 2}.get(now.weekday(), 1), "weekly": 7, "biweekly": 14, "monthly": 30}[s["cycle"]]
    return now - timedelta(days=days)


def save(con, cfg: dict, user: str, pid: int, name: str, form: dict, lists: dict, mail: dict) -> None:
    from . import marks
    active = 1 if form.get("active") else 0
    if active and not mail.get("on"):
        raise ReportError(mail.get("error") or "the mail server is not set up on the scanner yet (docs/INSTALL.md, Mail setup)")
    old = settings(con, pid)
    if mail.get("on"):
        to = addresses(form.get("recipients") or "", mail["domains"])
    else:                                                       # switching off must always work
        to = old["recipients"]
    if active and not to:
        raise ReportError("please enter at least one recipient")
    cycle = str(form.get("cycle") or old["cycle"])
    if cycle not in KIND:
        raise ReportError("please choose how often the report is sent")
    if str(form.get("day")) not in tuple("0123456"):
        raise ReportError("please choose a day")
    hm = str(form.get("time") or "")
    if not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", hm):
        raise ReportError("time as HH:MM, for example 07:00")
    parts = [k for k, _n in PARTS if k in lists.get("part", [])]
    if not parts:
        raise ReportError("choose at least one part of the report")
    new = {"active": active, "cycle": cycle, "day": int(form["day"]), "time": hm, "recipients": to, "parts": parts,
           "attach": 1 if form.get("attach") == "1" else 0}
    if old["saved"] and all(old[k] == v for k, v in new.items()):
        return                                                  # nothing changed: no entry, and a report due today stays due
    attach = new["attach"]
    with con:
        con.execute("INSERT OR REPLACE INTO reports (profile_id, active, day, time, recipients, parts, attach, updated_by, updated_at, cycle) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?)",
                    (pid, active, new["day"], hm, json.dumps(to), json.dumps(parts), attach, user, _now(), cycle))
        marks.audit(con, cfg, user, "report.settings", name, {"profile": pid, "active": bool(active), "cycle": cycle, "day": new["day"], "time": hm,
                                                              "recipients": to, "parts": parts, "attach": bool(attach)})


def queue_test(con, cfg: dict, user: str, pid: int, name: str, mail: dict, only: str = "") -> int:
    """only: addresses for this test instead of the recipients of the report"""
    from . import marks
    s = settings(con, pid)
    if not mail.get("on"):
        raise ReportError(mail.get("error") or "the mail server is not set up on the scanner yet")
    to = addresses(only, mail["domains"]) or s["recipients"]
    if not to:
        raise ReportError("please enter an address for the test e-mail or at least one recipient")
    hour = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat(timespec="seconds")
    with con:
        con.execute("BEGIN IMMEDIATE")
        if con.execute("SELECT COUNT(*) FROM report_log WHERE kind='test' AND created_at>?", (hour,)).fetchone()[0] >= TESTS_PER_HOUR:
            raise ReportError(f"at most {TESTS_PER_HOUR} test e-mails per hour")
        i = con.execute("INSERT INTO report_log (profile_id, kind, day, status, recipients, created_by, created_at) VALUES (?,?,?,?,?,?,?)",
                        (pid, "test", datetime.now().strftime("%Y-%m-%d"), "queued", json.dumps(to), user, _now())).lastrowid
        marks.audit(con, cfg, user, "report.test", name, {"profile": pid, "recipients": to})
    return i


def last(con, pid: int) -> dict | None:
    r = con.execute("SELECT * FROM report_log WHERE profile_id=? ORDER BY id DESC LIMIT 1", (pid,)).fetchone()
    return {**dict(r), "recipients": json.loads(r["recipients"])} if r else None


# ---- what is in the e-mail -------------------------------------------------------------------------------------
def subject(d: dict, test: bool = False) -> str:
    n = d["nums"]
    return (("Test: " if test else "") + f"n8watch {d['kind']}: {d['name']}, {n['open']} open"
            + (", no new scan" if d["noscan"] else "" if n["new"] is None else f", {n['new']} new"))


def compose(d: dict, conf: dict, to: list[str], html: str, link: str, attach: bool, test: bool, env) -> "object":
    """The e-mail: numbers and a link, no host names. With attach the full report as an HTML file."""
    from email.message import EmailMessage
    from email.utils import format_datetime, make_msgid
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = conf["from"], ", ".join(to), subject(d, test)
    msg["Date"] = format_datetime(datetime.now().astimezone())
    msg["Message-ID"] = make_msgid(domain=conf["from"].rsplit("@", 1)[1])
    msg["Auto-Submitted"] = "auto-generated"
    ctx = {"d": d, "link": link, "attach": attach, "test": test, "logo": f"cid:{LOGO_ID}"}
    msg.set_content(env.get_template("mail.txt").render(**ctx))
    msg.add_alternative(env.get_template("mail.html").render(**ctx), subtype="html")
    msg.get_payload()[1].add_related(HEAD.read_bytes(), "image", "png", cid=f"<{LOGO_ID}>", filename=HEAD.name, disposition="inline")
    if attach:
        name = re.sub(r"[^A-Za-z0-9]+", "-", d["name"]).strip("-").lower() or "report"
        msg.add_attachment(html.encode("utf-8"), maintype="text", subtype="html", filename=f"n8watch-{name}-{d['date']}.html")
    return msg


def deliver(msg, conf: dict, to: list[str], root=None) -> str:
    """Send the configured way; TLS with a checked certificate or nothing. -> refused addresses as text"""
    if conf["via"] == "microsoft365":
        try:
            return m365.deliver(msg, conf, to, root, TOTAL, TIMEOUT)
        except (ValueError, TypeError) as ex:                    # key, certificate, size: a later attempt does not help
            raise ReportError(str(ex)) from ex
    import smtplib
    import ssl
    password = ""
    with (root or nullcontext)():                                # password and CA may only be readable by root
        ctx = ssl.create_default_context(cafile=conf["ca"] or None)
        if conf["password_file"]:
            fd = os.open(conf["password_file"], os.O_RDONLY | os.O_NOFOLLOW)
            with os.fdopen(fd, encoding="utf-8") as fh:
                st = os.fstat(fh.fileno())
                if not stat.S_ISREG(st.st_mode) or st.st_mode & 0o077:
                    raise ReportError(f"{conf['password_file']}: must only be readable by its owner (chmod 600)")
                password = fh.read(4096).strip()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    from deadline import Deadline  # n8watch

    with Deadline(TOTAL, TIMEOUT) as limit:
        class Limited(smtplib.SMTP):
            def _get_socket(self, host, port, timeout):          # also used by SMTP_SSL, which then adds TLS
                return limit.connect(host, port)

        class LimitedTLS(smtplib.SMTP_SSL, Limited):
            pass
        kw = {"timeout": TIMEOUT}
        try:
            srv = LimitedTLS(conf["host"], conf["port"], context=ctx, **kw) if conf["security"] == "tls" else Limited(conf["host"], conf["port"], **kw)
            try:
                if conf["security"] == "starttls":
                    srv.starttls(context=ctx)                    # raises when the server does not offer it
                if conf["user"]:
                    srv.login(conf["user"], password)
                refused = srv.send_message(msg, from_addr=conf["from"], to_addrs=to)
            finally:
                try:
                    srv.quit()
                except (smtplib.SMTPException, OSError):
                    srv.close()
        except (smtplib.SMTPException, OSError) as ex:
            if limit.expired:
                raise TimeoutError(f"the mail server took longer than {TOTAL} seconds") from ex
            raise
    return "refused by the mail server: " + ", ".join(sorted(refused)) if refused else ""


def check(cfg: dict, to: list[str], other: str = "", root=None) -> list[tuple[str, str]]:
    """Test e-mail from the command line (n8web.py mail) -> [("ok" | "fail" | "note", text)]"""
    from email.message import EmailMessage
    from email.utils import format_datetime, make_msgid
    conf = mail_conf(cfg)
    if not conf:
        raise ReportError("mail is not set up in worker.yaml")
    to = addresses(to, conf["domains"])
    if not to:
        raise ReportError("no recipient")
    if other and (not _ADDR.fullmatch(other) or other.lower() == conf["from"].lower()):
        raise ReportError("the second mailbox must be another address than the sender")
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = conf["from"], ", ".join(to), "n8watch test e-mail"
    msg["Date"], msg["Message-ID"] = format_datetime(datetime.now().astimezone()), make_msgid(domain=conf["from"].rsplit("@", 1)[1])
    msg["Auto-Submitted"] = "auto-generated"
    text = "Test of the mail setup of n8watch. Nothing to do."
    msg.set_content(text)
    msg.add_alternative(f"<p>{text}</p>", subtype="html")
    if conf["via"] == "microsoft365":
        try:
            return m365.check(conf, msg, to, other, root)
        except (ValueError, TypeError) as ex:
            raise ReportError(str(ex)) from ex
    refused = deliver(msg, conf, to, root)
    return [("fail", refused) if refused else ("ok", f"{conf['host']} took the test e-mail from {conf['from']} to {', '.join(to)}")]


# ---- worker ----------------------------------------------------------------------------------------------------
def due_at(s: dict, now: datetime, prev: str | None = None) -> datetime | None:
    """Today's sending time if it has passed. Later than that is fine on the same day (worker was busy), never on another one."""
    if not s["active"] or not on_day(s, now.date(), prev):
        return None
    h, m = map(int, s["time"].split(":"))
    at = now.replace(hour=h, minute=m, second=0, microsecond=0)
    if at > now or datetime.fromisoformat(s["updated_at"]).astimezone().replace(tzinfo=None) > at:
        return None                                              # settings saved after today's time: next time
    return at


def publish(con, cfg: dict) -> None:
    val = json.dumps(public_state(cfg))
    r = con.execute("SELECT value FROM meta WHERE key='mail'").fetchone()
    if not r or r["value"] != val:
        with con:
            con.execute("INSERT OR REPLACE INTO meta VALUES ('mail', ?)", (val,))


def tick(con, cfg: dict, build, now: datetime | None = None, log=print, root=None, send=deliver, most: int = 20) -> int:
    """Queue what is due and send what is queued. build(profile_id, parts) -> {"data", "html", "env", "store"} from the console's code.
    most: attempts in this call. -> number of sent e-mails"""
    from . import checksel, marks
    publish(con, cfg)
    now = now or datetime.now()
    day = now.strftime("%Y-%m-%d")
    for r in con.execute("SELECT profile_id FROM reports WHERE active=1").fetchall():
        pid = r["profile_id"]
        s = settings(con, pid)
        if not due_at(s, now, last_day(con, pid, day)) or (pid and not checksel.profile(con, pid)) or \
                con.execute("SELECT 1 FROM report_log WHERE kind='weekly' AND profile_id=? AND day=?", (pid, day)).fetchone():
            continue
        if pid and now.hour < WAIT_UNTIL and con.execute(
                "SELECT 1 FROM jobs WHERE profile_id=? AND status IN ('queued','running')", (pid,)).fetchone():
            continue                                             # its scan is under way: the report shows the new result
        with con:
            con.execute("INSERT INTO report_log (profile_id, kind, day, status, recipients, created_by, created_at) VALUES (?,?,?,?,?,?,?)",
                        (pid, "weekly", day, "queued", json.dumps(s["recipients"]), "schedule", _now()))
    sent = tried = 0
    for j in con.execute("SELECT * FROM report_log WHERE status='queued' ORDER BY id LIMIT 20").fetchall():
        if j["next_try"] and j["next_try"] > _now():
            continue
        if tried >= most:
            break
        tried += 1
        test, pid = j["kind"] == "test", j["profile_id"]
        s, name, file, err, final = settings(con, pid), "Full scan" if not pid else f"profile {pid}", j["file"], "", True
        try:
            conf = mail_conf(cfg)
            if not conf:
                raise ReportError("mail is not set up in worker.yaml")
            to = addresses(json.loads(j["recipients"]), conf["domains"])
            if not test:                                         # what was changed since it was queued counts
                if not s["active"]:
                    raise ReportError("the report was switched off")
                now_to = {x.lower() for x in s["recipients"]}
                to = [x for x in to if x.lower() in now_to]
            if not to:
                raise ReportError("no recipient")
            if pid and not checksel.profile(con, pid):
                raise ReportError("the scan profile was deleted")
            b = build(pid, s["parts"])
            if not b:
                raise ReportError("no full scan imported yet – nothing to report")
            name = b["data"]["name"]
            if not test:
                file = b["store"](f"reports/{pid}-{j['day']}.html", b["html"])
            link = conf["url"] + (f"/archive/{file}" if not test else f"/reports/{pid}/preview") if conf["url"] else ""
            _SENT[:] = [t for t in _SENT if t > time.time() - 86400]
            if len(_SENT) >= MAX_PER_DAY:
                raise ReportError(f"at most {MAX_PER_DAY} e-mails in 24 hours")
            _SENT.append(time.time())
            final = False                                        # from here on a later attempt can help
            err = send(compose(b["data"], conf, to, b["html"], link, bool(s["attach"]), test, b["env"]), conf, to, root)
            state = "sent"
        except Exception as ex:  # noqa: BLE001 – a report must never stop the scans
            err, state = f"{'' if isinstance(ex, (ReportError, m365.SendError)) else type(ex).__name__ + ': '}{ex}"[:300], "failed"
            final = final or isinstance(ex, ReportError) or test or j["tries"] >= len(RETRY_MIN)
            if not final:
                state = "queued"
        nxt = (datetime.now(timezone.utc) + timedelta(minutes=RETRY_MIN[min(j["tries"], len(RETRY_MIN) - 1)])).isoformat(timespec="seconds") \
            if state == "queued" else None
        with con:
            con.execute("UPDATE report_log SET status=?, file=?, error=?, tries=tries+1, next_try=?, sent_at=? WHERE id=?",
                        (state, file, err or None, nxt, _now() if state == "sent" else None, j["id"]))
            if state != "queued":
                marks.audit(con, cfg, "worker", f"report.{state}", name, {"profile": pid, "test": test, "recipients": json.loads(j["recipients"]),
                                                                          "attach": bool(s["attach"]), "file": file, "error": err})
        log(f"[{'+' if state == 'sent' else '!'}] report {name}{' (test)' if test else ''}: "
            + (f"sent to {len(json.loads(j['recipients']))} recipient(s)" if state == "sent" else f"{'next attempt later' if state == 'queued' else 'not sent'} – {err}"))
        sent += state == "sent"
    return sent
