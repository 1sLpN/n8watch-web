"""Read-only web UI (delivery 1). Everything comes from the SQLite database – the app never reads
/var/lib/n8watch and never writes. Bind to 127.0.0.1; authentication follows in delivery 4 (Entra SSO
via Apache + mod_auth_openidc in front of the app)."""
from __future__ import annotations

import base64
import ipaddress
import os
import re
import json
import threading
from datetime import datetime, timedelta
from functools import lru_cache
from pathlib import Path
from urllib.parse import quote

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from jinja2 import Environment, FileSystemLoader, select_autoescape
from markupsafe import Markup, escape

from . import config, db, importer

HERE = Path(__file__).resolve().parent
STATUS_LABEL = {"OPEN": "Open", "REVIEW": "Review", "RESOLVED": "No finding", "INFO": "Info", "MANUAL": "Manual",
                "NOT_CHECKED": "Not checked", "ERROR": "Error", "OFF": "Off", "OFF_OPEN": "Off, was open"}
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
GROUP_COLOR = {"relay": "#57b8ff", "ad": "#b48cff", "plain": "#56e0bf", "surface": "#ffd23f"}
CELL = {"O": ("open", "open"), "P": ("review", "review"), "I": ("info", "info"), "B": ("ok", "not affected"),
        "N": ("unseen", "device not seen"), "X": ("nc", "not checked")}


def _parse(s):
    try:
        return datetime.fromisoformat(str(s)[:19])
    except ValueError:
        return None


def _dur(td) -> str:
    m = int(td.total_seconds() // 60)
    return f"{m // 60} h {m % 60:02d} m" if m >= 60 else f"{max(m, 1)} min"


def _dt(s: str, fmt: str = "%d %b %Y, %H:%M") -> str:
    """Timestamps with a time zone (audit log, import: UTC) are shown in local time; run times as recorded."""
    try:
        d = datetime.fromisoformat(str(s))
        if d.tzinfo is not None and d.utcoffset() is not None and d.utcoffset().total_seconds() == 0:
            d = d.astimezone()
        return d.strftime(fmt)
    except ValueError:
        try:
            return datetime.fromisoformat(str(s)[:19]).strftime(fmt)
        except ValueError:
            return str(s or "")


class BodyLimit:
    """Request bodies above the limit are refused with 413 before they are read (Content-Length or while streaming)."""
    def __init__(self, app, limit: int):
        self.app, self.limit = app, limit

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        cl = dict(scope.get("headers") or []).get(b"content-length")
        if cl is not None and (not cl.isdigit() or int(cl) > self.limit):
            return await PlainTextResponse("request too large", status_code=413)(scope, receive, send)
        seen = 0

        async def recv():
            nonlocal seen
            msg = await receive()
            if msg["type"] == "http.request":
                seen += len(msg.get("body", b""))
                if seen > self.limit:
                    raise HTTPException(413, "request too large")
            return msg
        return await self.app(scope, recv, send)


def logout_url(request) -> str:
    """mod_auth_openidc ends its session (and the Entra one) at the redirect URI with ?logout=<back to>."""
    return "/oauth2/callback?logout=" + quote(f"https://{request.url.hostname}/", safe="")


def create_app(cfg: dict) -> FastAPI:
    import secrets
    import time
    from . import marks as M
    from . import retired as R
    try:
        db.connect(cfg["db"]).close()                   # schema migrations (delivery 2: marks, audit)
    except (OSError, PermissionError) as ex:
        raise SystemExit(f"[-] database not writable: {cfg['db']} ({ex}) – run the import once with sudo, it hands the file over")
    con = db.Reader(cfg["db"])                          # all reads, one connection per thread
    _w = threading.local()

    def wcon():
        """Separate read-write connection, only for marks and the audit log; one per thread, so transactions never mix."""
        if not hasattr(_w, "c"):
            _w.c = db.connect(cfg["db"])
        return _w.c
    from . import auth as A
    mode = str(cfg.get("auth") or "local")
    if mode not in ("local", "entra", "signin"):
        raise SystemExit(f"[-] auth: {mode} – allowed: local, signin (entra = signin with Entra ID only)")
    si = cfg.get("signin") or {}
    use_entra = mode == "entra" or (mode == "signin" and bool(si.get("entra")))
    use_accounts = mode == "signin" and bool(si.get("accounts"))
    if mode == "signin" and not (use_entra or use_accounts):
        raise SystemExit("[-] auth: signin needs signin.entra and/or signin.accounts")
    verifier = None
    if use_entra:
        ec = cfg.get("entra") or {}
        try:
            verifier = cfg.get("_verifier") or A.EntraVerifier(ec.get("tenant_id"), ec.get("client_id"))
        except ValueError as ex:
            raise SystemExit(f"[-] {ex}")
    local_ident = A.local_identity(cfg)
    from . import accounts as AC
    acct_store = AC.store_path(cfg)
    OPEN = ("/login", "/logo.png", "/favicon.ico")  # reachable without signing in
    _su = str(cfg.get("source_url") or "")
    SOURCE_URL = _su if re.fullmatch(r"https?://[^\s\"'<>]+", _su) else ""   # AGPL-3.0 §13 note at the page bottom
    VERSION = config.version()                       # shown to signed-in users only, never on the sign-in page
    _bd = config.build()
    FOOTER = VERSION + (f" · build {_bd}" if VERSION and _bd else "")
    LEVEL = {"viewer": 1, "analyst": 2, "operator": 3}
    secure_cookies = mode != "local"
    # AUD-011: the CSRF cookie is __Host- (Secure, no Domain, path /) and bound to the sign-in: token = random part +
    # HMAC(process key, binding + random part); binding = local session / Entra identity / "anon". A new sign-in or a
    # sign-out changes the binding, so the old token stops working and a new one is issued (rotation).
    CSRF = "__Host-n8csrf" if secure_cookies else "n8csrf"
    _csrf_key = secrets.token_bytes(32)

    def _binding(request) -> str:
        ident = getattr(request.state, "ident", None)
        if ident is None or not ident.level:
            return "anon"
        if "local-account" in ident.roles:
            return "acct:" + AC._sid(request.cookies.get(AC.COOKIE, ""))
        return "id:" + ident.uid + ":" + (ident.session or "")      # this sign-in, not only this person

    def _csrf_mac(bind: str, rnd: str) -> str:
        import hmac as _h
        return _h.new(_csrf_key, f"{bind}|{rnd}".encode(), "sha256").hexdigest()[:32]

    def csrf_ok(request, tok: str) -> bool:
        import hmac as _h
        if not isinstance(tok, str) or tok.count(".") != 1 or len(tok) > 100 or not tok.isascii():
            return False
        rnd, mac = tok.split(".")
        return bool(rnd) and _h.compare_digest(mac, _csrf_mac(_binding(request), rnd))

    def csrf_token(request) -> str:
        tok = request.cookies.get(CSRF) or ""
        if csrf_ok(request, tok):
            return tok
        rnd = secrets.token_urlsafe(18)
        return f"{rnd}.{_csrf_mac(_binding(request), rnd)}"

    def set_csrf(resp, tok: str) -> None:
        resp.set_cookie(CSRF, tok, httponly=True, samesite="strict", path="/", secure=secure_cookies)

    def flash_mac(msg: str, err: str) -> str:
        import hmac as _h
        return _h.new(_csrf_key, f"flash|{len(msg)}|{msg}|{err}".encode(), "sha256").hexdigest()[:32]

    def flash(request) -> dict:
        """Message of the last action. It travels in the address, so only one this console wrote itself is shown."""
        import hmac as _h
        msg, err, k_ = (request.query_params.get(x, "") for x in ("msg", "err", "k"))
        ok = k_.isascii() and _h.compare_digest(k_, flash_mac(msg, err))
        return {"msg": msg[:300], "err": err[:300]} if ok else {"msg": "", "err": ""}

    _signins: dict = {}
    _signins_lock = threading.Lock()

    def note_signin(ident) -> None:
        """Every Microsoft sign-in is in the audit log once – whichever page comes first after it."""
        with _signins_lock:
            if not ident.session or ident.session in _signins:
                return
            if len(_signins) > 5000:
                for x in sorted(_signins, key=_signins.get)[:2500]:
                    del _signins[x]
            with wcon() as c:
                if c.execute("INSERT OR IGNORE INTO seen_signins VALUES (?,?)", (ident.session, int(time.time()))).rowcount:
                    c.execute("DELETE FROM seen_signins WHERE at<?", (int(time.time()) - 7 * 86400,))
                    M.audit(c, cfg, ident.uid, "signin", ident.uid, {"method": "Entra ID", "name": ident.name, "role": ident.role})
            _signins[ident.session] = time.time()

    _seen_ids: dict = {}

    def remember_identity(ident) -> None:
        """AUD-010: keep the display name for the stable ID (at most every 10 min per identity)."""
        if not ident.level or ident.uid == ident.name or time.time() - _seen_ids.get(ident.uid, 0) < 600:
            return
        _seen_ids[ident.uid] = time.time()
        try:
            with wcon() as c:
                c.execute("INSERT INTO identities (uid, display, last_seen) VALUES (?,?,?) ON CONFLICT(uid) DO "
                          "UPDATE SET display=excluded.display, last_seen=excluded.last_seen",
                          (ident.uid, ident.name, M._now()))
        except Exception:  # noqa: BLE001 – a display name must never stop a request
            _seen_ids.pop(ident.uid, None)

    def person(uid) -> str:
        u = str(uid or "")
        if not u.startswith("entra:"):
            return u
        r_ = con.execute("SELECT display FROM identities WHERE uid=?", (u,)).fetchone()
        return r_["display"] if r_ else u
    trusted = list(cfg.get("trusted_proxies") or ["loopback"])
    cat = config.catalog(cfg)
    import changes  # noqa: E402  (n8watch)
    import history  # noqa: E402  (n8watch)
    import selection as S  # noqa: E402  (n8watch – which checks run)
    from . import checksel as CS
    from . import reports as RP
    from .hosts import flags as host_flags
    from . import views as V
    import evidence  # noqa: E402  (n8watch – what a tool or the directory answered for one entry)
    import report   # noqa: E402  (n8watch – why() explains each affected entry from the raw data)

    import inspect
    if "live" not in inspect.signature(report.render).parameters:
        raise SystemExit(f"[-] the n8watch checkout in {cfg['n8watch_dir']} is too old for n8watch-web "
                         "(report.render without live mode) – update n8watch first")
    titles = {f["id"]: f.get("title", f["id"]) for f in cat["findings"]}
    order = [f["id"] for f in cat["findings"]]
    miti_of: dict = {}
    for mid, m in (cat["mitigations"] or {}).items():
        for fid in m.get("findings") or []:
            miti_of.setdefault(fid, []).append(mid)

    env = Environment(loader=FileSystemLoader(HERE / "templates"), autoescape=select_autoescape(["html"]),
                      trim_blocks=True, lstrip_blocks=True)
    env.filters.update(dt=_dt, day=lambda s: _dt(s, "%d %b %Y"), short=lambda s: _dt(s, "%d %b"),
                       key=lambda k: quote(k, safe=""), status=lambda s: STATUS_LABEL.get(s or "", s or "–"),
                       devlabel=lambda k: k.split(":", 1)[-1])
    env.globals.update(titles=titles, CELL=CELL, GROUP_COLOR=GROUP_COLOR,
                       SCHED_LABEL={"discovery": "Discovery", "full": "Full scan", "report": "Weekly report"})
    # menu: (key, label, address) or (label, [(key, label, address, what it is for)])
    env.globals["NAV"] = [
        ("now", "Current state", "/"),
        ("Results", [("findings", "Findings", "/findings", "All checks and what they found"),
                     ("devices", "Hosts", "/devices", "Devices and their open findings"),
                     ("fixes", "Fixes", "/fixes", "Measures and their status")]),
        ("Scans", [("scans", "Run and schedule", "/scans", "Start a scan, queue, last scans"),
                   ("checks", "Active checks", "/checks", "Which checks run at all"),
                   ("profiles", "Scan profiles", "/profiles", "Your own selection for single scans")]),
        ("History", [("trend", "Runs & trend", "/trend", "How the score develops"),
                     ("archive", "Archive", "/archive", "Weekly snapshots as HTML")]),
        ("audit", "Audit", "/audit")]
    env.filters['person'] = lambda u: person(u)

    async def signed_in(request: Request):
        """Second check, independent of the middleware: every page needs a signed-in user (viewer or higher), except
        the routes that are open by name."""
        if getattr(request.scope.get("route"), "path", None) not in OPEN + ("/oauth2/login", "/logout"):
            request.state.ident.require("view")

    app = FastAPI(title="n8watch-web", docs_url=None, redoc_url=None, openapi_url=None, dependencies=[Depends(signed_in)])
    # only requests for the configured host names (no DNS rebinding, no foreign Host headers)
    from starlette.middleware.trustedhost import TrustedHostMiddleware
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=list(cfg.get("allowed_hosts") or ["127.0.0.1", "localhost", "::1"]))
    app.add_middleware(BodyLimit, limit=int(cfg.get("max_body_kb") or 256) * 1024)
    app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")

    @app.middleware("http")
    async def authenticate(request: Request, call_next):
        """Sign-in (auth signin/entra): Apache passes the Entra ID token as Bearer (verified here), or the browser
        brings the session cookie of a local account. Nothing else counts; everyone else gets the sign-in page."""
        if mode == "local":
            request.state.ident = local_ident
            return await call_next(request)
        from starlette.concurrency import run_in_threadpool
        from fastapi.responses import RedirectResponse
        if not A.from_proxy(request.client.host if request.client else None, trusted):
            return HTMLResponse("<h1>403</h1><p>Only reachable through the sign-in proxy.</p>", status_code=403)
        ident = None
        tok = A.bearer(request.headers)
        if use_entra and tok:
            try:
                ident = await run_in_threadpool(verifier.identity, tok)
            except A.AuthError:
                ident = None                          # expired or foreign token: treat as not signed in
            except A.Forbidden as ex:
                return HTMLResponse(f"<h1>403</h1><p>{escape(str(ex))}</p>"
                                    f'<p><a href="{escape(logout_url(request))}">Sign out</a></p>', status_code=403)
            if ident is not None and ident.session and con.execute(
                    "SELECT 1 FROM revoked_sessions WHERE session=? AND until>=?", (ident.session, int(time.time()))).fetchone():
                ident = None                          # signed out: this sign-in's token no longer counts
        if ident is None and use_accounts:
            # the job log is fetched by the page itself: an open page alone does not keep a session alive
            polling = bool(re.fullmatch(r"/scans/\d+/log", request.scope["path"]))
            hit = await run_in_threadpool(AC.session_user, acct_store, request.cookies.get(AC.COOKIE, ""), None, not polling)
            if hit:
                ident = A.Identity(f"local:{hit[0]}", LEVEL.get(hit[1], 1), ["local-account"])
        if ident is None:
            # the path the router uses – request.url is built from the Host header, which the client controls
            path = request.scope["path"]
            if path in OPEN or path.startswith("/static/") or (use_entra and path == "/oauth2/login"):
                ident = A.Identity("", 0, ["anonymous"])
            elif request.method in ("GET", "HEAD"):
                nxt = path + (f"?{request.url.query}" if request.url.query else "")
                from urllib.parse import urlencode
                return RedirectResponse("/login" + ("" if nxt == "/" else "?" + urlencode({"next": nxt})), status_code=303)
            else:
                return HTMLResponse('<h1>Not signed in</h1><p><a href="/login">Sign in</a></p>', status_code=401)
        request.state.ident = ident
        if ident.uid.startswith("entra:"):
            await run_in_threadpool(remember_identity, ident)
            await run_in_threadpool(note_signin, ident)
        return await call_next(request)

    @app.exception_handler(A.Forbidden)
    async def forbidden(request: Request, ex: A.Forbidden):
        return HTMLResponse(f"<h1>403</h1><p>{escape(str(ex))}</p><p><a href=\"/\">Back</a></p>", status_code=403)

    def who(request: Request, what: str) -> str:
        return request.state.ident.require(what)

    @app.middleware("http")
    async def headers(request: Request, call_next):
        resp = await call_next(request)
        nonce = resp.headers.get("X-Report-Nonce")
        if nonce:
            del resp.headers["X-Report-Nonce"]
        script = f"'nonce-{nonce}'" if nonce else "'self'"
        resp.headers.update({
            "Content-Security-Policy": f"default-src 'self'; script-src {script}; style-src 'self' 'unsafe-inline'; "
                                       "img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
                                       # sign-out is a form; its redirects end at Microsoft
                                       + (" https://login.microsoftonline.com" if use_entra else ""),
            "X-Content-Type-Options": "nosniff", "Referrer-Policy": "same-origin", "X-Frame-Options": "DENY",
            "Cache-Control": "no-store"})
        return resp

    # ---- data helpers ---------------------------------------------------------------------------
    def q(sql, *a):
        return con.execute(sql, a).fetchall()

    def meta(k, default=None):
        r = con.execute("SELECT value FROM meta WHERE key=?", (k,)).fetchone()
        return json.loads(r["value"]) if r else default

    profiles = list(cfg.get("profiles") or ["full"])
    pin = ",".join("?" * len(profiles))

    def runs(limit=None):
        sql = f"SELECT id, profile, started, n_hosts, exposure, band, cov_checked, cov_total, n_open, n_review, score " \
              f"FROM runs WHERE profile IN ({pin}) ORDER BY started DESC, id DESC"
        rows = con.execute(sql + (f" LIMIT {int(limit)}" if limit else ""), profiles).fetchall()
        return [dict(r, score=json.loads(r["score"] or "{}")) for r in rows]

    def run_row(rid):
        r = con.execute("SELECT id, profile, started, finished, scanner, n_hosts, exposure, band, cov_checked, cov_total,"
                        " n_open, n_review, score, imported_at FROM runs WHERE id=?", (rid,)).fetchone()
        if not r:
            raise HTTPException(404, "run not found")
        return dict(r, score=json.loads(r["score"] or "{}"))

    @lru_cache(maxsize=16)
    def run_data(rid, _sha):
        r = con.execute("SELECT blob FROM runs WHERE id=?", (rid,)).fetchone()
        return {**importer.load_blob(r["blob"]), "_run": rid} if r else None

    @lru_cache(maxsize=16)
    def evidence_of(rid, _sha):
        return evidence.Evidence(run_data(rid, _sha))

    def data(rid):
        s = con.execute("SELECT sha256 FROM runs WHERE id=?", (rid,)).fetchone()
        return run_data(rid, s["sha256"]) if s else None

    def latest(rid=None):
        if rid:
            return run_row(rid)
        rs = runs(1)
        return rs[0] if rs else None

    def previous(r):
        p = con.execute("SELECT id FROM runs WHERE profile=? AND (started<? OR (started=? AND id<?)) "
                        "ORDER BY started DESC, id DESC LIMIT 1", (r["profile"], r["started"], r["started"], r["id"])).fetchone()
        return p["id"] if p else None

    def older(r, n):
        return [x["id"] for x in q("SELECT id FROM runs WHERE profile=? AND (started<? OR (started=? AND id<?)) "
                                   "ORDER BY started DESC, id DESC LIMIT ?", r["profile"], r["started"], r["started"], r["id"], n)][::-1]

    def compare(r):
        p = previous(r)
        if not p:
            return None
        hist = [data(x) for x in older(r, 5)[:-1]]
        return changes.compare(data(r["id"]), data(p), hist)

    def hist(r, n=8):
        return history.build([data(x) for x in older(r, n - 1)] + [data(r["id"])], n)

    def findings(rid):
        fs = {f["fid"]: dict(f) for f in q("SELECT * FROM findings WHERE run_id=?", rid)}
        for f in (data(rid) or {}).get("findings", []):
            if f.get("off") and f["id"] in fs:
                fs[f["id"]]["status"] = S.shown(f)
        ids = order + sorted(set(fs) - set(order))
        return [dict(fs.get(i) or {"fid": i, "status": None, "n_affected": 0, "points": 0}, title=titles.get(i, i))
                for i in ids]

    def render(name, request, status_code=200, **ctx):
        last = meta("last_import")
        token = csrf_token(request)
        html = env.get_template(name).render(request=request, nav=ctx.pop("nav", ""), last_import=last,
                                             project=meta("project", ""), csrf=token, me=request.state.ident.name,
                                             ident=request.state.ident, sso=mode != "local", logout=logout_url(request), today=M.today(),
                                             max_days=cfg.get("max_accept_days") or 365, source_url=SOURCE_URL,
                                             version=FOOTER, flash=flash(request), **ctx)
        resp = HTMLResponse(html, status_code=status_code)
        set_csrf(resp, token)
        return resp

    def empty(request):
        return render("empty.html", request, runs_dir=meta("runs_dir", ""))

    # ---- pages --------------------------------------------------------------------------------
    @app.get("/healthz", response_class=PlainTextResponse)
    def healthz():
        h = siem_health()
        if h["state"] == "failing":
            return f"ok · SIEM forwarding failing: {h.get('last_error', '?')}"
        return "ok · SIEM forwarding NOT_VERIFIED (no successful transfer yet)" if h["state"] == "not_verified" else "ok"

    def siem_health() -> dict:
        import siem  # n8watch
        return siem.health(cfg.get("siem"), Path(cfg["db"]).parent / "siem-spool.jsonl")

    from . import jobs as J

    def recheck_url(targets, fids, note):
        from urllib.parse import urlencode
        st = J.steps_for(fids)
        st = [x for x in st if x in (cfg.get("scan_steps") or [])]
        if not targets or not st:
            return ""
        return "/scans?" + urlencode({"t": ",".join(targets), "s": ",".join(st), "note": note})

    # ---- report pages (rendered by n8watch itself, so they look exactly like the HTML report) ----------------
    def nav_html(active):
        return str(env.get_template("nav.html").render(nav=active))

    def report_cfg():
        st = importer.status_file(cfg["db"])
        return {"scoring": meta("scoring", {}) or {}, "mitigations_status": str(st) if st.exists() else ""}

    def inventory_for(rid, d):
        inv = {}
        for r in q("SELECT h.ip, d.first_seen, d.first_run, d.ips FROM run_hosts h JOIN devices d ON d.key=h.device "
                   "WHERE h.run_id=?", rid):
            inv[r["ip"]] = {"first": r["first_seen"], "new": r["first_run"] == rid,
                            "other_ips": [x for x in json.loads(r["ips"] or "[]") if x != r["ip"]]}
        return inv

    def report_html(html, scripts=()):
        import secrets
        nonce = secrets.token_urlsafe(16)
        html = html.replace("<script>", f'<script nonce="{nonce}">')
        # same menu as every other page: hide the report's own jump links
        if '<nav class="nav" aria-label="Main">' in html:
            html = html.replace("</head>", '<style>.topbar .nav:not([aria-label]){display:none}.topbar .nav[aria-label]{display:flex!important}'
                                '</style><link rel="stylesheet" href="/static/nav.css"></head>', 1)
            html = html.replace("</body>", f'<script nonce="{nonce}" src="/static/nav.js"></script></body>', 1)
        if scripts:
            html = "".join([html[:(cut := html.rindex("</body>"))], *(f'<script nonce="{nonce}" src="{x}"></script>' for x in scripts), html[cut:]])
        resp = HTMLResponse(html)
        resp.headers["X-Report-Nonce"] = nonce            # picked up by the header middleware
        return resp

    def full_runs():
        return [r["id"] for r in q("SELECT id FROM runs WHERE profile='full' ORDER BY started, id")]

    def rechecks_after(started):
        return [r["id"] for r in q("SELECT id FROM runs WHERE profile='test' AND started>? ORDER BY started, id", started)]

    def current_key():
        fr = full_runs()
        if not fr:
            return None
        base = con.execute("SELECT id, started, sha256 FROM runs WHERE id=?", (fr[-1],)).fetchone()
        rcs = rechecks_after(base["started"])
        shas = tuple(con.execute("SELECT sha256 FROM runs WHERE id=?", (x,)).fetchone()[0] for x in rcs)
        ms = tuple(con.execute("SELECT COUNT(*), MAX(id), MAX(revoked_at), COUNT(revoked_at) FROM marks").fetchone())
        return (base["id"], tuple(rcs), base["sha256"], shas, ms, M.today(), R.signature(con), meta("import_id") or meta("last_import"),
                CS.signature(con) + json.dumps(CS.core_checks(con), sort_keys=True))

    @lru_cache(maxsize=4)
    def _selection(_sig, last_id):
        return CS.state(con, order, data(last_id) if last_id else None)

    def selection_now():
        """Base selection as saved: which checks are active, what is off and why."""
        k_ = current_key()
        return _selection(k_[8] if k_ else CS.signature(con) + str(CS.core_checks(con)), k_[0] if k_ else None)

    def was_open(sel):
        """{finding: {status, n, as_of}} – last result of the checks that are switched off."""
        out = {}
        for fid, o in sel["off"].items():
            r_ = sel["rows"].get(fid)
            if o["src"] == "console" and r_ and r_["was"]:
                out[fid] = json.loads(r_["was"])
                continue
            x = con.execute("SELECT f.status, f.n_affected, r.started FROM findings f JOIN runs r ON r.id=f.run_id WHERE f.fid=? "
                            "AND r.profile='full' AND f.status IN ('OPEN','REVIEW','RESOLVED','INFO') ORDER BY r.started DESC LIMIT 1",
                            (fid,)).fetchone()
            if x:
                out[fid] = {"status": x["status"], "n": x["n_affected"], "as_of": x["started"]}
        return out

    @lru_cache(maxsize=16)
    def known_state(sid, upto, _imp):
        """Last known state from a full run: the run plus its re-checks before `upto` (merged)."""
        from . import state
        f = run_row(sid)
        rcs = [r["id"] for r in q("SELECT id FROM runs WHERE profile='test' AND started>? AND started<? ORDER BY started, id",
                                  f["started"], upto)]
        fr = full_runs()
        return state.fill_off(state.merge(data(sid), [data(x) for x in rcs], cat["findings"])["data"],
                              (data(x) for x in reversed(fr[:fr.index(sid)][-26:])))

    @lru_cache(maxsize=4)
    def carried_base(base_id, _rsig, _imp):
        """Base run + the last known state of the devices it did not reach (not retired)."""
        import changes  # n8watch
        from . import state
        b = run_row(base_id)
        present = state.device_keys(data(base_id))
        gone = set(R.active(con))
        lastfull, since = {}, {}
        for r in q("SELECT h.device, r.id, r.profile, r.started FROM run_hosts h JOIN runs r ON r.id=h.run_id "
                   "WHERE r.started<? ORDER BY r.started, r.id", b["started"]):
            if r["profile"] == "full":
                lastfull[r["device"]] = r["id"]
            since[r["device"]] = r["started"]
        missing = {k: {"state": sid, "since": since[k]} for k, sid in lastfull.items() if k not in present and k not in gone}
        partial = state.unchecked(data(base_id), lastfull, gone)       # AUD-001: answered, but not covered
        ad = {}                                                        # AUD-001: base run without the AD data
        for fid_ in ("NWATCH-038", *changes.SYSVOL_FIDS):
            want = changes.unread(data(base_id), fid_) if changes.ad_checked(data(base_id), fid_) else None      # None: everything
            if want == []:
                continue
            fr = full_runs()
            found = {r["device"] for r in q("SELECT DISTINCT device FROM affected WHERE fid=? AND device LIKE 'x:%'", fid_)}
            for x in reversed(fr[:fr.index(base_id)]):
                if want is not None:                               # only files in which something was found before
                    want = [w for w in want if any(changes.in_paths(d_, [w]) and " – not read" not in d_ for d_ in found)]
                if want == []:
                    break
                st_ = known_state(x, b["started"], _imp) if fid_ in changes.SYSVOL_FIDS else data(x)
                if not changes.ad_checked(st_, fid_):
                    continue
                out_ = changes.unread(st_, fid_)
                ad.setdefault(fid_, []).append((x, want, out_))
                want = [u for u in out_ if want is None or changes.in_paths(u, want)] + [w for w in want or [] if changes.in_paths(w, out_) and w not in out_]
        states = {sid: known_state(sid, b["started"], _imp)
                  for sid in {v["state"] for v in missing.values()} | {v["state"] for v in partial.values()} | {x[0] for xs in ad.values() for x in xs}}
        return state.carry(data(base_id), missing, states, cat["findings"], partial, ad)

    def carry_notes(m, carried):
        out: dict = {}
        for (fid, _e), k in m["ckey"].items():
            c = carried.get(k)
            if not c:
                continue
            t = f"◌ {k.split(':', 1)[1]} not seen since {_dt(c['since'], '%d %b')} – last known state counts"
            if t not in out.setdefault(fid, []):
                out[fid].append(t)
        return out

    @lru_cache(maxsize=4)
    def current(key):
        """Merged current state + score + host view, cached per (base run, re-checks, marks, retirements)."""
        import scoring  # n8watch
        from . import hosts, state
        cb = carried_base(key[0], key[6], key[7])
        m = state.merge(cb["data"], [data(x) for x in key[1]], cat["findings"], ["re-check"] * len(key[1]), ckey=cb["ckey"])
        reached = {k for k in m["ckey"].values()}
        m["carried"] = {k: v for k, v in cb["carried"].items() if k in reached}
        m["cnotes"] = carry_notes(m, m["carried"])
        R.strip(m["data"], R.active(con), m["ckey"])             # removed in the console (also when seen now)
        sel = selection_now()                                    # switched-off checks: "off", never fixed, no points
        was = was_open(sel)
        m["data"] = CS.mask(m["data"], sel, was)
        m["ckey"] = {fk: v for fk, v in m["ckey"].items() if fk[0] not in sel["off"]}
        m["carried"] = {k_: v for k_, v in m["carried"].items() if k_ in set(m["ckey"].values())}
        act = M.active(con)
        eff, notes, mcnt = M.apply(m["data"], act, m["ckey"])
        sc = scoring.score(eff.get("findings", []), {"findings": cat["findings"]}, report_cfg())
        sc_raw = scoring.score(m["data"].get("findings", []), {"findings": cat["findings"]}, report_cfg())
        ret = R.active(con)
        H = hosts.build(m, sc_raw, q("SELECT * FROM devices"), titles, M.finder(act), ret, int(cfg.get("long_unseen_days") or 30))
        return {"m": m, "sc": sc, "hosts": H, "eff": eff, "notes": notes, "mcnt": mcnt, "marks": act, "retired": ret,
                "carried_data": cb["data"], "sel": sel}

    @lru_cache(maxsize=4)
    def previous_state(key):
        """The current state as it was right before the latest full run (previous full run + its re-checks, carried) –
        the reference for Δ, so devices that were just switched off do not show up as fixed."""
        from . import state
        fr = full_runs()
        i = fr.index(key[0])
        if not i:
            return None
        pid = fr[i - 1]
        cb = carried_base(pid, key[6], key[7])
        rcs = [r["id"] for r in q("SELECT id FROM runs WHERE profile='test' AND started>? AND started<? ORDER BY started, id",
                                  run_row(pid)["started"], run_row(key[0])["started"])]
        m = state.merge(cb["data"], [data(x) for x in rcs], cat["findings"], ckey=cb["ckey"])
        sel = selection_now()
        eff, _n, _c = M.apply(CS.mask(m["data"], sel, was_open(sel)), M.active(con), m["ckey"])
        return {"f": {f["id"]: f for f in eff.get("findings", [])}, "data": eff}

    @lru_cache(maxsize=8)
    def now_html(key, static=False, view=""):
        """view: JSON {name, scope, ids, nets, blocks} – the page filtered and arranged by a view (views.py)."""
        import copy
        base_id, rc_ids = key[0], list(key[1])
        base = data(base_id)
        rcs = [data(x) for x in rc_ids]
        cs = current(key)
        m = cs["m"]
        cur = copy.copy(cs["eff"])
        cur["inventory"] = inventory_for(base_id, cur)
        fr = full_runs()
        hist = [data(x) for x in fr[:fr.index(base_id)][-4:]]
        labels = []
        for x, ev in zip(rc_ids, m["events"]):
            labels.append(f"{ev['when']} ({len(ev['reached'])}/{len(ev['targets']) or len(ev['reached'])} reached)")
        rc = {fid: M.compact(list(m["rc"].get(fid, [])) + list(m["cnotes"].get(fid, [])) + list(cs["notes"].get(fid, [])))
              for fid in set(m["rc"]) | set(m["cnotes"]) | set(cs["notes"])}
        live = {"as_of": m["as_of"], "base": base.get("started"), "rechecks": labels, "rc": rc, "nav": "" if static else nav_html("now"),
                "version": "" if static else FOOTER,
                "prev_label": f"Full run {_dt(base.get('started'), '%d %b %H:%M')}"}
        if view:
            v_ = json.loads(view)
            live["view"] = {**v_, "nets": [ipaddress.ip_network(x) for x in v_["nets"]], "all_url": "/?v=all"}
        if not static:                                   # the console knows every device, also those not seen now or removed
            live["hosts"] = [{**h, "flags": host_flags(h, base_id)} for h in cs["hosts"].values()]
            live["long_days"] = int(cfg.get("long_unseen_days") or 30)
        ref = cs["carried_data"]                         # compare with the base run incl. the carried entries
        return report.render(cur, {"findings": cat["findings"]}, ref, [ref] + rcs, report_cfg(),
                             title="Current state – latest result per device and check", history=hist, live=live)

    # ---- own views of the current state ----------------------------------------------------------------------
    def sev_of():
        import scoring  # n8watch
        return {f["id"]: scoring.meta(f)[1] for f in cat["findings"]}

    def known_nets(k) -> list[tuple]:
        """Networks (/24) with devices in the current state -> [(network, hosts)]"""
        n: dict = {}
        for ip in current(k)["eff"].get("hosts", {}):
            try:
                net = ipaddress.ip_network(f"{ip}/24", strict=False)
            except ValueError:
                continue
            n[net] = n.get(net, 0) + 1
        return [(str(x), c) for x, c in sorted(n.items())]

    def view_page(request, k, cur_=None, form=None, new=False, err="", status_code=200):
        """The current state through a view. cur_: saved view, None = everything; form: the edit panel is open with this draft."""
        ident = request.state.ident
        profs = {p["id"]: p for p in CS.profiles(con)}
        shown = form or cur_
        vjson = ""
        if shown:
            sp = shown["spec"]
            ids, scope_ = V.resolve(sp, order, sev_of(), profs)
            vjson = json.dumps({"name": shown["name"] or "New view", "scope": scope_, "ids": sorted(ids), "nets": sp["nets"],
                                "blocks": [b for b in sp["order"] if b in sp["show"]]})
        html = now_html(k, False, vjson)
        token = csrf_token(request)
        nets = known_nets(k) if form else []
        ctx = dict(csrf=token, views=V.visible(con, ident.uid), cur=cur_, form=form, new=new, err=err, start=V.start(con, ident.uid),
                   me=ident.uid, analyst=ident.can("mark"), can_edit=bool(cur_) and V.may_change(cur_, ident.uid, ident.can("mark")),
                   topics=S.TOPICS, profs=list(profs.values()), nets=nets, more_nets=[x for x in (form or {"spec": {"nets": []}})["spec"]["nets"]
                                                                                     if x not in {n[0] for n in nets}],
                   blocks=dict(report.VIEW_BLOCKS), msg=flash(request)["msg"], qerr=flash(request)["err"])
        bar = env.get_template("viewbar.html").render(**ctx)
        if form:
            html = html.replace("<main>", f'<main class="wide">{bar}<div class="vrow"><div class="vmain">', 1)
            head, tail = html.rsplit("</main>", 1)
            html = head + "</div>" + env.get_template("viewedit.html").render(**ctx) + "</div></main>" + tail
        else:
            html = html.replace("<main>", "<main>" + bar, 1)
        html = html.replace("</head>", '<link rel="stylesheet" href="/static/views.css"><link rel="stylesheet" href="/static/window.css"></head>', 1)
        if shown and shown["spec"]["nets"]:                      # the large window shows the networks of the view, like the page
            html = html.replace("<main", f'<main data-nets="{escape(" ".join(shown["spec"]["nets"]))}"', 1)
        resp = report_html(html, ["/static/views.js", "/static/window.js"])
        resp.status_code = status_code
        set_csrf(resp, token)
        return resp

    @app.get("/", response_class=HTMLResponse)
    def now_page(request: Request, v: str = "", edit: int = 0):
        k = current_key()
        if not k:
            return empty(request)
        uid = request.state.ident.uid
        if v == "new":
            draft = {"name": "", "shared": 0, "spec": V.clean({})}
            if edit:
                draft = view_draft(request)
            return view_page(request, k, None, draft, new=True)
        if v and v != "all":
            cur_ = V.get(con, uid, V.number(v))
            if not cur_:
                raise HTTPException(404, "view not found")
        else:
            cur_ = None if v == "all" else V.get(con, uid, V.start(con, uid))
        if edit and cur_ and V.may_change(cur_, uid, request.state.ident.can("mark")):
            return view_page(request, k, cur_, view_draft(request) if edit == 2 else {**cur_, "start": V.start(con, uid) == cur_["id"]})
        return view_page(request, k, cur_)

    def view_draft(request, form=None, lists=None) -> dict:
        """What is entered in the edit panel right now (preview, nothing is saved)."""
        if form is None:
            qp = request.query_params
            lists = {x: qp.getlist(x) for x in qp}
            form = {x: v_[0] for x, v_ in lists.items()}
        return {"name": V._clean(form.get("name"), 60), "shared": int(form.get("who") == "all"), "start": bool(form.get("start")),
                "spec": V.from_form(form, lists), "src": form.get("src")}

    @app.post("/views")
    async def view_save(request: Request):
        form = await _form(request)
        ident = request.state.ident
        user = who(request, "view")
        vid = V.number(form.get("id")) or None
        from starlette.concurrency import run_in_threadpool        # other requests go on meanwhile
        try:
            new_ = await run_in_threadpool(V.save, wcon(), cfg, user, ident.can("mark"), form, request.state.form_lists, vid)
        except V.ViewError as ex:                                    # keep what was entered
            k = current_key()
            if not k:
                raise HTTPException(400, str(ex)) from ex
            err_ = str(ex)
            return await run_in_threadpool(lambda: view_page(request, k, V.get(con, user, vid) if vid else None, view_draft(
                request, form, request.state.form_lists), new=vid is None, err=err_, status_code=400))
        return _back({"back": f"/?v={new_}"}, msg="view saved")

    @app.post("/views/start")
    async def view_start(request: Request):
        """Which view opens first for this person (0 = everything)."""
        form = await _form(request)
        user = who(request, "view")
        vid = V.number(form.get("id"))
        if vid and not V.get(con, user, vid):
            raise HTTPException(404, "view not found")
        V.set_start(wcon(), user, vid)
        return _back({"back": f"/?v={vid or 'all'}"}, msg="opens first for you from now on")

    @app.post("/views/{vid}/delete")
    async def view_delete(request: Request, vid: int):
        await _form(request)
        try:
            name = V.delete(wcon(), cfg, who(request, "view"), request.state.ident.can("mark"), vid)
        except V.ViewError as ex:
            return _back({"back": "/?v=all"}, err=str(ex))
        return _back({"back": "/?v=all"}, msg=f"view {name} deleted – no finding was changed")

    @app.get("/report/{rid}", response_class=HTMLResponse)
    def report_page(rid: str):
        r = run_row(rid)
        d = data(rid)
        same = [x["id"] for x in q("SELECT id FROM runs WHERE profile=? ORDER BY started, id", r["profile"])]
        i = same.index(rid)
        prev = data(same[i - 1]) if i and r["profile"] != "test" else None
        hist = [data(x) for x in same[max(0, i - 5):max(0, i - 1)]] if prev else []
        d = dict(d, inventory=inventory_for(rid, d))
        html = report.render(d, {"findings": cat["findings"]}, prev, [d], report_cfg(),
                             title=("Re-check " if r["profile"] == "test" else "Run ") + rid, history=hist,
                             live={"nav": nav_html("trend"), "version": FOOTER})
        return report_html(html)

    # ---- HTML archive: one self-contained file per full run + a weekly snapshot of the current state ----------
    adir = Path(cfg["db"]).parent / "archive"
    ANAME = re.compile(r"^(weekly/\d{4}-W\d{2}|runs/[0-9A-Za-z_.-]+|reports/\d{1,9}-\d{4}-\d{2}-\d{2})\.html$")

    def run_report_static(rid):
        r = run_row(rid)
        d = data(rid)
        same = [x["id"] for x in q("SELECT id FROM runs WHERE profile='full' ORDER BY started, id")]
        i = same.index(rid)
        prev = data(same[i - 1]) if i else None
        hist = [data(x) for x in same[max(0, i - 5):max(0, i - 1)]] if prev else []
        d = dict(d, inventory=inventory_for(rid, d))
        return report.render(d, {"findings": cat["findings"]}, prev, [d], report_cfg(), title="Run " + rid, history=hist)

    def _write(path: Path, html: str) -> None:
        for d_ in (adir, path.parent):
            d_.mkdir(mode=0o700, exist_ok=True)
            os.chmod(d_, 0o700)
        tmp_ = path.with_suffix(".tmp")
        fd = os.open(tmp_, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(html)
        os.replace(tmp_, path)

    def archive_tick(force: bool = False, now=None) -> list[str]:
        """Write what is missing: the report of every full run, and this week's snapshot of the current state
        (from the configured weekday/hour on, or right away with force). Existing files are never overwritten."""
        if not cfg.get("archive", True) and not force:
            return []
        out = []
        for rid in full_runs():
            pth = adir / "runs" / f"{rid}.html"
            if not pth.exists():
                _write(pth, run_report_static(rid))
                out.append(str(pth))
        now = now or datetime.now()
        y, w, wd = now.isocalendar()
        pth = adir / "weekly" / f"{y}-W{w:02d}.html"
        due = (wd - 1, now.hour) >= (int(cfg.get("archive_weekday") or 0), int(cfg.get("archive_hour") or 0))
        k = current_key()
        if k and not pth.exists() and (due or force):
            _write(pth, now_html(k, True))
            out.append(str(pth))
        return out
    app.state.archive_tick = archive_tick

    # ---- report of a scan profile by e-mail (reports.py) -------------------------------------------------------
    def done_at(rid) -> datetime:
        r = run_row(rid)
        return (_parse(r["finished"]) or _parse(r["started"])).astimezone()

    def state_at(key, upto: datetime):
        """The current state as it was at a point in time: the last full run finished before it plus its re-checks, with today's
        selection and marks – so only real changes of the network count. None = no full run before it."""
        from . import state
        fr = [x for x in full_runs() if done_at(x) < upto]
        if not fr:
            return None
        cb = carried_base(fr[-1], key[6], key[7])
        rcs = [r["id"] for r in q("SELECT id FROM runs WHERE profile='test' AND started>? ORDER BY started, id",
                                  run_row(fr[-1])["started"]) if done_at(r["id"]) < upto]
        m = state.merge(cb["data"], [data(x) for x in rcs], cat["findings"], ckey=cb["ckey"])
        sel = selection_now()
        return M.apply(CS.mask(m["data"], sel, was_open(sel)), M.active(con), m["ckey"])[0]

    def report_data(pid: int, parts=None, now=None) -> dict | None:
        """What the report of a scan profile (0 = full scan) contains. Only its checks and targets, from the current state."""
        k = current_key()
        p = CS.profile(con, pid) if pid else {"name": "Full scan", "checks": order, "targets": []}
        if not k or not p:
            return None
        now = (now or datetime.now()).astimezone()
        cs = current(k)
        eff, points = cs["eff"], cs["sc"]["findings"]
        nets = [ipaddress.ip_network(x, strict=False) for x in p["targets"]]
        sel_ = [f for f in eff.get("findings", []) if f["id"] in p["checks"] and not f.get("off")]
        inside = lambda xs: [x for x in xs if report._entry_in(x, nets)]  # noqa: E731
        ident_ = changes.idents(eff)
        sev = sev_of()

        def host(ip):
            return (ident_.get(ip) or ("", ""))[0]
        opened, review, unchecked, per_host = [], 0, 0, {}
        for f in sel_:
            if f.get("status") in ("NOT_CHECKED", "ERROR", None):
                unchecked += 1
            if f.get("status") not in ("OPEN", "REVIEW"):
                continue
            aff = inside(f.get("affected") or [])
            if f.get("affected") and not aff:
                continue                                         # only outside the targets of the profile
            if f["status"] == "REVIEW":
                review += 1
            else:
                opened.append({"fid": f["id"], "title": titles.get(f["id"], f["id"]), "sev": sev.get(f["id"], ""), "aff": aff,
                               "points": (points.get(f["id"]) or {}).get("points") or 0})
                for x in aff:
                    ip = None if x.startswith(importer.NO_ADDR) else importer.IP_RE.search(x)
                    kh = ip.group(1) if ip else x
                    h = per_host.setdefault(kh, {"name": host(kh) if ip else x, "ip": kh if ip else "", "fids": set()})
                    h["fids"].add(f["id"])
        rank = {x: i for i, x in enumerate(("critical", "high", "medium", "low", "info"))}
        opened.sort(key=lambda f: (rank.get(f["sev"], 9), -f["points"], f["fid"]))
        # last scan that covered this profile: its own last run or the last full run
        rid = k[0]
        if pid:
            r = con.execute("SELECT r.id FROM jobs j JOIN runs r ON r.id=j.run_id WHERE j.profile_id=? AND j.status='done' ORDER BY r.started DESC LIMIT 1",
                            (pid,)).fetchone()
            rid = max(rid, r["id"], key=done_at) if r else rid
        scan = _parse(run_row(rid)["started"]).astimezone()
        old = now - scan > timedelta(days=7)
        rs = RP.settings(con, pid)
        upto = RP.since(con, rs, now)
        noscan, since_ = done_at(rid) <= upto, upto.strftime("%Y-%m-%d")
        diff, why = None, ""
        if noscan:
            why = f"Not known, because no scan has finished since {since_}."
        else:
            ref = state_at(k, upto)
            if not ref:
                why = f"Not known yet, because there is no full scan from before {since_} to compare with."
            else:
                inv = {r["last_ip"]: {"new": (r["first_seen"] or "") > since_} for r in q("SELECT last_ip, first_seen FROM devices")}
                diff = []
                ids = {f["id"]: f for f in sel_}
                for r in (changes.compare({**eff, "inventory": inv}, ref) or {}).get("rows", []):
                    if r["id"] not in ids:
                        continue
                    new_ = inside(r["added"] + r["newdev"]) if ids[r["id"]]["status"] in ("OPEN", "REVIEW") else []
                    fix_ = inside(r["fix"]) if r["p"] in ("OPEN", "REVIEW") else []
                    if new_ or fix_:
                        diff.append({"fid": r["id"], "title": titles.get(r["id"], r["id"]), "new": new_, "fixed": fix_})
        ms = meta("mitigation_status", {}) or {}
        seen_, fixes = set(), []
        openf = {f["fid"] for f in opened}
        for f in opened:
            for mid in miti_of.get(f["fid"], []):
                if mid not in seen_ and mid in cat["mitigations"] and (ms.get(mid) or {}).get("status") != "accepted":
                    seen_.add(mid)
                    mm = cat["mitigations"][mid]
                    fixes.append({"id": mid, "title": mm.get("title") or mid, "where": mm.get("where") or "",
                                  "fids": [x for x in mm.get("findings") or [] if x in openf]})
        y, w, _d = now.isocalendar()
        return {"pid": pid, "name": p["name"], "date": now.strftime("%Y-%m-%d"), "made": now.strftime("%Y-%m-%d %H:%M"), "kind": RP.KIND[rs["cycle"]],
                "period": {"weekly": f"{y}-W{w:02d}", "biweekly": f"{y}-W{w:02d}", "monthly": now.strftime("%Y-%m")}.get(rs["cycle"], now.strftime("%Y-%m-%d")),
                "since": since_, "noscan": noscan,
                "n_checks": len(sel_), "targets": ", ".join(p["targets"][:6]) + (f" +{len(p['targets']) - 6}" if len(p["targets"]) > 6 else "") or "whole scope",
                "scan": scan.strftime("%Y-%m-%d %H:%M"), "old": old, "open": opened, "review": review, "unchecked": unchecked,
                "diff": diff, "diff_why": why, "fixes": fixes[:8], "n_fixes": len(fixes),
                "hosts": sorted(per_host.values(), key=lambda h: (-len(h["fids"]), h["name"] or h["ip"])),
                "parts": [(a_, f"Changes since {since_}" if a_ == "diff" else b_) for a_, b_ in RP.PARTS if a_ in (parts or RP.DEFAULTS["parts"])],
                "nums": {"open": len(opened), "new": None if diff is None else sum(len(x["new"]) for x in diff),
                         "fixed": None if diff is None else sum(len(x["fixed"]) for x in diff), "hosts": len(per_host)}}

    mail_logo = "data:image/png;base64," + base64.b64encode(RP.LOGO.read_bytes()).decode()      # the file stands alone

    def report_build(pid: int, parts=None, now=None) -> dict | None:
        d = report_data(pid, parts, now)
        if not d:
            return None

        def store(name: str, html: str) -> str:
            if not ANAME.match(name):
                raise ValueError(name)
            if not (adir / name).exists():                       # written once, like every file of the archive
                _write(adir / name, html)
            return name
        return {"data": d, "html": env.get_template("weekly_mail.html").render(d=d, version=VERSION, logo=mail_logo), "env": env, "store": store}
    app.state.report_build = report_build

    def report_form(pid: int, name: str, draft: dict | None = None) -> dict:
        mail = meta("mail", {}) or {}
        s_ = {**RP.settings(con, pid), **(draft or {})}
        return {"pid": pid, "name": name, "mail": mail, "s": s_, "last": RP.last(con, pid), "parts": RP.PARTS, "days": CS.DAYS,
                "cycles": RP.CYCLES, "next": RP.next_at(con, s_)}

    def _report_profile(pid: int) -> str:
        p = CS.profile(con, pid) if pid else {"name": "Full scan"}
        if not p:
            raise HTTPException(404, "profile not found")
        return p["name"]

    @app.post("/reports/{pid}")
    async def report_save(request: Request, pid: int):
        form = await _form(request)
        user, name = who(request, "operate"), _report_profile(pid)
        back = {"back": f"/profiles?p={pid or 'full'}"}
        try:
            RP.save(wcon(), cfg, user, pid, name, form, request.state.form_lists, meta("mail", {}) or {})
        except RP.ReportError as ex:
            return _back(back, err=str(ex))
        return _back(back, msg="report saved")

    @app.post("/reports/{pid}/test")
    async def report_test(request: Request, pid: int):
        """Saves what is entered and sends a test of exactly that. Without the settings (only the token) a test of the saved ones."""
        form = await _form(request)
        user, name = who(request, "operate"), _report_profile(pid)
        back = {"back": f"/profiles?p={pid or 'full'}"}
        try:
            mail = meta("mail", {}) or {}
            if "time" in form and mail.get("on"):
                RP.save(wcon(), cfg, user, pid, name, form, request.state.form_lists, mail)
            RP.queue_test(wcon(), cfg, user, pid, name, mail, str(form.get("test_to") or ""))
        except RP.ReportError as ex:
            return _back(back, err=str(ex))
        return _back(back, msg="saved, test e-mail queued – the worker sends it in a few seconds, reload the page to see the result")

    @app.get("/reports/{pid}/preview", response_class=HTMLResponse)
    def report_preview(request: Request, pid: int):
        _report_profile(pid)
        s_ = RP.settings(con, pid)
        b = report_build(pid, s_["parts"])
        if not b:
            return empty(request)
        body = env.get_template("mail.html").render(d=b["data"], link="#", attach=bool(s_["attach"]), test=False, logo="/static/mail-head.png")
        return render("weekly_preview.html", request, nav="profiles", d=b["data"], s=s_, subject=RP.subject(b["data"]),
                      mail_html=Markup(body[body.index("<div"):body.rindex("</div>") + 6]), pid=pid, logo="/static/mail-logo.png")

    @app.get("/archive", response_class=HTMLResponse)
    def archive_page(request: Request):
        def ls(sub):
            d_ = adir / sub
            if not d_.is_dir():
                return []
            return [{"name": f"{sub}/{p.name}", "label": p.stem, "size": p.stat().st_size,
                     "when": datetime.fromtimestamp(p.stat().st_mtime).isoformat(timespec="seconds")}
                    for p in sorted(d_.glob("*.html"), reverse=True)]
        return render("archive.html", request, nav="archive", weekly=ls("weekly"), runs_=ls("runs"), reports_=[
                          dict(x, prof=(lambda i: "Full scan" if not i else (con.execute("SELECT name FROM profiles WHERE id=?", (i,)).fetchone() or ["deleted profile"])[0])(
                              int(x["label"].split("-")[0])), label=x["label"].split("-", 1)[1]) for x in ls("reports")], adir=str(adir),
                      enabled=cfg.get("archive", True), wd=["Monday", "Tuesday", "Wednesday", "Thursday", "Friday",
                      "Saturday", "Sunday"][int(cfg.get("archive_weekday") or 0) % 7], hour=int(cfg.get("archive_hour") or 0))

    @app.get("/archive/{name:path}", response_class=HTMLResponse)
    def archive_file(name: str, download: int = 0):
        if not ANAME.match(name):
            raise HTTPException(404, "not found")
        pth = adir / name
        if not pth.is_file():
            raise HTTPException(404, "not found")
        html = pth.read_text(encoding="utf-8", errors="replace")
        if download:
            return HTMLResponse(html, headers={"Content-Disposition": f'attachment; filename="n8watch-{name.replace("/", "-")}"',
                                               "Content-Security-Policy": "default-src 'none'; sandbox"})
        return report_html(html)

    # ---- sign-in page, local accounts, sign-out ----------------------------------------------------------
    def _next(v) -> str:
        v = str(v or "/")
        return v if v.startswith("/") and not v.startswith("//") and "\\" not in v and len(v) < 2000 else "/"

    def _login_page(request, err="", status_code=200, nxt="/", ref="", who_=""):
        token = csrf_token(request)
        html = env.get_template("login.html").render(request=request, csrf=token, err=err, nxt=_next(nxt),
                                                     entra=use_entra, accounts=use_accounts, ref=ref, who=who_,
                                                     source_url=SOURCE_URL)
        resp = HTMLResponse(html, status_code=status_code)
        set_csrf(resp, token)
        return resp

    @app.get("/login")
    def login_page(request: Request, next: str = "/"):
        from fastapi.responses import RedirectResponse
        if mode == "local":
            raise HTTPException(404)
        if request.state.ident.level:
            return RedirectResponse(_next(next), status_code=303)
        if use_entra and request.cookies.get("n8last") == "entra" and not request.query_params.get("err"):
            from urllib.parse import urlencode       # last time via Microsoft: straight on, Entra signs in silently
            return RedirectResponse("/oauth2/login?" + urlencode({"next": _next(next)}), status_code=303)
        return _login_page(request, nxt=next)

    @app.post("/login")
    async def login_submit(request: Request):
        from starlette.concurrency import run_in_threadpool
        from fastapi.responses import RedirectResponse
        if not use_accounts:
            raise HTTPException(404)
        form = await _form(request)
        client = (request.headers.get("x-forwarded-for", "").split(",")[-1].strip()      # appended by Apache
                  or (request.client.host if request.client else ""))[:64]
        def limited(name):
            if AC.LIMITER.note(client):                 # one entry per client and window, not one per attempt
                with wcon() as c:
                    M.audit(c, cfg, f"local:{name or '?'}", "signin.limited", name or "?", {"client": client})
            return _login_page(request, err="Too many sign-in attempts – try again in a few minutes.",
                               status_code=429, nxt=form.get("next"))
        if not form.get("ref"):                         # step 1: user + password -> always on to the code step
            try:
                ref, name = await run_in_threadpool(AC.begin, acct_store, form.get("user", ""),
                                                    form.get("password", ""), None, client)
            except AC.RateLimited as ex:
                return limited(str(ex))
            return _login_page(request, nxt=form.get("next"), ref=ref, who_=name)
        try:                                            # step 2: the code decides
            token, user, role = await run_in_threadpool(AC.finish, acct_store, form.get("ref", ""), form.get("code", ""),
                                                        None, client)
        except AC.RateLimited:
            return limited("")
        except AC.SignInError as ex:
            if not isinstance(ex, AC.UnknownStep) or AC.LIMITER.note(client):
                with wcon() as c:
                    M.audit(c, cfg, f"local:{ex.user or '?'}", "signin.failed", ex.user or "?", {"reason": str(ex), "client": client})
            return _login_page(request, err="Sign-in failed.", status_code=401, nxt=form.get("next"))
        with wcon() as c:
            M.audit(c, cfg, f"local:{user}", "signin", user, {"method": "local account", "role": role, "client": client})
        await run_in_threadpool(AC.logout, acct_store, request.cookies.get(AC.COOKIE, ""))       # the session before ends
        resp = RedirectResponse(_next(form.get("next")), status_code=303)
        resp.set_cookie(AC.COOKIE, token, max_age=AC.SESSION_SECONDS, httponly=True, secure=True,
                        samesite="strict", path="/")
        resp.delete_cookie("n8last", path="/")
        resp.delete_cookie(CSRF, path="/", secure=secure_cookies, httponly=True, samesite="strict")   # rotate
        return resp

    @app.get("/oauth2/login")
    def entra_done(request: Request, next: str = "/"):
        """Apache sends the browser here after the Microsoft sign-in (this path starts it there)."""
        from fastapi.responses import RedirectResponse
        if not use_entra:
            raise HTTPException(404)
        if "local-account" in request.state.ident.roles or not request.state.ident.level:
            return RedirectResponse("/login?err=1", status_code=303)
        resp = RedirectResponse(_next(next), status_code=303)
        resp.set_cookie("n8last", "entra", max_age=30 * 86400, httponly=True, secure=True, samesite="lax", path="/")
        resp.delete_cookie(CSRF, path="/", secure=secure_cookies, httponly=True, samesite="strict")   # rotate
        return resp

    @app.post("/logout")
    async def logout(request: Request):
        from starlette.concurrency import run_in_threadpool
        from fastapi.responses import RedirectResponse
        if mode == "local":
            raise HTTPException(404)
        await _form(request)
        ident = request.state.ident
        with wcon() as c:
            M.audit(c, cfg, ident.uid or "?", "signout", ident.uid or "?", {"name": ident.name})
        await run_in_threadpool(AC.logout, acct_store, request.cookies.get(AC.COOKIE, ""))       # also beside a Microsoft one
        if "local-account" in ident.roles:
            resp = RedirectResponse("/login", status_code=303)
        elif ident.session:                            # Entra: this sign-in is dead for the console from now on
            with wcon() as c:
                c.execute("DELETE FROM revoked_sessions WHERE until<?", (int(time.time()),))
                c.execute("INSERT OR REPLACE INTO revoked_sessions VALUES (?,?)",
                          (ident.session, max(ident.exp, int(time.time())) + 3600))
            resp = RedirectResponse(logout_url(request), status_code=303)
        else:                                          # Entra: Apache ends its session and the Microsoft one
            resp = RedirectResponse(logout_url(request), status_code=303)
        resp.delete_cookie(AC.COOKIE, path="/", secure=True, httponly=True, samesite="strict")
        resp.delete_cookie("n8last", path="/")
        resp.delete_cookie(CSRF, path="/", secure=secure_cookies, httponly=True, samesite="strict")   # rotate
        return resp

    @app.get("/favicon.ico", include_in_schema=False)
    def favicon():
        from fastapi.responses import FileResponse
        return FileResponse(HERE / "static" / "favicon.ico", media_type="image/x-icon",
                            headers={"Cache-Control": "public, max-age=86400"})

    @app.get("/logo.png")
    def logo():
        from fastapi.responses import FileResponse
        return FileResponse(cfg["n8watch_dir"] / "assets" / "n8watch-logo.png", media_type="image/png")

    @app.get("/trend", response_class=HTMLResponse)
    def trend_page(request: Request, p: str = "8w"):
        from . import trend
        if p not in trend.PERIODS:
            p = "8w"
        t = trend.compute(con, data, "full", p, meta("mitigation_status", {}) or {})
        if not t:
            return empty(request)
        act = M.active(con)
        acc = [x for x in act if x["kind"] == "accepted"]
        soon = (datetime.now() + timedelta(days=14)).strftime("%Y-%m-%d")
        n_soon = sum(1 for x in acc if x.get("expires") and x["expires"] <= soon)
        n_exp = len(M.expired(con))
        for kp in t["kpis"]:
            if kp["l"].startswith("Accepted risks"):
                kp.update(v=len(acc), l="Accepted risks (marks)",
                          d=(f"{n_exp} expired · " if n_exp else "") + (f"{n_soon} expire within 14 days" if n_soon else "none expiring soon"),
                          dc="#ff9d3c" if (n_soon or n_exp) else "#8a97ad")
        first_started = t["runs"][0]["started"] if p != "all" else ""
        table = [dict(r, score=json.loads(r["score"] or "{}")) for r in q(
            "SELECT id, profile, started, finished, n_hosts, exposure, band, cov_checked, cov_total, n_open, n_review, score "
            "FROM runs WHERE started>=? ORDER BY started DESC, id DESC", first_started)]
        cnt = {}
        for row in q("SELECT run_id, status, COUNT(*) n, SUM(n_affected) a FROM findings GROUP BY run_id, status"):
            cnt.setdefault(row["run_id"], {})[row["status"]] = (row["n"], row["a"] or 0)
        prev_by = {}
        last_full = None
        changed = {x["id"]: x["sel"] for x in t["runs"]}             # selection of the checks changed since the run before
        for r in reversed(table):
            r["sel"] = changed.get(r["id"], "")
            r["c"] = cnt.get(r["id"], {})
            r["entries"] = sum(v[1] for k, v in r["c"].items() if k in ("OPEN", "REVIEW"))
            ref = last_full
            r["d_exp"] = r["exposure"] - ref["exposure"] if ref else None
            r["d_ent"] = r["entries"] - ref["entries"] if ref else None
            a, b = _parse(r["started"]), _parse(r["finished"])
            r["runtime"] = _dur(b - a) if a and b else "–"
            d = data(r["id"])
            r["label"] = (d.get("selection") or {}).get("name") or ""
            r["issue"] = d.get("error") or (f"{len(d.get('incomplete') or {})} steps incomplete" if d.get("incomplete") else "")
            if r["profile"] == "test":
                r["note"] = f"{len(d.get('live') or [])}/{len(d.get('targets') or []) or len(d.get('live') or [])} reached · " + ", ".join(d.get("steps") or [])
            if r["profile"] == "full":
                last_full = r
            prev_by[r["id"]] = ref
        n_rc = sum(1 for r in table if r["profile"] == "test")
        rts = [r for r in table if r["profile"] == "full" and r["runtime"] != "–"]
        return render("trend.html", request, nav="trend", t=t, period=p, periods=trend.PERIODS, table=table, n_rc=n_rc,
                      avg_rt=_dur(sum(((_parse(r["finished"]) - _parse(r["started"])) for r in rts), timedelta()) / len(rts)) if rts else "–",
                      chart1=Markup(trend.chart_exposure(t["runs"], t["marks"])), chart2=Markup(trend.chart_entries(t["runs"])),
                      gcolor=trend.GROUP_COLOR, maxbar=max([x["fixed"] for x in t["pairs"]] + [x["new"] for x in t["pairs"]] + [1]))

    @app.get("/runs")
    def runs_redirect():
        from fastapi.responses import RedirectResponse
        return RedirectResponse("/trend", status_code=307)

    @app.get("/runs/{rid}", response_class=HTMLResponse)
    def run_page(request: Request, rid: str):
        r = run_row(rid)
        p = previous(r)
        return render("run.html", request, nav="trend", run=r, prev=run_row(p) if p else None, ch=compare(r),
                      findings=findings(rid))

    @app.get("/findings", response_class=HTMLResponse)
    def findings_page(request: Request, run: str | None = None, profile: int = 0):
        if run:                                           # a single stored run, as imported
            r = latest(run)
            p = previous(r)
            pf = {f["fid"]: f for f in q("SELECT fid, status, n_affected FROM findings WHERE run_id=?", p)} if p else {}
            counts: dict = {}
            fs = findings(r["id"])
            for f in fs:
                counts[f["status"]] = counts.get(f["status"], 0) + 1
                pv = pf.get(f["fid"])
                f["delta"] = (f["n_affected"] or 0) - (pv["n_affected"] or 0) if pv else None
            return render("findings.html", request, nav="findings", run=r, findings=fs, counts=counts, is_latest=False)
        k = current_key()
        if not k:
            return empty(request)
        cs = current(k)
        m, sc = cs["m"], cs["sc"]
        eff = {f["id"]: f for f in cs["eff"].get("findings", [])}
        pst = previous_state(k)
        prof = CS.profile(con, profile) if profile else None
        pf = {fid: {"n_affected": len(f.get("affected") or []), "status": f.get("status")} for fid, f in (pst["f"] if pst else {}).items()}
        ncar: dict = {}
        for (fid_, e_), _k in m["ckey"].items():
            if e_ in (eff.get(fid_) or {}).get("affected", []):
                ncar[fid_] = ncar.get(fid_, 0) + 1
        counts, fs = {}, []
        for fid in order + sorted(set(eff) - set(order)):
            f = eff.get(fid) or {"status": None, "affected": []}
            p = sc["findings"].get(fid) or {}
            notes = cs["notes"].get(fid, [])
            row = {"fid": fid, "title": titles.get(fid, fid), "status": f.get("status"), "n_affected": len(f.get("affected") or []),
                   "points": p.get("points", 0) if p.get("checked") else None, "severity": p.get("severity", ""),
                   "rc": bool(m["rc"].get(fid)), "n_rev": sum(1 for x in notes if x.startswith("✓")),
                   "n_acc": sum(1 for x in notes if x.startswith("⚑")), "n_car": ncar.get(fid, 0)}
            pv = pf.get(fid)
            checked = ("OPEN", "REVIEW", "RESOLVED", "INFO")          # only compare what both states checked
            row["delta"] = row["n_affected"] - (pv["n_affected"] or 0) if pv and pv["status"] in checked and f.get("status") in checked else None
            row["status"] = S.shown(f)
            row["off"] = f.get("off")
            if prof and fid not in prof["checks"]:
                continue
            counts[row["status"]] = counts.get(row["status"], 0) + 1
            fs.append(row)
        r = dict(run_row(k[0]), started=m["as_of"])
        return render("findings.html", request, nav="findings", run=r, findings=fs, counts=counts, is_latest=True,
                      current=True, n_rc=len(k[1]), base=m["base"], n_carried=len(m["carried"]), prof=prof,
                      profiles=CS.profiles(con), sel=cs["sel"])

    def tidy(aff: list[dict], devs: dict) -> list[str]:
        """Entries without a device (accounts, computers in AD, files in SYSVOL): name and detail apart, and the device if
        the console knows it. -> details that all entries have in common (taken out of the entries)"""
        for a in aff:
            a["name"], a["detail"], a["host"] = "", a["entry"], ""
            if not a["device"].startswith("x:"):
                continue
            if m_ := re.match(r"^AD: (.+?)(?= \(| – | · |$)(.*)$", a["entry"], re.S):
                a["name"], rest = m_[1], m_[2]
                p_ = re.match(r"^ \((.*)\)(.*)$", rest, re.S)
                a["detail"] = p_[1] + p_[2] if p_ else rest.lstrip(" –·")
                short = "n:" + a["name"].rstrip("$").split(".")[0].upper()
                if (a["name"].endswith("$") or "." in a["name"] and "LAPS" in a["entry"]) and short in devs:
                    a["host"] = short
            elif m_ := re.match(r"^SYSVOL: (.+?)(?:: | – )(.*)$", a["entry"], re.S):
                a["name"], a["detail"] = m_[1], m_[2]
            elif m_ := re.match(r"^(?!ESC\d)(.+?) \((.*)\)$", a["entry"], re.S) or re.match(r"^([^\s:]+): (.+)$", a["entry"], re.S):
                a["name"], a["detail"] = m_[1], m_[2]             # domain controller, account, certificate template
                short = "n:" + a["name"].split(".")[0].upper()
                a["host"] = short if "." in a["name"] and short in devs else ""
            else:
                a["name"], a["detail"] = a["entry"], ""
        if len(aff) < 3 or not all(a["entry"].startswith("AD: ") and a["name"] for a in aff):
            return []
        parts = [a["detail"].split(", ") for a in aff]
        same = [x for x in dict.fromkeys(parts[0]) if x and all(x in y for y in parts)]
        for a, y in zip(aff, parts):
            a["detail"] = ", ".join(x for x in y if x not in same)
        return [", ".join(same)] if same else []

    def brief(aff: list[dict]) -> str:
        """For the lists of the large window: short name, address and reason of each entry apart. -> reason all entries share"""
        doms = {a["name"].partition(".")[2] if a["device"].startswith("x:") else "" for a in aff}
        for a in aff:
            ent, _, a["seen"] = a["entry"].partition(" · ")
            if a["device"].startswith("x:"):
                a["label"], a["addr"], point = a["name"].split(".")[0] if len(doms) == 1 and "" not in doms else a["name"], "", a["detail"]
            else:
                m_ = re.match(r"^(\d+(?:\.\d+){3}(?::\d+)?)(?: \([^()\s,]*\)(?=$|:))?:?(?: – )? ?(.*)$", ent, re.S)
                a["label"], a["addr"], point = env.filters["devlabel"](a["device"]), m_[1] if m_ else a["ip"], m_[2] if m_ else ent
                a["addr"] = "" if a["addr"] == a["label"] else a["addr"].replace(a["label"] + ":", "port ")
            w = (a["why"] or "").removesuffix(f" – {a['os']}") if a["os"] else a["why"] or ""
            w = w.partition(" – ")[0] if w.startswith("SMB banner: ") else w          # the OS stands next to the name
            a["reason"] = w if not point or point.strip("()") in w else f"{point} – {w}" if w else point.strip("()")
        rs = {a["reason"] for a in aff if a["reason"]}
        return rs.pop() if len(aff) > 1 and len(rs) == 1 else ""

    @app.get("/findings/{fid}", response_class=HTMLResponse)
    def finding_page(request: Request, fid: str):
        if fid not in titles:
            raise HTTPException(404, "finding not found")
        k = current_key()
        if not k:
            return empty(request)
        return render("finding.html", request, nav="findings", **finding_data(k, fid))

    @app.get("/findings/{fid}/window", response_class=HTMLResponse)
    def finding_window(request: Request, fid: str, net: list[str] = Query([])):
        """The same finding for the large window of the current state (static/window.js). net: networks of the view."""
        k = current_key()
        if fid not in titles or not k:
            raise HTTPException(404, "finding not found")
        try:
            nets = [ipaddress.ip_network(x) for x in net]
        except ValueError:
            raise HTTPException(400, "not a network") from None
        return render("finding_window.html", request, **finding_data(k, fid, nets))

    def finding_data(k, fid: str, nets=()) -> dict:
        """What the page and the window of a finding show. nets: only entries in these networks and entries without an address."""
        from . import state
        cs = current(k)
        m, sc = cs["m"], cs["sc"]
        cur = m["data"]
        names = changes._names(cur)
        find = M.finder(cs["marks"])
        fraw = next((x for x in cur.get("findings", []) if x["id"] == fid), None) or {"status": None, "affected": []}
        feff = next((x for x in cs["eff"].get("findings", []) if x["id"] == fid), None) or fraw
        devs = {r["key"]: dict(r) for r in q("SELECT key, os, first_run FROM devices")}
        aff = []
        for e in fraw.get("affected") or []:
            if nets and not report._entry_in(e, nets):
                continue
            dk = m["ckey"].get((fid, e)) or changes._key(e, names)
            ips = changes.entry_ips(e)
            try:                                          # carried entries: the IP may belong to another device now
                w = "" if (fid, e) in m["ckey"] else report.why(fid, e, ips[0] if ips else None, cur)
            except Exception:  # noqa: BLE001 – an explanation is optional
                w = ""
            dv = devs.get(dk) or {}
            aff.append({"entry": e, "device": dk, "os": dv.get("os") or "", "why": w, "new": dv.get("first_run") == k[0],
                        "carried": (fid, e) in m["ckey"], "ip": (ips or [""])[0], "unv": report.checks.unverified(e),
                        "mark": find(fid, dk)})
        shas = {r["id"]: r["sha256"] for r in q("SELECT id, sha256 FROM runs")}
        for a in aff:                                     # from the run that found the entry, also an earlier one
            rid, e0 = state.origin(cur, fid, a["entry"])
            a["ev"] = evidence_of(rid, shas[rid]).of(fid, e0) if rid in shas else None
        common, whys = tidy(aff, devs), {a["why"] for a in aff}
        shared = brief(aff)
        if len(aff) >= 3 and len(whys) == 1 and "" not in whys:                    # said once above the table, not in every row
            common = [*common, whys.pop()]
            for a in aff:
                a["why"] = ""
        seen_d: dict = {}
        for a in aff:                                   # hosts to choose from in the mark form
            if a["device"] not in seen_d and a["device"].startswith("x:"):         # an entry without a device: account, file …
                seen_d[a["device"]] = {"key": a["device"], "label": f'{a["name"]} ({a["detail"]})' if a["entry"].startswith("AD: ") and a["detail"] else
                                       re.sub(r"^(?:AD|SYSVOL): ", "", a["entry"]), "os": "", "ip": ""}
            elif a["device"] not in seen_d:
                ip = importer.IP_RE.findall(a["entry"])
                seen_d[a["device"]] = {"key": a["device"], "label": a["device"].split(":", 1)[-1], "os": a["os"],
                                       "ip": ip[0] if ip else ""}
        mark_hosts = sorted(seen_d.values(), key=lambda h: h["label"].lower())
        fr = full_runs()
        base_r = run_row(k[0])
        prev_id = fr[fr.index(k[0]) - 1] if fr.index(k[0]) > 0 else None
        pst = previous_state(k)
        ch = changes.compare(cs["eff"], pst["data"]) if pst else {}
        row = next((x for x in (ch or {}).get("rows", []) if x["id"] == fid), None)
        meth = next((x for x in (ch or {}).get("meth", []) if x["id"] == fid), None)
        import copy as _copy
        cur_l = _copy.copy(cs["eff"])
        cur_l["started"] = m["as_of"]
        hv = history.build([data(x) for x in fr[:fr.index(k[0])][-6:]] + [data(k[0])] + ([cur_l] if k[1] else []), 8)
        ms = meta("mitigation_status", {})
        mit = [dict(cat["mitigations"][x], id=x, st=ms.get(x) or {}) for x in miti_of.get(fid, []) if x in cat["mitigations"]]
        trend = q("SELECT r.id, r.started, f.status, f.n_affected FROM runs r LEFT JOIN findings f "
                  "ON f.run_id=r.id AND f.fid=? WHERE r.profile='full' ORDER BY r.started DESC LIMIT 12", fid)[::-1]
        p = sc["findings"].get(fid) or {}
        here = [mk for mk in cs["marks"] if mk["fid"] == fid]
        scope_dom = (sc["findings"].get(fid) or {}).get("scope") == "domain"
        from_dc = scope_dom or set(S.NEEDS.get(fid, ("",))) <= {"ldap", "certipy"}     # the data comes from the DC
        tgts = (cur.get("dcs") or []) if from_dc else sorted({x["entry"].split()[0].split(":")[0] for x in aff
                                                                  if not x["device"].startswith("x:") and not (x["mark"] and x["mark"]["kind"] == "reviewed")})
        rurl = "" if feff.get("off") else recheck_url(tgts, [fid], f"Re-check {fid}")
        n_unv = sum(a["unv"] for a in aff)
        return dict(n_unv=n_unv, aff_label=f"Not verified ({n_unv})" if n_unv and n_unv == len(aff) else f"Affected ({len(aff) - n_unv})" +
                    (f", not verified ({n_unv})" if n_unv else ""), shared=shared, run=base_r, recheck=rurl, recheck_dom=from_dc, checked=p.get("checked", True), window_net=bool(nets),
                      base_status=next((x["status"] for x in cs["carried_data"].get("findings", []) if x["id"] == fid), None),
                      ips=list(dict.fromkeys(a["ip"] for a in aff if a["ip"])),
                      f={"fid": fid, "status": S.shown(feff), "off": feff.get("off"), "was": feff.get("was"), "n_affected": len(feff.get("affected") or []),
                         "points": p.get("points", 0), "calc": p.get("calc", ""), "severity": p.get("severity", ""),
                         "note": fraw.get("note", ""), "method": fraw.get("method", ""), "v": fraw.get("v")},
                      fid=fid, title=titles.get(fid, fid), info=cat["info"].get(fid) or {}, aff=aff,
                      common=common, hist=[(re.sub(r"^(?:ad|sysvol): ", "", str(x[0])), x[1] and re.sub(r"^(?:ad|sysvol): ", "", str(x[1])), x[2])
                                           for x in hv.get("f", {}).get(fid, [])], hist_runs=hv.get("runs", []), row=row, meth=meth, mit=mit,
                      trend=trend, is_latest=True, rc=M.compact(m["rc"].get(fid, []) + m["cnotes"].get(fid, []), split=True), marks_here=here, as_of=m["as_of"],
                      mark_hosts=mark_hosts, mark_entries=any(h["key"].startswith("x:") for h in mark_hosts))

    # ---- writing: marks -----------------------------------------------------------------------------
    async def still_signed_in(request: Request) -> None:
        """The body may arrive long after the sign-in was checked: sign-out, removal or another role count at once."""
        from starlette.concurrency import run_in_threadpool
        ident = request.state.ident
        gone = False
        if "local-account" in ident.roles:
            hit = await run_in_threadpool(AC.session_user, acct_store, request.cookies.get(AC.COOKIE, ""), None, False)
            gone = not hit or f"local:{hit[0]}" != ident.uid
            if not gone:
                ident.level = LEVEL.get(hit[1], 1)
        elif ident.session:
            gone = bool(con.execute("SELECT 1 FROM revoked_sessions WHERE session=? AND until>=?",
                                    (ident.session, int(time.time()))).fetchone())
        if gone:
            request.state.ident = A.Identity("", 0, ["anonymous"])
            raise HTTPException(401, "not signed in any more")

    async def _form(request: Request) -> dict:
        from urllib.parse import parse_qs, urlparse
        body = (await request.body())[:200000].decode("utf-8", "replace")
        await still_signed_in(request)
        lists = parse_qs(body, keep_blank_values=True)
        form = {k_: v_[0] for k_, v_ in lists.items()}
        request.state.form_lists = lists               # for fields that repeat (several hosts)
        cookie = request.cookies.get(CSRF) or ""
        import hmac
        if not cookie or not hmac.compare_digest(cookie.encode(), str(form.get("csrf", "")).encode()) \
                or not csrf_ok(request, cookie):
            raise HTTPException(403, "form expired – reload the page and try again")
        origin = request.headers.get("origin") or request.headers.get("referer") or ""
        if origin and urlparse(origin).netloc != request.headers.get("host"):
            raise HTTPException(403, "cross-site request refused")
        return form

    def _back(form, **msg):
        from urllib.parse import urlencode
        b = form.get("back") or "/"
        if not b.startswith("/") or b.startswith("//") or "\\" in b:
            b = "/"
        sep = "&" if "?" in b else "?"
        from fastapi.responses import RedirectResponse
        return RedirectResponse(b + sep + urlencode({**msg, "k": flash_mac(msg.get("msg", ""), msg.get("err", ""))}), status_code=303)

    @app.post("/marks")
    async def mark_create(request: Request):
        form = await _form(request)
        valid_dev = {r["key"] for r in q("SELECT key FROM devices")}
        k = current_key()
        if k:
            valid_dev |= set(current(k)["hosts"])
        user = who(request, "mark")
        try:
            if form.get("target") and "|" in form["target"]:
                form["fid"], form["device"] = form["target"].split("|", 1)
            if k and form.get("fid") in order:              # entries without a device (accounts, files) of this finding
                cur_ = current(k)["m"]
                nm_ = changes._names(cur_["data"])
                valid_dev |= {dk for f_ in cur_["data"].get("findings", []) if f_["id"] == form["fid"] for e_ in f_.get("affected") or []
                              if (dk := cur_["ckey"].get((f_["id"], e_)) or changes._key(e_, nm_)).startswith("x:")}
            if form.get("scope") == "hosts":                # several hosts chosen on the finding page
                devs = list(dict.fromkeys(d for d in request.state.form_lists.get("device", []) if d))
                if not devs:
                    raise M.MarkError("choose at least one host")
                if len(devs) > 1000:
                    raise M.MarkError("at most 1000 hosts at once")
                bad = [d for d in devs if d not in valid_dev]
                if bad:
                    raise M.MarkError(f"unknown host: {bad[0]}")
                M.check(form.get("fid", ""), form.get("kind", ""), form.get("reason", ""), form.get("expires", ""),
                        cfg, valid_fids=set(order))
                if not M.quota(con, user, "mark.", len(devs)):
                    raise M.MarkError("too many changes in the last hour – try again later")
                ids = [M.create(wcon(), cfg, user, form.get("fid", ""), d, form.get("kind", ""), form.get("reason", ""),
                                form.get("owner", ""), form.get("expires", ""), valid_fids=set(order), valid_devices=valid_dev)
                       for d in devs]
                return _back(form, msg=f"saved for {len(ids)} {('entries' if len(ids) > 1 else 'entry') if devs[0].startswith('x:') else 'hosts' if len(ids) > 1 else 'host'} "
                                       f"(mark{'s' if len(ids) > 1 else ''} #{ids[0]}{'–#' + str(ids[-1]) if len(ids) > 1 else ''})")
            if form.get("scope") == "all":
                form["device"] = "*"
            if not M.quota(con, user, "mark."):
                raise M.MarkError("too many changes in the last hour – try again later")
            mid = M.create(wcon(), cfg, user, form.get("fid", ""), form.get("device", ""), form.get("kind", ""),
                           form.get("reason", ""), form.get("owner", ""), form.get("expires", ""),
                           valid_fids=set(order), valid_devices=valid_dev)
        except M.MarkError as ex:
            return _back(form, err=str(ex))
        return _back(form, msg=f"saved (mark #{mid})")

    @app.post("/marks/{mid}/revoke")
    async def mark_revoke(request: Request, mid: int):
        form = await _form(request)
        try:
            M.revoke(wcon(), cfg, who(request, "mark"), mid, form.get("reason", ""))
        except M.MarkError as ex:
            return _back(form, err=str(ex))
        return _back(form, msg=f"mark #{mid} revoked")


    # ---- writing: retired devices ------------------------------------------------------------------
    @app.post("/retire")
    async def retire_create(request: Request):
        from urllib.parse import parse_qs
        form = await _form(request)
        body = (await request.body())[:200000].decode("utf-8", "replace")
        keys = [x for x in parse_qs(body).get("dev", []) if x][:500]
        k = current_key()
        seen = {h["key"] for h in current(k)["hosts"].values() if h["seen_now"]} if k else set()
        try:
            n = R.create(wcon(), cfg, who(request, "operate"), keys, form.get("reason", ""), seen)
        except R.RetireError as ex:
            return _back(form, err=str(ex))
        return _back(form, msg=f"{n} device{'s' if n != 1 else ''} removed – back automatically when a scan finds it again")

    @app.post("/retire/{rid}/revoke")
    async def retire_revoke(request: Request, rid: int):
        form = await _form(request)
        try:
            dev = R.revoke(wcon(), cfg, who(request, "operate"), rid, form.get("reason", ""))
        except R.RetireError as ex:
            return _back(form, err=str(ex))
        return _back(form, msg=f"{dev.split(':', 1)[1]} counts again")


    def host_names():
        k = current_key()
        if not k:
            return {}
        return {h["label"].upper(): h["ip"] for h in current(k)["hosts"].values() if h.get("ip") and h["seen_now"]}

    def job_rows(where="1=1", *args, limit=40):
        out = []
        for j in q(f"SELECT * FROM jobs WHERE {where} ORDER BY id DESC LIMIT {int(limit)}", *args):
            j = dict(j, targets=json.loads(j["targets"]), steps=json.loads(j["steps"]))
            out.append(j)
        return out

    def effect_of(run_id):
        """What a re-check changed in the current state (from the merge events)."""
        k = current_key()
        if not k or run_id not in k[1]:
            return None
        ev = current(k)["m"]["events"][list(k[1]).index(run_id)]
        return ev

    @app.get("/scans", response_class=HTMLResponse)
    def scans_page(request: Request, t: str = "", s_: str = Query("", alias="s"), note: str = "", job: int = 0, profile: int = 0,
                   kind: str = ""):
        seen = meta("worker_seen")
        age = None
        if seen:
            try:
                age = (datetime.now(datetime.fromisoformat(seen).tzinfo) - datetime.fromisoformat(seen)).total_seconds()
            except ValueError:
                age = None
        active = job_rows("status IN ('queued','running')", limit=20)[::-1]
        recent = job_rows("status NOT IN ('queued','running')", limit=30)
        jmap = {j["run_id"]: j for j in job_rows("run_id IS NOT NULL", limit=500)}
        runs_ = [dict(r) for r in q("SELECT id, profile, started, finished, n_hosts, exposure, band FROM runs "
                                    "ORDER BY started DESC, id DESC LIMIT 25")]
        for r in runs_:
            r["job"] = jmap.get(r["id"])
            r["effect"] = effect_of(r["id"]) if r["profile"] == "test" else None
            d = data(r["id"])
            r["targets"] = d.get("targets") or []
            r["steps"] = d.get("steps") or []
            r["reached"] = len(d.get("live") or [])
            r["label"] = (d.get("selection") or {}).get("name") or ""
        sel = [x for x in (s_.split(",") if s_ else []) if x in (cfg.get("scan_steps") or [])]
        return render("scans.html", request, nav="scans", active=active, recent=recent, runs=runs_, worker_age=age,
                      steps_all=cfg.get("scan_steps") or [], pre_t=t, pre_s=sel or ["tcp", "smb"], pre_note=note,
                      focus=job, allow_full=cfg.get("allow_full_scan", True), scope=meta("scope", {}) or {},
                      skipped=meta("import_skipped", {}) or {}, schedule=meta("schedule", {}) or {},
                      max_addr=cfg.get("scan_max_addresses") or 1024, profs=profile_rows(), pre_profile=profile,
                      pre_kind=kind if kind in ("full", "profile") else "profile" if profile else "recheck",
                      sel=selection_now(), sel_waiting=selection_waiting(), wait=meta("worker_wait", "") or "")

    # ---- which checks run, scan profiles -------------------------------------------------------------------
    def selection_waiting() -> str:
        """Empty = the scanner uses the saved selection; else why not yet."""
        ap = meta("selection_applied", {}) or {}
        if ap.get("error"):
            return "The scanner could not take over the selection: " + ap["error"]
        if ap.get("sig", "0") != CS.signature(con):
            return "Saved. The worker hands the selection to the scanner in a few seconds; scans wait for it."
        return ""

    def busy_times(but: int = 0) -> list[dict]:
        """Start times of the other scans, for the hint about overlaps."""
        out = [{"name": p["name"], "time": p["time"], "days": [d for d in range(7) if CS.runs_on(p, d)]}
               for p in CS.profiles(con) if p["schedule"] != "none" and p["id"] != but]
        for tm in (meta("schedule", {}) or {}).get("timers") or []:
            nx = _dt(tm["next"], "%w %H:%M") if tm.get("next") and tm["name"] != "report" else ""
            if nx:                                                    # discovery runs on several days: compare the time only
                wd = (int(nx[0]) + 6) % 7
                out.append({"name": {"full": "Full scan", "discovery": "Discovery"}.get(tm["name"], tm["name"]), "time": nx[2:],
                            "days": [wd] if tm["name"] == "full" else list(range(7))})
        return out

    def profile_rows() -> list[dict]:
        act = set(selection_now()["active"])
        running = {r["profile_id"] for r in q("SELECT profile_id FROM jobs WHERE status='running' AND profile_id IS NOT NULL")}
        last = {r["profile_id"]: r["t"] for r in q("SELECT profile_id, MAX(started_at) t FROM jobs WHERE profile_id IS NOT NULL GROUP BY profile_id")}
        rows_ = []
        for p in CS.profiles(con):
            on = [f for f in p["checks"] if f in act]
            rows_.append(dict(p, on=on, n_off=len(p["checks"]) - len(on), steps=S.steps(on, hosts=bool(p["targets"])), when=CS.when(p),
                              next=CS.next_run(p), running=p["id"] in running, last=last.get(p["id"]),
                              over=CS.overlaps(p, busy_times(p["id"]))))
        return rows_

    def check_rows(sel) -> list[dict]:
        """All checks with what the pages about them need."""
        import scoring  # n8watch
        k_ = current_key()
        now = {f["id"]: f for f in current(k_)["eff"].get("findings", [])} if k_ else {}
        meta_ = {f["id"]: f for f in cat["findings"]}
        out = []
        for fid in order:
            f = now.get(fid) or {}
            o = sel["off"].get(fid)
            st = S.shown(f)
            out.append({"fid": fid, "title": titles[fid], "sev": scoring.meta(meta_[fid])[1], "needs": list(S.NEEDS.get(fid, ())),
                        "manual": fid in S.MANUAL, "care": fid in S.CARE, "active": fid in sel["active"], "off": o,
                        "locked": bool(o and o["src"] == "config"), "topic": S.topic(fid), "open": st in ("OPEN", "REVIEW", "OFF_OPEN"),
                        "n": len(f.get("affected") or []) or (f.get("was") or {}).get("n") or 0})
        return out

    @app.get("/checks", response_class=HTMLResponse)
    def checks_page(request: Request, tpl: str = "", sug: str = ""):
        sel = selection_now()
        rows_ = check_rows(sel)
        k_ = current_key()
        tpls = CS.templates(order)
        sugs = CS.suggestions(con, data(k_[0]) if k_ else None, sel)
        want, why = set(sel["active"]), {}
        t = next((x for x in tpls if x["key"] == tpl), None)
        g = next((x for x in sugs if x["kind"] == sug), None)
        if t:
            want = {f for f in t["on"] if not (sel["off"].get(f) or {}).get("src") == "config"}
            why = {f: t["why"] for f in sel["active"] if f not in want}
        elif g:
            want = want | {g["fid"]} if g["on"] else want - {g["fid"]}
            why = {} if g["on"] else {g["fid"]: g["why"]}
        return render("checks.html", request, nav="checks", sel=sel, rows=rows_, topics=S.TOPICS, want=want, why=why, tpls=tpls, sugs=sugs,
                      sig=CS.signature(con), steps_all=S.ORDER, waiting=selection_waiting(), min_reason=CS.MIN_REASON)

    @app.post("/checks")
    async def checks_save(request: Request):
        form = await _form(request)
        fl = request.state.form_lists
        user = who(request, "operate")
        k_ = current_key()
        was = {}
        for f in (current(k_)["eff"].get("findings", []) if k_ else []):
            if f.get("status") in ("OPEN", "REVIEW", "RESOLVED", "INFO"):
                was[f["id"]] = {"status": f["status"], "n": len(f.get("affected") or []), "as_of": current(k_)["m"]["as_of"]}
        try:
            r_ = CS.change(wcon(), cfg, user, order, set(fl.get("on", [])), form.get("reason", ""), form.get("sig", ""), was,
                           {x[4:]: v[0] for x, v in fl.items() if x.startswith("why_")}, fl.get("care", []))
        except CS.SelError as ex:
            return _back({"back": "/checks"}, err=str(ex))
        parts = [f"{len(r_[x])} switched {x}" for x in ("off", "on") if r_[x]]
        return _back({"back": "/checks"}, msg="selection saved: " + ", ".join(parts))

    @app.post("/checks/hint")
    async def checks_hint(request: Request):
        form = await _form(request)
        try:
            CS.keep_hint(wcon(), cfg, who(request, "operate"), form.get("kind", ""))
        except CS.SelError as ex:
            return _back({"back": "/checks"}, err=str(ex))
        return _back({"back": "/checks"}, msg="kept as it is – the suggestion does not come back")

    EXAMPLES = {"ad": {"name": "AD hygiene", "checks": sorted(S.TOPICS[0][2] - set(S.MANUAL) - set(S.CARE)), "schedule": "weekdays", "time": "07:00"},
                "cve": {"name": "Critical CVEs", "checks": sorted(S.TOPICS[5][2]), "schedule": "none", "time": ""}}

    @app.get("/profiles", response_class=HTMLResponse)
    def profiles_page(request: Request, p: str = "", ex: str = ""):
        sel = selection_now()
        rows_ = profile_rows()
        cur_ = next((x for x in rows_ if str(x["id"]) == p), None)
        new = p == "new" or (not rows_ and p != "full")
        if p and not cur_ and p not in ("new", "full"):
            raise HTTPException(404, "profile not found")
        if cur_ is None and not new and p != "full":
            cur_ = rows_[0]
        blank = {"id": None, "name": "", "note": "", "checks": [], "targets": [], "schedule": "none", "day": 0, "time": "07:00", "over": []}
        return render("profiles.html", request, nav="profiles", sel=sel, rows=rows_, cur=cur_, new=new,
                      f=cur_ or {**blank, **EXAMPLES.get(ex, {})}, checks=check_rows(sel), topics=S.TOPICS, days=CS.DAYS, steps_all=S.ORDER,
                      full_steps=S.steps(sel["active"], full=True), host_steps=cfg.get("scan_steps") or [], allow_full=cfg.get("allow_full_scan", True),
                      busy=busy_times(cur_["id"] if cur_ else 0), examples=[(x, v["name"]) for x, v in EXAMPLES.items()],
                      timers=(meta("schedule", {}) or {}).get("timers") or [], max_addr=cfg.get("scan_max_addresses") or 1024,
                      rep=None if new else report_form(cur_["id"] if cur_ else 0, cur_["name"] if cur_ else "Full scan"), rep_on=rep_on())

    def rep_on() -> dict:
        """{profile: "every Monday, 07:00"} of the active reports by e-mail (0 = full scan)."""
        return {r["profile_id"]: RP.when(dict(r)) for r in q("SELECT profile_id, cycle, day, time FROM reports WHERE active=1")}

    @app.post("/profiles")
    async def profile_save(request: Request):
        form = await _form(request)
        fl = request.state.form_lists
        user = who(request, "operate")
        pid = V.number(form.get("id")) or None
        try:
            tg = J.parse_targets(form.get("targets", ""), host_names()) if form.get("where") == "hosts" else []
            if form.get("where") == "hosts" and not tg:
                raise CS.SelError("please name hosts or networks, or choose the whole scope")
            new = CS.save_profile(wcon(), cfg, user, form, fl.get("check", []), tg, order, meta("scope", {}) or {},
                                  (CS.core_checks(con) or {}).get("windows") or [], pid)
        except (CS.SelError, J.JobError) as ex:                      # keep what was entered
            sel = selection_now()
            rows_ = profile_rows()
            f = {"id": pid, "name": form.get("name", ""), "note": form.get("note", ""), "checks": fl.get("check", []),
                 "targets": [x for x in re.split(r"[\s,;]+", form.get("targets", "")) if x], "schedule": form.get("schedule", "none"),
                 "where": form.get("where"), "day": int(form["day"]) if str(form.get("day")) in list("0123456") else 0, "time": form.get("time") or "", "over": []}
            return render("profiles.html", request, status_code=400, nav="profiles", sel=sel, rows=rows_, err=str(ex),
                          cur=next((x for x in rows_ if x["id"] == pid), None), new=pid is None, f=f, checks=check_rows(sel), topics=S.TOPICS,
                          days=CS.DAYS, steps_all=S.ORDER, full_steps=S.steps(sel["active"], full=True), host_steps=cfg.get("scan_steps") or [],
                          allow_full=cfg.get("allow_full_scan", True), busy=busy_times(pid or 0), examples=[], timers=[],
                          max_addr=cfg.get("scan_max_addresses") or 1024, rep=None, rep_on=rep_on())
        return _back({"back": f"/profiles?p={new}"}, msg="profile saved")

    @app.post("/profiles/{pid}/delete")
    async def profile_delete(request: Request, pid: int):
        await _form(request)
        try:
            name = CS.delete_profile(wcon(), cfg, who(request, "operate"), pid)
        except CS.SelError as ex:
            return _back({"back": "/profiles"}, err=str(ex))
        return _back({"back": "/profiles"}, msg=f"profile {name} deleted – its results stay")

    @app.post("/scans")
    async def scans_create(request: Request):
        form = await _form(request)
        from urllib.parse import parse_qs
        body = (await request.body()).decode("utf-8", "replace")
        steps = parse_qs(body).get("step", [])
        kind = "full" if form.get("kind") == "full" else "recheck"
        if form.get("kind") == "profile":
            user = who(request, "operate")
            prof = CS.profile(con, V.number(form.get("profile")))
            try:
                if not prof:
                    raise J.JobError("please choose a scan profile")
                jid = J.queue_profile(wcon(), cfg, user, prof, form.get("note", ""), meta("scope", {}) or {})
            except J.JobError as ex:
                return _back({"back": "/scans?kind=profile" + (f"&profile={prof['id']}" if prof else "")}, err=str(ex))
            return _back({"back": f"/scans?job={jid}"}, msg=f"job #{jid} queued: {prof['name']}")
        try:
            targets = [] if kind == "full" else J.parse_targets(form.get("targets", ""), host_names())
            jid = J.queue(wcon(), cfg, who(request, "operate"), kind, targets, steps, form.get("note", ""), meta("scope", {}) or {})
        except (J.JobError, ValueError) as ex:
            from urllib.parse import urlencode
            from fastapi.responses import RedirectResponse
            return RedirectResponse("/scans?" + urlencode({"err": str(ex), "k": flash_mac("", str(ex)), "t": form.get("targets", ""),
                                                           "s": ",".join(steps), "note": form.get("note", "")}), status_code=303)
        return _back({"back": f"/scans?job={jid}"}, msg=f"job #{jid} queued")

    @app.post("/scans/{jid}/cancel")
    async def scans_cancel(request: Request, jid: int):
        form = await _form(request)
        try:
            st = J.cancel(wcon(), cfg, who(request, "operate"), jid)
        except J.JobError as ex:
            return _back({"back": "/scans"}, err=str(ex))
        return _back({"back": "/scans"}, msg=f"job #{jid} {'cancelled' if st == 'queued' else 'is being stopped'}")

    @app.get("/scans/{jid}/log")
    def scans_log(jid: int, offset: int = 0):
        j = con.execute("SELECT status, log, run_id, error FROM jobs WHERE id=?", (jid,)).fetchone()
        if not j:
            raise HTTPException(404, "job not found")
        text = ""
        lp = Path(j["log"]) if j["log"] else None
        jobsdir = (Path(cfg["db"]).parent / "jobs").resolve()
        if lp and lp.resolve().parent == jobsdir and lp.exists():
            with open(lp, "rb") as fh:
                fh.seek(max(0, offset))
                raw = fh.read(200_000)
            text = raw.decode("utf-8", "replace")
            offset = max(0, offset) + len(raw)
        return JSONResponse({"status": j["status"], "text": text, "offset": offset, "run": j["run_id"], "error": j["error"]})

    @app.get("/audit", response_class=HTMLResponse)
    def audit_page(request: Request, n: int = 300):
        ident = request.state.ident

        def shown(r):
            """Names of private views are for their owner, reasons of failed sign-ins for operators (e.g. which name exists)."""
            d = json.loads(r["details"] or "{}")
            if r["action"].startswith("view.") and not d.get("shared") and r["user"] != ident.uid:
                return dict(r, object="(private view)", details={})
            if r["action"] == "signin.failed" and not ident.can("operate"):
                d.pop("reason", None)
            return dict(r, details=d)
        act = M.active(con)
        exp = M.expired(con)
        log = [shown(r) for r in
               q("SELECT * FROM audit ORDER BY id DESC LIMIT ?", max(10, min(n, 5000)))]
        soon = (datetime.now() + timedelta(days=14)).strftime("%Y-%m-%d")
        return render("audit.html", request, nav="audit", active=act, expired=exp, log=log, soon=soon,
                      audit_file=str(cfg.get("audit_log") or ""), siem=siem_health())

    SEV_COL = {"critical": "#ff465a", "high": "#ff9d3c", "medium": "#ffd23f", "low": "#56e0bf", "info": "#57b8ff", "": "#56e0bf"}
    SEV_SHORT = {"critical": "CRIT", "high": "HIGH", "medium": "MED", "low": "LOW", "info": "INFO"}
    env.globals.update(SEV_COL=SEV_COL, SEV_SHORT=SEV_SHORT)

    FILTERS = [x[0] for x in report.HOST_FILTERS]

    def _hosts_filter(H, f, qtext):
        if f == "none":
            hs = [h for h in H.values() if not h["retired"]]
        else:
            f, run = f if f in FILTERS else "all", current_key()[0]
            hs = [h for h in H.values() if f in host_flags(h, run)]
        if qtext:
            ql = qtext.lower()
            hs = [h for h in hs if ql in " ".join([h["label"], h.get("ip") or "", h.get("os") or "",
                                                     *[x["fid"] for x in h["items"]]]).lower()]
        return hs

    @app.get("/devices", response_class=HTMLResponse)
    def devices_page(request: Request, f: str = "open", g: str = "net", v: str = "list", sel: str = "", q_: str = Query("", alias="q")):
        k = current_key()
        if not k:
            return empty(request)
        cs = current(k)
        H, m = cs["hosts"], cs["m"]
        fl = [host_flags(h, k[0]) for h in H.values()]
        counts = {x: sum(1 for y in fl if x in y) for x in FILTERS}
        hs = _hosts_filter(H, f, q_)
        hs.sort(key=lambda h: (-h["pts"], -h["n_open"], h["label"]))
        if g == "os":
            keyf = lambda h: (h.get("os") or "unknown")  # noqa: E731
        elif g == "sev":
            keyf = lambda h: {"critical": "1 critical", "high": "2 high", "medium": "3 medium", "low": "4 low"}.get(h["worst"], "5 no open findings")  # noqa: E731
        elif g == "none":
            keyf = lambda h: "All hosts"  # noqa: E731
        else:
            keyf = lambda h: h["net"]  # noqa: E731
        groups: dict = {}
        for h in hs:
            groups.setdefault(keyf(h), []).append(h)
        def gsort(x):
            if g == "net":
                try:
                    return (0, int(ipaddress.ip_network(x[0]).network_address))
                except ValueError:
                    return (1, 0)
            return (0, x[0])
        glist = [{"name": n, "hosts": v_, "open": sum(1 for h in v_ if h["n_open"])} for n, v_ in sorted(groups.items(), key=gsort)]
        selh = H.get(sel) if sel else None
        sel_rc = recheck_url([selh["ip"]] if selh and selh.get("ip") else [], [x["fid"] for x in selh["items"]] or ["NWATCH-001", "NWATCH-003"],
                             f"Re-check {selh['label']}") if selh else ""
        return render("devices.html", request, nav="devices", H=H, groups=glist, hosts=hs, counts=counts, f=f, g=g, v=v,
                      qtext=q_, sel=selh, sel_rc=sel_rc, host_filters=report.HOST_FILTERS, as_of=m["as_of"], base=m["base"], n_rc=len(k[1]),
                      long_days=int(cfg.get("long_unseen_days") or 30), bulk=f != "retired" and v != "tiles" and request.state.ident.can("operate"),
                      back=request.scope["path"] + ("?" + request.url.query if request.url.query else ""))

    @app.get("/devices/{key:path}", response_class=HTMLResponse)
    def device_page(request: Request, key: str, f: str = "", tab: str = "finding", all: int = 0):
        k = current_key()
        if not k:
            return empty(request)
        cs = current(k)
        H, m, sc = cs["hosts"], cs["m"], cs["sc"]
        h = H.get(key)
        if not h:
            raise HTTPException(404, "device not found")
        if f and f not in titles:
            raise HTTPException(404, "finding not found")
        import changes  # n8watch
        cur = m["data"]
        names = changes._names(cur)
        # all checked findings: open/review/info on this host, or "no finding" (checked, host not affected)
        mine = {x["fid"]: x for x in h["items"]}
        tiles = []
        for fid in order:
            ff = next((x for x in cur.get("findings", []) if x["id"] == fid), None)
            p = sc["findings"].get(fid) or {}
            if fid in mine:
                it = mine[fid]
                tiles.append(dict(it, st=it["status"], entry=it["entries"][0], more=len(it["entries"]) - 1))
            elif all and ff and ff.get("status") in ("OPEN", "REVIEW", "INFO", "RESOLVED") and h["seen_now"] and p.get("group") != "" \
                    and not (sc["findings"].get(fid) or {}).get("scope") == "domain":
                tiles.append({"fid": fid, "title": titles.get(fid, fid), "st": "RESOLVED", "entry": "not affected",
                              "sev": p.get("severity", "info"), "grp": p.get("group", ""), "pts": 0, "more": 0, "entries": []})
        gname = {gg["key"]: gg["name"] for gg in sc["groups"]}
        tg: dict = {}
        for t in tiles:
            tg.setdefault(t["grp"], []).append(t)
        tgroups = [{"key": gk, "name": gname.get(gk, "Other"), "tiles": tg[gk], "pts": sum(t["pts"] for t in tg[gk])}
                   for gk in [gg["key"] for gg in sc["groups"]] + [""] if gk in tg]
        selfid = f or (h["items"][0]["fid"] if h["items"] else (tiles[0]["fid"] if tiles else ""))
        sel = next((t for t in tiles if t["fid"] == selfid), None)
        if not sel and selfid:
            p = sc["findings"].get(selfid) or {}
            sel = {"fid": selfid, "title": titles.get(selfid, selfid), "st": "RESOLVED", "entry": "not affected", "entries": [],
                   "sev": p.get("severity", "info"), "grp": p.get("group", ""), "pts": 0}
        panel = {}
        if sel:
            ff = next((x for x in cur.get("findings", []) if x["id"] == selfid), {}) or {}
            whys = []
            for e in sel.get("entries") or []:
                ips = importer.IP_RE.findall(e)
                try:
                    whys.append((e, report.why(selfid, e, ips[0] if ips else None, cur)))
                except Exception:  # noqa: BLE001
                    whys.append((e, ""))
            # previous full run: was this host affected?
            fr = full_runs()
            prev_id = fr[fr.index(k[0]) - 1] if k[0] in fr and fr.index(k[0]) > 0 else None
            prev_st = None
            if prev_id:
                pd = data(prev_id)
                pn = changes._names(pd)
                pf = next((x for x in pd.get("findings", []) if x["id"] == selfid), None)
                if pf:
                    hit = any(changes._key(e, pn) in (key, f"ip:{h.get('ip')}") for e in pf.get("affected") or [])
                    prev_st = pf["status"] if hit else ("RESOLVED" if pf["status"] in ("OPEN", "REVIEW", "INFO", "RESOLVED") else pf["status"])
            others = sorted({oh["key"] for oh in H.values() if oh["key"] != key and any(x["fid"] == selfid for x in oh["items"])})
            ms = meta("mitigation_status", {}) or {}
            mit = [dict(cat["mitigations"][mi], id=mi, st=ms.get(mi) or {}) for mi in miti_of.get(selfid, []) if mi in cat["mitigations"]]
            p = sc["findings"].get(selfid) or {}
            panel = {"fid": selfid, "title": titles.get(selfid, selfid), "st": sel["st"], "whys": whys, "info": cat["info"].get(selfid) or {},
                     "method": ff.get("method", ""), "note": ff.get("note", ""), "prev_st": prev_st, "prev_id": prev_id,
                     "others": others, "mit": mit, "sev": p.get("severity", ""), "grp": gname.get(p.get("group", ""), ""),
                     "pts": sel.get("pts", 0), "rc": [x for x in m["rc"].get(selfid, []) if h["label"] in x],
                     "marks": [mk for mk in cs["marks"] if mk["fid"] in (selfid, "*") and mk["device"] in (key, "*")]}
        # history: last full runs + current state
        import copy as _copy
        fr = full_runs()
        cur_l = _copy.copy(cur)
        cur_l["started"] = m["as_of"]
        hv = history.build([data(x) for x in fr[:fr.index(k[0])][-6:]] + [data(k[0])] + ([cur_l] if k[1] else []), 8)
        hrows = hv.get("h", {}).get(key, []) or hv.get("h", {}).get(f"ip:{h.get('ip')}", [])
        seen = q("SELECT r.id, r.profile, r.started, h.ip FROM run_hosts h JOIN runs r ON r.id=h.run_id "
                 "WHERE h.device=? ORDER BY r.started DESC LIMIT 12", key)
        nf = sum(1 for t in tiles if t["st"] == "RESOLVED") if all else None
        rurl = recheck_url([h["ip"]] if h.get("ip") else [], [x["fid"] for x in h["items"]] or ["NWATCH-001", "NWATCH-003"], f"Re-check {h['label']}")
        return render("device.html", request, nav="devices", h=h, tgroups=tgroups, panel=panel, tab=tab, all=all, key=key,
                      recheck=rurl,
                      hist=hrows, hist_runs=hv.get("runs", []), seen=seen, n_nofinding=nf, as_of=m["as_of"],
                      selfid=selfid, n_checked=sum(1 for x in cur.get("findings", []) if x.get("status") in ("OPEN", "REVIEW", "INFO", "RESOLVED")))

    @app.get("/fixes", response_class=HTMLResponse)
    def fixes_page(request: Request):
        k = current_key()
        if not k:
            return empty(request)
        cs = current(k)
        st = {f["id"]: {"status": S.shown(f), "n_affected": len(f.get("affected") or [])} for f in cs["eff"].get("findings", [])}
        r = run_row(k[0])
        ms = meta("mitigation_status", {})
        items = []
        for mid, m in (cat["mitigations"] or {}).items():
            fl = [{"fid": x, "status": None, "n_affected": 0, **st.get(x, {}), "title": titles.get(x, x)}
                  for x in m.get("findings") or []]
            items.append(dict(m, id=mid, st=ms.get(mid) or {}, fl=fl,
                              n_open=sum(1 for x in fl if x["status"] in ("OPEN", "REVIEW")),
                              n_hosts=sum(x["n_affected"] or 0 for x in fl if x["status"] in ("OPEN", "REVIEW"))))
        items.sort(key=lambda m: (m["n_open"] == 0, -m["n_hosts"], m["id"]))
        return render("fixes.html", request, nav="fixes", run=r, items=items)

    @app.get("/api/runs")
    def api_runs():
        return JSONResponse([{k: v for k, v in x.items()} for x in runs()])

    @app.exception_handler(OverflowError)
    async def too_large(request: Request, ex: OverflowError):         # an ID larger than the database can store
        return render("error.html", request, status_code=404, code=404, msg="not found")

    @app.exception_handler(HTTPException)
    async def http_error(request: Request, ex: HTTPException):
        return render("error.html", request, status_code=ex.status_code, code=ex.status_code, msg=ex.detail)

    return app


# ---- SVG trend (server-side, no JS library) --------------------------------------------------
def trend_svg(rs: list) -> str:
    if not rs:
        return ""
    W, H, L, T, B = 680, 200, 34, 12, 30
    n = len(rs)

    def x(i):
        return L + (W - L - 10) * (i / (n - 1) if n > 1 else 0.5)

    def y(v):
        return T + (H - T - B) * (1 - (v or 0) / 100)

    out = [f'<svg viewBox="0 0 {W} {H}" class="trend" role="img" aria-label="Exposure score over the last {n} runs">']
    for v in (0, 25, 50, 75, 100):
        out.append(f'<line x1="{L}" x2="{W - 10}" y1="{y(v):.1f}" y2="{y(v):.1f}" class="grid"/>'
                   f'<text x="{L - 6}" y="{y(v) + 4:.1f}" class="ax" text-anchor="end">{v}</text>')
    groups: dict = {}
    for i, r in enumerate(rs):
        for g in (r.get("score") or {}).get("groups", []):
            groups.setdefault(g["key"], (g["name"], []))[1].append((i, g.get("score")))
    for k, (name, pts) in groups.items():
        p = " ".join(f"{x(i):.1f},{y(v):.1f}" for i, v in pts if v is not None)
        out.append(f'<polyline points="{p}" fill="none" stroke="{GROUP_COLOR.get(k, "#76859e")}" stroke-width="1.6" '
                   f'stroke-dasharray="4 4" opacity=".85"><title>{escape(name)}</title></polyline>')
    p = " ".join(f"{x(i):.1f},{y(r['exposure']):.1f}" for i, r in enumerate(rs))
    out.append(f'<polyline points="{p}" fill="none" stroke="#ff9d3c" stroke-width="2.6"/>')
    for i, r in enumerate(rs):
        out.append(f'<a href="/runs/{quote(r["id"])}"><circle cx="{x(i):.1f}" cy="{y(r["exposure"]):.1f}" r="4" class="pt">'
                   f'<title>{escape(_dt(r["started"]))} – {r["exposure"]} ({escape(r["band"])})</title></circle></a>')
        if n <= 8 or i % max(1, n // 6) == 0 or i == n - 1:
            out.append(f'<text x="{x(i):.1f}" y="{H - 8}" class="ax" text-anchor="{'end' if i == n - 1 and n > 1 else 'middle'}">{escape(_dt(r["started"], "%d %b"))}</text>')
    out.append("</svg>")
    return "".join(out)

