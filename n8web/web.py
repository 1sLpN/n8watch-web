"""Read-only web UI (delivery 1). Everything comes from the SQLite database – the app never reads
/var/lib/n8watch and never writes. Bind to 127.0.0.1; authentication follows in delivery 4 (Entra SSO
via Apache + mod_auth_openidc in front of the app)."""
from __future__ import annotations

import ipaddress
import os
import re
import json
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
                "NOT_CHECKED": "Not checked", "ERROR": "Error"}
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
    con = db.connect(cfg["db"], readonly=True)          # all reads
    _w: dict = {}

    def wcon():
        """Separate read-write connection, only for marks and the audit log."""
        if "c" not in _w:
            _w["c"] = db.connect(cfg["db"])
        return _w["c"]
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
            hit = await run_in_threadpool(AC.session_user, acct_store, request.cookies.get(AC.COOKIE, ""))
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
                                       "img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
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
        return importer.load_blob(r["blob"]) if r else None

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
        ids = order + sorted(set(fs) - set(order))
        return [dict(fs.get(i) or {"fid": i, "status": None, "n_affected": 0, "points": 0}, title=titles.get(i, i))
                for i in ids]

    def render(name, request, status_code=200, **ctx):
        last = meta("last_import")
        token = csrf_token(request)
        html = env.get_template(name).render(request=request, nav=ctx.pop("nav", ""), last_import=last,
                                             project=meta("project", ""), csrf=token, me=request.state.ident.name,
                                             ident=request.state.ident, sso=mode != "local", logout=logout_url(request), today=M.today(),
                                             max_days=cfg.get("max_accept_days") or 365, source_url=SOURCE_URL, **ctx)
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
    LINKS = [("Current state", "/"), ("Runs & trend", "/trend"), ("Findings", "/findings"), ("Hosts", "/devices"),
             ("Scans", "/scans"), ("Fixes", "/fixes"), ("Archive", "/archive"), ("Audit", "/audit")]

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

    def report_html(html, active="/"):
        import secrets
        nonce = secrets.token_urlsafe(16)
        html = html.replace("<script>", f'<script nonce="{nonce}">')
        # same tabs as every other page: hide the report's own jump links, mark the active tab
        tabs_css = ('<style>.topbar .nav:not(:last-of-type),.topbar .navsep{display:none}'
                    '.topbar .nav:last-of-type{display:flex!important}'
                    '.topbar .nav a{padding:6px 10px;border-radius:6px;border-bottom:2px solid transparent}'
                    f'.topbar .nav a[href="{active}"]{{color:var(--ink);background:rgba(255,255,255,.06);'
                    'border-bottom-color:var(--accent)}</style>')
        html = html.replace("</head>", tabs_css + "</head>", 1)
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
        ms = tuple(con.execute("SELECT COUNT(*), MAX(id), MAX(revoked_at) FROM marks").fetchone())
        return (base["id"], tuple(rcs), base["sha256"], shas, ms, M.today(), R.signature(con), meta("last_import"))

    @lru_cache(maxsize=16)
    def known_state(sid, upto):
        """Last known state from a full run: the run plus its re-checks before `upto` (merged)."""
        from . import state
        f = run_row(sid)
        rcs = [r["id"] for r in q("SELECT id FROM runs WHERE profile='test' AND started>? AND started<? ORDER BY started, id",
                                  f["started"], upto)]
        return state.merge(data(sid), [data(x) for x in rcs], cat["findings"])["data"]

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
        if not changes.ad_checked(data(base_id), "NWATCH-038"):
            fr = full_runs()
            sid = next((x for x in reversed(fr[:fr.index(base_id)]) if changes.ad_checked(data(x), "NWATCH-038")), None)
            if sid:
                ad["NWATCH-038"] = sid
        states = {sid: known_state(sid, b["started"])
                  for sid in {v["state"] for v in missing.values()} | {v["state"] for v in partial.values()} | set(ad.values())}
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
        act = M.active(con)
        eff, notes, mcnt = M.apply(m["data"], act, m["ckey"])
        sc = scoring.score(eff.get("findings", []), {"findings": cat["findings"]}, report_cfg())
        sc_raw = scoring.score(m["data"].get("findings", []), {"findings": cat["findings"]}, report_cfg())
        ret = R.active(con)
        H = hosts.build(m, sc_raw, q("SELECT * FROM devices"), titles, M.finder(act), ret, int(cfg.get("long_unseen_days") or 30))
        return {"m": m, "sc": sc, "hosts": H, "eff": eff, "notes": notes, "mcnt": mcnt, "marks": act, "retired": ret,
                "carried_data": cb["data"]}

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
        eff, _n, _c = M.apply(m["data"], M.active(con), m["ckey"])
        return {"f": {f["id"]: f for f in eff.get("findings", [])}, "data": eff}

    @lru_cache(maxsize=8)
    def now_html(key, static=False):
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
        live = {"as_of": m["as_of"], "base": base.get("started"), "rechecks": labels, "rc": rc, "links": [] if static else LINKS,
                "prev_label": f"Full run {_dt(base.get('started'), '%d %b %H:%M')}"}
        ref = cs["carried_data"]                         # compare with the base run incl. the carried entries
        return report.render(cur, {"findings": cat["findings"]}, ref, [ref] + rcs, report_cfg(),
                             title="Current state – latest result per device and check", history=hist, live=live)

    @app.get("/", response_class=HTMLResponse)
    def now_page(request: Request):
        k = current_key()
        if not k:
            return empty(request)
        return report_html(now_html(k))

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
                             live={"links": LINKS})
        return report_html(html, "/trend")

    # ---- HTML archive: one self-contained file per full run + a weekly snapshot of the current state ----------
    adir = Path(cfg["db"]).parent / "archive"
    ANAME = re.compile(r"^(weekly/\d{4}-W\d{2}|runs/[0-9A-Za-z_.-]+)\.html$")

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

    @app.get("/archive", response_class=HTMLResponse)
    def archive_page(request: Request):
        def ls(sub):
            d_ = adir / sub
            if not d_.is_dir():
                return []
            return [{"name": f"{sub}/{p.name}", "label": p.stem, "size": p.stat().st_size,
                     "when": datetime.fromtimestamp(p.stat().st_mtime).isoformat(timespec="seconds")}
                    for p in sorted(d_.glob("*.html"), reverse=True)]
        return render("archive.html", request, nav="archive", weekly=ls("weekly"), runs_=ls("runs"), adir=str(adir),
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
        return report_html(html, "/trend")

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
        if not form.get("ref"):                         # step 1: user + password -> always on to the code step
            try:
                ref, name = await run_in_threadpool(AC.begin, acct_store, form.get("user", ""),
                                                    form.get("password", ""), None, client)
            except AC.RateLimited as ex:
                with wcon() as c:
                    M.audit(c, cfg, f"local:{str(ex) or '?'}", "signin.limited", str(ex) or "?", {"client": client})
                return _login_page(request, err="Too many sign-in attempts – try again in a few minutes.",
                                   status_code=429, nxt=form.get("next"))
            return _login_page(request, nxt=form.get("next"), ref=ref, who_=name)
        try:                                            # step 2: the code decides
            token, user, role = await run_in_threadpool(AC.finish, acct_store, form.get("ref", ""), form.get("code", ""))
        except AC.SignInError as ex:
            with wcon() as c:
                M.audit(c, cfg, f"local:{ex.user or '?'}", "signin.failed", ex.user or "?", {"reason": str(ex), "client": client})
            return _login_page(request, err="Sign-in failed.", status_code=401, nxt=form.get("next"))
        with wcon() as c:
            M.audit(c, cfg, f"local:{user}", "signin", user, {"method": "local account", "role": role, "client": client})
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
        ident = request.state.ident
        with wcon() as c:
            M.audit(c, cfg, ident.uid, "signin", ident.uid, {"method": "Entra ID", "name": ident.name, "role": ident.role})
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
        if "local-account" in ident.roles:
            await run_in_threadpool(AC.logout, acct_store, request.cookies.get(AC.COOKIE, ""))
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
        for r in reversed(table):
            r["c"] = cnt.get(r["id"], {})
            r["entries"] = sum(v[1] for k, v in r["c"].items() if k in ("OPEN", "REVIEW"))
            ref = last_full
            r["d_exp"] = r["exposure"] - ref["exposure"] if ref else None
            r["d_ent"] = r["entries"] - ref["entries"] if ref else None
            a, b = _parse(r["started"]), _parse(r["finished"])
            r["runtime"] = _dur(b - a) if a and b else "–"
            d = data(r["id"])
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
    def findings_page(request: Request, run: str | None = None):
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
        pf = {fid: {"n_affected": len(f.get("affected") or [])} for fid, f in (pst["f"] if pst else {}).items()}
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
            row["delta"] = row["n_affected"] - (pv["n_affected"] or 0) if pv else None
            counts[row["status"]] = counts.get(row["status"], 0) + 1
            fs.append(row)
        r = dict(run_row(k[0]), started=m["as_of"])
        return render("findings.html", request, nav="findings", run=r, findings=fs, counts=counts, is_latest=True,
                      current=True, n_rc=len(k[1]), base=m["base"], n_carried=len(m["carried"]))

    @app.get("/findings/{fid}", response_class=HTMLResponse)
    def finding_page(request: Request, fid: str):
        if fid not in titles:
            raise HTTPException(404, "finding not found")
        k = current_key()
        if not k:
            return empty(request)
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
            dk = m["ckey"].get((fid, e)) or changes._key(e, names)
            ips = importer.IP_RE.findall(e)
            try:                                          # carried entries: the IP may belong to another device now
                w = "" if (fid, e) in m["ckey"] else report.why(fid, e, ips[0] if ips else None, cur)
            except Exception:  # noqa: BLE001 – an explanation is optional
                w = ""
            dv = devs.get(dk) or {}
            aff.append({"entry": e, "device": dk, "os": dv.get("os") or "", "why": w, "new": dv.get("first_run") == k[0],
                        "carried": (fid, e) in m["ckey"],
                        "mark": find(fid, "*" if dk.startswith("x:") else dk)})
        seen_d: dict = {}
        for a in aff:                                   # hosts to choose from in the mark form
            if not a["device"].startswith("x:") and a["device"] not in seen_d:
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
        tgts = (cur.get("dcs") or []) if scope_dom else sorted({x["entry"].split()[0].split(":")[0] for x in aff
                                                                  if not x["device"].startswith("x:") and not (x["mark"] and x["mark"]["kind"] == "reviewed")})
        rurl = recheck_url(tgts, [fid], f"Re-check {fid}")
        return render("finding.html", request, nav="findings", run=base_r, recheck=rurl, recheck_dom=scope_dom,
                      f={"fid": fid, "status": feff.get("status"), "n_affected": len(feff.get("affected") or []),
                         "points": p.get("points", 0), "calc": p.get("calc", ""), "severity": p.get("severity", ""),
                         "note": fraw.get("note", ""), "method": fraw.get("method", ""), "v": fraw.get("v")},
                      fid=fid, title=titles.get(fid, fid), info=cat["info"].get(fid) or {}, aff=aff,
                      hist=hv.get("f", {}).get(fid, []), hist_runs=hv.get("runs", []), row=row, meth=meth, mit=mit,
                      trend=trend, is_latest=True, rc=M.compact(m["rc"].get(fid, []) + m["cnotes"].get(fid, [])), marks_here=here, as_of=m["as_of"],
                      mark_hosts=mark_hosts)

    # ---- writing: marks -----------------------------------------------------------------------------
    async def _form(request: Request) -> dict:
        from urllib.parse import parse_qs, urlparse
        body = (await request.body())[:200000].decode("utf-8", "replace")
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
        return RedirectResponse(b + sep + urlencode(msg), status_code=303)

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
                ids = [M.create(wcon(), cfg, user, form.get("fid", ""), d, form.get("kind", ""), form.get("reason", ""),
                                form.get("owner", ""), form.get("expires", ""), valid_fids=set(order), valid_devices=valid_dev)
                       for d in devs]
                return _back(form, msg=f"saved for {len(ids)} host{'s' if len(ids) > 1 else ''} "
                                       f"(mark{'s' if len(ids) > 1 else ''} #{ids[0]}{'–#' + str(ids[-1]) if len(ids) > 1 else ''})")
            if form.get("scope") == "all":
                form["device"] = "*"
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
    def scans_page(request: Request, t: str = "", s_: str = Query("", alias="s"), note: str = "", job: int = 0):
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
        sel = [x for x in (s_.split(",") if s_ else []) if x in (cfg.get("scan_steps") or [])]
        return render("scans.html", request, nav="scans", active=active, recent=recent, runs=runs_, worker_age=age,
                      steps_all=cfg.get("scan_steps") or [], pre_t=t, pre_s=sel or ["tcp", "smb"], pre_note=note,
                      focus=job, allow_full=cfg.get("allow_full_scan", True), scope=meta("scope", {}) or {},
                      skipped=meta("import_skipped", {}) or {}, schedule=meta("schedule", {}) or {},
                      max_addr=cfg.get("scan_max_addresses") or 1024)

    @app.post("/scans")
    async def scans_create(request: Request):
        form = await _form(request)
        from urllib.parse import parse_qs
        body = (await request.body()).decode("utf-8", "replace")
        steps = parse_qs(body).get("step", [])
        kind = "full" if form.get("kind") == "full" else "recheck"
        try:
            targets = [] if kind == "full" else J.parse_targets(form.get("targets", ""), host_names())
            jid = J.queue(wcon(), cfg, who(request, "operate"), kind, targets, steps, form.get("note", ""), meta("scope", {}) or {})
        except (J.JobError, ValueError) as ex:
            from urllib.parse import urlencode
            from fastapi.responses import RedirectResponse
            return RedirectResponse("/scans?" + urlencode({"err": str(ex), "t": form.get("targets", ""),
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
        act = M.active(con)
        exp = M.expired(con)
        log = [dict(r, details=json.loads(r["details"] or "{}")) for r in
               q("SELECT * FROM audit ORDER BY id DESC LIMIT ?", max(10, min(n, 5000)))]
        soon = (datetime.now() + timedelta(days=14)).strftime("%Y-%m-%d")
        return render("audit.html", request, nav="audit", active=act, expired=exp, log=log, soon=soon,
                      audit_file=str(cfg.get("audit_log") or ""), siem=siem_health())

    SEV_COL = {"critical": "#ff465a", "high": "#ff9d3c", "medium": "#ffd23f", "low": "#56e0bf", "info": "#57b8ff", "": "#56e0bf"}
    SEV_SHORT = {"critical": "CRIT", "high": "HIGH", "medium": "MED", "low": "LOW", "info": "INFO"}
    env.globals.update(SEV_COL=SEV_COL, SEV_SHORT=SEV_SHORT)

    def _hosts_filter(H, f, qtext):
        if f == "retired":
            hs = [h for h in H.values() if h["retired"]]
            f = "none"
        else:
            hs = [h for h in H.values() if not h["retired"]]
        if f == "none":
            pass
        elif f == "open":
            hs = [h for h in hs if h["n_open"]]
        elif f == "crit":
            hs = [h for h in hs if h["worst"] == "critical"]
        elif f == "review":
            hs = [h for h in hs if h["n_review"] and not h["n_open"]]
        elif f == "clean":
            hs = [h for h in hs if h["seen_now"] and not h["n_open"] and not h["n_review"]]
        elif f == "new":
            hs = [h for h in hs if h["seen_now"] and h["first_run"] == current_key()[0]]
        elif f == "rc":
            hs = [h for h in hs if h["rc"]]
        elif f == "gone":
            hs = [h for h in hs if not h["seen_now"]]
        elif f == "long":
            hs = [h for h in hs if h["long"]]
        else:
            hs = [h for h in hs if h["seen_now"]]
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
        seen = [h for h in H.values() if h["seen_now"]]
        live = [h for h in H.values() if not h["retired"]]          # seen now, or not seen (last known state counts)
        counts = {"all": len(seen), "open": sum(1 for h in live if h["n_open"]),
                  "review": sum(1 for h in live if h["n_review"] and not h["n_open"]),
                  "clean": sum(1 for h in seen if not h["n_open"] and not h["n_review"]),
                  "new": sum(1 for h in seen if h["first_run"] == k[0]), "rc": sum(1 for h in H.values() if h["rc"]),
                  "gone": sum(1 for h in live if not h["seen_now"]),
                  "crit": sum(1 for h in live if h["worst"] == "critical"),
                  "stale": sum(1 for h in live if h["stale"]),
                  "long": sum(1 for h in live if h["long"]), "retired": sum(1 for h in H.values() if h["retired"]),
                  "carried": sum(1 for h in live if h["carried"])}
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
                      qtext=q_, sel=selh, sel_rc=sel_rc, as_of=m["as_of"], base=m["base"], n_rc=len(k[1]),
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
        st = {f["id"]: {"status": f.get("status"), "n_affected": len(f.get("affected") or [])} for f in cs["eff"].get("findings", [])}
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

