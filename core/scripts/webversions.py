"""Versions that web services show without a logon: Exchange, vCenter and ASP.NET on IIS (NWATCH-052/053/054).

Read only: a few ordinary requests per host to ports the port scan found open – no logon, no crafted paths, no exploit
test. Everything that comes back is untrusted: total time and size per answer are limited, only version numbers and
yes/no signs are taken from it."""
from __future__ import annotations

import re
import socket
import ssl
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from urllib.parse import urljoin, urlsplit

UA = "n8watch"
TIMEOUT = 8.0                   # seconds per request, connection and complete answer together
MAX_ANSWER = 256 * 1024
MAX_IIS_PORTS = 8               # per host
WORKERS = 16
BUDGET_SECONDS = 900            # for all hosts together; hosts not asked in time keep their last state
HOST_SECONDS = 120              # per host; what is left then counts as not answered
MAX_NAMES = 6                   # host names tried per host (reverse DNS, certificate, NTLM information)
MAX_DIRS = 4                    # application folders tried per site
PROBE = "n8watch-version-check"                 # does not exist
PROBE_PATH = f"/{PROBE}.aspx"                   # ASP.NET answers with its own "not found" page
# Windows services on http.sys that are no web sites (WinRM, WSDAPI, UPnP)
HTTPAPI_SKIP = {2869, 5357, 5358, 5985, 5986, 47001}

SOAP = ('<?xml version="1.0" encoding="UTF-8"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/">'
        '<soapenv:Body><RetrieveServiceContent xmlns="urn:vim25"><_this type="ServiceInstance">ServiceInstance</_this>'
        '</RetrieveServiceContent></soapenv:Body></soapenv:Envelope>')


def _tls() -> ssl.SSLContext:
    """No certificate check (nothing secret is sent, internal servers are often self-signed) and old TLS versions
    allowed – old servers are the ones this check is for."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
        ctx.minimum_version = ssl.TLSVersion.TLSv1
    except (ssl.SSLError, ValueError):
        pass
    return ctx


def fetch(ip: str, port: int, tls: bool, path: str, body: str | None = None, headers: dict | None = None,
          name: str = "") -> dict:
    """One HTTP request to ip (name: host name for the Host header and SNI), redirects are not followed. -> {"status", "headers" (names in lower case), "body"}.
    Raises OSError (also ssl.SSLError) or ValueError if there is no usable answer."""
    end = time.monotonic() + TIMEOUT

    def left() -> float:
        t = end - time.monotonic()
        if t <= 0:
            raise TimeoutError("time limit")
        return t

    data = (body or "").encode()
    host = name or ip
    h = {"Host": host if port in (80, 443) else f"{host}:{port}", "User-Agent": UA, "Accept": "*/*", "Connection": "close",
         **(headers or {}), **({"Content-Length": str(len(data))} if body is not None else {})}
    req = f"{'POST' if body is not None else 'GET'} {path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in h.items()) + "\r\n"
    s = socket.create_connection((ip, port), timeout=left())
    try:
        if tls:
            s.settimeout(left())
            s = _tls().wrap_socket(s, server_hostname=name or None)
        s.settimeout(left())
        s.sendall(req.encode() + data)
        buf = bytearray()
        while len(buf) < MAX_ANSWER:
            s.settimeout(left())
            try:
                part = s.recv(16384)
            except ssl.SSLError:            # closed without a TLS goodbye: what arrived so far counts
                if buf:
                    break
                raise
            if not part:
                break
            buf += part
            if _complete(buf):
                break
    finally:
        s.close()
    head, _, rest = bytes(buf[:MAX_ANSWER]).partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    m = re.match(r"HTTP/1\.[01] (\d{3})", lines[0])
    if not m:
        raise ValueError("no HTTP answer")
    hd: dict = {}
    for ln in lines[1:200]:
        k, sep, v = ln.partition(":")
        if sep:
            k = k.strip().lower()
            hd[k] = f"{hd[k]}, {v.strip()}" if k in hd else v.strip()
    if "chunked" in hd.get("transfer-encoding", "").lower():
        rest = _dechunk(rest)
    return {"status": int(m.group(1)), "headers": hd, "body": rest.decode("utf-8", "replace")}


def _complete(buf: bytearray) -> bool:
    """The whole answer is there (Content-Length or last chunk) – do not wait for the server to close."""
    i = buf.find(b"\r\n\r\n")
    if i < 0:
        return False
    head = bytes(buf[:i]).lower()
    m = re.search(rb"\r\ncontent-length:\s*(\d{1,12})", head)
    if m:
        return len(buf) - i - 4 >= int(m.group(1))
    return b"chunked" in head and buf.endswith(b"0\r\n\r\n")


def _dechunk(raw: bytes) -> bytes:
    out, i = bytearray(), 0
    while True:
        j = raw.find(b"\r\n", i)
        m = re.match(rb"[0-9A-Fa-f]{1,8}", raw[i:j]) if j >= 0 else None
        n = int(m.group(0), 16) if m else 0
        if not n:
            return bytes(out)
        out += raw[j + 2:j + 2 + n]
        i = j + 2 + n + 2


# --- what the answers say ---------------------------------------------------
def parse_vcenter(text: str) -> dict | None:
    """ServiceContent.about of a vCenter -> {"version", "build"}; None for ESXi and everything else."""
    m = re.search(r"<about\b[^>]{0,200}>(.{0,4000}?)</about>", text, re.S)
    if not m:
        return None

    def field(name, rx):
        v = re.search(rf"<{name}>\s*({rx})\s*</{name}>", m.group(1))
        return v.group(1) if v else ""
    if field("productLineId", r"[\w.-]{1,30}") != "vpx":
        return None
    return {"version": field("version", r"\d[\d.]{0,20}"), "build": field("build", r"\d{1,10}")}


def parse_exchange(r: dict) -> dict | None:
    """Outlook on the web: X-OWA-Version has the full build; the paths in the logon page only three parts."""
    m = re.match(r"\d{1,2}\.\d{1,2}\.\d{1,5}\.\d{1,5}\b", r["headers"].get("x-owa-version", ""))
    if m:
        return {"build": m.group(0), "source": "X-OWA-Version"}
    m = re.search(r"/owa/(?:auth/)?(\d{1,2}\.\d{1,2}\.\d{1,5}(?:\.\d{1,5})?)/", r["body"])
    if m:
        return {"build": m.group(1), "source": "path in the logon page"}
    if "x-owa-version" in r["headers"] or "/owa/auth/logon.aspx" in r["headers"].get("location", "").lower():
        return {"build": "", "source": "logon page"}
    return None


ASPNET_BUILD = re.compile(r"ASP\.NET[^<>:\d]{0,20}:\s{0,20}(?:&nbsp;)?\s{0,20}(\d\.\d{1,2}\.\d{1,5}(?:\.\d{1,5})?)", re.I)
ASPNET_PAGE = re.compile(r"<title>[^<]{0,300}</title>.{0,3000}?<h1>[^<]{0,80}'/[^<]{0,200}<hr", re.I | re.S)


WEBFORMS = re.compile(r"""<input[^>]{0,200}\bname=["']__VIEWSTATE["']|(?:src|href)=["'][^"']{0,300}(?:WebResource|ScriptResource)\.axd\?""", re.I)
COOKIE = re.compile(r"(?:^|[,;\s])(?:ASP\.NET_SessionId|\.ASPXAUTH|\.ASPXANONYMOUS|__RequestVerificationToken_)", re.I)


def parse_aspnet(r: dict) -> dict:
    """One answer -> {"aspnet": "yes" | "no" | "unknown", "build": full build or "", "sign": why}.
    X-Powered-By is no sign: IIS sends it by default, also without ASP.NET. X-AspNet-Version only names the runtime
    (4.0.30319 for every 4.x), never the patch level."""
    h, body = r["headers"], r["body"]
    m = ASPNET_BUILD.search(body)
    if m:
        return {"aspnet": "yes", "build": m.group(1), "sign": "version in the error page"}
    for hit, sign in ((h.get("x-aspnet-version") or h.get("x-aspnetmvc-version"), "ASP.NET version header"),
                      (COOKIE.search(h.get("set-cookie", "")) or "aspxerrorpath=" in h.get("location", "").lower(),
                       "ASP.NET cookie or error redirect"),
                      (ASPNET_PAGE.search(body), "ASP.NET error page"),
                      (WEBFORMS.search(body), "ASP.NET Web Forms page")):
        if hit:
            return {"aspnet": "yes", "build": "", "sign": sign}
    if r["status"] == 404 and "microsoft-iis" in h.get("server", "").lower():
        return {"aspnet": "no", "build": "", "sign": "IIS answers itself"}
    return {"aspnet": "unknown", "build": "", "sign": f"HTTP {r['status']}"}


RESOURCE = re.compile(r"""["'](/(?:[\w.~-]{1,80}/){0,6}WebResource\.axd)\?d=([\w-]{10,400}={0,2})&(?:amp;)?t=(\d{18})["']""", re.I)
# scripts that are built into System.Web.dll itself – other WebResource files belong to third-party controls
SYSTEM_WEB_JS = re.compile(r"function WebForm_(?:PostBackOptions|DoPostBackWithOptions|AutoFocus|FindFirstFocusableChild)\b|"
                           r"var Page_ValidationVer\b")


def resource_urls(body: str) -> list[tuple[str, str]]:
    """-> [(path, file date YYYY-MM-DD)] from WebResource.axd links: t is the last write time of the DLL that contains the
    resource, in .NET ticks (AssemblyResourceLoader in the published .NET Framework source)."""
    out: dict = {}
    for path, d, t in RESOURCE.findall(body):
        try:
            day = datetime(1, 1, 1) + timedelta(microseconds=int(t) // 10)
        except OverflowError:
            continue
        if 2005 <= day.year and day <= datetime.now() + timedelta(days=2) and ".." not in path:
            out.setdefault(f"{path}?d={d}&t={t}", day.strftime("%Y-%m-%d"))
    return list(out.items())


def app_dirs(body: str, path: str) -> list[str]:
    """Folders of links on the same site, first level first ("/app/"), without static ones."""
    out = []
    for u in [path, *re.findall(r"""(?:href|src|action)=["']([^"'<>\s]{1,300})["']""", body)[:300]]:
        p = urlsplit(urljoin("http://x" + path, u)) if not u.startswith(("#", "javascript:", "mailto:")) else None
        m = re.match(r"/([A-Za-z0-9_-][\w.-]{0,60})/", p.path) if p and p.netloc == "x" else None
        if m and not re.fullmatch(r"(?i)(css|js|images?|img|fonts?|scripts?|content|styles?|static|assets|aspnet_client|bundles)", m.group(1)):
            d = f"/{m.group(1)}/"
            if d not in out:
                out.append(d)
    return out


NAME = re.compile(r"(?=.{1,253}$)[A-Za-z0-9_]([A-Za-z0-9_-]{0,62})(\.[A-Za-z0-9_-]{1,63})*")


def host_names(h: dict) -> list[str]:
    """Names a site on this host may be bound to: reverse DNS, certificates and NTLM information from the port scan.
    They are only sent as Host header/SNI to this host's own address."""
    out: list[str] = []

    def add(n):
        if len(out) >= MAX_NAMES:                  # a certificate can list any number of names
            return
        n = (n or "").strip().rstrip(".").lower()
        if n and NAME.fullmatch(n) and not re.fullmatch(r"[\d.]+", n) and n not in out:
            out.append(n)
    add(h.get("hostname"))
    for pi in (h.get("ports") or {}).values():
        sc = pi.get("scripts") or {}
        for m in re.finditer(r"DNS_Computer_Name:\s*(\S+)", sc.get("http-ntlm-info") or ""):
            add(m.group(1))
        cert = sc.get("ssl-cert") or ""
        for m in re.finditer(r"\bDNS:([^,\s]+)", cert):
            add(m.group(1))
        m = re.search(r"^Subject:.*?commonName=([^/\s]+)", cert, re.M)
        add(m.group(1) if m else "")
    return out[:MAX_NAMES]


# --- asking the hosts -------------------------------------------------------
def candidates(h: dict) -> tuple[bool, list[tuple[int, bool]], list[tuple[int, bool]]]:
    """-> (443 open, [(port, TLS)] of the IIS ports, the same for ports where Windows (http.sys) knows no site for the
    bare address – there IIS answers only to a host name) from the port scan of one host."""
    iis, api, p443 = [], [], False
    for pk, pi in (h.get("ports") or {}).items():
        num, _, proto = pk.partition("/")
        if proto != "tcp" or pi.get("state", "open") != "open":
            continue
        p443 |= num == "443"
        prod = (pi.get("product") or "").lower()
        if "microsoft iis" in prod or ("microsoft httpapi" in prod and int(num) not in HTTPAPI_SKIP):
            (iis if "microsoft iis" in prod else api).append(
                (int(num), pi.get("tunnel") == "ssl" or pi.get("service") == "https" or num == "443"))
    for x in (iis, api):
        x.sort(key=lambda x: (x[0] != 443, x[0]))
    return p443, iis, api


def ask_site(get, port: int, tls: bool, name: str) -> dict | None:
    """One IIS site (bare address or one host name) -> best sign of ASP.NET and its patch level, None without an answer.
    Ordinary GETs only: start page (redirects within the site), pages that do not exist, a script of ASP.NET itself."""
    best = {"aspnet": "no", "build": "", "date": "", "sign": "IIS answers itself"}
    pages: list[tuple[str, dict]] = []

    def learn(r) -> bool:
        a = parse_aspnet(r)
        if a["build"] or (a["aspnet"] == "yes" and best["aspnet"] != "yes"):
            best.update(a)
        return bool(best["build"])

    path = "/"
    for _ in range(3):                                          # start page, redirects only within the same site
        r = get(port, tls, path, name=name)
        if r is None:
            return None if path == "/" else best
        if name and "microsoft-iis" not in r["headers"].get("server", "").lower():
            return None                                         # no IIS site with this name
        pages.append((path, r))
        if learn(r):
            return best
        loc = r["headers"].get("location", "")
        if not loc or r["status"] not in (301, 302, 303, 307, 308):
            break
        try:
            nxt = urlsplit(urljoin(f"{'https' if tls else 'http'}://{name or get.ip}:{port}{path}", loc))
            same = (nxt.hostname, nxt.scheme, nxt.port or (443 if nxt.scheme == "https" else 80)) == \
                (name or get.ip, "https" if tls else "http", port)
        except ValueError:
            break
        if not same:
            get.names.append(nxt.hostname or "")                # the site's real name: asked next, at this address
            break
        path = (nxt.path or "/") + (f"?{nxt.query}" if nxt.query else "")
        if not re.fullmatch(r"/[\x21-\x7e]{0,1000}", path) or any(path == p for p, _ in pages):
            break
    dirs = []
    for p, r in pages:
        dirs += [d for d in app_dirs(r["body"], p.split("?")[0]) if d not in dirs]
    plain = None
    for d in ["/", *dirs[:MAX_DIRS], *(["/RDWeb/"] if "/RDWeb/" not in dirs else [])]:
        r = get(port, tls, f"{d}{PROBE}.aspx", name=name)
        if r is None:
            return best if best["aspnet"] == "yes" else {**best, "aspnet": "unknown", "sign": "not all requests answered"}
        if learn(r):
            return best
        if d == "/":
            plain = r
    for p, r in pages:                                          # file date of System.Web.dll in the page's own script links
        for url, day in resource_urls(r["body"])[:4]:
            js = get(port, tls, url, name=name)
            if js and js["status"] == 200 and SYSTEM_WEB_JS.search(js["body"]):
                return {**best, "aspnet": "yes", "date": day, "sign": "file date of System.Web.dll in a WebResource link"}
    if best["aspnet"] != "yes":                                 # own error pages hide ASP.NET: it refuses ":" in a path with 400
        a, b = get(port, tls, f"/{PROBE}", name=name), get(port, tls, f"/{PROBE}:", name=name)
        if a and b and b["status"] == 400 != a["status"] and "httpapi" not in b["headers"].get("server", "").lower():
            best.update(aspnet="yes", sign="ASP.NET checks the path (400 instead of " + str(a["status"]) + ")")
        elif plain["status"] != 404 or not (a and b):
            best.update(aspnet="unknown", sign=f"HTTP {plain['status']}")
    return best


def _rank(a: dict) -> tuple:
    return bool(a["build"]), bool(a["date"]), {"yes": 2, "unknown": 1}.get(a["aspnet"], 0)


def ask_host(ip: str, h: dict) -> dict:
    """-> {"vcenter", "exchange", "iis": [...], "failed": {port: reason}, "log": [...]} for one host."""
    out: dict = {"vcenter": None, "exchange": None, "iis": [], "failed": {}, "hidden": 0, "log": []}
    end = time.monotonic() + HOST_SECONDS

    def get(port, tls, path, **kw):
        name = kw.get("name") or ""
        shown = f"{ip}:{port}{' [' + name + ']' if name else ''} {path[:120]}"
        try:
            if time.monotonic() > end:
                raise TimeoutError("time limit of the host")
            r = fetch(ip, port, tls, path, **kw)
        except (OSError, ValueError) as ex:
            # a refused name is no failure (no such site), a time limit always is: something may be left unseen
            if not name or isinstance(ex, TimeoutError):
                out["failed"][port] = type(ex).__name__
            out["log"].append(f"{shown} – {type(ex).__name__}")
            return None
        out["log"].append(f"{shown} – HTTP {r['status']} server={r['headers'].get('server', '')[:80]!r}")
        return r
    get.ip, get.names = ip, []

    p443, iis, api = candidates(h)
    if p443 and not any(p == 443 for p, _ in iis + api):
        r = get(443, True, "/sdk/vimServiceVersions.xml")
        if r and "microsoft-iis" in r["headers"].get("server", "").lower():
            iis.insert(0, (443, True))
        elif r and "urn:vim25" in r["body"]:
            r = get(443, True, "/sdk", body=SOAP, headers={"Content-Type": "text/xml; charset=utf-8", "SOAPAction": '"urn:vim25"'})
            v = parse_vcenter(r["body"]) if r else None
            if v:
                out["vcenter"] = {"ip": ip, "port": 443, **v}
    names = host_names(h)
    todo = [(p, t, ["", *names]) for p, t in iis] + [(p, t, names) for p, t in api]
    out["more_iis"] = max(0, len(todo) - MAX_IIS_PORTS)
    for port, tls, sites in todo[:MAX_IIS_PORTS]:
        found, sites = None, list(sites)
        for name in sites:                                      # grows by names the site itself redirects to
            if out["exchange"] is None and port in (80, 443):
                for path in ("/owa/", "/owa/auth/logon.aspx"):
                    r = get(port, tls, path, name=name)
                    x = parse_exchange(r) if r else None
                    if x and (not out["exchange"] or x["build"]):
                        out["exchange"] = {"ip": ip, "port": port, **x}
                    if r is None or (x and x["build"].count(".") == 3):
                        break
            a = ask_site(get, port, tls, name)
            for n in get.names:
                if len(sites) <= MAX_NAMES + 1 and n not in sites and n != ip and NAME.fullmatch(n) and not re.fullmatch(r"[\d.]+", n):
                    sites.append(n)
            get.names.clear()
            if a and (found is None or _rank(a) > _rank(found)):
                found = {**a, "name": name}
            if found and (found["build"] or found["date"]):
                break
        if found is None:
            out["hidden"] += "" not in sites
            continue
        if out["failed"].get(port) not in (None, "TimeoutError"):
            del out["failed"][port]                             # the bare address was refused, a host name answered
        if out["exchange"] and out["exchange"]["port"] == port and found["aspnet"] != "yes":
            found.update(aspnet="yes", sign="Exchange runs on ASP.NET")
        out["iis"].append({"ip": ip, "port": port, **found})
        out["log"].append(f"{ip}:{port} ASP.NET {found['aspnet']} {found['build'] or found['date']} ({found['sign']})")
    for k in ("vcenter", "exchange"):
        if out[k]:
            out["log"].append(f"{ip} {k}: {out[k]}")
    return out


def collect(hosts: dict, budget: float = BUDGET_SECONDS) -> tuple[dict, list[str]]:
    """Asks every host with port 443 or IIS. -> (data["web"], log lines)"""
    end = time.monotonic() + budget
    todo = {ip: h for ip, h in hosts.items() if any(candidates(h))}
    web: dict = {"asked": 0, "vcenter": [], "exchange": [], "iis": [], "failed": {}, "not_asked": [], "hidden": 0}
    log: list[str] = []

    def one(item):
        ip, h = item
        if time.monotonic() > end:
            return ip, None
        try:
            return ip, ask_host(ip, h)
        except Exception as ex:  # noqa: BLE001 – one device never stops the scan; it counts as not answered
            return ip, {"vcenter": None, "exchange": None, "iis": [], "failed": {0: type(ex).__name__}, "log": [f"{ip} {type(ex).__name__}"]}

    with ThreadPoolExecutor(max_workers=WORKERS) as ex:
        for ip, r in ex.map(one, todo.items()):
            if r is None:
                web["not_asked"].append(ip)
                continue
            web["asked"] += 1
            log += r["log"]
            for k in ("vcenter", "exchange"):
                if r[k]:
                    web[k].append(r[k])
            web["iis"] += r["iis"]
            web["hidden"] += r.get("hidden", 0)
            if r.get("more_iis"):
                web["not_asked"].append(ip)
            if r["failed"]:
                web["failed"][ip] = {str(p): why for p, why in r["failed"].items()}
    return web, log
