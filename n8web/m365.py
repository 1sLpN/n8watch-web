"""Reports through Microsoft 365: app registration with a certificate, Microsoft Graph, HTTPS (443) only.

The app gets its right to send in Exchange Online, for one mailbox ("Application Mail.Send" with a management scope). It must not
have Mail.Send in Entra ID as well: the two grants add up, and the app could then send as every mailbox of the organization.
So a token that carries such a right is refused here, whatever the rest of the settings says.
"""
from __future__ import annotations

import base64
import json
import os
import re
import stat
import time
import uuid
from datetime import datetime, timedelta, timezone
from urllib.parse import quote, urlencode

LOGIN, GRAPH = "login.microsoftonline.com", "graph.microsoft.com"
PORT = 443
MAX_REQUEST = 3_900_000            # bytes; Microsoft takes about 4 MB in one request
WARN_DAYS = 30                     # the console warns this long before the certificate ends
_CERT: dict = {}


class SendError(Exception):
    """Refused or not reachable now; a later attempt can help."""


class NotAllowed(SendError):
    """The app may not send as this mailbox."""


def _plain(x, n: int = 200) -> str:
    return re.sub(r"[^ -~]", " ", str(x or "")).strip()[:n]


def cert_end(path: str) -> datetime:
    """End of the certificate (UTC); read again only when the file changed."""
    st = os.stat(path)
    key = (path, st.st_mtime_ns, st.st_size)
    if _CERT.get("key") != key:
        from cryptography import x509
        with open(path, "rb") as fh:
            c = x509.load_pem_x509_certificate(fh.read(65536))
        end = c.not_valid_after_utc if hasattr(c, "not_valid_after_utc") else c.not_valid_after.replace(tzinfo=timezone.utc)
        _CERT.update(key=key, end=end)
    return _CERT["end"]


def cert_state(path: str) -> dict:
    """For the console: {"until": day, "warn": text}."""
    try:
        end = cert_end(path)
    except (OSError, ValueError, ImportError) as ex:
        return {"until": "", "warn": f"certificate not readable: {type(ex).__name__}"}
    left = end - datetime.now(timezone.utc)
    warn = "the certificate has expired" if left <= timedelta(0) else \
        f"the certificate ends in {left.days} days" if left < timedelta(days=WARN_DAYS) else ""
    return {"until": end.strftime("%Y-%m-%d"), "warn": warn and warn + " – sudo ./setup.sh → Optional setup → mail setup"}


def _assertion(conf: dict) -> str:
    """Proof of the certificate for the sign-in; the private key never leaves this machine."""
    import jwt
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    fd = os.open(conf["key"], os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as fh:
        st = os.fstat(fh.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_mode & 0o077:
            raise ValueError(f"{conf['key']}: must only be readable by its owner (chmod 600)")
        key = serialization.load_pem_private_key(fh.read(65536), None)
    with open(conf["certificate"], "rb") as fh:
        cert = x509.load_pem_x509_certificate(fh.read(65536))
    if cert.public_key().public_numbers() != key.public_key().public_numbers():
        raise ValueError("the private key does not belong to the certificate")
    now = int(time.time())
    thumb = base64.urlsafe_b64encode(cert.fingerprint(hashes.SHA256())).rstrip(b"=").decode()
    return jwt.encode({"aud": f"https://{LOGIN}/{conf['tenant']}/oauth2/v2.0/token", "iss": conf["client"], "sub": conf["client"],
                       "jti": str(uuid.uuid4()), "nbf": now, "iat": now, "exp": now + 300}, key, algorithm="PS256",
                      headers={"x5t#S256": thumb})


def _post(limit, ctx, host: str, path: str, body: bytes, headers: dict) -> tuple[int, dict]:
    """-> (status, JSON answer). Redirects are not followed: the token goes to these two hosts only."""
    import http.client
    con = http.client.HTTPSConnection(host, PORT, context=ctx)
    raw = limit.connect(host, PORT)
    try:
        con.sock = ctx.wrap_socket(raw, server_hostname=host)
        con.request("POST", path, body, {"User-Agent": "n8watch", "Accept": "application/json", **headers})
        r = con.getresponse()
        data = r.read(262144)
    except http.client.HTTPException as ex:
        raise SendError(f"{host}: {type(ex).__name__}") from ex
    finally:
        con.close()
        raw.close()
    try:
        out = json.loads(data) if data else {}
    except ValueError:
        out = {}
    return r.status, out if isinstance(out, dict) else {}


def _token(limit, ctx, conf: dict, proof: str) -> str:
    st, a = _post(limit, ctx, LOGIN, f"/{conf['tenant']}/oauth2/v2.0/token",
                  urlencode({"client_id": conf["client"], "scope": f"https://{GRAPH}/.default", "grant_type": "client_credentials",
                             "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer", "client_assertion": proof}).encode(),
                  {"Content-Type": "application/x-www-form-urlencoded"})
    tok = a.get("access_token")
    if st != 200 or not isinstance(tok, str) or not re.fullmatch(r"[\x21-\x7e]+", tok):
        raise SendError(f"sign-in at Microsoft refused (HTTP {st}): {_plain(str(a.get('error_description') or a.get('error') or '').splitlines()[0] if a else '')}")
    return tok


def rights(tok: str) -> list[str]:
    """Rights granted in Entra ID, from the token. What Exchange Online grants is not in it."""
    try:
        p = tok.split(".")[1]
        r = json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4))).get("roles") or []
        return sorted(_plain(x, 60) for x in r) if isinstance(r, list) else []
    except (IndexError, ValueError, AttributeError):
        return []


def payload(msg, to: list[str]) -> bytes:
    """The e-mail in Graph's form. No copy in the mailbox: with an attachment a list of weak spots would pile up there."""
    files = [{"@odata.type": "#microsoft.graph.fileAttachment", "name": p.get_filename(), "contentType": p.get_content_type(),
              "contentBytes": base64.b64encode(p.get_payload(decode=True)).decode()} for p in msg.iter_attachments()]
    files += [{"@odata.type": "#microsoft.graph.fileAttachment", "name": p.get_filename(), "contentType": p.get_content_type(), "isInline": True,
               "contentId": p["Content-ID"].strip("<> "), "contentBytes": base64.b64encode(p.get_payload(decode=True)).decode()}
              for p in msg.walk() if p["Content-ID"]]                # the logo
    return json.dumps({"message": {"subject": str(msg["Subject"]), "body": {"contentType": "HTML", "content": msg.get_body(("html",)).get_content()},
                                   "toRecipients": [{"emailAddress": {"address": a}} for a in to], "attachments": files},
                       "saveToSentItems": False}).encode()


def _send(limit, ctx, tok: str, sender: str, body: bytes) -> None:
    st, a = _post(limit, ctx, GRAPH, f"/v1.0/users/{quote(sender, safe='@')}/sendMail", body,
                  {"Content-Type": "application/json", "Authorization": f"Bearer {tok}"})
    if st == 202:
        return
    e = a.get("error") if isinstance(a.get("error"), dict) else {}
    code = _plain(e.get("code"), 60)
    if st == 403:
        raise NotAllowed(f"the app may not send as {sender} ({code or 'HTTP 403'}) – check the role in Exchange Online; a new one can take up to 2 hours")
    raise SendError(f"Microsoft 365 did not take the e-mail (HTTP {st} {code}): {_plain(e.get('message'))}")


def _session(conf: dict, root, total: float, step: float):
    """-> (time limit, TLS settings, proof of the certificate)"""
    import ssl
    from contextlib import nullcontext

    from deadline import Deadline  # n8watch
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    with (root or nullcontext)():                                # only root can read the private key
        proof = _assertion(conf)
    return Deadline(total, step), ctx, proof


def refuse_wide(tok: str) -> None:
    if any(r.lower().startswith("mail.send") for r in rights(tok)):
        raise SendError("the app has Mail.Send in Entra ID and could send as every mailbox – remove that permission there, "
                        "the role in Exchange Online is enough (docs/INSTALL.md, Mail setup)")


def deliver(msg, conf: dict, to: list[str], root=None, total: float = 60, step: float = 20) -> str:
    body = payload(msg, to)
    if len(body) > MAX_REQUEST:
        raise ValueError("the report is too large for an attachment – switch the attachment off, the link still opens it")
    limit, ctx, proof = _session(conf, root, total, step)
    with limit:
        try:
            tok = _token(limit, ctx, conf, proof)
            refuse_wide(tok)
            _send(limit, ctx, tok, conf["from"], body)
        except OSError as ex:
            if limit.expired:
                raise SendError(f"Microsoft 365 took longer than {total:g} seconds") from ex
            raise
    return ""


def check(conf: dict, msg, to: list[str], other: str = "", root=None) -> list[tuple[str, str]]:
    """Test of the whole way -> [("ok" | "fail" | "note", text)]. other: a second mailbox. The app must not be able to send as it;
    if it can, one e-mail goes from there to our own sender mailbox and to nobody else."""
    out: list[tuple[str, str]] = []
    limit, ctx, proof = _session(conf, root, 90, 20)
    with limit:
        try:
            tok = _token(limit, ctx, conf, proof)
        except SendError as ex:
            return [("fail", str(ex))]
        out.append(("ok", "signed in at Microsoft with the certificate"))
        have = rights(tok)
        wide = [r for r in have if r.lower().startswith("mail.send")]
        if wide:
            out.append(("fail", f"the app has {', '.join(wide)} in Entra ID and could send as every mailbox – remove it there. Nothing was sent."))
            return out
        out.append(("ok", "no right in Entra ID to send as every mailbox"))
        if have:
            out.append(("note", f"rights that n8watch does not need: {', '.join(have)[:300]}"))
        try:
            _send(limit, ctx, tok, conf["from"], payload(msg, to))
            out.append(("ok", f"Microsoft 365 took the test e-mail from {conf['from']} to {', '.join(to)}"))
        except SendError as ex:
            out.append(("fail", str(ex)))
        if other:
            try:
                _send(limit, ctx, tok, other, payload(msg, [conf["from"]]))
                out.append(("fail", f"the app can send as {other} too – limit the role in Exchange Online to one mailbox"))
            except NotAllowed:
                out.append(("ok", f"the app cannot send as {other}"))
            except SendError as ex:
                out.append(("note", f"not clear whether the app could send as {other}: {ex}"))
    return out
