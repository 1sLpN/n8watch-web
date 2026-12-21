"""Who is acting, and what may they do.

auth: local  (default) – no login; the configured user or the Linux user running serve, full rights. Only for the
                         console behind an SSH tunnel.
auth: entra            – sign-in with Microsoft Entra ID in Apache (mod_auth_openidc) in front of the console. Apache
                         passes the user's ID token as "Authorization: Bearer …"; the console does not trust that
                         header as such but verifies the token itself: RS256 signature against Entra's published keys,
                         issuer = the tenant, audience = the app's client ID, not expired. The app roles in the token
                         decide what the user may do.

Roles (app roles of the Entra app registration, values):
  n8watch.viewer   – read everything
  n8watch.analyst  – plus marks (reviewed, accepted risk)
  n8watch.operator – plus on-demand scans and retiring devices
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field

ROLES = {"n8watch.viewer": 1, "n8watch.analyst": 2, "n8watch.operator": 3}
ROLE_NAME = {1: "viewer", 2: "analyst", 3: "operator"}
NEED = {"view": 1, "mark": 2, "operate": 3}


class AuthError(Exception):
    """Not signed in or the token is not valid (401)."""


class Forbidden(Exception):
    """Signed in, but the role is not enough (403)."""


@dataclass
class Identity:
    name: str
    level: int
    roles: list = field(default_factory=list)
    oid: str = ""
    uid: str = ""            # AUD-010: stable internal identity (Entra: entra:<tid>/<oid>); name is for display only
    session: str = ""        # AUD-011: this sign-in (Entra: hash of nonce/sid of the ID token), not the person
    exp: int = 0             # end of the ID token (revoked sessions are kept until then)

    def __post_init__(self):
        self.uid = self.uid or self.name

    @property
    def role(self) -> str:
        return ROLE_NAME.get(self.level, "none")

    def can(self, what: str) -> bool:
        return self.level >= NEED[what]

    def require(self, what: str) -> str:
        if not self.can(what):
            need = ROLE_NAME[NEED[what]]
            raise Forbidden(f"{self.name} has the role '{self.role}' – this needs '{need}' or higher")
        return self.uid


def local_identity(cfg: dict) -> Identity:
    from . import config
    return Identity(config.user(cfg), 3, ["local"])


class EntraVerifier:
    """Verifies Entra ID tokens (v2.0). key_for(token) -> public key; by default the tenant's JWKS (cached)."""

    def __init__(self, tenant_id: str, client_id: str, key_for=None, leeway: int = 60):
        import re
        guid = r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
        if not (re.fullmatch(guid, str(tenant_id or "")) and re.fullmatch(guid, str(client_id or ""))):
            raise ValueError("entra.tenant_id and entra.client_id must be the GUIDs of the app registration")
        self.tenant, self.client, self.leeway = str(tenant_id).lower(), str(client_id).lower(), leeway
        self.issuer = f"https://login.microsoftonline.com/{self.tenant}/v2.0"
        if key_for is None:
            import jwt
            jwks = jwt.PyJWKClient(f"https://login.microsoftonline.com/{self.tenant}/discovery/v2.0/keys",
                                   cache_keys=True, lifespan=3600, timeout=10)
            key_for = lambda tok: jwks.get_signing_key_from_jwt(tok).key  # noqa: E731
        self.key_for = key_for

    def identity(self, token: str) -> Identity:
        import jwt
        if not token or token.count(".") != 2 or len(token) > 16384:
            raise AuthError("no ID token")
        try:
            if jwt.get_unverified_header(token).get("alg") != "RS256":
                raise AuthError("unexpected token algorithm")
            claims = jwt.decode(token, self.key_for(token), algorithms=["RS256"], audience=self.client,
                                issuer=self.issuer, leeway=self.leeway,
                                options={"require": ["exp", "iat", "aud", "iss"]})
        except AuthError:
            raise
        except Exception as ex:  # noqa: BLE001 – every verification problem means "not signed in"
            raise AuthError(f"ID token rejected: {type(ex).__name__}") from None
        if str(claims.get("tid", "")).lower() != self.tenant:
            raise AuthError("ID token from another tenant")
        roles = [r for r in (claims.get("roles") or []) if r in ROLES]
        level = max((ROLES[r] for r in roles), default=0)
        import re
        oid = str(claims.get("oid") or "").lower()
        guid = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
        if not re.fullmatch(guid, oid):
            raise AuthError("ID token without an object ID (oid)")
        name = str(claims.get("preferred_username") or claims.get("email") or claims.get("upn") or oid)[:200]
        if not level:
            raise Forbidden(f"{name} has no n8watch role – assign viewer, analyst or operator in Entra")
        import hashlib
        # one sign-in = one ID token from mod_auth_openidc; its nonce is new for every sign-in (sid / the token as fallback)
        sess = "|".join(str(claims.get(k) or "") for k in ("nonce", "sid")) or ""
        sess = hashlib.sha256((sess if sess.strip("|") else token).encode()).hexdigest()[:32]
        return Identity(name, level, roles, oid, f"entra:{self.tenant}/{oid}", sess, int(claims.get("exp") or 0))


def bearer(headers) -> str:
    h = headers.get("authorization") or ""
    return h[7:].strip() if h[:7].lower() == "bearer " else ""


def from_proxy(client_host: str | None, trusted: list) -> bool:
    """Only the local sign-in proxy (Apache) may hand in tokens."""
    if not client_host:
        return False
    if client_host in trusted:
        return True
    try:
        return ipaddress.ip_address(client_host).is_loopback and "loopback" in trusted
    except ValueError:
        return False
