"""Local accounts for the sign-in page: password + mandatory TOTP, for users without Entra ID.

Created and managed on the server only (n8web.py user add|list|role|remove|unlock), never in the web.

  password  scrypt (n=2^15, r=8, p=1), at least 14 characters
  TOTP      RFC 6238, SHA-1, 6 digits, 30 s, ±1 step; every code works once (replay protection)
  lockout   5 wrong codes after the right password -> 15 minutes locked (wrong passwords only slow down, see LIMITS)
  two steps user + password, then the code. Step 1 never tells whether the password was right: it always leads
            to step 2 (a single-use reference, 5 minutes, stored hashed); only the code step decides
  session   8 hours absolute, 1 hour idle; random token in a __Host- cookie, stored only as a hash
  roles     viewer | analyst | operator, as for Entra ID; the audit log shows local:<name>

State: accounts.json next to the database (0600, owner = database owner), changed under a file lock.
"""
from __future__ import annotations

import base64
import contextlib
import fcntl
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import struct
import time
from pathlib import Path

NAME_RE = re.compile(r"^[a-z][a-z0-9._-]{1,31}$")
ROLES = ("viewer", "analyst", "operator")
MIN_PW = 14
MAX_FAILS = 5
LOCK_SECONDS = 15 * 60
SESSION_SECONDS = 8 * 3600
IDLE_SECONDS = 3600
STEP = 30
PENDING_SECONDS = 300
COOKIE = "__Host-n8session"
# AUD-006: limits for step 1 (password check). Keyed on the name as typed, so a known and an unknown name behave
# the same (no user enumeration). In memory of the console process (one process); a restart resets them.
# "name" counts per name AND client, so one client guessing cannot block the real user elsewhere; "name_all" caps
# the guesses on one name from many clients. Wrong passwords never lock the account (that would let anyone who
# knows a name lock it) – only wrong codes after the right password do.
# "name_all" and "all" do not apply to a client that signed in with this name before (KNOWN_SECONDS), so guesses from
# elsewhere cannot keep people out; "name" and "ip" always apply. "code": the code step, per client.
# "note"/"note_all": audit entries about refused attempts, one per client and window (a flood fills no log).
LIMITS = {"name": (10, 15 * 60), "name_all": (100, 15 * 60), "ip": (30, 15 * 60), "all": (300, 15 * 60),
          "code": (30, 15 * 60), "note": (1, 15 * 60), "note_all": (60, 15 * 60)}
KNOWN_SECONDS = 90 * 86400
MAX_KNOWN = 2000
MAX_KEYS = 20000                  # limiter entries in memory
MAX_PENDING = 500                 # open sign-in references overall
MAX_PENDING_PER_NAME = 3
SCRYPT_PARALLEL = 2               # password checks at the same time; more wait briefly, then count as limited
SCRYPT = {"n": 2 ** 15, "r": 8, "p": 1}
_DUMMY = "scrypt$15$8$1$" + "00" * 16 + "$" + "00" * 32


class RateLimited(Exception):
    """Too many sign-in attempts (per name, per client or overall) – the page says so, for every name alike."""


def client_key(client: str) -> str:
    """The client as the limits count it: an IPv6 network of 64 bits belongs to one connection."""
    try:
        a = ipaddress.ip_address(client)
    except ValueError:
        return client
    a = getattr(a, "ipv4_mapped", None) or a
    return str(a) if a.version == 4 else str(ipaddress.ip_network((int(a) >> 64 << 64, 64)))


class _Limiter:
    def __init__(self):
        import threading
        self.lock = threading.Lock()
        self.hits: dict = {}
        self.sem = threading.BoundedSemaphore(SCRYPT_PARALLEL)

    def take(self, keys: list[tuple[str, str]], now: float) -> bool:
        with self.lock:
            live = {}
            for kind, k in keys:
                n, win = LIMITS[kind]
                live[(kind, k)] = [t for t in self.hits.get((kind, k), []) if t > now - win]
                if len(live[(kind, k)]) >= n:
                    return False                       # nothing is stored for a refused attempt
            for key, q in live.items():
                self.hits[key] = [*q, now]
            if len(self.hits) > MAX_KEYS:              # many distinct names/clients: what ran out, then the oldest
                self.hits = {key: q for key, q in self.hits.items() if q[-1] > now - LIMITS[key[0]][1]}
                for key in sorted(self.hits, key=lambda x: self.hits[x][-1])[:max(0, len(self.hits) - MAX_KEYS // 2)]:
                    del self.hits[key]
            return True

    def note(self, client: str, now: float | None = None) -> bool:
        """May this refused attempt be written to the audit log?"""
        return self.take([("note", client_key(client)), ("note_all", "")], now if now is not None else time.time())

    def reset(self) -> None:
        with self.lock:
            self.hits.clear()


LIMITER = _Limiter()


class SignInError(Exception):
    """Sign-in failed. The message is for the audit log only – the page always says the same."""

    def __init__(self, reason: str, user: str = ""):
        super().__init__(reason)
        self.user = user


def store_path(cfg: dict) -> Path:
    return Path(cfg["db"]).parent / "accounts.json"


# ---- state file -------------------------------------------------------------------------------------------
@contextlib.contextmanager
def _state(path: Path, write: bool = True):
    path.parent.mkdir(parents=True, exist_ok=True)
    lock = os.open(str(path) + ".lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX if write else fcntl.LOCK_SH)
        try:
            data = json.loads(path.read_text())
        except FileNotFoundError:
            data = {}
        data.setdefault("users", {})
        data.setdefault("sessions", {})
        data.setdefault("pending", {})
        data.setdefault("known", {})
        yield data
        if write:                               # never raise inside the block: failures must be written too
            now = time.time()
            data["sessions"] = {k: v for k, v in data["sessions"].items()
                                if v.get("exp", 0) > now and v.get("seen", 0) + IDLE_SECONDS > now}
            data["pending"] = {k: v for k, v in data["pending"].items() if v.get("exp", 0) > now}
            data["known"] = dict(sorted(((k, t) for k, t in data["known"].items() if t > now - KNOWN_SECONDS),
                                        key=lambda x: x[1])[-MAX_KNOWN:])
            tmp = path.with_name(path.name + ".tmp")
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "w") as fh:
                json.dump(data, fh, indent=1, sort_keys=True)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, path)
    finally:
        fcntl.flock(lock, fcntl.LOCK_UN)
        os.close(lock)


# ---- password ---------------------------------------------------------------------------------------------
def hash_password(pw: str) -> str:
    salt = secrets.token_bytes(16)
    h = hashlib.scrypt(pw.encode(), salt=salt, maxmem=2 ** 26, dklen=32, **SCRYPT)
    return f"scrypt$15$8$1${salt.hex()}${h.hex()}"


def check_password(pw: str, stored: str) -> bool:
    try:
        _, ln, r, p, salt, want = stored.split("$")
        h = hashlib.scrypt(pw.encode(), salt=bytes.fromhex(salt), n=2 ** int(ln), r=int(r), p=int(p),
                           maxmem=2 ** 26, dklen=32)
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(h.hex(), want)


def password_problem(pw: str) -> str | None:
    if len(pw) < MIN_PW:
        return f"at least {MIN_PW} characters"
    if len(pw) > 256:
        return "at most 256 characters"
    if len(set(pw)) < 6:
        return "too repetitive"
    return None


# ---- TOTP (RFC 6238) --------------------------------------------------------------------------------------
def new_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def totp(secret: str, step: int) -> str:
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    d = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    o = d[-1] & 0x0F
    return f"{(struct.unpack('>I', d[o:o + 4])[0] & 0x7FFFFFFF) % 1_000_000:06d}"


def totp_step(secret: str, code: str, last_step: int, now: float | None = None) -> int | None:
    """The matching time step (now ±1) if the code is right and newer than the last one used, else None."""
    code = re.sub(r"[ \t]", "", code or "")
    if not (code.isascii() and re.fullmatch(r"[0-9]{6}", code)):     # AUD-012: ASCII digits only
        return None
    t = int((now if now is not None else time.time()) // STEP)
    for s in (t - 1, t, t + 1):
        if s > last_step and hmac.compare_digest(totp(secret, s), code):
            return s
    return None


def otpauth_uri(label: str, secret: str, issuer: str = "n8watch") -> str:
    from urllib.parse import quote
    return (f"otpauth://totp/{quote(issuer)}:{quote(label)}?secret={secret}&issuer={quote(issuer)}"
            f"&algorithm=SHA1&digits=6&period={STEP}")


# ---- accounts (server CLI) --------------------------------------------------------------------------------
def check_new(name: str, pw: str, role: str) -> None:
    if not NAME_RE.fullmatch(name or ""):
        raise ValueError("name: lower case letters, digits, . _ - (2-32 characters, starting with a letter)")
    if role not in ROLES:
        raise ValueError(f"role: one of {', '.join(ROLES)}")
    if password_problem(pw):
        raise ValueError("password: " + password_problem(pw))


def add_user(path: Path, name: str, pw: str, secret: str, role: str, now: float | None = None) -> None:
    """Create or replace an account (new password and new authenticator); ends its sessions."""
    check_new(name, pw, role)
    with _state(path) as st:
        st["users"][name] = {"pw": hash_password(pw), "totp": secret, "role": role, "last_step": 0,
                             "fails": 0, "locked_until": 0, "created": int(now or time.time()), "ver": _bump(st)}
        st["sessions"] = {k: v for k, v in st["sessions"].items() if v.get("user") != name}


def _bump(st: dict) -> int:
    """AUD-009: every change of an account gets a new version; sign-in steps started before it no longer count."""
    st["ver_seq"] = int(st.get("ver_seq", 0)) + 1
    return st["ver_seq"]


def set_role(path: Path, name: str, role: str) -> bool:
    if role not in ROLES:
        raise ValueError(f"role: one of {', '.join(ROLES)}")
    with _state(path) as st:
        u = st["users"].get(name)
        if u:
            u["role"], u["ver"] = role, _bump(st)
    return bool(u)


def remove_user(path: Path, name: str) -> bool:
    with _state(path) as st:
        gone = st["users"].pop(name, None) is not None
        st["sessions"] = {k: v for k, v in st["sessions"].items() if v.get("user") != name}
        st["pending"] = {k: v for k, v in st["pending"].items() if v.get("user") != name}
        _bump(st)
    return gone


def unlock_user(path: Path, name: str) -> bool:
    with _state(path) as st:
        u = st["users"].get(name)
        if u:
            u["fails"], u["locked_until"] = 0, 0
    return bool(u)


def list_users(path: Path) -> list[dict]:
    now = time.time()
    with _state(path, write=False) as st:
        return [{"name": n, "role": u.get("role"), "created": u.get("created"),
                 "locked": u.get("locked_until", 0) > now, "fails": u.get("fails", 0),
                 "sessions": sum(1 for s in st["sessions"].values() if s.get("user") == n and s.get("exp", 0) > now)}
                for n, u in sorted(st["users"].items())]


# ---- sign-in (web) ----------------------------------------------------------------------------------------
def _sid(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _known(name: str, client: str, u: dict) -> str:
    """Key of "signed in with this name from this client before"; ends with the account."""
    return _sid(f"known|{name}|{client}|{u.get('created', 0)}")


def begin(path: Path, name: str, pw: str, now: float | None = None, client: str = "") -> tuple[str, str]:
    """Step 1 (user + password). Returns (reference for step 2, user name as typed) – right or wrong.
    Raises RateLimited when a limit is reached (same for known and unknown names). The password check (scrypt)
    runs outside the file lock, at most SCRYPT_PARALLEL at a time (AUD-006)."""
    now = now if now is not None else time.time()
    name = (name or "").strip().lower()[:32]
    client = client_key(client)
    with _state(path, write=False) as st:
        u = dict(st["users"].get(name) or {})
        known = bool(u) and st["known"].get(_known(name, client, u), 0) > now - KNOWN_SECONDS
    keys = [("name", f"{name}|{client}")] + ([("ip", client)] if client else [])
    if not LIMITER.take(keys + ([] if known else [("name_all", name), ("all", "")]), now):
        raise RateLimited(name)
    if not LIMITER.sem.acquire(timeout=5):
        raise RateLimited(name)
    try:
        if not u or u.get("locked_until", 0) > now:
            check_password(pw or "", _DUMMY)          # same work, same answer
            ok = False
        else:
            ok = check_password(pw or "", u["pw"])
    finally:
        LIMITER.sem.release()
    ref = secrets.token_urlsafe(24)
    with _state(path) as st:
        pend = st["pending"]
        who = _sid(f"{name}|{client}")            # per name and client: others cannot push out this sign-in
        mine = sorted((v.get("exp", 0), k) for k, v in pend.items() if v.get("who") == who)
        for _, k in mine[:max(0, len(mine) - MAX_PENDING_PER_NAME + 1)]:
            pend.pop(k, None)
        if len(pend) >= MAX_PENDING:
            for *_, k in sorted((bool(v.get("ok")), v.get("exp", 0), k) for k, v in pend.items())[:len(pend) - MAX_PENDING + 1]:
                pend.pop(k, None)                 # those with a wrong password first
        pend[_sid(ref)] = {"user": name, "ok": ok, "exp": now + PENDING_SECONDS, "ver": u.get("ver", 0), "who": who}
    return ref, name


class UnknownStep(SignInError):
    """The reference of the code step does not exist or is too old – anyone can send that."""


def finish(path: Path, ref: str, code: str, now: float | None = None, client: str = "") -> tuple[str, str, str]:
    """Step 2 (code). -> (session token, user, role). Raises SignInError with the reason (audit log only) or
    RateLimited."""
    now = now if now is not None else time.time()
    client = client_key(client)
    if not LIMITER.take([("code", client)], now):
        raise RateLimited("")
    if not (isinstance(ref, str) and ref.isascii() and 0 < len(ref) < 100):
        raise UnknownStep("sign-in step expired or unknown")
    with _state(path, write=False) as st:            # nothing is written for a reference that does not exist
        if st["pending"].get(_sid(ref), {}).get("exp", 0) <= now:
            raise UnknownStep("sign-in step expired or unknown")
    reason, token, role, name = "", "", "", ""
    with _state(path) as st:                         # failures must be written too, so never raise in here
        pend = st["pending"].pop(_sid(ref), None)
        if not pend or pend.get("exp", 0) <= now:
            reason = "sign-in step expired or unknown"
        else:
            name = pend["user"]
            u = st["users"].get(name)
            if not u:
                reason = "unknown user"
            elif u.get("locked_until", 0) > now:
                reason = "account locked"
            elif u.get("ver", 0) != pend.get("ver", 0):              # AUD-009: reset/role change since step 1
                reason = "account changed during sign-in"
            else:
                step = totp_step(u["totp"], code, int(u.get("last_step", 0)), now)
                if pend.get("ok") and step:
                    u["last_step"], u["fails"], u["locked_until"] = step, 0, 0
                    token, role = secrets.token_urlsafe(32), u.get("role", "viewer")
                    st["sessions"][_sid(token)] = {"user": name, "exp": now + SESSION_SECONDS, "seen": now,
                                                   "created": now}
                    st["known"][_known(name, client, u)] = now
                elif not pend.get("ok"):
                    reason = "wrong password"                # no lockout: slowed down by LIMITS only
                else:
                    u["fails"] = int(u.get("fails", 0)) + 1
                    reason = "wrong or reused code"
                    if u["fails"] >= MAX_FAILS:
                        u["fails"], u["locked_until"] = 0, now + LOCK_SECONDS
                        reason += f" – locked for {LOCK_SECONDS // 60} min"
    if not token:
        raise SignInError(reason, name)
    return token, name, role


def login(path: Path, name: str, pw: str, code: str, now: float | None = None, client: str = "") -> tuple[str, str, str]:
    """Both steps at once (CLI and tests)."""
    ref, _ = begin(path, name, pw, now, client)
    return finish(path, ref, code, now, client)


def session_user(path: Path, token: str, now: float | None = None, touch: bool = True) -> tuple[str, str] | None:
    """-> (user, current role) for a valid session, else None. Refreshes the idle timer at most once a minute;
    touch=False: not at all (requests the page makes by itself)."""
    if not token or len(token) > 100 or not token.isascii():
        return None
    now = now if now is not None else time.time()
    sid = _sid(token)
    with _state(path, write=False) as st:
        s = st["sessions"].get(sid)
        u = st["users"].get((s or {}).get("user", ""))
        if not s or not u or s.get("exp", 0) <= now or s.get("seen", 0) + IDLE_SECONDS <= now:
            return None
        fresh = now - s.get("seen", 0) < 60
    if touch and not fresh:
        with _state(path) as st:
            if sid in st["sessions"]:
                st["sessions"][sid]["seen"] = now
    return s["user"], u.get("role", "viewer")


def logout(path: Path, token: str) -> None:
    if token:
        with _state(path) as st:
            st["sessions"].pop(_sid(token), None)
