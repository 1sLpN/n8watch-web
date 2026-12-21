"""Forwarding of audit and run events to the SIEM (AUD-008): syslog over TCP or TLS.

Every event is first appended to a local spool file (0600, owner-only), then sent. If the SIEM is not reachable the
spool keeps the events in order and the next event (or flush()) sends the backlog – nothing is lost while the SIEM is
down. A status file records the last success, the last error and the backlog, so a failing forwarder is visible
(console, /healthz, worker journal).

Configuration (web.yaml / worker.yaml for the console, the n8watch config for the core):
  siem:
    host: siem.corp.example       # syslog receiver of the SIEM (TCP) or a relay in front of it
    port: 514                     # 514/TCP plain; 6514 with transport: tls
    transport: tcp                # tcp | tls
    ca: /etc/n8watch-web/siem-ca.pem   # tls: CA of the receiver's certificate (the host name is verified)
    spool: /var/lib/n8web/siem-spool.jsonl   # optional; default next to the database / the central log
"""
from __future__ import annotations

import fcntl
import json
import os
import socket
import ssl
import time
from datetime import datetime, timezone
from pathlib import Path

MAX_SPOOL = 20 * 1024 * 1024        # bytes; above it the oldest events are dropped (and counted)
RETRY_AFTER = 60                    # seconds without a new connection attempt after a failure
TIMEOUT = 3
APP_RE = "n8watch"


def _status_path(spool: Path) -> Path:
    return spool.with_name(spool.name + ".status")


def status(spool: Path) -> dict:
    try:
        return json.loads(_status_path(Path(spool)).read_text())
    except (OSError, ValueError):
        return {}


def _write_status(spool: Path, st: dict) -> None:
    p = _status_path(spool)
    tmp = p.with_name(p.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump(st, fh)
    os.replace(tmp, p)


def frame(app: str, event: dict, host: str | None = None) -> bytes:
    """One syslog line per event: <PRI>ISO-time host program[pid]: {JSON}. The SIEM reads time, host and program
    from the header and the fields from the JSON after it (docs/INSTALL.md)."""
    ts = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
    msg = json.dumps(event, ensure_ascii=False, separators=(",", ":")).replace("\n", " ")
    host = (host or socket.gethostname() or "-").split(".")[0][:255]
    return f"<110>{ts} {host} {app}[{os.getpid()}]: {msg}\n".encode()   # 110 = facility 13 (log audit), info


def _connect(sc: dict):
    s = socket.create_connection((str(sc["host"]), int(sc.get("port") or 514)), timeout=TIMEOUT)
    if str(sc.get("transport") or "tcp").lower() == "tls":
        ctx = ssl.create_default_context(cafile=sc.get("ca") or None)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        s = ctx.wrap_socket(s, server_hostname=str(sc.get("server_name") or sc["host"]))
    return s


def _close(s) -> None:
    """Orderly end, so the receiver keeps everything sent: TLS close_notify, then half-close and read to EOF.
    An abrupt close while the peer still writes (TLS session tickets) would reset the connection."""
    try:
        if isinstance(s, ssl.SSLSocket):
            s = s.unwrap()
        s.shutdown(socket.SHUT_WR)
        s.settimeout(TIMEOUT)
        while s.recv(4096):
            pass
    except (OSError, ssl.SSLError):
        pass


class Forwarder:
    def __init__(self, sc: dict | None, spool: Path, app: str = APP_RE):
        self.sc = sc or {}
        self.spool = Path(self.sc.get("spool") or spool)
        self.app = app

    @property
    def enabled(self) -> bool:
        return bool(self.sc.get("host"))

    def send(self, event: dict, background: bool = False) -> bool:
        """Queue the event and try to deliver the backlog (background: in a thread, the caller does not wait for the
        SIEM). Never raises: the audit trail must not stop the app."""
        if not self.enabled:
            return False
        try:
            self.spool.parent.mkdir(parents=True, exist_ok=True)
            line = frame(self.app, event)
            fd = os.open(self.spool, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "ab") as fh:
                fcntl.flock(fh, fcntl.LOCK_EX)
                fh.write(line)
        except OSError as ex:
            self._fail(f"spool not writable: {ex.strerror}")
            return False
        if background:
            import threading
            threading.Thread(target=self.flush, daemon=True).start()
            return True
        return self.flush()

    def flush(self, force: bool = False) -> bool:
        if not self.enabled:
            return False
        st = status(self.spool)
        if not force and st.get("last_error_at") and time.time() - st.get("last_error_at", 0) < RETRY_AFTER \
                and (st.get("last_ok_at") or 0) < st.get("last_error_at", 0):
            st["backlog"] = self._count()
            self._save(st)
            return False                                   # recently failed: queue only, try again later
        try:
            fd = os.open(self.spool, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        except OSError as ex:
            return self._fail(f"spool not readable: {ex.strerror}")
        with os.fdopen(fd, "r+b") as fh:
            fcntl.flock(fh, fcntl.LOCK_EX)
            data = fh.read()
            dropped = 0
            if len(data) > MAX_SPOOL:                      # keep the newest events
                cut = data.find(b"\n", len(data) - MAX_SPOOL)
                dropped = data[:cut + 1].count(b"\n")
                data = data[cut + 1:]
            if not data:
                return True
            try:
                s = _connect(self.sc)
                try:
                    s.sendall(data)
                    _close(s)
                finally:
                    s.close()
            except (OSError, ssl.SSLError) as ex:
                fh.seek(0)
                fh.truncate()
                fh.write(data)
                fh.flush()
                return self._fail(f"{type(ex).__name__}: {ex}", dropped)
            fh.seek(0)
            fh.truncate()
        st = status(self.spool)
        st.update(last_ok_at=int(time.time()), backlog=0, sent=int(st.get("sent", 0)) + data.count(b"\n"),
                  dropped=int(st.get("dropped", 0)) + dropped, target=self._target())
        st.pop("failing_since", None)
        self._save(st)
        return True

    def _count(self) -> int:
        try:
            with open(self.spool, "rb") as fh:
                return fh.read().count(b"\n")
        except OSError:
            return 0

    def _target(self) -> str:
        return f"{self.sc.get('transport') or 'tcp'}://{self.sc.get('host')}:{self.sc.get('port') or 514}"

    def _save(self, st: dict) -> None:
        try:
            _write_status(self.spool, st)
        except OSError:
            pass

    def _fail(self, err: str, dropped: int = 0) -> bool:
        st = status(self.spool)
        now = int(time.time())
        st.update(last_error=err[:300], last_error_at=now, backlog=self._count(), target=self._target(),
                  dropped=int(st.get("dropped", 0)) + dropped)
        st.setdefault("failing_since", now)
        self._save(st)
        return False


def health(sc: dict | None, spool: Path) -> dict:
    """{"state": off|not_verified|ok|failing, …} for /healthz and the console.
    ok only after a successful transfer and with nothing waiting; before the first success: not_verified."""
    if not (sc or {}).get("host"):
        return {"state": "off"}
    st = status(Path((sc or {}).get("spool") or spool))
    if st.get("failing_since"):
        state = "failing"
    elif not st.get("last_ok_at"):
        state = "not_verified"
    elif int(st.get("backlog") or 0) > 0:
        state = "failing"
    else:
        state = "ok"
    return {"state": state, **{k: st[k] for k in
            ("last_ok_at", "last_error", "failing_since", "backlog", "dropped", "target") if k in st}}
