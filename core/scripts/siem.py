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
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from deadline import Deadline

_GUARD = threading.Lock()
_RUNNING: dict = {}                  # spool -> new events since the delivery thread started its round

CHUNK = 1024 * 1024                 # sent and removed at a time: a long backlog gets shorter also over a slow line
MAX_SPOOL = 20 * 1024 * 1024        # bytes; above it the oldest events are dropped (and counted)
RETRY_AFTER = 60                    # seconds without a new connection attempt after a failure
TIMEOUT = 3                         # for one read or write
TOTAL = 10                          # for the whole transfer, however slowly the receiver answers
DRAIN = 3                           # for the orderly end after everything was sent
APP_RE = "n8watch"


def _status_path(spool: Path) -> Path:
    return spool.with_name(spool.name + ".status")


def status(spool: Path) -> dict:
    try:
        with os.fdopen(os.open(_status_path(Path(spool)), os.O_RDONLY | os.O_NOFOLLOW)) as fh:
            return json.load(fh)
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


def _connect(sc: dict, limit: Deadline):
    s = limit.connect(str(sc["host"]), int(sc.get("port") or 514))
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
        end = time.monotonic() + DRAIN
        while time.monotonic() < end and s.recv(4096):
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

    def send(self, event: dict, background: bool = False, deliver: bool = True) -> bool:
        """Queue the event and try to deliver the backlog (background: in a thread, the caller does not wait for the
        SIEM; deliver=False: only queue). Never raises: the audit trail must not stop the app."""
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
        if not deliver:
            return True
        if background:
            key = str(self.spool)
            with _GUARD:                                   # one delivery thread per spool; it looks again when it is done
                if key in _RUNNING:
                    _RUNNING[key] = True
                    return True
                _RUNNING[key] = False
            try:
                threading.Thread(target=self._deliver, args=(key,), daemon=True).start()
            except RuntimeError:                           # no thread available: the next event tries again
                with _GUARD:
                    _RUNNING.pop(key, None)
            return True
        return self.flush()

    def _deliver(self, key: str) -> None:
        while True:
            try:
                self.flush()
            except Exception as ex:  # noqa: BLE001 – the entry in _RUNNING must go in any case
                self._fail(f"{type(ex).__name__}: {ex}")
            with _GUARD:
                if not _RUNNING.get(key):
                    _RUNNING.pop(key, None)
                    return
                _RUNNING[key] = False

    def flush(self, force: bool = False) -> bool:
        if not self.enabled:
            return False
        if self._pausing(force):
            return False                                   # recently failed: queue only, try again later
        try:
            turn = os.open(self.spool.with_name(self.spool.name + ".lock"), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        except OSError as ex:
            return self._fail(f"spool not readable: {ex.strerror}")
        # one sender at a time; the queue itself is only locked for reading and trimming, never while the receiver is
        # talked to – so writing an event never waits for the network
        with os.fdopen(turn, "rb"):
            fcntl.flock(turn, fcntl.LOCK_EX)
            if self._pausing(force):                       # the sender before us just failed
                return False
            end = time.monotonic() + TOTAL
            while True:
                left = self._send_chunk()
                if left is None:
                    return False
                if not left or time.monotonic() >= end:    # the rest with the next event or tick
                    return True

    def _send_chunk(self) -> int | None:
        """Deliver the oldest events (up to CHUNK bytes) -> number still waiting, None = failed"""
        try:
            data, dropped = self._take()
        except OSError as ex:
            self._fail(f"spool not readable: {ex.strerror}")
            return None
        if not data:
            return 0
        try:
            with Deadline(TOTAL, TIMEOUT) as limit:
                s = _connect(self.sc, limit)
                try:
                    s.sendall(data)
                    if limit.expired:
                        raise TimeoutError("time limit of the transfer reached")
                    _close(s)
                finally:
                    s.close()
        except (OSError, ssl.SSLError) as ex:
            self._fail(f"{type(ex).__name__}: {ex}", dropped)
            return None
        try:
            left = self._drop(len(data))
        except OSError as ex:
            self._fail(f"spool not writable: {ex.strerror}", dropped)
            return None
        st = status(self.spool)
        st.update(last_ok_at=int(time.time()), backlog=left, sent=int(st.get("sent", 0)) + data.count(b"\n"),
                  dropped=int(st.get("dropped", 0)) + dropped, target=self._target())
        st.pop("failing_since", None)
        self._save(st)
        return left

    def _pausing(self, force: bool) -> bool:
        st = status(self.spool)
        if force or not st.get("last_error_at") or time.time() - st["last_error_at"] >= RETRY_AFTER \
                or (st.get("last_ok_at") or 0) >= st["last_error_at"]:
            return False
        st["backlog"] = self._count()
        self._save(st)
        return True

    def _open(self):
        fh = os.fdopen(os.open(self.spool, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600), "r+b")
        fcntl.flock(fh, fcntl.LOCK_EX)
        return fh

    def _take(self) -> tuple[bytes, int]:
        """The oldest events that are waiting, up to CHUNK bytes (they stay in the queue until they were sent)
        -> (events, number of events dropped as too many)."""
        def first(data: bytes) -> bytes:
            return data if len(data) <= CHUNK else data[:(data.rfind(b"\n", 0, CHUNK) + 1) or data.find(b"\n") + 1 or len(data)]
        with self._open() as fh:
            data = fh.read()
            if len(data) <= MAX_SPOOL:
                return first(data), 0
            cut = data.find(b"\n", len(data) - MAX_SPOOL)  # keep the newest events
            dropped, data = data[:cut + 1].count(b"\n"), data[cut + 1:]
            fh.seek(0)
            fh.truncate()
            fh.write(data)
            return first(data), dropped

    def _drop(self, n: int) -> int:
        """Remove the n bytes that were sent. -> number of events that came in meanwhile"""
        with self._open() as fh:
            fh.seek(n)
            rest = fh.read()
            fh.seek(0)
            fh.truncate()
            fh.write(rest)
            return rest.count(b"\n")

    def _count(self) -> int:
        try:
            with os.fdopen(os.open(self.spool, os.O_RDONLY | os.O_NOFOLLOW), "rb") as fh:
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
