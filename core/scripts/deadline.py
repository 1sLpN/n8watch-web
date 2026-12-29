"""One time limit for a whole network conversation.

A socket timeout only covers a single read or write: a peer that sends one byte every few seconds never reaches it. Here the
connection is cut once the total time is over, whatever the peer does. Blocked reads and writes then end with an error."""
from __future__ import annotations

import socket
import threading
import time


class Deadline:
    """with Deadline(60, 20) as d: s = d.connect(host, port) …   60 s in total, 20 s for a single read or write."""

    def __init__(self, seconds: float, step: float):
        self.end, self.step = time.monotonic() + seconds, step
        self.expired = False
        self._timers: list[tuple[threading.Timer, socket.socket]] = []

    def left(self) -> float:
        return self.end - time.monotonic()

    def connect(self, host: str, port: int) -> socket.socket:
        """Like socket.create_connection, but all addresses of the host share the time that is left."""
        err: OSError = TimeoutError("time limit reached")
        for fam, kind, proto, _name, addr in socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM):
            if self.left() <= 0:
                break
            s = None
            try:
                s = socket.socket(fam, kind, proto)
                s.settimeout(min(self.step, max(self.left(), 0.1)))
                s.connect(addr)
                s.settimeout(self.step)
                self._watch(s)
                return s
            except OSError as ex:
                err = ex
                if s is not None:
                    s.close()
        raise err

    def _watch(self, s: socket.socket) -> None:
        # a duplicate of the descriptor stays valid when the socket is wrapped in TLS later
        twin = s.dup()

        def cut():
            self.expired = True
            try:
                twin.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        t = threading.Timer(max(self.left(), 0), cut)
        t.daemon = True
        t.start()
        self._timers.append((t, twin))

    def __enter__(self) -> "Deadline":
        return self

    def __exit__(self, *exc) -> None:
        for t, twin in self._timers:
            t.cancel()
            t.join(5)
            twin.close()
