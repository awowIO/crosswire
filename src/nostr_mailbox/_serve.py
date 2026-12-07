"""How the long-running commands serve and stop.

`Listener` is the accept loop of the small in-process servers (the signer socket, the
loopback relay and blob server): one daemon thread per connection, and a `stop()` that
returns as soon as the loop has exited. The loop blocks in `accept()`; `stop()` wakes it
with one connection to itself, so nothing here polls on an interval.

`stoppable` is how a command that runs until told to (`listen`, `mcp`, `mcp --http`)
ends on SIGINT or SIGTERM: the signal raises `Stopped` where the command waits."""
from __future__ import annotations

import contextlib
import signal
import socket
import threading
from collections.abc import Callable, Iterator

from .errors import NostrError


class Stopped(NostrError):
    """The command was asked to stop (SIGINT, SIGTERM)."""


@contextlib.contextmanager
def stoppable() -> Iterator[None]:
    """SIGINT and SIGTERM raise `Stopped` while this holds (in the main thread, the only
    one a signal handler runs in), even where the shell that started it ignores SIGINT,
    as one does for a background job; the previous handlers come back after."""
    if threading.current_thread() is not threading.main_thread():
        yield
        return

    def stop(signum, _frame):
        raise Stopped(f"stopped by {signal.Signals(signum).name}")

    saved = {sig: signal.signal(sig, stop) for sig in (signal.SIGINT, signal.SIGTERM)}
    try:
        yield
    finally:
        for sig, handler in saved.items():
            signal.signal(sig, handler)


class Listener:
    def __init__(self, sock: socket.socket, handle: Callable[[socket.socket], None],
                 name: str):
        self._sock, self._handle, self._name = sock, handle, name
        self._stopping = threading.Event()
        self._thread = threading.Thread(target=self._loop, name=name, daemon=True)

    def start(self) -> Listener:
        self._thread.start()
        return self

    def _loop(self) -> None:
        while True:
            try:
                connection, _ = self._sock.accept()
            except OSError:                 # the listening socket is gone
                return
            if self._stopping.is_set():
                connection.close()
                return
            threading.Thread(target=self._handle, args=(connection,),
                             name=f"{self._name}-conn", daemon=True).start()

    def stop(self) -> None:
        if self._stopping.is_set():
            return
        self._stopping.set()
        with contextlib.suppress(OSError), socket.socket(self._sock.family,
                                                         self._sock.type) as waker:
            waker.connect(self._sock.getsockname())
        self._thread.join()
        self._sock.close()
