"""Buffered line channel over a raw descriptor.

Used by the keeper components for every pipe they speak on (launcher
request/response pipes and the keeper<->floor-keeper peer pipes). One
JSON object per line, UTF-8, bounded. Buffering is explicit here so a
component can select() on several descriptors without a buffered reader
silently over-reading a sibling channel.
"""

from __future__ import annotations

import json
import os
import select

MAX_MESSAGE = 1 << 20


class Channel:
    def __init__(self, fd: int):
        self.fd = fd
        self._buf = b""

    def write_msg(self, obj: dict) -> None:
        data = (json.dumps(obj, sort_keys=True) + "\n").encode()
        if len(data) > MAX_MESSAGE:
            raise ValueError("message exceeds bound")
        view = memoryview(data)
        while view:
            n = os.write(self.fd, view)
            view = view[n:]

    def read_msg(self, timeout: float | None = None) -> dict | None:
        """Return the next message, or None on EOF / timeout."""
        deadline = None
        if timeout is not None:
            import time

            deadline = time.monotonic() + timeout
        while b"\n" not in self._buf:
            if len(self._buf) > MAX_MESSAGE:
                raise ValueError("message exceeds bound")
            wait = None
            if deadline is not None:
                import time

                wait = max(0.0, deadline - time.monotonic())
                if wait == 0.0 and b"\n" not in self._buf:
                    return None
            ready, _, _ = select.select([self.fd], [], [], wait)
            if not ready:
                return None
            chunk = os.read(self.fd, 65536)
            if not chunk:
                if self._buf:
                    line, self._buf = self._buf, b""
                    return json.loads(line.decode())
                return None
            self._buf += chunk
        line, self._buf = self._buf.split(b"\n", 1)
        return json.loads(line.decode())

    def fileno(self) -> int:
        return self.fd
