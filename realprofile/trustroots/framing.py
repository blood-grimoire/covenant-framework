"""COVANC1 framed append-only log machinery (correction record section 4B,
as corrected by closure package sections 1.4-1.5).

Frame layout: ASCII tag `COVANC1` (7 bytes) || 4-byte big-endian body
length || body. A record is complete only as a whole frame.

Append protocol: a single write of the complete frame, the write's
returned count validated against the frame length, then file fsync,
then directory fsync, and only then may the caller acknowledge. A short
write is a failed append: no fsync-and-acknowledge sequence runs and no
acknowledgment issues for that record.

Validation on open is sequential: framing within the bound, each record
complete, each digest recomputing (checked by the owning component's
record validator). An incomplete final frame is a torn tail; its
disposition is decided against the continuity floor (closure package
section 1.5), never silently truncated by this module.
"""

from __future__ import annotations

import os

TAG = b"COVANC1"
HEADER_LEN = len(TAG) + 4
MAX_BODY = 1 << 20  # named maximum record size: 1 MiB


class ShortWriteError(RuntimeError):
    """A frame write returned fewer bytes than the frame length."""


class TornTailError(RuntimeError):
    """The log ends in an incomplete final frame."""

    def __init__(self, tail: bytes, complete_len: int):
        super().__init__(
            f"torn tail: {len(tail)} incomplete bytes after {complete_len} complete bytes"
        )
        self.tail = tail
        self.complete_len = complete_len


def encode_frame(body: bytes) -> bytes:
    if len(body) > MAX_BODY:
        raise ValueError("record body exceeds COVANC1 maximum")
    return TAG + len(body).to_bytes(4, "big") + body


def scan_frames(data: bytes) -> tuple[list[bytes], bytes]:
    """Split log bytes into (complete record bodies, incomplete tail).

    Raises ValueError on a corrupt header inside the complete region.
    """
    bodies: list[bytes] = []
    pos = 0
    while pos < len(data):
        remaining = len(data) - pos
        if remaining < HEADER_LEN:
            return bodies, data[pos:]
        if data[pos : pos + len(TAG)] != TAG:
            raise ValueError(f"bad COVANC1 tag at offset {pos}")
        blen = int.from_bytes(data[pos + len(TAG) : pos + HEADER_LEN], "big")
        if blen > MAX_BODY:
            raise ValueError(f"COVANC1 body length {blen} exceeds maximum at offset {pos}")
        if remaining < HEADER_LEN + blen:
            return bodies, data[pos:]
        bodies.append(data[pos + HEADER_LEN : pos + HEADER_LEN + blen])
        pos += HEADER_LEN + blen
    return bodies, b""


def write_frame(fd: int, body: bytes, write_fn=None) -> int:
    """Append one frame with the checked-write protocol.

    Returns the number of bytes written. Raises ShortWriteError if the
    single write returns short; in that case NO fsync is performed here
    and the caller must not acknowledge the record.
    """
    frame = encode_frame(body)
    w = write_fn or os.write
    written = w(fd, frame)
    if written != len(frame):
        raise ShortWriteError(
            f"frame write returned {written} of {len(frame)} bytes"
        )
    os.fsync(fd)
    return written


def fsync_dir(path: str) -> None:
    dfd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


def append_frame(path: str, body: bytes, write_fn=None) -> None:
    """Checked append of one frame to the log at `path`, with the full
    durability sequence: write (count validated) -> file fsync ->
    directory fsync. Only after this returns may the record be
    acknowledged."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        write_frame(fd, body, write_fn=write_fn)
    finally:
        os.close(fd)
    fsync_dir(os.path.dirname(path))


def read_log(path: str) -> tuple[list[bytes], bytes]:
    """Return (complete bodies, tail bytes). Missing file = empty log."""
    if not os.path.exists(path):
        return [], b""
    with open(path, "rb") as fh:
        data = fh.read()
    return scan_frames(data)
