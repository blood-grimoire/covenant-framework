"""Recorded operator disposition of a torn log tail.

Correction record section 4B / closure package section 1.5: an
incomplete final record is disposed of ONLY by a recorded operator
act, which records the tail's digest and length BEFORE any removal,
and only where the tail lies above every acknowledged position (the
caller establishes that against the floor before invoking this). An
acknowledged record is never truncated under any circumstance; this
helper refuses to touch a file whose tail is empty.
"""

from __future__ import annotations

import hashlib
import json
import os
import time

from realprofile.trustroots import framing


def dispose_tail(log_path: str, dispositions_path: str,
                 expected_floor_anchor_seq: int,
                 log_complete_records: int) -> dict:
    """Record and remove the torn tail of `log_path`.

    The caller must already have established, against the floor, that
    the tail lies above the protected accepted head: the floor's
    position (expected_floor_anchor_seq) must be at or below the
    log's complete record count.
    """
    if expected_floor_anchor_seq > log_complete_records:
        raise ValueError(
            "tail disposition refused: the floor position is above the "
            "log's last complete record; an acknowledged position may "
            "be missing and nothing is truncated"
        )
    bodies, tail = framing.read_log(log_path)
    if len(bodies) != log_complete_records:
        raise ValueError("complete-record count changed under disposition")
    if not tail:
        raise ValueError("no torn tail present; nothing to dispose")
    record = {
        "act": "torn-tail-disposition",
        "log": log_path,
        "tail_length": len(tail),
        "tail_sha256": hashlib.sha256(tail).hexdigest(),
        "complete_records": log_complete_records,
        "floor_anchor_seq": expected_floor_anchor_seq,
        "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "actor": "operator",
    }
    # Record first, removal second.
    fd = os.open(dispositions_path,
                 os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        os.write(fd, (json.dumps(record, sort_keys=True) + "\n").encode())
        os.fsync(fd)
    finally:
        os.close(fd)
    framing.fsync_dir(os.path.dirname(dispositions_path))
    complete_len = os.path.getsize(log_path) - len(tail)
    fd = os.open(log_path, os.O_WRONLY)
    try:
        os.ftruncate(fd, complete_len)
        os.fsync(fd)
    finally:
        os.close(fd)
    framing.fsync_dir(os.path.dirname(log_path))
    return record
