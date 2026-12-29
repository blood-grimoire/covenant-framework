"""Line-delimited JSON messaging over the launcher-established anonymous
pipes (correction record section 10: anonymous pipes only, established
by the launcher before the components start).

One JSON object per line, UTF-8, bounded length. This is the only
inter-component channel form in the candidate.
"""

from __future__ import annotations

import json

MAX_MESSAGE = 1 << 20


def write_msg(fh, obj: dict) -> None:
    data = (json.dumps(obj, sort_keys=True) + "\n").encode()
    if len(data) > MAX_MESSAGE:
        raise ValueError("message exceeds bound")
    fh.write(data)
    fh.flush()


def read_msg(fh) -> dict | None:
    line = fh.readline(MAX_MESSAGE + 1)
    if not line:
        return None
    if len(line) > MAX_MESSAGE:
        raise ValueError("message exceeds bound")
    return json.loads(line.decode())
