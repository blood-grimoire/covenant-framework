"""Harness echo role — TEST ONLY, not a candidate component.

Exists so the 2A battery can prove the pipe-only IPC round trip and the
launcher's lifecycle handling with a minimal governed process. It echoes
each request back with the role's instance nonce, and exits on
{"op": "shutdown"}.
"""

from __future__ import annotations

import os

from realprofile.boundary import protocol


def run(ctx) -> int:
    nonce = os.environ.get("COV_INSTANCE", "")
    while True:
        msg = protocol.read_msg(ctx.req)
        if msg is None:
            return 0
        if msg.get("op") == "shutdown":
            protocol.write_msg(ctx.resp, {"ok": True, "op": "bye", "instance": nonce})
            return 0
        protocol.write_msg(
            ctx.resp, {"ok": True, "echo": msg, "instance": nonce}
        )
