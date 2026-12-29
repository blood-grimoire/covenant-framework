"""Floor keeper component (milestone 2A).

Runs under the OPERATOR identity inside the launcher boundary, and is
the floor log's only writer (closure package section 1.1). The floor
log is the protected continuity floor: an append-only, hash-chained
record of the highest anchor position that has been acknowledged.

Advancement rule (closure package section 1.2): the floor advances
only from authenticated anchor-keeper records. Before appending, the
floor keeper itself verifies the presented head record — signature
under the manifest's anchor public identity, anchor_seq exactly next,
prev_anchor_digest extending the floor's recorded head exactly — then
appends its floor record with the checked-write protocol (write count
validated, file fsync, directory fsync) and only then returns the
floor acknowledgment. The anchor keeper does not acknowledge an append
to its own requester before this acknowledgment returns.

Re-presentation of the head the floor already covers (the anchor
keeper's startup reconciliation after an interruption between floor
advancement and keeper acknowledgment) is answered with the existing
position, not a second floor record: the floor never advances twice
for one head.

A torn tail on the floor log blocks advancement until a recorded
operator disposition; a complete floor record that fails validation
puts the floor keeper in a refused state. The floor is never reset
from the keeper's log by this component (closure package section 1.3);
re-establishment is an operator act outside it.
"""

from __future__ import annotations

import hashlib
import json
import os
import select
import sys

from realprofile.trustroots import framing, records
from realprofile.trustroots.channel import Channel


class FloorKeeper:
    def __init__(self, ctx):
        self.ctx = ctx
        self.state = os.environ["COV_STATE"]
        self.log_path = os.path.join(self.state, "floor.log")
        pub_hex = ctx.config.get("anchor_pub", "")
        if len(pub_hex) != 64:
            raise RuntimeError("floor keeper requires COV_CFG_ANCHOR_PUB")
        self.anchor_pub = bytes.fromhex(pub_hex)
        self.refusal: str | None = None
        self.tail = b""
        self.floor_records: list[dict] = []
        self._validate_log()

    def _validate_log(self) -> None:
        try:
            bodies, self.tail = framing.read_log(self.log_path)
        except ValueError as exc:
            self.refusal = f"floor log framing invalid: {exc}"
            return
        prev_floor = records.ZERO_DIGEST
        for i, body in enumerate(bodies):
            try:
                rec = json.loads(body.decode())
            except Exception as exc:
                self.refusal = f"floor record {i + 1} unparseable: {exc}"
                return
            if rec.get("floor_seq") != i + 1:
                self.refusal = f"floor record {i + 1} sequence mismatch"
                return
            if rec.get("prev_floor_digest") != prev_floor:
                self.refusal = f"floor record {i + 1} chain break"
                return
            if not records.verify_floor_record(rec):
                self.refusal = f"floor record {i + 1} digest mismatch"
                return
            # anchor positions must strictly advance by one
            if self.floor_records:
                if rec["anchor_seq"] != self.floor_records[-1]["anchor_seq"] + 1:
                    self.refusal = f"floor record {i + 1} anchor sequence skip"
                    return
            elif rec["anchor_seq"] != 1:
                self.refusal = "first floor record must cover anchor_seq 1"
                return
            prev_floor = rec["floor_digest"]
            self.floor_records.append(rec)

    # -- state ---------------------------------------------------------
    def _position(self) -> dict:
        if not self.floor_records:
            return {
                "ok": True, "floor_seq": 0, "anchor_seq": 0,
                "anchor_digest": None, "floor_digest": records.ZERO_DIGEST,
                "refusal": self.refusal,
                "log_bytes": (
                    os.path.getsize(self.log_path)
                    if os.path.exists(self.log_path) else 0
                ),
                "torn_tail": (
                    {"length": len(self.tail),
                     "sha256": hashlib.sha256(self.tail).hexdigest()}
                    if self.tail else None
                ),
            }
        last = self.floor_records[-1]
        return {
            "ok": True, "floor_seq": last["floor_seq"],
            "anchor_seq": last["anchor_seq"],
            "anchor_digest": last["anchor_digest"],
            "floor_digest": last["floor_digest"],
            "refusal": self.refusal,
            "log_bytes": (
                os.path.getsize(self.log_path)
                if os.path.exists(self.log_path) else 0
            ),
            "torn_tail": (
                {"length": len(self.tail),
                 "sha256": hashlib.sha256(self.tail).hexdigest()}
                if self.tail else None
            ),
        }

    # -- advancement -----------------------------------------------------
    def _advance(self, msg: dict) -> dict:
        if self.refusal is not None:
            return {"ok": False, "error": f"floor refused: {self.refusal}"}
        if self.tail:
            return {
                "ok": False,
                "error": "floor log has a torn tail: disposition required "
                         "before advancement",
            }
        rec = msg.get("head_record")
        if not isinstance(rec, dict):
            return {"ok": False, "error": "head_record required"}
        cur_seq = self.floor_records[-1]["anchor_seq"] if self.floor_records else 0
        cur_digest = (
            self.floor_records[-1]["anchor_digest"]
            if self.floor_records else records.ZERO_DIGEST
        )
        # Re-presentation of the already-covered head: answer with the
        # existing position; never advance twice for one head.
        if rec.get("anchor_seq") == cur_seq and cur_seq > 0:
            if rec.get("anchor_digest") == cur_digest:
                out = self._position()
                out["already_covered"] = True
                return out
            return {"ok": False, "error": "presented head conflicts with the floor position"}
        if rec.get("anchor_seq") != cur_seq + 1:
            return {
                "ok": False,
                "error": f"anchor_seq {rec.get('anchor_seq')} is not next "
                         f"after floor position {cur_seq}",
            }
        if rec.get("prev_anchor_digest") != cur_digest:
            return {
                "ok": False,
                "error": "presented head does not extend the floor's "
                         "recorded head exactly",
            }
        if not records.verify_head_record(self.anchor_pub, rec):
            return {"ok": False, "error": "head record signature/digest invalid"}
        prev_floor = (
            self.floor_records[-1]["floor_digest"]
            if self.floor_records else records.ZERO_DIGEST
        )
        frec = records.make_floor_record(
            len(self.floor_records) + 1, rec["anchor_seq"],
            rec["anchor_digest"], prev_floor,
        )
        try:
            framing.append_frame(self.log_path, records.canonical(frec))
        except framing.ShortWriteError as exc:
            return {"ok": False, "error": f"floor append short write: {exc}"}
        self.floor_records.append(frec)
        out = self._position()
        out["advanced"] = True
        return out

    # -- main loop ---------------------------------------------------------
    def serve(self) -> int:
        req = Channel(self.ctx.req.fileno())
        resp = Channel(self.ctx.resp.fileno())
        peer_rd, peer_wr = self.ctx.extra["peer"]
        peer_in = Channel(peer_rd.fileno())
        peer_out = Channel(peer_wr.fileno())
        channels = {req.fd: ("req", req, resp), peer_in.fd: ("peer", peer_in, peer_out)}
        while True:
            ready, _, _ = select.select(list(channels), [], [])
            for fd in ready:
                kind, chan_in, chan_out = channels[fd]
                msg = chan_in.read_msg()
                if msg is None:
                    if kind == "req":
                        return 0
                    # peer went away; keep serving the launcher channel
                    channels.pop(fd, None)
                    continue
                op = msg.get("op")
                if op == "shutdown" and kind == "req":
                    chan_out.write_msg({"ok": True, "op": "bye",
                                        "position": self._position()})
                    return 0
                if op == "position":
                    chan_out.write_msg(self._position())
                elif op == "advance":
                    chan_out.write_msg(self._advance(msg))
                else:
                    chan_out.write_msg({"ok": False, "error": f"unknown op {op!r}"})


def run(ctx) -> int:
    return FloorKeeper(ctx).serve()
