"""Anchor keeper component (milestone 2A).

Runs under the anchor identity inside the launcher boundary. Holds the
laboratory anchor key (mode 0600, created on first start inside this
custody surface) and the append-only signed head log.

Append protocol (correction record section 4B, closure package
sections 1.2/1.4/1.5): a head record is appended by a single checked
write, file fsync, directory fsync; the floor keeper must then verify
and cover the head (floor append + fsync) BEFORE this keeper
acknowledges the append to its requester. An append the floor does not
cover is unanchored residue: it confers nothing, and this keeper
suspends further appends until a restart reconciles it through the
floor.

On startup the keeper validates its log sequentially (framing, digest
recomputation, signature verification, exact prefix extension). An
incomplete final frame is a torn tail: reported as residue, never
truncated by the keeper. A complete record that fails validation, or
a floor position the log cannot reproduce, puts the keeper in a
refused state: it answers every request with the refusal and serves
nothing.

The anchor key signs head records and nothing else. This component
creates no transaction-signing authority of any kind.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys

from realprofile.trustroots import ed25519, framing, records
from realprofile.trustroots.channel import Channel

FLOOR_TIMEOUT = 10.0


class Keeper:
    def __init__(self, ctx):
        self.ctx = ctx
        self.state = os.environ["COV_STATE"]
        self.key_path = os.path.join(self.state, "anchor.key")
        self.log_path = os.path.join(self.state, "anchor.log")
        self.seed, self.pub, self.key_created = ed25519.load_or_create_keyfile(
            self.key_path
        )
        self.floor: Channel | None = None
        if "floor" in ctx.extra:
            rd, wr = ctx.extra["floor"]
            self.floor_out = Channel(wr.fileno())
            self.floor_in = Channel(rd.fileno())
            self.floor = self.floor_out
        self.refusal: str | None = None
        self.suspended: str | None = None
        self.records: list[dict] = []
        self.tail = b""
        self.covered = 0  # highest anchor_seq the floor covers
        self._validate_log()
        if self.refusal is None:
            self._reconcile_floor()

    # -- startup ------------------------------------------------------
    def _validate_log(self) -> None:
        try:
            bodies, self.tail = framing.read_log(self.log_path)
        except ValueError as exc:
            self.refusal = f"log framing invalid: {exc}"
            return
        prev = records.ZERO_DIGEST
        for i, body in enumerate(bodies):
            try:
                rec = json.loads(body.decode())
            except Exception as exc:
                self.refusal = f"record {i + 1} unparseable: {exc}"
                return
            if rec.get("anchor_seq") != i + 1:
                self.refusal = f"record {i + 1} has anchor_seq {rec.get('anchor_seq')}"
                return
            if rec.get("prev_anchor_digest") != prev:
                self.refusal = f"record {i + 1} does not extend its predecessor"
                return
            if not records.verify_head_record(self.pub, rec):
                self.refusal = f"record {i + 1} fails digest/signature verification"
                return
            prev = rec["anchor_digest"]
            self.records.append(rec)

    def _floor_position(self) -> dict | None:
        try:
            self.floor_out.write_msg({"op": "position"})
            return self.floor_in.read_msg(timeout=FLOOR_TIMEOUT)
        except OSError:
            return None

    def _floor_advance(self, rec: dict) -> dict | None:
        try:
            self.floor_out.write_msg({"op": "advance", "head_record": rec})
            return self.floor_in.read_msg(timeout=FLOOR_TIMEOUT)
        except OSError:
            return None

    def _reconcile_floor(self) -> None:
        """Establish the covered position; re-present unfloored records."""
        if self.floor is None:
            self.covered = len(self.records)
            return
        pos = self._floor_position()
        if not pos or not pos.get("ok"):
            self.refusal = "floor position unavailable at startup"
            return
        fseq = pos["anchor_seq"]
        if fseq == 0:
            self.covered = 0
        else:
            if fseq > len(self.records):
                self.refusal = (
                    f"floor position {fseq} is above the log head "
                    f"{len(self.records)}: the log no longer contains an "
                    "acknowledged position; keeper refuses to serve"
                )
                return
            rec = self.records[fseq - 1]
            if rec["anchor_digest"] != pos["anchor_digest"]:
                self.refusal = "floor position digest disagrees with the log"
                return
            self.covered = fseq
        # Re-present complete records above the floor, in order. Each
        # must be verified and covered by the floor before it counts.
        while self.covered < len(self.records):
            rec = self.records[self.covered]
            resp = self._floor_advance(rec)
            if not resp or not resp.get("ok"):
                self.suspended = (
                    f"floor did not cover anchor_seq {rec['anchor_seq']} "
                    "during startup reconciliation; appends suspended"
                )
                return
            self.covered += 1

    # -- state reporting ------------------------------------------------
    def _head(self) -> dict:
        if self.covered == 0:
            return {"anchor_seq": 0, "anchor_digest": None}
        rec = self.records[self.covered - 1]
        return {"anchor_seq": rec["anchor_seq"],
                "anchor_digest": rec["anchor_digest"]}

    def _status(self) -> dict:
        return {
            "ok": self.refusal is None,
            "refusal": self.refusal,
            "suspended": self.suspended,
            "public_key": self.pub.hex(),
            "key_id": ed25519.key_id(self.pub),
            "key_created": self.key_created,
            "complete_records": len(self.records),
            "covered": self.covered,
            "head": self._head(),
            "torn_tail": (
                {"length": len(self.tail),
                 "sha256": hashlib.sha256(self.tail).hexdigest()}
                if self.tail else None
            ),
        }

    # -- append ---------------------------------------------------------
    def _kill(self, point: str) -> None:
        if self.ctx.config.get("kill_after") == point:
            sys.stderr.write(f"kill hook: exiting at {point}\n")
            os._exit(99)

    def _append(self, msg: dict) -> dict:
        if self.suspended:
            return {"ok": False, "error": f"suspended: {self.suspended}"}
        if self.floor is None:
            return {
                "ok": False,
                "error": "floor channel absent: an append cannot be "
                         "acknowledged in this run",
            }
        if self.tail:
            return {
                "ok": False,
                "error": "torn tail present: disposition required before "
                         "further appends",
            }
        if self.covered != len(self.records):
            return {"ok": False, "error": "unfloored residue present"}
        event_seq = msg.get("event_seq")
        chain_digest = msg.get("chain_digest")
        if not isinstance(event_seq, int) or not isinstance(chain_digest, str):
            return {"ok": False, "error": "event_seq/chain_digest required"}
        prev = self.records[-1]["anchor_digest"] if self.records else records.ZERO_DIGEST
        rec = records.make_head_record(
            self.seed, len(self.records) + 1, event_seq, chain_digest, prev
        )
        body = records.canonical(rec)
        frame = framing.encode_frame(body)
        self._kill("before_write")
        fd = os.open(self.log_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            written = os.write(fd, frame)
            if written != len(frame):
                return {
                    "ok": False,
                    "error": f"short write: {written} of {len(frame)} bytes; "
                             "no acknowledgment issues for this record",
                }
            self._kill("after_write")
            os.fsync(fd)
            self._kill("after_fsync")
        finally:
            os.close(fd)
        framing.fsync_dir(self.state)
        self.records.append(rec)
        # Floor advancement is inside the acknowledgment path: the
        # append is not acknowledged until the floor covers it.
        resp = self._floor_advance(rec)
        if not resp or not resp.get("ok"):
            self.suspended = (
                f"floor did not cover anchor_seq {rec['anchor_seq']}; "
                "the record stands as unanchored residue and appends "
                "are suspended until reconciliation"
            )
            return {"ok": False, "error": self.suspended, "record": rec}
        self.covered += 1
        self._kill("after_floor")
        return {"ok": True, "record": rec, "floor": resp}

    # -- main loop --------------------------------------------------------
    def serve(self) -> int:
        req = Channel(self.ctx.req.fileno())
        resp = Channel(self.ctx.resp.fileno())
        while True:
            msg = req.read_msg()
            if msg is None:
                return 0
            op = msg.get("op")
            if op == "shutdown":
                out = self._status()
                out["op"] = "bye"
                resp.write_msg(out)
                return 0
            if self.refusal is not None and op not in ("status",):
                resp.write_msg({"ok": False, "error": f"keeper refused: {self.refusal}"})
                continue
            if op == "status" or op == "identity":
                resp.write_msg(self._status())
            elif op == "head":
                out = {"ok": True, "head": self._head(), "covered": self.covered}
                resp.write_msg(out)
            elif op == "records":
                lo = int(msg.get("from_seq", 1))
                hi = int(msg.get("to_seq", self.covered))
                hi = min(hi, self.covered)
                chosen = [r for r in self.records[lo - 1:hi]] if lo <= hi else []
                resp.write_msg({"ok": True, "records": chosen})
            elif op == "append":
                resp.write_msg(self._append(msg))
            else:
                resp.write_msg({"ok": False, "error": f"unknown op {op!r}"})


def run(ctx) -> int:
    return Keeper(ctx).serve()
