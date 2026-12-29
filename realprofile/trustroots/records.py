"""Canonical record constructions for the anchor path.

Anchor head records (addendum section 2.6, correction record section
4B): each record binds (anchor_seq, event_seq, chain_digest,
prev_anchor_digest) into anchor_digest, and the anchor's Ed25519
signature covers anchor_digest. The genesis predecessor is the zero
digest: the first head record has anchor_seq 1 and prev_anchor_digest
of 64 zero hex digits.

Floor records (closure package section 1.1): each binds (floor_seq,
anchor_seq, anchor_digest, prev_floor_digest) into floor_digest,
hash-chained. The floor genesis predecessor is likewise the zero
digest; an empty floor log is position (floor_seq 0, anchor_seq 0,
anchor_digest None).
"""

from __future__ import annotations

import hashlib
import json

from realprofile.trustroots import ed25519

ZERO_DIGEST = "0" * 64


def canonical(obj: dict) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def head_digest(anchor_seq: int, event_seq: int, chain_digest: str,
                prev_anchor_digest: str) -> str:
    body = {
        "anchor_seq": anchor_seq,
        "event_seq": event_seq,
        "chain_digest": chain_digest,
        "prev_anchor_digest": prev_anchor_digest,
    }
    return hashlib.sha256(b"COVANC1-HEAD1" + canonical(body)).hexdigest()


def make_head_record(seed: bytes, anchor_seq: int, event_seq: int,
                     chain_digest: str, prev_anchor_digest: str) -> dict:
    digest = head_digest(anchor_seq, event_seq, chain_digest, prev_anchor_digest)
    sig = ed25519.sign(seed, bytes.fromhex(digest))
    return {
        "anchor_seq": anchor_seq,
        "event_seq": event_seq,
        "chain_digest": chain_digest,
        "prev_anchor_digest": prev_anchor_digest,
        "anchor_digest": digest,
        "signature": sig.hex(),
    }


def verify_head_record(pub: bytes, rec: dict) -> bool:
    try:
        digest = head_digest(
            rec["anchor_seq"], rec["event_seq"], rec["chain_digest"],
            rec["prev_anchor_digest"],
        )
        if digest != rec["anchor_digest"]:
            return False
        return ed25519.verify(pub, bytes.fromhex(digest),
                              bytes.fromhex(rec["signature"]))
    except Exception:
        return False


def floor_digest(floor_seq: int, anchor_seq: int, anchor_digest: str,
                 prev_floor_digest: str) -> str:
    body = {
        "floor_seq": floor_seq,
        "anchor_seq": anchor_seq,
        "anchor_digest": anchor_digest,
        "prev_floor_digest": prev_floor_digest,
    }
    return hashlib.sha256(b"COVFLOOR1" + canonical(body)).hexdigest()


def make_floor_record(floor_seq: int, anchor_seq: int, anchor_digest: str,
                      prev_floor_digest: str) -> dict:
    return {
        "floor_seq": floor_seq,
        "anchor_seq": anchor_seq,
        "anchor_digest": anchor_digest,
        "prev_floor_digest": prev_floor_digest,
        "floor_digest": floor_digest(
            floor_seq, anchor_seq, anchor_digest, prev_floor_digest
        ),
    }


def verify_floor_record(rec: dict) -> bool:
    try:
        return rec["floor_digest"] == floor_digest(
            rec["floor_seq"], rec["anchor_seq"], rec["anchor_digest"],
            rec["prev_floor_digest"],
        )
    except Exception:
        return False
