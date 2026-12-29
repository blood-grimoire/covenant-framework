"""COVREQ1 — the canonical authority request representation.

Correction record section 6 (DR3-F01): every authority request is
carried and recorded in exactly one domain-separated form, binding
the class and canonical payload, the authorized actor, the actor's
instance name and instance generation, the candidate manifest digest
and run identifier, a unique 128-bit request identity, the
applicable object, the expected predecessor state digest, and an
expiry bound. The actor's Ed25519 signature is computed over the
SHA-256 digest of the complete framed representation, so every bound
field is inside the authentication.

Replay rules (correction record section 6, closure package section
3.3): the replay key is (actor identity, run identity, request
identity). An identical replay returns the recorded disposition and
appends no event. A conflicting request reusing a recorded replay
key with different content refuses. A new identity whose expected
predecessor no longer matches the object's current state refuses
STALE. The default freshness tolerance is none: where a class acts
on existing authority, the expected predecessor must be the object's
current state digest; the expiry field (a writer event-sequence
bound, 0 = none) is available to classes that name one.
"""

from __future__ import annotations

import hashlib
import json
import os

from realprofile.authority import events
from realprofile.trustroots import ed25519

TAG = b"COVREQ1"
ZERO32 = b"\x00" * 32


def _lp(data: bytes) -> bytes:
    return len(data).to_bytes(4, "big") + data


def frame_request(cls: str, payload: bytes, actor_digest: bytes,
                  instance: str, instance_generation: int,
                  manifest_digest: bytes, run_id: str,
                  request_identity: bytes, object_digest: bytes,
                  expected_predecessor: bytes, expiry_seq: int) -> bytes:
    if len(actor_digest) != 32 or len(manifest_digest) != 32:
        raise ValueError("actor/manifest digests are 32 bytes")
    if len(request_identity) != 16:
        raise ValueError("request identity is 128 bits")
    if len(object_digest) != 32 or len(expected_predecessor) != 32:
        raise ValueError("object/predecessor digests are 32 bytes")
    return b"".join([
        TAG,
        _lp(cls.encode()),
        _lp(payload),
        actor_digest,
        _lp(instance.encode()),
        instance_generation.to_bytes(8, "big"),
        manifest_digest,
        _lp(run_id.encode()),
        request_identity,
        object_digest,
        expected_predecessor,
        expiry_seq.to_bytes(8, "big"),
    ])


def request_digest(framed: bytes) -> bytes:
    return hashlib.sha256(framed).digest()


class _Reader:
    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0

    def take(self, n: int) -> bytes:
        if self.pos + n > len(self.data):
            raise ValueError("COVREQ1 field overruns the frame")
        out = self.data[self.pos:self.pos + n]
        self.pos += n
        return out

    def lp(self) -> bytes:
        n = int.from_bytes(self.take(4), "big")
        return self.take(n)

    def done(self) -> bool:
        return self.pos == len(self.data)


def parse_request(framed: bytes) -> dict:
    r = _Reader(framed)
    if r.take(len(TAG)) != TAG:
        raise ValueError("bad COVREQ1 tag")
    cls = r.lp().decode()
    payload = r.lp()
    actor_digest = r.take(32)
    instance = r.lp().decode()
    instance_generation = int.from_bytes(r.take(8), "big")
    manifest_digest = r.take(32)
    run_id = r.lp().decode()
    request_identity = r.take(16)
    object_digest = r.take(32)
    expected_predecessor = r.take(32)
    expiry_seq = int.from_bytes(r.take(8), "big")
    if not r.done():
        raise ValueError("trailing bytes in COVREQ1 frame")
    return {
        "class": cls, "payload": payload, "actor_digest": actor_digest,
        "instance": instance, "instance_generation": instance_generation,
        "manifest_digest": manifest_digest, "run_id": run_id,
        "request_identity": request_identity,
        "object_digest": object_digest,
        "expected_predecessor": expected_predecessor,
        "expiry_seq": expiry_seq,
        "digest": request_digest(framed),
    }


def object_digest_for(name: str) -> bytes:
    """The object digest bound in a request: the digest of the named
    object identity (a mandate lineage or an operation identity)."""
    return hashlib.sha256(b"COVOBJ1" + name.encode()).digest()


class ActorRegistry:
    """The run's actor registry, established on the writer's state
    surface by an operator act before the writer starts. Each actor:
    a name, a kind, an Ed25519 public key; the identity digest is
    SHA-256 of the public key and is verified on load."""

    def __init__(self, actors: dict[str, dict]):
        self.actors = actors

    @classmethod
    def load(cls, path: str) -> "ActorRegistry":
        with open(path, "rb") as fh:
            raw = json.loads(fh.read().decode())
        actors = {}
        for name, entry in raw["actors"].items():
            pub = bytes.fromhex(entry["public_key"])
            digest = hashlib.sha256(pub).digest()
            if entry["identity_digest"] != digest.hex():
                raise ValueError(f"actor {name}: identity digest mismatch")
            actors[name] = {
                "kind": entry["kind"],
                "public_key": pub,
                "identity_digest": digest,
            }
        return cls(actors)

    def digest(self) -> str:
        body = {
            name: {
                "kind": a["kind"],
                "public_key": a["public_key"].hex(),
                "identity_digest": a["identity_digest"].hex(),
            }
            for name, a in sorted(self.actors.items())
        }
        return hashlib.sha256(events.canonical(body)).hexdigest()

    def by_digest(self, digest: bytes) -> tuple[str, dict] | None:
        for name, a in self.actors.items():
            if a["identity_digest"] == digest:
                return name, a
        return None

    def verify(self, req: dict, signature: bytes) -> tuple[str, dict] | None:
        """Authenticate a parsed COVREQ1: the actor digest must name
        a registered actor and the signature must verify over the
        request digest under that actor's key."""
        found = self.by_digest(req["actor_digest"])
        if found is None:
            return None
        name, actor = found
        if not ed25519.verify(actor["public_key"], req["digest"], signature):
            return None
        return name, actor


def build_request(seed: bytes, cls: str, payload_obj, *,
                  instance: str, instance_generation: int,
                  manifest_digest: bytes, run_id: str,
                  request_identity: bytes | None = None,
                  object_name: str | None = None,
                  expected_predecessor: bytes = ZERO32,
                  expiry_seq: int = 0) -> dict:
    """Harness-side request construction (test support and, in later
    milestones, component-side construction): frame, digest, sign.
    Returns the wire envelope for the writer channel."""
    pub = ed25519.public_from_private(seed)
    actor_digest = hashlib.sha256(pub).digest()
    payload = events.canonical(payload_obj)
    framed = frame_request(
        cls, payload, actor_digest, instance, instance_generation,
        manifest_digest, run_id,
        request_identity or os.urandom(16),
        object_digest_for(object_name) if object_name else ZERO32,
        expected_predecessor, expiry_seq,
    )
    digest = request_digest(framed)
    signature = ed25519.sign(seed, digest)
    return {
        "covreq1": framed.hex(),
        "signature": signature.hex(),
        "request_digest": digest.hex(),
    }
