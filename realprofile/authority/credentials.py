"""Credential and issuance constructions for the real profile.

Milestone 2C. This module carries the writer-side canonical forms
of the adopted specification (covspec-0.4.1):

- COV-ENV-11 — the COVCRED1 credential block: line 1 exactly
  `COVCRED1`; then, in fixed order, `approver=<identifier>`,
  `credential_ref=<identifier>`, `alg=ed25519`,
  `public_key=<64 lowercase hex>`; LF-joined, no trailing LF. The
  credential digest is the SHA-256 of the block's canonical bytes.
- COV-ENV-15 rule 2(b) — the enrollment proof-of-possession payload:
  line 1 exactly `COVCRED1-ENROLL`; then, in fixed order,
  `credential_ref=<identifier>`, `credential_digest=<digest>`,
  `enrollment_ledger=<integer>`; LF-joined, no trailing LF. The
  proposed key signs the payload bytes themselves.
- COV-ENV-11 as amended (corrected draft section 3) — the
  registration-time key checks: the public key must be a canonical
  point encoding, not the identity point, not a small-order point,
  and a member of the prime-order subgroup. The membership and
  small-order checks are evaluated here with exact point arithmetic
  at registration time; the COV-ENV-16 signature acceptance rule
  itself is milestone 2D's strict layer, and signature verification
  in this milestone uses OpenSSL EVP through the 2A trust-roots
  module, as in 2B (the divergence recorded in the 2B record
  section 5 item 10 stands).
- COV-ENV-12 / COV-ENV-17 as amended — the issuance record and the
  completion assessment: attempt refusal vs terminal refusal
  (T1 intent integrity, T2 void intent, T3 authority closure), the
  (credential_ref, envelope_digest) uniqueness key, and the
  decision-time currency rule of COV-ENV-17(4)(f). The issuance
  signing payload in this milestone is the laboratory form
  COVISS1, binding exactly the COV-ENV-12 triple (credential
  reference, envelope digest, issuance ledger); the full
  COV-ENV-10 envelope signing payload belongs to the milestones
  where envelopes exist (2D/2E).

Credential classes in this laboratory are exactly the two of
addendum section 4.5: `fixture` (label-derived, publicly
reproducible) and `custody-test` (fresh offline randomness inside
custody). No operational class exists, and none can be named.
"""

from __future__ import annotations

import hashlib
import re

from realprofile.authority import events
from realprofile.trustroots import ed25519

CRED_CLASSES = {"fixture", "custody-test"}

_IDENT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_HEX128 = re.compile(r"^[0-9a-f]{128}$")
HEX64_RE = _HEX64
HEX128_RE = _HEX128


def valid_identifier(name) -> bool:
    return isinstance(name, str) and bool(_IDENT.match(name)) \
        and len(name) <= 64


# ------------------------------------------------------------------
# COVCRED1 block (COV-ENV-11)
# ------------------------------------------------------------------
def build_block(approver: str, credential_ref: str,
                public_key_hex: str) -> str:
    if not valid_identifier(approver) or not valid_identifier(credential_ref):
        raise ValueError("approver / credential_ref must be identifiers")
    if not _HEX64.match(public_key_hex or ""):
        raise ValueError("public_key must be 64 lowercase hex characters")
    return "\n".join([
        "COVCRED1",
        f"approver={approver}",
        f"credential_ref={credential_ref}",
        "alg=ed25519",
        f"public_key={public_key_hex}",
    ])


def parse_block(block) -> dict:
    """Strict decode of a COVCRED1 block. Raises ValueError on any
    deviation from the canonical form."""
    if not isinstance(block, str) or block.endswith("\n"):
        raise ValueError("block is not canonical COVCRED1 text")
    lines = block.split("\n")
    if len(lines) != 5 or lines[0] != "COVCRED1":
        raise ValueError("block must have exactly the five COVCRED1 lines")
    fields = {}
    for line, key in zip(lines[1:], ("approver", "credential_ref",
                                     "alg", "public_key")):
        prefix = key + "="
        if not line.startswith(prefix):
            raise ValueError(f"expected {prefix}... line, got {line!r}")
        fields[key] = line[len(prefix):]
    if fields["alg"] != "ed25519":
        raise ValueError("alg must be ed25519")
    if not valid_identifier(fields["approver"]) \
            or not valid_identifier(fields["credential_ref"]):
        raise ValueError("approver / credential_ref must be identifiers")
    if not _HEX64.match(fields["public_key"]):
        raise ValueError("public_key must be 64 lowercase hex characters")
    fields["block"] = block
    return fields


def block_digest(block: str) -> str:
    return hashlib.sha256(block.encode()).hexdigest()


def enrollment_payload(credential_ref: str, credential_digest: str,
                       enrollment_ledger: int) -> bytes:
    """The COV-ENV-15 rule 2(b) proof-of-possession payload."""
    return "\n".join([
        "COVCRED1-ENROLL",
        f"credential_ref={credential_ref}",
        f"credential_digest={credential_digest}",
        f"enrollment_ledger={enrollment_ledger}",
    ]).encode()


# ------------------------------------------------------------------
# Registration-time key checks (COV-ENV-11 as amended)
# ------------------------------------------------------------------
_P = 2 ** 255 - 19
_L = 2 ** 252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)
_IDENTITY = (0, 1)


def _decode_point(pub: bytes):
    """Decode a compressed Ed25519 point. Returns (x, y), or None
    when the encoding is not a canonical encoding of a curve
    point (wrong length, non-canonical field element, or no
    square root for x)."""
    if len(pub) != 32:
        return None
    y = int.from_bytes(pub, "little") & ((1 << 255) - 1)
    sign = pub[31] >> 7
    if y >= _P:
        return None
    yy = (y * y) % _P
    xx = ((yy - 1) * pow((_D * yy + 1) % _P, _P - 2, _P)) % _P
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P != 0:
        x = (x * _I) % _P
    if (x * x - xx) % _P != 0:
        return None
    if x == 0 and sign == 1:
        return None
    if (x & 1) != sign:
        x = _P - x
    return x, y


def _point_add(p1, p2):
    x1, y1 = p1
    x2, y2 = p2
    t = (_D * x1 * x2 * y1 * y2) % _P
    x3 = ((x1 * y2 + x2 * y1) * pow((1 + t) % _P, _P - 2, _P)) % _P
    y3 = ((y1 * y2 + x1 * x2) * pow((1 - t) % _P, _P - 2, _P)) % _P
    return x3, y3


def _point_mul(point, scalar: int):
    result = _IDENTITY
    addend = point
    while scalar:
        if scalar & 1:
            result = _point_add(result, addend)
        addend = _point_add(addend, addend)
        scalar >>= 1
    return result


def validate_public_key(pub: bytes) -> str | None:
    """The COV-ENV-11 registration checks as amended. Returns None
    when the key is acceptable, else the refusal reason."""
    point = _decode_point(pub)
    if point is None:
        return "KEY_INVALID"
    if point == _IDENTITY:
        return "KEY_INVALID"
    if _point_mul(point, 8) == _IDENTITY:
        return "KEY_INVALID"  # small-order point
    if _point_mul(point, _L) != _IDENTITY:
        return "KEY_INVALID"  # outside the prime-order subgroup
    return None


# ------------------------------------------------------------------
# State digests (expected-predecessor bindings)
# ------------------------------------------------------------------
def credential_state_digest(credential_ref: str, approver: str,
                            credential_digest: str, state: str,
                            effective_from: int,
                            effective_until) -> str:
    return hashlib.sha256(events.canonical({
        "credential_ref": credential_ref,
        "approver": approver,
        "credential_digest": credential_digest,
        "state": state,
        "effective_from": effective_from,
        "effective_until": effective_until,
    })).hexdigest()


def intent_state_digest(credential_ref: str, envelope_digest: str,
                        state: str, closure_class,
                        issuance_ledger: int, payload_hash: str) -> str:
    return hashlib.sha256(events.canonical({
        "credential_ref": credential_ref,
        "envelope_digest": envelope_digest,
        "state": state,
        "closure_class": closure_class,
        "issuance_ledger": issuance_ledger,
        "payload_hash": payload_hash,
    })).hexdigest()


def intent_object_name(credential_ref: str, envelope_digest: str) -> str:
    return f"issuance:{credential_ref}:{envelope_digest}"


# ------------------------------------------------------------------
# Issuance (COV-ENV-12 / COV-ENV-17 as amended)
# ------------------------------------------------------------------
def issuance_payload(credential_ref: str, envelope_digest: str,
                     issuance_ledger: int) -> bytes:
    """The laboratory issuance signing payload: the COVISS1 tag
    over the canonical COV-ENV-12 triple."""
    return b"COVISS1" + events.canonical({
        "credential_ref": credential_ref,
        "envelope_digest": envelope_digest,
        "issuance_ledger": issuance_ledger,
    })


def credential_of_record_at(cred: dict | None, seq: int) -> bool:
    """Whether the credential was of record at `seq`: its
    half-open interval [effective_from, effective_until) contains
    the position (COV-ENV-15 rule 3). A pure function of the
    recorded history."""
    if cred is None:
        return False
    if cred["effective_from"] > seq:
        return False
    until = cred["effective_until"]
    return until is None or seq < until


def intent_integrity(intent: dict, preserve_payload: dict) -> bool:
    """T1's check: the derived intent record against the record as
    preserved (the anchored issuance.preserve event's payload).
    Any field disagreement is an integrity failure."""
    return (
        intent["credential_ref"] == preserve_payload.get("credential_ref")
        and intent["envelope_digest"]
        == preserve_payload.get("envelope_digest")
        and intent["issuance_ledger"]
        == preserve_payload.get("issuance_ledger")
        and intent["payload_hash"] == preserve_payload.get("payload_hash")
        and intent["signature"] == preserve_payload.get("signature")
    )


def assess_completion(intent: dict, cred: dict | None,
                      preserve_payload: dict | None,
                      presented_payload: bytes,
                      presented_signature: bytes) -> tuple[str, str]:
    """Evaluate a completion against a preserved intent, in the
    order of COV-ENV-17 as amended. Returns (kind, reason) with
    kind in {"register", "attempt", "terminal"}:

    - terminal INTENT_INTEGRITY (T1): the preserved record fails
      its own integrity check against the record as preserved;
    - terminal INTENT_VOID (T2): the credential named in the
      intent was not of record at the issuance observation the
      intent names;
    - attempt EVIDENCE_MISMATCH: the presented payload differs
      from the preserved payload;
    - attempt SIGNATURE_INVALID: the presented signature is not
      the preserved signature, or does not verify against the
      preserved payload under the credential's key;
    - register: the completion conforms.
    """
    if preserve_payload is None \
            or not intent_integrity(intent, preserve_payload):
        return "terminal", "INTENT_INTEGRITY"
    if not credential_of_record_at(cred, intent["issuance_ledger"]):
        return "terminal", "INTENT_VOID"
    if hashlib.sha256(presented_payload).hexdigest() \
            != intent["payload_hash"]:
        return "attempt", "EVIDENCE_MISMATCH"
    if presented_signature.hex() != intent["signature"]:
        return "attempt", "SIGNATURE_INVALID"
    if cred is None or not ed25519.verify(
            bytes.fromhex(cred["public_key"]),
            presented_payload, presented_signature):
        return "attempt", "SIGNATURE_INVALID"
    return "register", ""


# ------------------------------------------------------------------
# Milestone 2D: the full-envelope issuance form (COV-ENV-10)
#
# The 2D form differs from the 2C laboratory form above in three
# ways, each from the adopted text: (1) the intent is preserved
# BEFORE any signature exists (COV-ENV-17: intent precedes
# signature) — the preserved payload binds the COVSIG1-SIGN payload
# by hash and carries the approval display digest, and no
# signature; (2) the presented payload is the full COV-ENV-10
# signing payload, and the presented signature is verified under
# the strict acceptance layer (COV-ENV-16) — the OpenSSL-EVP
# verification above remains the 2C form's, unchanged; (3) the
# issuance observation is a ledger index (the tool's recorded
# observation), not a position in the writer's order — so the T2
# of-record determination is taken at the intent's preservation
# position in the writer's order, the writer-side correlate of
# the issuance observation: the credential the intent names was
# of record when the intent was preserved, or the intent is void.
# ------------------------------------------------------------------
def intent_integrity_full(intent: dict, preserve_payload: dict) -> bool:
    """T1's check for the 2D form: the derived intent record
    against the record as preserved. The display digest is not a
    derived-state field; it is bound by the preserved event's
    payload, and the completion's display check compares against
    that payload directly."""
    return (
        intent["credential_ref"] == preserve_payload.get("credential_ref")
        and intent["envelope_digest"]
        == preserve_payload.get("envelope_digest")
        and intent["issuance_ledger"]
        == preserve_payload.get("issuance_ledger")
        and intent["payload_hash"] == preserve_payload.get("payload_hash")
    )


def assess_completion_full(intent: dict, cred: dict | None,
                           preserve_payload: dict | None,
                           presented_payload: bytes,
                           presented_signature: bytes,
                           presented_display_digest) \
        -> tuple[str, str]:
    """Evaluate a 2D-form completion, in COV-ENV-17's order with
    the COV-ENV-10 additions. Returns (kind, reason) with kind in
    {"register", "attempt", "terminal"}:

    - terminal INTENT_INTEGRITY (T1): as the 2C form;
    - terminal INTENT_VOID (T2): the credential was not of record
      at the intent's preservation position;
    - attempt EVIDENCE_MISMATCH: the presented payload is not the
      preserved COVSIG1-SIGN payload (hash disagreement);
    - attempt DISPLAY_MISMATCH: the completion's display digest
      differs from the digest bound into the preserved intent —
      the approval being completed is not the approval that was
      displayed;
    - attempt SIGNATURE_INVALID: the strict layer refuses the
      presented signature over the preserved payload under the
      credential's recorded key;
    - register: the completion conforms.
    """
    from realprofile.strictsig import strictsig

    if preserve_payload is None \
            or not intent_integrity_full(intent, preserve_payload):
        return "terminal", "INTENT_INTEGRITY"
    if not credential_of_record_at(cred, intent["preserved_seq"]):
        return "terminal", "INTENT_VOID"
    if hashlib.sha256(presented_payload).hexdigest() \
            != intent["payload_hash"]:
        return "attempt", "EVIDENCE_MISMATCH"
    if presented_display_digest != preserve_payload.get("display_digest"):
        return "attempt", "DISPLAY_MISMATCH"
    if cred is None or not strictsig.verify(
            bytes.fromhex(cred["public_key"]),
            presented_payload, presented_signature).accepted:
        return "attempt", "SIGNATURE_INVALID"
    return "register", ""
