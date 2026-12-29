"""Approval envelope for the real profile: COVAP1 canonical body,
COVART1 complete-artifact framing, and the `covsig/1` provider
constructions (spec section 8 as amended by covspec-0.4.1:
COV-ENV-01, COV-ENV-06, COV-ENV-10).

Adapted copy (addendum section 4.8 reuse map: "Adapt"). Source
module: covenant/envelope.py at Phase 1 commit 80eb806, sha256
46d790637df358ab8dfb567a611f6d8593ffc2fdc25b453c99e8d2a2590f1eaf.
The framing and field discipline carry unchanged; the adaptations
are exactly the real profile's: the artifact's authentication
mechanism line is `covsig/1`; the evidence part is the COVSIG1
block of COV-ENV-10 (the synthetic COVAUTH1 form is NOT carried);
and the oath/1 binding is the actual Blood Oath construction of
the corrected draft section 4 (the Phase 1 synthetic stand-in is
not carried either). The Phase 1 original is immutable and is not
imported by the candidate.

The parser is byte-exact and total-refusing: any framing,
ordering, encoding, or validation defect refuses the whole
artifact, and no part of a refused artifact is interpreted
further.
"""

from __future__ import annotations

import hashlib

from realprofile.core.canon import (Refusal, is_account, is_digest,
                                    is_identifier, is_nonce,
                                    parse_block, parse_int, sha256_hex)

BODY_HEADER = "COVAP1"
FIELDS = [
    "protocol_version", "principal_id", "mandate_id", "mandate_digest",
    "policy_id", "policy_digest", "audience", "purpose", "tx_id",
    "network", "source", "signature_mode", "signing_authority_digest",
    "amount", "fee_cap", "expiry", "nonce", "approver",
]
CONDITIONAL_FIELDS = [
    "not_before", "approval_rule_digest", "delegation_chain_digest",
    "semantic_profile", "execution_constraints",
]
PROTOCOL_VERSION = "cov/1"
PURPOSES = {"payment"}
NETWORKS = {"xrpl-testnet"}
SIGNATURE_MODES = {"master-key", "regular-key", "multi-sign"}
PROFILE_SIGNATURE_MODE = "regular-key"
MAX_ARTIFACT_BYTES = 4096

ARTIFACT_HEADER = "COVART1"
BINDING_MECHANISM = "oath/1"
AUTH_MECHANISM = "covsig/1"
PART_ORDER = ["body", "binding", "credential_ref", "auth_evidence"]


class Envelope:
    def __init__(self, fields, body: bytes):
        self.fields = fields
        self.body = body
        self.digest = sha256_hex(body)
        for k, v in fields.items():
            setattr(self, k, v)
        self.amount_int = int(fields["amount"])
        self.fee_cap_int = int(fields["fee_cap"])
        self.expiry_int = int(fields["expiry"])


def parse_body(data, rule="COV-ENV-01"):
    """Parse + validate a COVAP1 canonical body. Raises Refusal."""
    raw = data if isinstance(data, bytes) else data.encode("utf-8")
    first = raw.split(b"\n", 1)[0]
    if first != BODY_HEADER.encode():
        raise Refusal(rule, f"body header is not exactly {BODY_HEADER}")
    # Conditional fields are refused by presence in this profile;
    # detect them before the generic unknown-field refusal so the
    # rule names the conditional semantics (COV-ENV-01).
    text = raw.decode("utf-8", errors="strict") if _printable(raw) else None
    if text is not None:
        for line in text.split("\n")[1:]:
            key = line.partition("=")[0]
            if key in CONDITIONAL_FIELDS:
                raise Refusal(
                    rule,
                    f"conditional field present in the profile: {key}")
    fields, body = parse_block(raw, BODY_HEADER, FIELDS, rule)
    _validate_fields(fields)
    if _serialize(fields) != body:
        raise Refusal(rule, "body is not in canonical form")
    return Envelope(fields, body)


def _printable(raw: bytes) -> bool:
    return all(0x20 <= b <= 0x7E or b == 0x0A for b in raw)


def _serialize(fields) -> bytes:
    lines = [BODY_HEADER] + [f"{k}={fields[k]}" for k in FIELDS]
    return "\n".join(lines).encode("utf-8")


def build_body(fields) -> bytes:
    _validate_fields(fields)
    return _serialize(fields)


def _validate_fields(f):
    rule = "COV-ENV-01"
    extra = sorted(set(f) - set(FIELDS))
    if extra:
        raise Refusal(rule, f"unknown body field(s): {extra}")
    if f["protocol_version"] != PROTOCOL_VERSION:
        raise Refusal(rule, "unsupported protocol version")
    for name in ("principal_id", "mandate_id", "policy_id", "audience",
                 "approver"):
        if not is_identifier(f[name]):
            raise Refusal(rule, f"{name} is not a valid identifier")
    for name in ("mandate_digest", "policy_digest", "tx_id",
                 "signing_authority_digest"):
        if not is_digest(f[name]):
            raise Refusal(rule, f"{name} is not a digest")
    if f["purpose"] not in PURPOSES:
        raise Refusal(rule, "purpose outside the profile")
    if f["network"] not in NETWORKS:
        raise Refusal("COV-A20", "disallowed network")
    if not is_account(f["source"]):
        raise Refusal(rule, "source is not a canonical account")
    if f["signature_mode"] not in SIGNATURE_MODES:
        raise Refusal(rule, f"unknown signature_mode: {f['signature_mode']}")
    if f["signature_mode"] != PROFILE_SIGNATURE_MODE:
        raise Refusal(rule, "signature_mode is outside the profile")
    parse_int(f["amount"], rule, lo=1, hi=10**17, what="amount")
    parse_int(f["fee_cap"], rule, lo=0, hi=10**9, what="fee_cap")
    parse_int(f["expiry"], rule, lo=1, hi=4294967295, what="expiry")
    if not is_nonce(f["nonce"]):
        raise Refusal(rule, "nonce is not 32 lowercase hex characters")


# ------------------------------------------------------------------
# The oath/1 binding (corrected draft section 4; COV-ENV-02)
# ------------------------------------------------------------------
TXN_PREFIX = bytes.fromhex("54584e00")  # the network's TXN domain


def sha512half(data: bytes) -> bytes:
    return hashlib.sha512(data).digest()[:32]


def oath_binding(body: bytes, credential_digest_hex: str) -> str:
    """The actual Blood Oath construction, with the framework's
    input mapping: digest = SHA-512Half(TXN prefix || body);
    binding = SHA-512Half("OATH" || digest || token), where the
    token is the credential digest's 64 lowercase hex characters
    as ASCII. Per COV-ENV-02 the value establishes association
    only, never authorization."""
    digest = sha512half(TXN_PREFIX + body)
    return sha512half(
        b"OATH" + digest + credential_digest_hex.encode("ascii")).hex()


# ------------------------------------------------------------------
# COVART1 framing (COV-ENV-06), real profile
# ------------------------------------------------------------------
class Artifact:
    def __init__(self, envelope, binding, credential_ref,
                 auth_evidence, raw):
        self.envelope = envelope
        self.binding = binding
        self.credential_ref = credential_ref
        self.auth_evidence = auth_evidence
        self.raw = raw


def parse_artifact(data, rule="COV-ENV-06"):
    """Parse a complete COVART1 artifact by sequential byte walk.

    Refuses: wrong header or mechanism lines, missing / duplicated
    / reordered / unknown parts, byte-count mismatches, trailing
    data, and artifacts above the 4,096-byte maximum. The
    authentication mechanism must be this profile's `covsig/1`:
    an artifact naming the synthetic provider (or any other)
    refuses at mechanism selection (COV-ENV-14)."""
    raw = data if isinstance(data, bytes) else data.encode("utf-8")
    if len(raw) > MAX_ARTIFACT_BYTES:
        raise Refusal(rule, "complete artifact exceeds the "
                            "4,096-byte maximum")
    pos = 0

    def read_line():
        nonlocal pos
        idx = raw.find(b"\n", pos)
        if idx < 0:
            raise Refusal(rule, "artifact ends inside a header line")
        line = raw[pos:idx]
        pos = idx + 1
        return line

    if read_line() != ARTIFACT_HEADER.encode():
        raise Refusal(rule, "artifact header is not COVART1")
    if read_line() != f"binding_mechanism={BINDING_MECHANISM}".encode():
        raise Refusal(rule, "binding mechanism is not the profile's oath/1")
    if read_line() != f"auth_mechanism={AUTH_MECHANISM}".encode():
        raise Refusal(rule, "authentication mechanism is not the "
                            "profile's covsig/1")

    parts = {}
    for i, expected in enumerate(PART_ORDER):
        header = read_line().decode("ascii", errors="strict")
        prefix = f"part={expected} bytes="
        if not header.startswith(prefix):
            raise Refusal(rule, f"expected part {expected!r}, "
                                f"found header {header!r}")
        n_str = header[len(prefix):]
        if not n_str.isdigit() or (len(n_str) > 1
                                   and n_str.startswith("0")):
            raise Refusal(rule, "part byte count is not a canonical "
                                "unsigned integer")
        n = int(n_str)
        content = raw[pos:pos + n]
        if len(content) != n:
            raise Refusal(rule, f"part {expected} is truncated")
        pos += n
        parts[expected] = content
        if i < len(PART_ORDER) - 1:
            if raw[pos:pos + 1] != b"\n":
                raise Refusal(rule, "parts are not separated by a "
                                    "single LF")
            pos += 1
    if pos != len(raw):
        raise Refusal(rule, "trailing data after the final part")

    envelope = parse_body(parts["body"])
    binding = parts["binding"].decode("ascii", errors="strict")
    if not is_digest(binding):
        raise Refusal(rule, "binding value is not 64 lowercase hex "
                            "characters")
    credential_ref = parts["credential_ref"].decode(
        "ascii", errors="strict")
    if not is_identifier(credential_ref):
        raise Refusal(rule, "credential reference is not a valid "
                            "identifier")
    return Artifact(envelope, binding, credential_ref,
                    parts["auth_evidence"], raw)


def build_artifact(body_bytes, binding_hex, credential_ref,
                   auth_evidence_bytes) -> bytes:
    parts = [
        ("body", body_bytes),
        ("binding", binding_hex.encode("ascii")),
        ("credential_ref", credential_ref.encode("ascii")),
        ("auth_evidence", auth_evidence_bytes),
    ]
    out = [
        ARTIFACT_HEADER.encode(),
        f"binding_mechanism={BINDING_MECHANISM}".encode(),
        f"auth_mechanism={AUTH_MECHANISM}".encode(),
    ]
    chunks = [b"\n".join(out) + b"\n"]
    for i, (name, content) in enumerate(parts):
        chunks.append(f"part={name} bytes={len(content)}".encode()
                      + b"\n" + content)
        if i < len(parts) - 1:
            chunks.append(b"\n")
    return b"".join(chunks)


# ------------------------------------------------------------------
# COVSIG1 evidence + COVSIG1-SIGN payload (COV-ENV-10)
# ------------------------------------------------------------------
EVIDENCE_HEADER = "COVSIG1"
EVIDENCE_FIELDS = [
    "mechanism", "alg", "credential_ref", "envelope_digest",
    "issuance_ledger", "signature",
]
PAYLOAD_HEADER = "COVSIG1-SIGN"
PAYLOAD_FIELDS = [
    "mechanism", "alg", "credential_ref", "envelope_digest",
    "issuance_ledger",
]
ALG = "ed25519"


def _check_evidence_fields(fields, rule, with_signature: bool):
    if fields["mechanism"] != AUTH_MECHANISM:
        raise Refusal(rule, "evidence mechanism is not covsig/1")
    if fields["alg"] != ALG:
        raise Refusal("COV-A32", "algorithm outside the closed set")
    if not is_identifier(fields["credential_ref"]):
        raise Refusal(rule, "evidence credential reference is not "
                            "an identifier")
    if not is_digest(fields["envelope_digest"]):
        raise Refusal(rule, "evidence envelope digest is not a digest")
    parse_int(fields["issuance_ledger"], rule, lo=1,
              what="issuance_ledger")
    if with_signature:
        sig = fields["signature"]
        if len(sig) != 128 or any(c not in "0123456789abcdef"
                                  for c in sig):
            raise Refusal(rule, "signature is not exactly 128 "
                                "lowercase hex characters")


def build_payload(credential_ref: str, envelope_digest: str,
                  issuance_ledger: int) -> bytes:
    """The COVSIG1-SIGN signing payload: the exact bytes the
    approver's signature covers (COV-ENV-10)."""
    lines = [PAYLOAD_HEADER,
             f"mechanism={AUTH_MECHANISM}",
             f"alg={ALG}",
             f"credential_ref={credential_ref}",
             f"envelope_digest={envelope_digest}",
             f"issuance_ledger={issuance_ledger}"]
    return "\n".join(lines).encode("utf-8")


def parse_payload(data, rule="COV-ENV-10"):
    raw = data if isinstance(data, bytes) else data.encode("utf-8")
    fields, body = parse_block(raw, PAYLOAD_HEADER, PAYLOAD_FIELDS, rule)
    _check_evidence_fields(fields, rule, with_signature=False)
    return fields, body


def build_evidence(credential_ref: str, envelope_digest: str,
                   issuance_ledger: int, signature_hex: str) -> bytes:
    lines = [EVIDENCE_HEADER,
             f"mechanism={AUTH_MECHANISM}",
             f"alg={ALG}",
             f"credential_ref={credential_ref}",
             f"envelope_digest={envelope_digest}",
             f"issuance_ledger={issuance_ledger}",
             f"signature={signature_hex}"]
    return "\n".join(lines).encode("utf-8")


def parse_evidence(data, rule="COV-ENV-10"):
    """Parse a COVSIG1 evidence block strictly. Raises Refusal."""
    raw = data if isinstance(data, bytes) else data.encode("utf-8")
    fields, body = parse_block(raw, EVIDENCE_HEADER, EVIDENCE_FIELDS,
                               rule)
    _check_evidence_fields(fields, rule, with_signature=True)
    return fields, body
