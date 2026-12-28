"""Approval envelope: COVAP1 canonical body + COVART1 complete
artifact framing (spec §8, COV-ENV-01, COV-ENV-06).

The parser is byte-exact and total-refusing: any framing, ordering,
encoding, or validation defect refuses the whole artifact, and no
part of a refused artifact is interpreted further.
"""

from .canon import (Refusal, is_account, is_digest, is_identifier,
                    is_nonce, parse_block, parse_int, sha256_hex)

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
AUTH_MECHANISM = "covauth/1"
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
    # Conditional fields are refused by presence in this profile; detect
    # them before the generic unknown-field refusal so the rule names
    # the conditional semantics (COV-ENV-01, Annex A).
    text = raw.decode("utf-8", errors="strict") if _printable(raw) else None
    if text is not None:
        for line in text.split("\n")[1:]:
            key = line.partition("=")[0]
            if key in CONDITIONAL_FIELDS:
                raise Refusal(rule, f"conditional field present in the v0.3 profile: {key}")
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
    if f["protocol_version"] != PROTOCOL_VERSION:
        raise Refusal(rule, "unsupported protocol version")
    for name in ("principal_id", "mandate_id", "policy_id", "audience", "approver"):
        if not is_identifier(f[name]):
            raise Refusal(rule, f"{name} is not a valid identifier")
    for name in ("mandate_digest", "policy_digest", "tx_id", "signing_authority_digest"):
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
    parse_int(f["amount"], rule, lo=1, hi=10**17, what="amount")
    parse_int(f["fee_cap"], rule, lo=0, hi=10**9, what="fee_cap")
    parse_int(f["expiry"], rule, lo=1, hi=4294967295, what="expiry")
    if not is_nonce(f["nonce"]):
        raise Refusal(rule, "nonce is not 32 lowercase hex characters")


class Artifact:
    def __init__(self, envelope, binding, credential_ref, auth_evidence, raw):
        self.envelope = envelope
        self.binding = binding
        self.credential_ref = credential_ref
        self.auth_evidence = auth_evidence
        self.raw = raw


def parse_artifact(data, rule="COV-ENV-06"):
    """Parse a complete COVART1 artifact by sequential byte walk.

    Refuses: wrong header or mechanism lines, missing / duplicated /
    reordered / unknown parts, byte-count mismatches, trailing data,
    and artifacts above the 4,096-byte complete-artifact maximum.
    """
    raw = data if isinstance(data, bytes) else data.encode("utf-8")
    if len(raw) > MAX_ARTIFACT_BYTES:
        raise Refusal(rule, "complete artifact exceeds the 4,096-byte maximum")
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
        raise Refusal(rule, "authentication mechanism is not the profile's covauth/1")

    parts = {}
    for i, expected in enumerate(PART_ORDER):
        header = read_line().decode("ascii", errors="strict")
        prefix = f"part={expected} bytes="
        if not header.startswith(prefix):
            raise Refusal(rule, f"expected part {expected!r}, found header {header!r}")
        n_str = header[len(prefix):]
        if not n_str.isdigit() or (len(n_str) > 1 and n_str.startswith("0")):
            raise Refusal(rule, "part byte count is not a canonical unsigned integer")
        n = int(n_str)
        content = raw[pos:pos + n]
        if len(content) != n:
            raise Refusal(rule, f"part {expected} is truncated")
        pos += n
        parts[expected] = content
        if i < len(PART_ORDER) - 1:
            if raw[pos:pos + 1] != b"\n":
                raise Refusal(rule, "parts are not separated by a single LF")
            pos += 1
    if pos != len(raw):
        raise Refusal(rule, "trailing data after the final part")

    envelope = parse_body(parts["body"])
    binding = parts["binding"].decode("ascii", errors="strict")
    if not is_digest(binding):
        raise Refusal(rule, "binding value is not 64 lowercase hex characters")
    credential_ref = parts["credential_ref"].decode("ascii", errors="strict")
    if not is_identifier(credential_ref):
        raise Refusal(rule, "credential reference is not a valid identifier")
    return Artifact(envelope, binding, credential_ref, parts["auth_evidence"], raw)


def build_artifact(body_bytes, binding_hex, credential_ref, auth_evidence_bytes) -> bytes:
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
    chunks = []
    head = b"\n".join(out) + b"\n"
    chunks.append(head)
    for i, (name, content) in enumerate(parts):
        chunks.append(f"part={name} bytes={len(content)}".encode() + b"\n" + content)
        if i < len(parts) - 1:
            chunks.append(b"\n")
    return b"".join(chunks)


EVIDENCE_HEADER = "COVAUTH1"
EVIDENCE_FIELDS = [
    "mechanism", "credential_ref", "envelope_digest",
    "issuance_ledger", "attested_ledger", "attestation",
]


def parse_evidence(data, rule="COV-ENV-08"):
    """Parse a COVAUTH1 evidence block strictly (7 lines, fixed order).

    This is format knowledge from COV-ENV-08, which the core
    implements; the attestation *computation* lives in the separated
    synthetic-provider package and reaches the core only by
    injection.
    """
    raw = data if isinstance(data, bytes) else data.encode("utf-8")
    fields, body = parse_block(raw, EVIDENCE_HEADER, EVIDENCE_FIELDS, rule)
    if fields["mechanism"] != AUTH_MECHANISM:
        raise Refusal(rule, "evidence mechanism is not covauth/1")
    if not is_identifier(fields["credential_ref"]):
        raise Refusal(rule, "evidence credential reference is not an identifier")
    if not is_digest(fields["envelope_digest"]):
        raise Refusal(rule, "evidence envelope digest is not a digest")
    parse_int(fields["issuance_ledger"], rule, lo=1, what="issuance_ledger")
    parse_int(fields["attested_ledger"], rule, lo=1, what="attested_ledger")
    if not is_digest(fields["attestation"]):
        raise Refusal(rule, "attestation is not a digest")
    # The attestation covers the first six lines exactly as presented.
    prefix = b"\n".join(raw.split(b"\n")[:6])
    return fields, body, prefix
