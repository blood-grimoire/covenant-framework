"""Mandate representation (spec §5, COV-MAN-01..03).

Phase 1 canonical form ``COVMAN1``: the field set and fixed order of
COV-MAN-01 under the construction rules of COV-ENV-01; the digest is
the SHA-256 of the canonical body. (The specification fixes the
mandate's contents and order but names no wire identifier; COVMAN1
is this phase's representation, recorded as such in the README.)
"""

from .canon import (Refusal, build_block, is_account, is_digest,
                    is_identifier, parse_block, parse_int, sha256_hex)

HEADER = "COVMAN1"
FIELDS = [
    "mandate_id", "principal_id", "approver_id", "network_profile",
    "policy_id", "policy_digest", "source", "signing_identity_ref",
    "max_amount_per_op", "max_amount_cumulative", "max_fee_per_op",
    "max_fee_cumulative", "expiry", "version",
]


class Mandate:
    def __init__(self, fields, body: bytes, digest=None):
        self.fields = fields
        self.body = body
        self.digest = digest if digest is not None else sha256_hex(body)
        self.mandate_id = fields["mandate_id"]
        self.principal_id = fields["principal_id"]
        self.approver_id = fields["approver_id"]
        self.network_profile = fields["network_profile"]
        self.policy_id = fields["policy_id"]
        self.policy_digest = fields["policy_digest"]
        self.source = fields["source"]
        self.signing_identity_ref = fields["signing_identity_ref"]
        self.max_amount_per_op = int(fields["max_amount_per_op"])
        self.max_amount_cumulative = int(fields["max_amount_cumulative"])
        self.max_fee_per_op = int(fields["max_fee_per_op"])
        self.max_fee_cumulative = int(fields["max_fee_cumulative"])
        self.expiry = int(fields["expiry"])
        self.version = int(fields["version"])


def parse_mandate(text, rule="COV-MAN-01"):
    raw = text if isinstance(text, bytes) else text.encode("utf-8")
    fields, body = parse_block(raw, HEADER, FIELDS, rule)
    for name in ("mandate_id", "principal_id", "approver_id",
                 "network_profile", "policy_id", "signing_identity_ref"):
        if not is_identifier(fields[name]):
            raise Refusal(rule, f"{name} is not a valid identifier")
    if not is_digest(fields["policy_digest"]):
        raise Refusal(rule, "policy_digest is not a digest")
    if not is_account(fields["source"]):
        raise Refusal(rule, "source is not a canonical account")
    parse_int(fields["max_amount_per_op"], rule, lo=1, hi=10**17, what="max_amount_per_op")
    parse_int(fields["max_amount_cumulative"], rule, lo=1, hi=10**17, what="max_amount_cumulative")
    parse_int(fields["max_fee_per_op"], rule, lo=0, hi=10**9, what="max_fee_per_op")
    parse_int(fields["max_fee_cumulative"], rule, lo=0, hi=10**9, what="max_fee_cumulative")
    parse_int(fields["expiry"], rule, lo=1, hi=4294967295, what="expiry")
    parse_int(fields["version"], rule, lo=1, what="version")
    if build_block(HEADER, FIELDS, fields) != body:
        raise Refusal(rule, "mandate body is not in canonical form")
    return Mandate(fields, body)


def build_mandate(fields) -> bytes:
    return build_block(HEADER, FIELDS, fields)
