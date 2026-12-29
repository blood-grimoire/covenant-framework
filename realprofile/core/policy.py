"""COVPOL1 policy representation and interpreter (spec Annex C, §6, §17).

A policy is a closed, self-contained, canonical artifact. The parser
refuses anything it cannot interpret completely (COV-POL-15), and a
policy that parses re-serializes to exactly the bytes presented —
a non-canonical representation is refused, never repaired.
"""

# ---------------------------------------------------------------------
# Candidate copy (addendum section 4.8 reuse map: "Reuse as copied").
# Source module: covenant/policy.py at Phase 1 commit 80eb806,
# sha256 47d44a3ec85c5f60a36e22ab4211ab67b4be4563d4d4adbb9d8e2ac9ec6b7b79.
# Copied without modification in milestone 2D (its relative import
# of canon resolves inside this package); the Phase 1 original is
# immutable and is not imported by the candidate.
# ---------------------------------------------------------------------

from .canon import (Refusal, ZERO_DIGEST, build_block, is_account,
                    is_digest, is_identifier, parse_block, parse_int,
                    sha256_hex)

HEADER = "COVPOL1"
FIELDS = [
    "policy_id", "version", "predecessor_digest", "principal_id",
    "approver_id", "network", "source", "tx_type", "destinations",
    "destination_tag_mode", "destination_tags", "max_amount_per_op",
    "max_amount_cumulative", "max_fee_per_op", "max_fee_cumulative",
    "max_approval_age_ledgers", "signature_mode", "signing_authority_digest",
]

NETWORKS = {"xrpl-testnet"}
SIGNATURE_MODES = {"master-key", "regular-key", "multi-sign"}
PROFILE_SIGNATURE_MODE = "regular-key"
TAG_MODES = {"required", "permitted", "prohibited"}


class Policy:
    def __init__(self, fields, body: bytes):
        self.fields = fields
        self.body = body
        self.digest = sha256_hex(body)
        self.policy_id = fields["policy_id"]
        self.version = int(fields["version"])
        self.predecessor_digest = fields["predecessor_digest"]
        self.principal_id = fields["principal_id"]
        self.approver_id = fields["approver_id"]
        self.network = fields["network"]
        self.source = fields["source"]
        self.destinations = fields["destinations"].split(";") if fields["destinations"] else []
        self.destination_tag_mode = fields["destination_tag_mode"]
        self.destination_tags = (
            [int(x) for x in fields["destination_tags"].split(";")]
            if fields["destination_tags"] else []
        )
        self.max_amount_per_op = int(fields["max_amount_per_op"])
        self.max_amount_cumulative = int(fields["max_amount_cumulative"])
        self.max_fee_per_op = int(fields["max_fee_per_op"])
        self.max_fee_cumulative = int(fields["max_fee_cumulative"])
        self.max_approval_age_ledgers = int(fields["max_approval_age_ledgers"])
        self.signature_mode = fields["signature_mode"]
        self.signing_authority_digest = fields["signing_authority_digest"]

    @property
    def identity(self):
        """The authenticated identity triple of §17: (id, version, digest)."""
        return (self.policy_id, self.version, self.digest)


def parse_policy(text, rule="COV-POL-07"):
    """Parse and fully validate a COVPOL1 body. Raises Refusal."""
    if text is None or (isinstance(text, (str, bytes)) and len(text) == 0):
        raise Refusal("COV-POL-02", "empty policy")
    raw = text if isinstance(text, bytes) else text.encode("utf-8")
    # Header check first so an unknown format version names its own rule.
    first = raw.split(b"\n", 1)[0]
    if first != HEADER.encode():
        raise Refusal("COV-POL-03", f"unknown policy-format version: {first!r}")
    fields, body = parse_block(raw, HEADER, FIELDS, rule)

    def ident(name):
        if not is_identifier(fields[name]):
            raise Refusal(rule, f"{name} is not a valid identifier")
    for name in ("policy_id", "principal_id", "approver_id"):
        ident(name)
    version = parse_int(fields["version"], rule, lo=1, what="version")
    if not is_digest(fields["predecessor_digest"]):
        raise Refusal(rule, "predecessor_digest is not a digest")
    if version == 1 and fields["predecessor_digest"] != ZERO_DIGEST:
        raise Refusal("COV-VER-01", "version 1 must carry the zero predecessor digest")
    if fields["network"] not in NETWORKS:
        raise Refusal(rule, f"unrecognized network profile: {fields['network']}")
    if not is_account(fields["source"]):
        raise Refusal(rule, "source is not a canonical account")
    if fields["tx_type"] != "Payment":
        raise Refusal(rule, "tx_type is not the profile's Payment")

    dests = fields["destinations"].split(";") if fields["destinations"] else []
    if not (1 <= len(dests) <= 32):
        raise Refusal(rule, "destination set must carry 1..32 entries")
    if any(not is_account(d) for d in dests):
        raise Refusal(rule, "a destination is not a canonical account")
    if len(set(dests)) != len(dests):
        raise Refusal(rule, "duplicate destination entry")
    if dests != sorted(dests):
        raise Refusal(rule, "destinations are not in ascending lexicographic order")

    mode = fields["destination_tag_mode"]
    if mode not in TAG_MODES:
        raise Refusal(rule, f"unknown destination_tag_mode: {mode}")
    tags_raw = fields["destination_tags"]
    if mode == "prohibited":
        if tags_raw != "":
            raise Refusal("COV-POL-05", "tag set inconsistent with prohibited mode")
        tags = []
    else:
        if tags_raw == "":
            raise Refusal("COV-POL-06", f"tag set is mandatory under mode {mode}")
        tags = [parse_int(x, rule, lo=0, hi=4294967295, what="destination tag")
                for x in tags_raw.split(";")]
        if not (1 <= len(tags) <= 64):
            raise Refusal(rule, "tag set must carry 1..64 entries")
        if len(set(tags)) != len(tags) or tags != sorted(tags):
            raise Refusal(rule, "tags duplicated or not in ascending numeric order")

    per_op = parse_int(fields["max_amount_per_op"], rule, lo=1, hi=10**17,
                       what="max_amount_per_op")
    cum = parse_int(fields["max_amount_cumulative"], rule, lo=1, hi=10**17,
                    what="max_amount_cumulative")
    if cum < per_op:
        raise Refusal("COV-POL-05", "cumulative amount bound below the per-operation bound")
    fee_op = parse_int(fields["max_fee_per_op"], rule, lo=0, hi=10**9,
                       what="max_fee_per_op")
    fee_cum = parse_int(fields["max_fee_cumulative"], rule, lo=0, hi=10**9,
                        what="max_fee_cumulative")
    if fee_cum < fee_op:
        raise Refusal("COV-POL-05", "cumulative fee bound below the per-operation bound")
    parse_int(fields["max_approval_age_ledgers"], rule, lo=1,
              what="max_approval_age_ledgers")
    if fields["signature_mode"] not in SIGNATURE_MODES:
        raise Refusal(rule, f"unknown signature_mode: {fields['signature_mode']}")
    if fields["signature_mode"] != PROFILE_SIGNATURE_MODE:
        raise Refusal(rule, "signature_mode is outside the v0.3 profile")
    if not is_digest(fields["signing_authority_digest"]):
        raise Refusal(rule, "signing_authority_digest is not a digest")

    pol = Policy(fields, body)
    if build_block(HEADER, FIELDS, fields) != body:
        raise Refusal(rule, "policy body is not in canonical form")
    return pol


def build_policy(fields) -> bytes:
    return build_block(HEADER, FIELDS, fields)
