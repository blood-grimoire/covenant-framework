"""The signer's configuration: strict COVCFG1 + COVMAN2 parsing.

The signer is built from exactly one signing configuration: the
canonical COVCFG1 block (covspec-0.4.1 closure draft section 5).
Its digest — the SHA-256 of the block's canonical bytes — is the
configuration identity the commitment binds (COV-SGN-10 as
amended) and the identity gate G2 checks. The signer parses the
block strictly at startup; a malformed block, or a block whose
digest does not equal the digest its trusted configuration
channel asserts, is a startup refusal (CONFIG_MISMATCH) — the
signer never runs under a configuration it cannot name.

The COVMAN2 mandate block is parsed with the same strictness
when a mandate binding must be checked against the order (the
mandate digest the envelope carries recomputes from the block,
COV-MAN-04); the signer holds the filed block as configuration
in the laboratory profile.
"""

from __future__ import annotations

import hashlib

from realprofile.core.canon import Refusal, parse_block

COVCFG1_FIELDS = [
    "signing_identity_ref", "boundary", "source", "network_profile",
    "auth_profile", "signature_mode", "authorized_public_key",
]

COVMAN2_FIELDS = [
    "mandate_id", "principal", "approver", "network_profile",
    "auth_profile", "interpretation_revision", "policy_id",
    "policy_digest", "source", "signing_identity_ref",
    "allowance_per_op_principal", "allowance_cumulative_principal",
    "allowance_per_op_fee", "allowance_cumulative_fee", "expiry",
    "version", "predecessor_digest",
]


class SigningConfig:
    """A parsed COVCFG1 block and its digest."""

    def __init__(self, text: str):
        fields, raw = parse_block(text, "COVCFG1", COVCFG1_FIELDS,
                                  "COV-SGN-15")
        self.fields = fields
        self.body = raw
        self.digest = hashlib.sha256(raw).hexdigest()
        self.signing_identity_ref = fields["signing_identity_ref"]
        self.boundary = fields["boundary"]
        self.source = fields["source"]
        self.network_profile = fields["network_profile"]
        self.auth_profile = fields["auth_profile"]
        self.signature_mode = fields["signature_mode"]
        self.authorized_public_key = fields["authorized_public_key"]
        key = self.authorized_public_key
        if len(key) != 66 or not key.startswith("ED"):
            raise Refusal("COV-SGN-15",
                          "authorized_public_key is not an "
                          "0xED-prefixed Ed25519 public key")
        try:
            bytes.fromhex(key)
        except ValueError:
            raise Refusal("COV-SGN-15",
                          "authorized_public_key is not hex")

    @property
    def authorized_key_raw(self) -> bytes:
        """The raw 32-byte Ed25519 public key (prefix stripped)."""
        return bytes.fromhex(self.authorized_public_key[2:])


def parse_mandate(text: str) -> tuple[dict, str]:
    """Parse a COVMAN2 block strictly; return (fields, digest)."""
    fields, raw = parse_block(text, "COVMAN2", COVMAN2_FIELDS,
                              "COV-MAN-04")
    return fields, hashlib.sha256(raw).hexdigest()
