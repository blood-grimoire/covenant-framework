"""The v0.3 synthetic providers: ``oath/1`` binding stand-in and
``covauth/1`` authentication evidence (COV-ENV-02, COV-ENV-08).

Both are deterministic SHA-256 constructions over the credential
digest's raw bytes, exactly as the specification and the fixtures
file define them:

- binding      = SHA-256( cred_digest_bytes || canonical_body_bytes )
- attestation  = SHA-256( cred_digest_bytes || evidence_prefix_bytes )

where the evidence prefix is the COVAUTH1 block's first six lines,
LF-joined, no trailing LF. These functions are pure: verification is
recomputation. This module imports nothing from the framework core.
"""

import hashlib

EVIDENCE_HEADER = "COVAUTH1"
EVIDENCE_FIELDS = [
    "mechanism",
    "credential_ref",
    "envelope_digest",
    "issuance_ledger",
    "attested_ledger",
    "attestation",
]


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def oath1_binding(credential_digest_hex: str, body_bytes: bytes) -> str:
    """Synthetic stand-in for the Blood Oath binding (COV-ENV-02).

    Establishes only that the credential was applied to this exact
    representation — never who the approver is (COV-ENV-02).
    """
    return _sha(bytes.fromhex(credential_digest_hex) + body_bytes)


def evidence_prefix(mechanism, credential_ref, envelope_digest,
                    issuance_ledger, attested_ledger) -> bytes:
    lines = [
        EVIDENCE_HEADER,
        f"mechanism={mechanism}",
        f"credential_ref={credential_ref}",
        f"envelope_digest={envelope_digest}",
        f"issuance_ledger={issuance_ledger}",
        f"attested_ledger={attested_ledger}",
    ]
    return "\n".join(lines).encode("utf-8")


def covauth_attestation(credential_digest_hex: str, prefix_bytes: bytes) -> str:
    return _sha(bytes.fromhex(credential_digest_hex) + prefix_bytes)


def build_evidence(credential_digest_hex, credential_ref, envelope_digest,
                   issuance_ledger, attested_ledger) -> bytes:
    """Construct a complete COVAUTH1 evidence block (7 lines)."""
    prefix = evidence_prefix("covauth/1", credential_ref, envelope_digest,
                             issuance_ledger, attested_ledger)
    att = covauth_attestation(credential_digest_hex, prefix)
    return prefix + f"\nattestation={att}".encode("utf-8")


class IssuanceRecord:
    """The provider's durable issuance record (COV-ENV-08).

    Maps (credential_ref, envelope_digest) -> issuance_ledger. A value
    not in this record is not an issuance observation; issuance is
    never taken from an unauthenticated caller assertion.
    """

    def __init__(self):
        self._records = {}

    def record(self, credential_ref, envelope_digest, issuance_ledger):
        key = (credential_ref, envelope_digest)
        if key in self._records and self._records[key] != issuance_ledger:
            raise ValueError("issuance record is append-only; conflicting re-stamp")
        self._records[key] = issuance_ledger

    def lookup(self, credential_ref, envelope_digest):
        return self._records.get((credential_ref, envelope_digest))

    def to_dict(self):
        return {f"{k[0]}|{k[1]}": v for k, v in self._records.items()}

    @classmethod
    def from_dict(cls, d):
        rec = cls()
        for k, v in d.items():
            cred, _, env = k.partition("|")
            rec._records[(cred, env)] = v
        return rec
