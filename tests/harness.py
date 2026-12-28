"""Test/demo harness: builds a complete synthetic world and wires
the synthetic providers into the boundary by injection.

Everything here is synthetic context in the fixtures' style:
digests that the fixtures derive from labeled strings are context
inputs; every digest the specification requires the implementation
to *construct* (policy, envelope bodies, bindings, attestations,
artifact framing) is computed by the implementation under test.
"""

import hashlib
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from covenant.boundary import Boundary, ReleaseManifest  # noqa: E402
from covenant.canon import sha256_hex  # noqa: E402
from covenant.envelope import build_artifact, build_body  # noqa: E402
from covenant.mandate import Mandate, build_mandate  # noqa: E402
from covenant.observation import LiveEndpoint, ObservationService, SyntheticLedger  # noqa: E402
from covenant.policy import parse_policy  # noqa: E402
from synthetic_providers.covauth import (IssuanceRecord, build_evidence,  # noqa: E402
                                         covauth_attestation, oath1_binding)

ROOT = os.path.join(os.path.dirname(__file__), "..")
OPERATOR = "operator-1"
OPERATOR_TRUST_DIGEST = sha256_hex(b"COV-PHASE1 synthetic operator trust identity operator-1")
ANCHOR_IDENTITY = "anchor-1"
BOUNDARY_ID = "signing-boundary-1"
SOURCE = "r9cZA1mLK5R5Am25ArfXFmqgNwjZgnfk59"
DEST = "rf1BiGeXwwQoi8Z2ueFYTEXSwuJYfV2Jpn"
SIGNCFG_DIGEST = sha256_hex(b"COV-FIXTURE synthetic signing configuration regular-key boundary-1")
CRED_DIGEST = sha256_hex(b"COV-FIXTURE synthetic credential approver-1 version 1")
CRED_REF = "approver-1-cred-1"

P_EX_1 = """COVPOL1
policy_id=policy-1
version=1
predecessor_digest=0000000000000000000000000000000000000000000000000000000000000000
principal_id=agent-1
approver_id=approver-1
network=xrpl-testnet
source=r9cZA1mLK5R5Am25ArfXFmqgNwjZgnfk59
tx_type=Payment
destinations=rf1BiGeXwwQoi8Z2ueFYTEXSwuJYfV2Jpn
destination_tag_mode=prohibited
destination_tags=
max_amount_per_op=2000000
max_amount_cumulative=3000000
max_fee_per_op=100
max_fee_cumulative=300
max_approval_age_ledgers=1000
signature_mode=regular-key
signing_authority_digest=6294ff74af475b14d57100fa2d1eeca9e05c542654279c05880828c15aa8e8c6"""


def measure_components():
    names = [
        "covenant/canon.py", "covenant/policy.py", "covenant/envelope.py",
        "covenant/tx.py", "covenant/mandate.py", "covenant/boundary.py",
        "covenant/observation.py", "covenant/evidence.py", "covenant/verify.py",
        "synthetic_providers/covauth.py",
    ]
    return {n: sha256_hex(open(os.path.join(ROOT, n), "rb").read()) for n in names}


def mandate_fields(**over):
    f = {
        "mandate_id": "mandate-1", "principal_id": "agent-1",
        "approver_id": "approver-1", "network_profile": "xrpl-testnet",
        "policy_id": "policy-1",
        "policy_digest": parse_policy(P_EX_1).digest,
        "source": SOURCE, "signing_identity_ref": "signing-boundary-1-regular-key",
        "max_amount_per_op": "2000000", "max_amount_cumulative": "3000000",
        "max_fee_per_op": "100", "max_fee_cumulative": "300",
        "expiry": "200000000", "version": "1",
    }
    f.update(over)
    return f


class World:
    """A complete synthetic world at a given ledger index."""

    def __init__(self, tip=109299000, mandate_digest=None, endpoints=None):
        self.ledger = SyntheticLedger(tip)
        if endpoints is None:
            endpoints = {"primary": LiveEndpoint(self.ledger),
                         "witness": LiveEndpoint(self.ledger)}
        self.observation = ObservationService(endpoints)
        self.issuance = IssuanceRecord()
        policy = parse_policy(P_EX_1)
        mf = mandate_fields()
        body = build_mandate(mf)
        mandate = Mandate(mf, body, digest=mandate_digest)
        self.manifest = ReleaseManifest(
            authority=OPERATOR, revision="phase1-1",
            component_digests=measure_components(),
            policy_id="policy-1", policy_digest=policy.digest,
            mandate_id="mandate-1", mandate_digest=mandate.digest,
            network_profile="xrpl-testnet", anchor_identity=ANCHOR_IDENTITY,
            config_digest=sha256_hex(b"phase1-config"),
            signing_authority_digest=SIGNCFG_DIGEST)
        self.boundary = Boundary(
            BOUNDARY_ID, self.observation, oath1_binding, covauth_attestation,
            self.issuance, self.manifest, measure_components, ANCHOR_IDENTITY)
        self.boundary.add_policy(policy)
        self.boundary.add_mandate(mandate)
        self.boundary.add_signing_config(SIGNCFG_DIGEST, "regular-key")
        self.boundary.add_credential("approver-1", CRED_REF, CRED_DIGEST,
                                     effective_from=109000000)
        self.policy = policy
        self.mandate = mandate

    # -- approval construction (approver-side, synthetic) -------------------

    def issue(self, amount=1500000, fee=12, tip=None, issuance_back=500,
              nonce=None, **env_over):
        """Construct a complete valid COVART1 artifact + its tx fields.

        Records the issuance observation with the provider first
        (COV-ENV-08), then builds evidence attested at the decision
        ledger (the current tip unless stated)."""
        tip = self.ledger.index if tip is None else tip
        fields = {
            "protocol_version": "cov/1", "principal_id": "agent-1",
            "mandate_id": "mandate-1", "mandate_digest": self.mandate.digest,
            "policy_id": "policy-1", "policy_digest": self.policy.digest,
            "audience": BOUNDARY_ID, "purpose": "payment",
            "tx_id": sha256_hex(
                f"COV-FIXTURE synthetic finalized transaction payment {amount} drops".encode()),
            "network": "xrpl-testnet", "source": SOURCE,
            "signature_mode": "regular-key",
            "signing_authority_digest": SIGNCFG_DIGEST,
            "amount": str(amount), "fee_cap": "100",
            "expiry": "109300000",
            "nonce": nonce or sha256_hex(f"nonce-{amount}-{id(object())}-{len(self.issuance._records)}".encode())[:32],
            "approver": "approver-1",
        }
        fields.update(env_over)
        body = build_body(fields)
        from covenant.envelope import Envelope
        env = Envelope(fields, body)
        issuance_ledger = tip - issuance_back
        self.issuance.record(CRED_REF, env.digest, issuance_ledger)
        evidence = build_evidence(CRED_DIGEST, CRED_REF, env.digest,
                                  issuance_ledger, tip)
        binding = oath1_binding(CRED_DIGEST, body)
        artifact = build_artifact(body, binding, CRED_REF, evidence)
        tx = {
            "TransactionType": "Payment", "Account": SOURCE,
            "Destination": DEST, "Amount": amount, "Fee": fee,
            "Sequence": 12345, "LastLedgerSequence": 109299500,
            "Flags": 0x80000000,
        }
        return artifact, tx, env

    def present(self, artifact, tx, **kw):
        return self.boundary.present(artifact, tx, **kw)


class Suite:
    """Minimal tallying test context: real counts, named failures."""

    def __init__(self, name):
        self.name = name
        self.passed = 0
        self.failed = 0
        self.notrun = 0
        self.rows = []

    def check(self, label, cond, detail=""):
        if cond:
            self.passed += 1
            self.rows.append((label, "PASS", detail))
        else:
            self.failed += 1
            self.rows.append((label, "FAIL", detail))

    def not_run(self, label, reason):
        self.notrun += 1
        self.rows.append((label, "NOT RUN", reason))

    def report(self):
        print(f"== {self.name}: {self.passed} pass, {self.failed} fail, "
              f"{self.notrun} not run")
        for label, status, detail in self.rows:
            line = f"  [{status}] {label}"
            if detail:
                line += f" — {detail}"
            print(line)
        return self.failed == 0
