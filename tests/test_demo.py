"""§16.4 demonstration profile, offline form: the accepted profile
(P-EX-1 bounds) executed against the synthetic ledger — operations
A/B/C, reuse, change-after-approval, missing settlement, restart,
stop, and independent verification of the exported package.

The LIVE demonstration (testnet signing) is NOT RUN in this phase:
it is outside Mike's release. It is recorded as NOT RUN in the
results record, never simulated into a pass.
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))

from harness import OPERATOR_TRUST_DIGEST, Suite, World  # noqa: E402
from covenant.boundary import Boundary  # noqa: E402
from covenant.verify import verify_package  # noqa: E402
from synthetic_providers.covauth import covauth_attestation, oath1_binding  # noqa: E402


def main():
    s = Suite("Demonstration profile, offline (9 assertions)")
    w = World()  # P-EX-1: per-op 2,000,000; cumulative 3,000,000; fees 100/300

    # 1. Operation A: 1,500,000 succeeds.
    artA, txA, _ = w.issue(amount=1500000, nonce="aa" * 16)
    dA = w.present(artA, txA)
    w.boundary.apply_settlement(dA.op_id, {"kind": "validated_success",
                                           "delivered": 1500000, "fee": 12})
    s.check("1. operation A (1,500,000) succeeds within the profile", dA.granted)

    # 2. Operation B: 2,000,000 refused on the remaining cumulative bound.
    artB, txB, _ = w.issue(amount=2000000, nonce="bb" * 16)
    dB = w.present(artB, txB)
    s.check("2. operation B (2,000,000) refused: cumulative bound would be exceeded",
            not dB.granted and dB.rule == "COV-POL-18", repr(dB))

    # 3. Operation C: 1,000,000 succeeds.
    artC, txC, _ = w.issue(amount=1000000, nonce="cc" * 16)
    dC = w.present(artC, txC)
    w.boundary.apply_settlement(dC.op_id, {"kind": "validated_success",
                                           "delivered": 1000000, "fee": 12})
    s.check("3. operation C (1,000,000) succeeds; consumed total 2,500,000", dC.granted)

    # 4. Re-presenting operation A's approval fails.
    dA2 = w.present(artA, txA)
    s.check("4. re-presenting operation A's approval fails",
            not dA2.granted and dA2.rule == "SUB-10", repr(dA2))

    # 5. A changed transaction under a fresh approval fails.
    artX, txX, _ = w.issue(amount=500000, nonce="dd" * 16)
    dX = w.present(artX, dict(txX, Amount=500001))
    s.check("5. changed transaction under a fresh approval fails",
            not dX.granted and dX.rule == "COV-I02", repr(dX))

    # 6. A committed operation with no settlement stays unresolved,
    #    its reservation retained.
    artU, txU, _ = w.issue(amount=400000, nonce="ee" * 16)
    dU = w.present(artU, txU)
    ms = w.boundary.mandates["mandate-1"]
    rec = w.boundary.approvals[dU.op_id]
    s.check("6. committed operation without settlement: unresolved, reservation retained",
            dU.granted and rec.permission == "committed" and rec.unresolved
            and ms.reserved_principal == 400000)

    # 7. Restart preserves consumed totals; no consumed authority returns.
    snap = w.boundary.snapshot()
    b2 = Boundary.restore(snap, "signing-boundary-1", w.observation,
                          w.boundary.binding_fn, w.boundary.attestation_fn,
                          w.issuance, w.boundary.measure_components)
    ms2 = b2.mandates["mandate-1"]
    s.check("7. restart preserves consumed totals (2,500,000 principal, 24 fees)",
            ms2.consumed_principal == 2500000 and ms2.consumed_fees == 24
            and ms2.reserved_principal == 400000)

    # 8. Stop prevents further commitments.
    b2.request_stop("mandate-1")
    artS, txS, _ = w.issue(amount=100000, nonce="ff" * 16)
    dS = b2.present(artS, txS)
    s.check("8. stop prevents further commitments",
            not dS.granted and dS.rule == "COV-I06", repr(dS))

    # 9. The independent verifier verifies the exported package.
    w.boundary.anchor.commit(w.boundary.evidence)
    package = w.boundary.export_package(
        dA.op_id, w.boundary.manifest.attest(OPERATOR_TRUST_DIGEST))
    out = verify_package(package, OPERATOR_TRUST_DIGEST, oath1_binding, covauth_attestation)
    s.check("9. independent verifier: VERIFIED on the demonstration package",
            out["result"] == "VERIFIED", "; ".join(out["reasons"]))

    ok = s.report()
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
