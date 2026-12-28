"""The independent verifier exercised on the five COV-EVD-12
outcomes: a complete package VERIFIES; a tampered package is
INVALID; a package missing evidence is INCOMPLETE; a package under
a wrong trust identity is UNTRUSTED; a package whose anchor has
fallen behind the record is STALE.
"""

import copy
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))

from harness import OPERATOR_TRUST_DIGEST, Suite, World  # noqa: E402
from covenant.verify import verify_package  # noqa: E402
from synthetic_providers.covauth import covauth_attestation, oath1_binding  # noqa: E402


def build_package():
    """Run one operation end-to-end (grant + validated success) and
    export its evidence package, anchoring the record head as the
    operator's export act does."""
    w = World()
    art, tx, _ = w.issue()
    d = w.present(art, tx)
    assert d.granted, d
    w.boundary.apply_settlement(d.op_id, {"kind": "validated_success",
                                          "delivered": 1500000, "fee": 12})
    w.boundary.anchor.commit(w.boundary.evidence)
    att = w.boundary.manifest.attest(OPERATOR_TRUST_DIGEST)
    return w, w.boundary.export_package(d.op_id, att)


def main():
    s = Suite("Verifier five-way exercise")
    w, package = build_package()

    out = verify_package(package, OPERATOR_TRUST_DIGEST, oath1_binding, covauth_attestation)
    s.check("complete package: VERIFIED", out["result"] == "VERIFIED",
            "; ".join(out["reasons"]))

    tampered = copy.deepcopy(package)
    tampered["policy_artifact"] = tampered["policy_artifact"].replace(
        "max_amount_per_op=2000000", "max_amount_per_op=9000000")
    out = verify_package(tampered, OPERATOR_TRUST_DIGEST, oath1_binding, covauth_attestation)
    s.check("tampered package (policy bytes altered): INVALID",
            out["result"] == "INVALID", "; ".join(out["reasons"]))

    missing = copy.deepcopy(package)
    del missing["issuance_record"]
    out = verify_package(missing, OPERATOR_TRUST_DIGEST, oath1_binding, covauth_attestation)
    s.check("package with missing evidence (no issuance record): INCOMPLETE",
            out["result"] == "INCOMPLETE", "; ".join(out["reasons"]))

    out = verify_package(package, "0" * 64, oath1_binding, covauth_attestation)
    s.check("package under a wrong trust identity: UNTRUSTED",
            out["result"] == "UNTRUSTED", "; ".join(out["reasons"]))

    stale = copy.deepcopy(package)
    stale["anchor"] = {"identity": stale["anchor"]["identity"],
                       "entries": stale["anchor"]["entries"][:-1]}
    out = verify_package(stale, OPERATOR_TRUST_DIGEST, oath1_binding, covauth_attestation)
    s.check("package with the anchor behind the record: STALE",
            out["result"] == "STALE", "; ".join(out["reasons"]))

    substituted = copy.deepcopy(package)
    from covenant.evidence import EvidenceRecord
    entries = substituted["evidence_record"]["entries"]
    entries[1]["data"]["amount"] = 1
    rec = EvidenceRecord()
    for e in entries:
        rec.append(e["kind"], e["data"])
    substituted["evidence_record"] = rec.to_dict()
    out = verify_package(substituted, OPERATOR_TRUST_DIGEST, oath1_binding, covauth_attestation)
    s.check("re-chained substituted record against the original anchor: INVALID",
            out["result"] == "INVALID", "; ".join(out["reasons"]))

    ok = s.report()
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
