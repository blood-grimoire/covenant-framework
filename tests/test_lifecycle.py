"""Lifecycle-engine property tests: the commitment semantics Astra's
closure reviews closed (COV-CL03, COV-CL07), the §11 settlement
table, nonce semantics, and COV-PER-03/05 recovery discipline.
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))

from harness import Suite, World  # noqa: E402
from covenant.boundary import Boundary  # noqa: E402
from covenant.canon import Refusal  # noqa: E402


def crash_hook(_b):
    raise RuntimeError("simulated crash")


def main():
    s = Suite("Lifecycle properties")

    # Stop before commitment prevents it — stop landed first.
    w = World()
    w.boundary.request_stop("mandate-1")
    art, tx, _ = w.issue()
    d = w.present(art, tx)
    s.check("stop requested before presentation blocks the commitment",
            not d.granted and d.rule == "COV-I06", repr(d))

    # Stop between reservation and commitment (COV-G02 semantics).
    w = World()
    art, tx, _ = w.issue()
    d = w.present(art, tx, before_commit=lambda b: b.request_stop("mandate-1"))
    committed = [e for e in w.boundary.evidence.entries if e["kind"] == "commitment"]
    s.check("stop between reservation and commitment: no commitment",
            not d.granted and not committed, repr(d))

    # Revocation between reservation and commitment.
    w = World()
    art, tx, _ = w.issue()
    d = w.present(art, tx, before_commit=lambda b: b.revoke_mandate("mandate-1"))
    s.check("revocation before commitment prevents it",
            not d.granted and d.rule == "COV-I06", repr(d))

    # Expiry reached before commitment (ledger advances past expiry
    # inside the reservation–commit interval).
    w = World()
    art, tx, _ = w.issue(expiry="109299600")
    d = w.present(art, tx, before_commit=lambda b: w.ledger.advance(700))
    s.check("expiry before commitment prevents it",
            not d.granted and d.rule == "SUB-09", repr(d))

    # A committed approval never returns to issued.
    w = World()
    art, tx, _ = w.issue()
    d = w.present(art, tx)
    rec = w.boundary.approvals[d.op_id]
    try:
        w.boundary.cancel(d.op_id)
        cancel_refused = False
    except Refusal:
        cancel_refused = True
    d2 = w.present(art, tx)
    s.check("committed approval never returns to issued (cancel + re-presentation refuse)",
            d.granted and rec.permission == "committed" and cancel_refused and not d2.granted)

    # Success requires crossing: settlement on an uncommitted
    # (reserved-only, via simulated crash) approval refuses.
    w = World()
    art, tx, _ = w.issue()
    try:
        w.present(art, tx, before_commit=crash_hook)
    except RuntimeError:
        pass
    rec = next(iter(w.boundary.approvals.values()))
    try:
        w.boundary.apply_settlement(rec.op_id, {"kind": "validated_success",
                                                 "delivered": 1500000, "fee": 12})
        settle_refused = False
    except Refusal:
        settle_refused = True
    s.check("successful settlement requires the commitment (crossing)",
            rec.permission == "reserved" and settle_refused)

    # Validated-failure accounting (COV-ACN-03, §11 row 4).
    w = World()
    art, tx, _ = w.issue()
    d = w.present(art, tx)
    out = w.boundary.apply_settlement(d.op_id, {"kind": "validated_failure", "fee": 12})
    ms = w.boundary.mandates["mandate-1"]
    rec = w.boundary.approvals[d.op_id]
    s.check("validated failure: principal released, fee consumed, approval spent",
            out["applied"] and ms.reserved_principal == 0 and ms.consumed_principal == 0
            and ms.consumed_fees == 12 and ms.reserved_fees == 0
            and rec.permission == "spent" and rec.outcome == "failed")

    # Validated success consumes exactly once; a second application
    # is idempotent (COV-PER-03, last row).
    w = World()
    art, tx, _ = w.issue()
    d = w.present(art, tx)
    w.boundary.apply_settlement(d.op_id, {"kind": "validated_success",
                                          "delivered": 1500000, "fee": 12})
    again = w.boundary.apply_settlement(d.op_id, {"kind": "validated_success",
                                                  "delivered": 1500000, "fee": 12})
    ms = w.boundary.mandates["mandate-1"]
    s.check("success consumes exactly once; repeat application changes nothing",
            not again["applied"] and ms.consumed_principal == 1500000
            and ms.consumed_fees == 12)

    # Conclusive non-execution after commitment (§11 row 5).
    w = World()
    art, tx, _ = w.issue()
    d = w.present(art, tx)
    w.boundary.apply_settlement(d.op_id, {"kind": "conclusive_non_execution",
                                          "established_costs": 0})
    ms = w.boundary.mandates["mandate-1"]
    rec = w.boundary.approvals[d.op_id]
    s.check("conclusive non-execution: expenditure released, approval spent",
            ms.reserved_principal == 0 and ms.consumed_principal == 0
            and rec.permission == "spent")

    # Missing outcome: reservation preserved, annotation derived.
    w = World()
    art, tx, _ = w.issue()
    d = w.present(art, tx)
    w.boundary.apply_settlement(d.op_id, {"kind": "missing"})
    ms = w.boundary.mandates["mandate-1"]
    rec = w.boundary.approvals[d.op_id]
    s.check("missing outcome: reservation preserved, unresolved annotation present",
            ms.reserved_principal == 1500000 and rec.unresolved
            and rec.permission == "committed")

    # Pre-commit cancellation voids the approval and releases (COV-SGN-04).
    w = World()
    art, tx, _ = w.issue()
    try:
        w.present(art, tx, before_commit=crash_hook)
    except RuntimeError:
        pass
    rec = next(iter(w.boundary.approvals.values()))
    w.boundary.cancel(rec.op_id)
    ms = w.boundary.mandates["mandate-1"]
    s.check("pre-commit cancellation: reservation released, approval void",
            rec.permission == "cancelled" and ms.reserved_principal == 0
            and ms.reserved_fees == 0)

    # Recovery never restarts the approval-age clock and never
    # restores committed permission.
    w = World()
    art, tx, env = w.issue()
    d = w.present(art, tx)
    w.boundary.apply_settlement(d.op_id, {"kind": "validated_success",
                                          "delivered": 1500000, "fee": 12})
    snap = w.boundary.snapshot()
    ack = w.boundary.anchor
    b2 = Boundary.restore(snap, "signing-boundary-1", w.observation,
                          w.boundary.binding_fn, w.boundary.attestation_fn,
                          w.issuance, w.boundary.measure_components,
                          acknowledged_anchor=ack)
    rec2 = b2.approvals[d.op_id]
    s.check("recovery: consumed stays consumed; issuance basis unchanged",
            rec2.permission == "consumed"
            and rec2.issuance_ledger == w.boundary.approvals[d.op_id].issuance_ledger)
    s.check("recovery: provider issuance record survives restore",
            b2.issuance_record.lookup("approver-1-cred-1", env.digest)
            == w.issuance.lookup("approver-1-cred-1", env.digest))
    plan = b2.recovery_plan()
    s.check("recovery plan names the recorded result for a settled operation",
            plan[d.op_id]["recovery"].startswith("return the recorded result"))

    # Stale durable record: a store that does not extend the
    # acknowledged anchor suspends new grants (COV-PER-05).
    w = World()
    art, tx, _ = w.issue(amount=1000000)
    w.present(art, tx)
    art, tx, _ = w.issue(amount=500000)
    w.present(art, tx)  # second commitment: the anchor now has 2 entries
    snap = w.boundary.snapshot()
    ack = w.boundary.anchor
    snap["anchor"] = {"identity": ack.identity, "entries": ack.entries[:1]}
    b3 = Boundary.restore(snap, "signing-boundary-1", w.observation,
                          w.boundary.binding_fn, w.boundary.attestation_fn,
                          w.issuance, w.boundary.measure_components,
                          acknowledged_anchor=ack)
    art2, tx2, _ = w.issue()
    d = b3.present(art2, tx2)
    s.check("stale durable record: new grants suspended (COV-PER-05)",
            b3.suspended and not d.granted and d.rule == "COV-PER-05", repr(d))

    # Amendment carryover: consumed totals and outstanding
    # reservations survive a mandate amendment (COV-MAN-03).
    w = World()
    art, tx, _ = w.issue(amount=1000000)
    d = w.present(art, tx)
    w.boundary.apply_settlement(d.op_id, {"kind": "validated_success",
                                          "delivered": 1000000, "fee": 12})
    art2, tx2, _ = w.issue(amount=500000)
    d2 = w.present(art2, tx2)  # committed, unsettled: outstanding reservation
    from harness import mandate_fields
    from covenant.mandate import Mandate, build_mandate
    mf = mandate_fields(version="2")
    w.boundary.amend_mandate(Mandate(mf, build_mandate(mf)))
    ms = w.boundary.mandates["mandate-1"]
    s.check("amendment: consumed totals and outstanding reservations carry",
            ms.consumed_principal == 1000000 and ms.reserved_principal == 500000
            and w.boundary.approvals[d2.op_id].permission == "committed")

    ok = s.report()
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
