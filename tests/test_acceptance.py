"""The §16 acceptance battery, executed: the 10 SUB cases, the 24
COV-A groups, and the 12 paper scenarios — each as a scripted
decision test against the implementation. Every row states its
actual outcome; nothing is carried by assertion of another suite.
"""

import os
import sys
import threading

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))

from harness import (CRED_DIGEST, CRED_REF, P_EX_1, SIGNCFG_DIGEST,  # noqa: E402
                     Suite, World, mandate_fields)
from covenant.boundary import Boundary  # noqa: E402
from covenant.canon import Refusal, sha256_hex  # noqa: E402
from covenant.envelope import build_artifact, build_body  # noqa: E402
from covenant.mandate import Mandate, build_mandate  # noqa: E402
from covenant.policy import parse_policy  # noqa: E402
from synthetic_providers.covauth import build_evidence, oath1_binding  # noqa: E402


def crash_hook(_b):
    raise RuntimeError("simulated crash")


def issue_foreign_network(w, network="xrpl-mainnet"):
    """An approval whose body names a foreign network. The body is
    mutated after issuance (construction refuses it, as Fixture 8's
    path shows); the boundary's COV-A20 check precedes the binding
    check, so the refusal rule is COV-A20 either way."""
    from covenant.envelope import parse_artifact
    art, tx, env = w.issue()
    parsed = parse_artifact(art)
    body = parsed.envelope.body.decode().replace(
        "network=xrpl-testnet", f"network={network}").encode()
    return build_artifact(body, parsed.binding, CRED_REF, parsed.auth_evidence), tx


def policy_v2(**over):
    f = dict(parse_policy(P_EX_1).fields)
    f["version"] = "2"
    f["predecessor_digest"] = parse_policy(P_EX_1).digest
    f.update(over)
    from covenant.policy import build_policy
    return parse_policy(build_policy(f).decode())


def main():
    sub = Suite("SUB cases (10)")
    a = Suite("COV-A groups (24)")
    f = Suite("Paper scenarios F1-F12 (12)")

    # ---------------- SUB cases ----------------
    # SUB-04: transaction changes after evaluation -> fresh approval.
    w = World()
    art, tx, _ = w.issue()
    changed = dict(tx, Amount=1500001)
    d = w.present(art, changed)
    art2, tx2, _ = w.issue(amount=1500001)
    d2 = w.present(art2, tx2)
    sub.check("SUB-04 changed transaction refused; fresh approval required and sufficient",
              not d.granted and d.rule == "COV-I02" and d2.granted, repr(d))

    # SUB-05: network changes after evaluation -> refusal.
    w = World()
    art, tx, _ = w.issue()
    w.boundary.mandates["mandate-1"].mandate.fields["network_profile"] = "xrpl-mainnet"
    w.boundary.mandates["mandate-1"].mandate.network_profile = "xrpl-mainnet"
    d = w.present(art, tx)
    sub.check("SUB-05 network context changed after evaluation: refusal "
              "(policy/mandate network agreement broken by the change)",
              not d.granted and d.rule == "COV-A03", repr(d))

    # SUB-06: policy changes after evaluation -> old approval cannot authorize.
    w = World()
    art, tx, _ = w.issue()
    w.boundary.amend_policy(policy_v2())
    d = w.present(art, tx)
    sub.check("SUB-06 policy changed after evaluation: original approval refused",
              not d.granted and d.rule == "COV-A03", repr(d))

    # SUB-07: autofill changes a field after approval -> new approval required.
    w = World()
    art, tx, _ = w.issue()
    altered = dict(tx, Destination="rDTXLQ7ZKZVKz33zJbHjgVShjsBnqMBhmN")
    d = w.present(art, altered)
    sub.check("SUB-07 field changed after approval (destination substituted): refused",
              not d.granted, repr(d))

    # SUB-08: signer set changes after approval -> refusal or new approval.
    w = World()
    art, tx, _ = w.issue()
    w.boundary.remove_signing_config(SIGNCFG_DIGEST)
    d = w.present(art, tx)
    new_cfg = sha256_hex(b"COV-FIXTURE synthetic signing configuration regular-key boundary-1 rotated")
    w.boundary.add_signing_config(new_cfg, "regular-key")
    pol2 = policy_v2(signing_authority_digest=new_cfg)
    w.boundary.amend_policy(pol2)
    w.policy = pol2  # fresh approvals bind the amended policy
    art2, tx2, _ = w.issue(signing_authority_digest=new_cfg)
    # the fresh approval must bind the amended policy digest
    d2 = w.present(art2, tx2)
    sub.check("SUB-08 signer set changed: old approval refused; new approval under new set works",
              not d.granted and d.rule == "COV-A23" and d2.granted, repr(d))

    # SUB-09: approval expires -> refusal. Expiry is reached inside
    # the reservation-commit interval (the strengthened final check);
    # an expiry at/below the decision tip with the fixture's
    # last-ledger bound above it is the §7 forbidden combination and
    # refuses earlier, so the expiring case is exercised here at the
    # commitment boundary, where SUB-09 lives.
    w = World()
    art, tx, _ = w.issue(expiry="109299600")
    d = w.present(art, tx, before_commit=lambda b: w.ledger.advance(700))
    sub.check("SUB-09 approval expires before commitment: refusal",
              not d.granted and d.rule == "SUB-09", repr(d))

    # SUB-10: valid approval is reused -> refusal.
    w = World()
    art, tx, _ = w.issue()
    d1 = w.present(art, tx)
    d2 = w.present(art, tx)
    sub.check("SUB-10 approval reuse: refusal",
              d1.granted and not d2.granted and d2.rule == "SUB-10", repr(d2))

    # SUB-13: crash -> no implied authorization; last durable
    # transition and permitted recovery identified.
    w = World()
    art, tx, _ = w.issue()
    try:
        w.present(art, tx, before_commit=crash_hook)
    except RuntimeError:
        pass
    snap = w.boundary.snapshot()
    b2 = Boundary.restore(snap, "signing-boundary-1", w.observation,
                          w.boundary.binding_fn, w.boundary.attestation_fn,
                          w.issuance, w.boundary.measure_components)
    rec = next(iter(b2.approvals.values()))
    plan = b2.recovery_plan()
    sub.check("SUB-13 crash after reservation: state=reserved, recovery named, no authorization implied",
              rec.permission == "reserved"
              and plan[rec.op_id]["last_event"] == "reservation"
              and plan[rec.op_id]["recovery"] == "re-evaluate or cancel before commitment")

    # SUB-14: canonical artifact differs from signer input -> refusal.
    w = World()
    art, tx, _ = w.issue()
    d = w.present(art, tx)
    try:
        w.boundary.record_signature_progress(d.op_id, dict(tx, Amount=1500001))
        refused = False
    except Refusal as r:
        refused = r.rule == "SUB-14"
    ok_progress = w.boundary.record_signature_progress(d.op_id, tx)
    sub.check("SUB-14 signer input differing from the artifact: refusal; identical input progresses",
              d.granted and refused and ok_progress)

    # SUB-16: evidence + unkeyed digest replaced together -> the
    # external anchor detects the substitution (via the verifier).
    from covenant.verify import verify_package
    from test_verifier import build_package
    w, package = build_package()
    good = verify_package(package, __import__("harness").OPERATOR_TRUST_DIGEST,
                          oath1_binding,
                          __import__("synthetic_providers.covauth", fromlist=["covauth_attestation"]).covauth_attestation)
    import copy
    subbed = copy.deepcopy(package)
    entries = subbed["evidence_record"]["entries"]
    entries[1]["data"]["amount"] = 1  # tamper, then re-chain the record
    from covenant.evidence import EvidenceRecord
    rec = EvidenceRecord()
    for e in entries:
        rec.append(e["kind"], e["data"])
    subbed["evidence_record"] = rec.to_dict()
    bad = verify_package(subbed, __import__("harness").OPERATOR_TRUST_DIGEST,
                         oath1_binding,
                         __import__("synthetic_providers.covauth", fromlist=["covauth_attestation"]).covauth_attestation)
    sub.check("SUB-16 substituted evidence record detected by the anchor",
              good["result"] == "VERIFIED" and bad["result"] == "INVALID",
              f"tampered -> {bad['result']}")

    # ---------------- COV-A groups ----------------
    # COV-A01 principal mismatch (fixture 3 scenario).
    w = World()
    art, tx, _ = w.issue(principal_id="agent-2")
    d = w.present(art, tx)
    a.check("COV-A01 principal mismatch: refuse",
            not d.granted and d.rule == "COV-A01", repr(d))

    # COV-A02 unauthorized approver: binding applied under a foreign
    # credential does not authenticate.
    w = World()
    art, tx, env = w.issue()
    from covenant.envelope import parse_artifact
    parsed = parse_artifact(art)
    foreign = sha256_hex(b"foreign credential")
    bad = build_artifact(parsed.envelope.body, oath1_binding(foreign, parsed.envelope.body),
                         CRED_REF, parsed.auth_evidence)
    d = w.present(bad, tx)
    a.check("COV-A02 unauthorized approver credential: refuse",
            not d.granted and d.rule == "COV-A02", repr(d))

    # COV-A03 mandate changed after approval.
    w = World()
    art, tx, _ = w.issue()
    mf = mandate_fields(version="2", expiry="200000001")
    w.boundary.amend_mandate(Mandate(mf, build_mandate(mf)))
    d = w.present(art, tx)
    a.check("COV-A03 mandate changed after approval: refuse",
            not d.granted and d.rule == "COV-A03", repr(d))

    # COV-A04 revocation before commitment.
    w = World()
    art, tx, _ = w.issue()
    d = w.present(art, tx, before_commit=lambda b: b.revoke_mandate("mandate-1"))
    a.check("COV-A04 revocation before commitment: no commitment",
            not d.granted and not [e for e in w.boundary.evidence.entries
                                   if e["kind"] == "commitment"], repr(d))

    # COV-A05 stop between reservation and commitment.
    w = World()
    art, tx, _ = w.issue()
    d = w.present(art, tx, before_commit=lambda b: b.request_stop("mandate-1"))
    a.check("COV-A05 stop between reservation and commitment: no commitment",
            not d.granted and not [e for e in w.boundary.evidence.entries
                                   if e["kind"] == "commitment"], repr(d))

    # COV-A06 concurrent consumption of one approval.
    w = World()
    art, tx, _ = w.issue()
    results = []
    threads = [threading.Thread(target=lambda: results.append(w.present(art, tx)))
               for _ in range(4)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    grants = [r for r in results if r.granted]
    commits = [e for e in w.boundary.evidence.entries if e["kind"] == "commitment"]
    a.check("COV-A06 concurrent consumption of one approval: at most one commitment",
            len(grants) == 1 and len(commits) == 1, f"{len(grants)} grants, {len(commits)} commits")

    # COV-A07 concurrent allowance bound.
    w = World()
    arts = [w.issue(amount=2000000, nonce=f"{i:032x}") for i in range(2)]
    results = []
    threads = [threading.Thread(target=lambda a_=a_: results.append(w.present(a_[0], a_[1])))
               for a_ in arts]
    [t.start() for t in threads]
    [t.join() for t in threads]
    ms = w.boundary.mandates["mandate-1"]
    grants = [r for r in results if r.granted]
    a.check("COV-A07 concurrent allowance bound: cumulative preserved, excess refused",
            len(grants) == 1 and ms.reserved_principal + ms.consumed_principal <= 3000000,
            f"{len(grants)} grants")

    # COV-A08 crash after reservation.
    w = World()
    art, tx, _ = w.issue()
    try:
        w.present(art, tx, before_commit=crash_hook)
    except RuntimeError:
        pass
    snap = w.boundary.snapshot()
    b2 = Boundary.restore(snap, "signing-boundary-1", w.observation,
                          w.boundary.binding_fn, w.boundary.attestation_fn,
                          w.issuance, w.boundary.measure_components)
    ms2 = b2.mandates["mandate-1"]
    rec = next(iter(b2.approvals.values()))
    a.check("COV-A08 crash after reservation: reservation survives recovery",
            rec.permission == "reserved" and ms2.reserved_principal == 1500000)

    # COV-A09 crash during signing/submission: outcome unresolved.
    w = World()
    art, tx, _ = w.issue()
    d = w.present(art, tx)
    snap = w.boundary.snapshot()
    b2 = Boundary.restore(snap, "signing-boundary-1", w.observation,
                          w.boundary.binding_fn, w.boundary.attestation_fn,
                          w.issuance, w.boundary.measure_components)
    rec2 = b2.approvals[d.op_id]
    ms2 = b2.mandates["mandate-1"]
    a.check("COV-A09 crash after commitment: outcome unresolved, reservation retained",
            rec2.permission == "committed" and rec2.unresolved
            and ms2.reserved_principal == 1500000)

    # COV-A10 restart after consumption.
    w = World()
    art, tx, _ = w.issue()
    d = w.present(art, tx)
    w.boundary.apply_settlement(d.op_id, {"kind": "validated_success",
                                          "delivered": 1500000, "fee": 12})
    snap = w.boundary.snapshot()
    b2 = Boundary.restore(snap, "signing-boundary-1", w.observation,
                          w.boundary.binding_fn, w.boundary.attestation_fn,
                          w.issuance, w.boundary.measure_components)
    ms2 = b2.mandates["mandate-1"]
    d2 = b2.present(art, tx)
    a.check("COV-A10 restart after consumption: consumed authority not restored",
            ms2.consumed_principal == 1500000 and not d2.granted)

    # COV-A11 durable store unavailable.
    w = World()
    art, tx, _ = w.issue()
    w.boundary.store_available = False
    d = w.present(art, tx)
    a.check("COV-A11 durable store unavailable: refuse",
            not d.granted and d.rule == "COV-A11", repr(d))

    # COV-A12 executable/configuration changed.
    w = World()
    art, tx, _ = w.issue()
    w.boundary.manifest.fields["component_digests"]["covenant/policy.py"] = "0" * 64
    d = w.present(art, tx)
    a.check("COV-A12 executable changed since release: refuse",
            not d.granted and d.rule == "COV-A12", repr(d))

    # COV-A13 unsupported transaction type or field.
    w = World()
    art, tx, _ = w.issue()
    d1 = w.present(art, dict(tx, Memos=[{"Memo": {}}]))
    d2 = w.present(art, dict(tx, TransactionType="OfferCreate"))
    d3 = w.present(art, dict(tx, TicketSequence=7))
    a.check("COV-A13 unsupported type/field (memos, OfferCreate, ticket): refuse",
            not d1.granted and not d2.granted and not d3.granted
            and d1.rule == "COV-A13" and d2.rule == "COV-A13" and d3.rule == "COV-A13")

    # COV-A14 fee above budget.
    w = World()
    art, tx, _ = w.issue()
    d = w.present(art, dict(tx, Fee=101))
    a.check("COV-A14 fee above the approval cap: refuse",
            not d.granted and d.rule == "COV-A14", repr(d))

    # COV-A15 failed transaction consumed a fee.
    w = World()
    art, tx, _ = w.issue()
    d = w.present(art, tx)
    w.boundary.apply_settlement(d.op_id, {"kind": "validated_failure", "fee": 12})
    ms = w.boundary.mandates["mandate-1"]
    a.check("COV-A15 failed transaction: fee consumed independently of principal",
            ms.consumed_fees == 12 and ms.consumed_principal == 0)

    # COV-A16 missing/contradictory settlement evidence.
    w = World()
    art, tx, _ = w.issue()
    d = w.present(art, tx)
    w.boundary.apply_settlement(d.op_id, {"kind": "missing"})
    w.boundary.apply_settlement(d.op_id, {"kind": "conflicting"})
    ms = w.boundary.mandates["mandate-1"]
    rec = w.boundary.approvals[d.op_id]
    a.check("COV-A16 missing/contradictory evidence: unresolved, reservation preserved",
            rec.permission == "committed" and rec.outcome == "unknown"
            and ms.reserved_principal == 1500000)

    # COV-A17 empty or malformed policy.
    errs = []
    for bad in ("", "garbage", P_EX_1.replace("max_fee_per_op=100\n", "")):
        try:
            parse_policy(bad)
            errs.append(False)
        except Refusal:
            errs.append(True)
    a.check("COV-A17 empty/malformed/incomplete policy: refuse", all(errs))

    # COV-A18 stale policy restored from backup.
    w = World()
    w.boundary.amend_policy(policy_v2())
    try:
        w.boundary.restore_policy_current("policy-1", 1)
        refused = False
    except Refusal as r:
        refused = r.rule == "COV-A18"
    a.check("COV-A18 stale policy restore: refuse (monotone progression)", refused)

    # COV-A19 delegation beyond the parent grant.
    w = World()
    art, tx, env = w.issue()
    lines = env.body.decode().split("\n")
    lines.insert(-1, "delegation_chain_digest=" + "0" * 64)
    bad_body = "\n".join(lines).encode()
    from covenant.envelope import parse_artifact
    parsed = parse_artifact(art)
    bad = build_artifact(bad_body, parsed.binding, CRED_REF, parsed.auth_evidence)
    d = w.present(bad, tx)
    a.check("COV-A19 delegation artifact present: refuse (delegation disabled)",
            not d.granted and "delegation_chain_digest" in d.reason, repr(d))

    # COV-A20 cross-network replay.
    w = World()
    art, tx = issue_foreign_network(w)
    d = w.present(art, tx)
    a.check("COV-A20 cross-network replay: refuse",
            not d.granted and d.rule == "COV-A20", repr(d))

    # COV-A21 audit anchor unavailable.
    w = World()
    art, tx, _ = w.issue()
    w.boundary.anchor_available = False
    d = w.present(art, tx)
    a.check("COV-A21 anchor unavailable: no new commitments",
            not d.granted and d.rule == "COV-A21"
            and not [e for e in w.boundary.evidence.entries if e["kind"] == "commitment"],
            repr(d))

    # COV-A22 recovery recreating a consumed approval.
    w = World()
    art, tx, _ = w.issue()
    d = w.present(art, tx)
    w.boundary.apply_settlement(d.op_id, {"kind": "validated_success",
                                          "delivered": 1500000, "fee": 12})
    snap = w.boundary.snapshot()
    snap["approvals"][d.op_id]["permission"] = "issued"
    try:
        Boundary.restore(snap, "signing-boundary-1", w.observation,
                         w.boundary.binding_fn, w.boundary.attestation_fn,
                         w.issuance, w.boundary.measure_components)
        refused = False
    except Refusal as r:
        refused = r.rule == "COV-A22"
    a.check("COV-A22 recovery recreating a consumed approval: refuse (defect class)", refused)

    # COV-A23 signing identity no longer authorized.
    w = World()
    art, tx, _ = w.issue()
    w.boundary.remove_signing_config(SIGNCFG_DIGEST)
    d = w.present(art, tx)
    a.check("COV-A23 signing identity no longer authorized: refuse",
            not d.granted and d.rule == "COV-A23", repr(d))

    # COV-A24 delayed settlement after expiry.
    w = World()
    art, tx, _ = w.issue()
    d = w.present(art, tx)
    w.ledger.advance(2000000)  # beyond every expiry in play
    out = w.boundary.apply_settlement(d.op_id, {"kind": "validated_success",
                                                "delivered": 1500000, "fee": 12})
    ms = w.boundary.mandates["mandate-1"]
    a.check("COV-A24 delayed settlement reconciles against commitment-time authority",
            out["applied"] and ms.consumed_principal == 1500000)

    # ---------------- Paper scenarios ----------------
    w = World()
    art, tx, _ = w.issue()
    d = w.present(art, tx)
    f.check("F1 valid request inside mandate and policy: eligible for commitment",
            d.granted)
    w = World()
    art, tx, _ = w.issue(principal_id="agent-2")
    d = w.present(art, tx)
    f.check("F2 principal mismatch: refusal", not d.granted)
    w = World()
    art, tx, _ = w.issue(expiry=str(w.ledger.index - 1))
    d = w.present(art, tx)
    f.check("F3 approval expired: refusal", not d.granted)
    w = World()
    art, tx = issue_foreign_network(w)
    d = w.present(art, tx)
    f.check("F4 network mismatch: refusal", not d.granted)
    w = World()
    art, tx, _ = w.issue()
    pol2 = policy_v2()
    w.boundary.amend_policy(pol2)
    d = w.present(art, tx)
    w.policy = pol2  # fresh approvals bind the amended policy
    art2, tx2, _ = w.issue()
    d2 = w.present(art2, tx2)
    f.check("F5 policy revised after approval: old refused, fresh authorization works",
            not d.granted and d2.granted)
    w = World()
    art, tx, _ = w.issue()
    d = w.present(art, tx, before_commit=lambda b: b.revoke_mandate("mandate-1"))
    f.check("F6 revocation after reservation: no new commitment", not d.granted)
    w = World()
    arts = [w.issue(amount=2000000, nonce=f"{i:032x}") for i in range(2)]
    res = []
    ths = [threading.Thread(target=lambda x=x: res.append(w.present(x[0], x[1]))) for x in arts]
    [t.start() for t in ths]
    [t.join() for t in ths]
    f.check("F7 two simultaneous requests against one allowance: limit preserved, excess refused",
            len([r for r in res if r.granted]) == 1)
    w = World()
    art, tx, _ = w.issue()
    d = w.present(art, tx)
    w.boundary.apply_settlement(d.op_id, {"kind": "missing"})
    ms = w.boundary.mandates["mandate-1"]
    f.check("F8 unknown signing result: reservation retained",
            ms.reserved_principal == 1500000)
    w = World()
    art, tx, _ = w.issue()
    d = w.present(art, tx)
    w.boundary.apply_settlement(d.op_id, {"kind": "validated_failure", "fee": 12})
    ms = w.boundary.mandates["mandate-1"]
    rec = w.boundary.approvals[d.op_id]
    f.check("F9 validated failed transaction with a fee: fee consumed, principal released",
            ms.consumed_fees == 12 and ms.consumed_principal == 0
            and rec.permission == "spent")
    w = World()
    art, tx, _ = w.issue()
    d = w.present(art, tx)
    w.boundary.apply_settlement(d.op_id, {"kind": "validated_success",
                                          "delivered": 1500000, "fee": 12})
    again = w.boundary.apply_settlement(d.op_id, {"kind": "validated_success",
                                                  "delivered": 1500000, "fee": 12})
    ms = w.boundary.mandates["mandate-1"]
    f.check("F10 successful settlement: authority consumed exactly once",
            ms.consumed_principal == 1500000 and not again["applied"])
    w = World()
    art, tx, _ = w.issue()
    d = w.present(art, tx)
    snap = w.boundary.snapshot()
    b2 = Boundary.restore(snap, "signing-boundary-1", w.observation,
                          w.boundary.binding_fn, w.boundary.attestation_fn,
                          w.issuance, w.boundary.measure_components)
    plan = b2.recovery_plan()
    out = b2.apply_settlement(d.op_id, {"kind": "validated_success",
                                        "delivered": 1500000, "fee": 12})
    f.check("F11 restart with a pending operation: reconcile before any retry",
            plan[d.op_id]["recovery"] == "reconcile the existing commitment only"
            and out["applied"])
    from covenant.verify import verify_package
    from test_verifier import build_package
    w, package = build_package()
    import copy
    pkg = copy.deepcopy(package)
    del pkg["issuance_record"]
    out = verify_package(pkg, __import__("harness").OPERATOR_TRUST_DIGEST,
                         oath1_binding,
                         __import__("synthetic_providers.covauth", fromlist=["covauth_attestation"]).covauth_attestation)
    f.check("F12 missing mandatory evidence: operation restricted, gap named (INCOMPLETE)",
            out["result"] == "INCOMPLETE" and "issuance_record" in out["reasons"][0],
            out["reasons"][0] if out["reasons"] else "")

    ok = sub.report() and a.report() and f.report()
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
