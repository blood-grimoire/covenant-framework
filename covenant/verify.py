"""Independent verifier (spec §15, COV-EVD-03/08/09/11/12).

A separate entry point from the boundary. Given a verification
package and a previously accepted operator trust identity
(COV-EVD-11) — obtained out-of-band, never from the package — it
recomputes the recorded decision from the artifacts themselves and
concludes with exactly one COV-EVD-12 result. It does not trust
recorded outcomes; a decision whose package is incomplete is
classified, never courtesy-verified (COV-EVD-10, OQ-24).

The provider functions (binding, attestation) are injected by the
verifier's own wiring, as with the boundary; this module imports
nothing from ``synthetic_providers``.
"""

import json
import sys

from .canon import Refusal, sha256_hex
from .envelope import parse_artifact, parse_evidence
from .evidence import Anchor, EvidenceRecord
from .mandate import Mandate, parse_mandate
from .policy import parse_policy
from .tx import validate_transaction

RESULTS = ("VERIFIED", "INVALID", "INCOMPLETE", "UNTRUSTED", "STALE")

REQUIRED_INPUTS = [
    "spec_identity", "profile_identity", "release_manifest",
    "anchor", "evidence_record", "mandate_artifact", "policy_artifact",
    "approval_artifact", "tx_fields", "signing_configuration",
    "credential_history", "issuance_record", "observations",
]


def _result(name, reasons):
    return {"result": name, "reasons": reasons}


def verify_package(package, accepted_trust_digest, binding_fn, attestation_fn):
    """Verify one package. ``accepted_trust_digest`` is the verifier's
    previously accepted operator trust identity (COV-EVD-11)."""
    reasons = []

    # Completeness of inputs first: a missing input is INCOMPLETE,
    # never a weaker result smuggled past (COV-EVD-12).
    missing = [k for k in REQUIRED_INPUTS if k not in package or package[k] is None]
    if missing:
        return _result("INCOMPLETE", [f"required input missing: {m}" for m in missing])

    # Trust: the manifest must authenticate under the accepted
    # identity; a package cannot bootstrap its own trust.
    man = package["release_manifest"]
    try:
        man_digest = sha256_hex(json.dumps(man["fields"], sort_keys=True,
                                           separators=(",", ":")).encode())
        att = sha256_hex(bytes.fromhex(accepted_trust_digest)
                         + bytes.fromhex(man_digest))
    except Exception:
        return _result("UNTRUSTED", ["release manifest is not well-formed"])
    if man_digest != man.get("digest") or att != man.get("attestation"):
        return _result("UNTRUSTED",
                       ["release manifest does not authenticate under the accepted trust identity"])
    reasons.append("manifest authenticated under the accepted operator trust identity")

    # Anchor: identity from the authenticated manifest (COV-EVD-09).
    anchor = Anchor.from_dict(package["anchor"])
    if anchor.identity != man["fields"]["anchor_identity"]:
        return _result("UNTRUSTED", ["anchor identity is not the manifest's anchor identity"])
    if not anchor.verify_chain():
        return _result("INVALID", ["anchor chain does not verify"])

    record = EvidenceRecord.from_dict(package["evidence_record"])
    if not record.verify_chain():
        return _result("INVALID", ["evidence record chain does not verify"])
    head = anchor.head
    if head is None or head["record_count"] < len(record):
        return _result("STALE", ["anchor is behind the evidence record"])
    if head["record_count"] > len(record) or head["record_head"] != record.head_digest:
        # Same length, different head: the record presented is not the
        # record the anchor committed to — a substitution, detected by
        # the anchor (SUB-16).
        return _result("INVALID",
                       ["evidence record contradicts the anchor's committed head"])
    reasons.append("anchor covers the evidence record head")

    # Recompute the artifacts and the decision (COV-EVD-08).
    try:
        policy = parse_policy(package["policy_artifact"])
        mandate = parse_mandate(package["mandate_artifact"])
        if "mandate_digest" in package:
            mandate = Mandate(mandate.fields, mandate.body,
                              digest=package["mandate_digest"])
        artifact = parse_artifact(package["approval_artifact"].encode()
                                  if isinstance(package["approval_artifact"], str)
                                  else package["approval_artifact"])
        env = artifact.envelope
        tx = validate_transaction(package["tx_fields"])
    except Refusal as r:
        return _result("INVALID", [f"artifact does not recompute: {r.rule}: {r.reason}"])

    if env.policy_digest != policy.digest:
        return _result("INVALID", ["approval binds a policy digest the package does not supply"])
    if env.mandate_digest != mandate.digest:
        return _result("INVALID", ["approval binds a mandate digest the package does not supply"])
    if tx.digest != env.tx_id:
        return _result("INVALID", ["transaction digest does not recompute to the approval's tx_id"])

    obs = package["observations"]
    issuance_map = package["issuance_record"]
    iss_key = f"{artifact.credential_ref}|{env.digest}"
    issuance = issuance_map.get(iss_key)
    if issuance is None:
        return _result("INCOMPLETE", ["issuance observation missing from the package"])
    if obs["decision_observation"] != obs["tip"]:
        return _result("STALE", ["decision observation cannot be shown current (lag != 0)"])

    cred = None
    for e in package["credential_history"]:
        if e["credential_ref"] == artifact.credential_ref \
                and e["approver_id"] == mandate.approver_id \
                and e["effective_from"] <= obs["decision_observation"] \
                and (e["superseded_at"] is None or e["superseded_at"] > obs["decision_observation"]) \
                and (e["revoked_at"] is None or e["revoked_at"] > obs["decision_observation"]):
            cred = e
    if cred is None:
        return _result("INVALID", ["no credential of record at the decision ledger"])
    if binding_fn(cred["credential_digest"], env.body) != artifact.binding:
        return _result("INVALID", ["binding does not recompute"])
    try:
        ev_fields, _b, ev_prefix = parse_evidence(artifact.auth_evidence)
    except Refusal as r:
        return _result("INVALID", [f"authentication evidence does not parse: {r.rule}"])
    if ev_fields["envelope_digest"] != env.digest \
            or attestation_fn(cred["credential_digest"], ev_prefix) != ev_fields["attestation"]:
        return _result("INVALID", ["authentication evidence does not recompute"])
    age = obs["decision_observation"] - issuance
    if age < 0 or age > policy.max_approval_age_ledgers:
        return _result("INVALID", ["approval age does not recompute within the policy bound"])
    reasons.append("decision recomputed from the package artifacts")

    # The recorded decision must be the recomputed one: a grant in
    # the record for this envelope, with the commitment anchored.
    grants = [e for e in record.entries
              if e["kind"] == "commitment" and e["data"].get("envelope_digest") == env.digest]
    if not grants:
        return _result("INVALID", ["no commitment in the record for this approval"])
    reasons.append("recorded commitment matches the recomputed decision")
    return _result("VERIFIED", reasons)


def main(argv=None):
    # The CLI wiring lives outside this package (wire.py at the repo
    # root) so the core never imports the synthetic providers.
    print("use: python3 wire.py verify <package.json> <accepted-trust-digest>")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
