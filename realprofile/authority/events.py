"""COVEVT1 — the canonical authority event representation.

Correction record section 2 (DR2-F02): every authority event is
recorded and hashed in exactly one form. The chain digest is SHA-256
over the complete framed representation — sequence, class,
authenticated actor, actor instance/generation, request identity,
operation identity, canonical payload, decision, refusal reason, and
the previous chain digest are all inside the digest, not beside it.
Substituting an event's class or any authority metadata while
preserving its payload changes the digest and fails against the
anchored head.

Framing: the ASCII tag `COVEVT1`; fixed-width fields at fixed widths;
every variable-length field carried with a 4-byte big-endian length
prefix. Decoding is strict: trailing bytes and invalid lengths are
rejected (the final closure review's implementation clarifications).

Decision bytes (fixed encodings, closed registry):
  0 = grant, 1 = refusal, 2 = record-only.

Event classes are the closed DR-03 registry (addendum section 3.2 as
corrected by correction record section 7 and closure package section
2). `accounting.commit` is NOT in the registry: it was withdrawn as a
standalone class (correction record section 7, correction 1) and a
request naming it is refused as a withdrawn class. Classes whose
lifecycle belongs to a later milestone (credential and issuance
classes — 2C; settlement/reconciliation surfaces exercised only
through recovery in 2B) are registered here so the registry is
complete, and the 2B writer refuses them with CLASS_DEFERRED rather
than pretending they do not exist. (The credential and issuance
classes opened in milestone 2C.)
"""

from __future__ import annotations

import hashlib
import json

TAG = b"COVEVT1"
ZERO32 = b"\x00" * 32

DECISION_GRANT = 0
DECISION_REFUSAL = 1
DECISION_RECORD = 2
DECISIONS = {DECISION_GRANT, DECISION_REFUSAL, DECISION_RECORD}

# Closed refusal-reason registry. A refusal event's reason is one of
# these strings; anything else is a construction error.
REASONS = {
    "STALE",                    # expected predecessor no longer current
    "WRONG_CLASS",              # actor not admissible for this class
    "UNKNOWN_CLASS",            # class not in the closed registry
    "CLASS_WITHDRAWN",          # accounting.commit (correction sec. 7)
    "CLASS_DEFERRED",           # class belongs to a later milestone
    "OBJECT_NOT_FOUND",
    "STATE_CONFLICT",           # object exists / transition already stands
    "MANDATE_NOT_ACTIVE",
    "MANDATE_STOPPED",
    "AUTHORITY_STOPPED",        # global stop stands
    "CAP_EXCEEDED",
    "OUTSTANDING_LIMIT",
    "PIPELINE_LIMIT",
    "NONCE_DUPLICATE",
    "APPROVAL_NOT_STANDING",
    "APPROVAL_CONSUMED",
    "APPROVAL_VOIDED",
    "RESERVATION_MISSING",
    "COMMITMENT_MISSING",
    "COMMITMENT_MISMATCH",
    "CLAIM_MISSING",
    "CLAIM_EXISTS",
    "CONSUMPTION_EXISTS",
    "CONFIG_MISMATCH",
    "TRANSITION_DEFEATED",      # a defeating decision precedes the transition
    "ATTEMPT_EXISTS",
    "DELIVERY_STATE",
    "SETTLEMENT_EXISTS",
    "AMOUNT_INVALID",
    "INSTANCE_RETIRED",         # fenced claimant instance (closure sec. 3.2)
    "FENCING_NOT_ESTABLISHED",  # recovery.claim without the three facts
    "GENERATION_MISMATCH",
    "STORAGE_ORDINARY_EXHAUSTED",
    "PAYLOAD_INVALID",
    # Milestone 2C (credential + issuance lifecycle).
    "CREDENTIAL_NOT_FOUND",   # no credential under the named reference
    "CREDENTIAL_REF_BOUND",   # reference permanently bound to another block
    "CREDENTIAL_TERMINAL",    # credential already superseded / revoked
    "KEY_INVALID",            # COV-ENV-11 registration checks fail
    "POSSESSION_UNPROVEN",    # COV-ENV-15 rule 2(b) proof fails
    "LEDGER_MISMATCH",        # enrollment ledger is not this event's position
    "INTERVAL_CONFLICT",      # approver already holds an active credential
    "INTENT_NOT_FOUND",       # no preserved intent under the uniqueness key
    "INTENT_EXISTS",          # key preserved with differing intent content
    "INTENT_CLOSED",          # intent terminally closed (T1/T2/T3)
    "INTENT_INTEGRITY",       # T1: preserved record fails its integrity check
    "INTENT_VOID",            # T2: credential not of record at the observation
    "EVIDENCE_MISMATCH",      # attempt: payload differs from preserved payload
    "SIGNATURE_INVALID",      # attempt: signature not the preserved/verifying one
    "ISSUANCE_REGISTERED",    # key already registered under different evidence
    # Milestone 2D (policy evaluation + display binding).
    "POLICY_SUPERSEDED",      # evaluated policy is not the policy of record
    "TX_MISMATCH",            # R1 / facts disagree with the approval body
    "OBSERVATION_STALE",      # COV-POL-23: observation lags or exceeds the tip
    "OBSERVATION_PROVENANCE", # COV-POL-23: asserted tip is not the authoritative tip
    "APPROVAL_EXPIRED",       # commitment ledger not strictly below expiry
    "APPROVAL_AGE",           # approval age exceeds the policy bound
    "POLICY_DESTINATION",     # destination outside the policy set
    "POLICY_TAG",             # destination tag violates the policy tag mode
    "DISPLAY_MISMATCH",       # completion display digest != preserved display digest
}

# The closed class registry. Each entry: the actor kinds admissible
# to submit the class (the writer's own table — correction record
# section 7, correction 6: the writer decides, never the submitter),
# and the milestone that exercises the class.
#   kind: operator | emergency | boundary | approver | claimant |
#         recovery | writer (internal determinations)
CLASS_REGISTRY: dict[str, dict] = {
    "genesis":                {"actors": {"writer"}, "milestone": "2B"},
    "mandate.grant":          {"actors": {"operator"}, "milestone": "2B"},
    "mandate.amend":          {"actors": {"operator"}, "milestone": "2B"},
    "mandate.suspend":        {"actors": {"operator"}, "milestone": "2B"},
    "mandate.lift":           {"actors": {"operator"}, "milestone": "2B"},
    "mandate.stop":           {"actors": {"operator", "emergency"}, "milestone": "2B"},
    "authority.stop":         {"actors": {"emergency", "operator"}, "milestone": "2B"},
    "credential.enroll":      {"actors": {"enrollment"}, "milestone": "2C"},
    "credential.supersede":   {"actors": {"enrollment"}, "milestone": "2C"},
    "credential.revoke":      {"actors": {"enrollment"}, "milestone": "2C"},
    "credential.emergency_revoke": {"actors": {"emergency"}, "milestone": "2C"},
    "issuance.preserve":      {"actors": {"approver"}, "milestone": "2C"},
    "issuance.complete":      {"actors": {"approver"}, "milestone": "2C"},
    "issuance.close":         {"actors": {"enrollment", "emergency"}, "milestone": "2C"},
    "nonce.register":         {"actors": {"boundary"}, "milestone": "2B"},
    "accounting.reserve":     {"actors": {"boundary"}, "milestone": "2B"},
    "accounting.release":     {"actors": {"boundary"}, "milestone": "2B"},
    "accounting.settle":      {"actors": {"boundary"}, "milestone": "2B"},
    "commitment.record":      {"actors": {"boundary"}, "milestone": "2B"},
    "approval.cancel":        {"actors": {"approver", "operator"}, "milestone": "2B"},
    "gate.claim":             {"actors": {"claimant"}, "milestone": "2B"},
    "gate.production":        {"actors": {"claimant"}, "milestone": "2B"},
    "production.claim":       {"actors": {"claimant"}, "milestone": "2B"},
    "gate.release":           {"actors": {"claimant"}, "milestone": "2B"},
    "delivery.attempt":       {"actors": {"claimant"}, "milestone": "2B"},
    "delivery.confirm":       {"actors": {"claimant"}, "milestone": "2B"},
    "delivery.uncertain":     {"actors": {"claimant"}, "milestone": "2B"},
    "settlement.record":      {"actors": {"operator"}, "milestone": "2B"},
    "reconciliation.decision": {"actors": {"operator"}, "milestone": "2F"},
    "writer.recovery":        {"actors": {"recovery"}, "milestone": "2B"},
    "recovery.claim":         {"actors": {"recovery"}, "milestone": "2B"},
    # Milestone 2D: the policy of record and its decision-time
    # evaluation as the writer's recorded acts (COV-POL). DR-03's
    # table fixes sixteen request classes and names no policy
    # class; these two are a 2D construction extension, entered
    # by name here rather than folded silently into another
    # class (see the milestone 2D record).
    "policy.register":        {"actors": {"operator"}, "milestone": "2D"},
    "policy.evaluate":        {"actors": {"approver"}, "milestone": "2D"},
}

WITHDRAWN_CLASSES = {"accounting.commit"}

# Stop-class requests take the priority lane (addendum section 3.5).
STOP_CLASSES = {
    "mandate.stop", "authority.stop",
    "credential.emergency_revoke", "issuance.close",
}

# Remediation (Stage 3 Q3-F01/F02): additional refusal reasons.
REASONS |= {
    "CREDENTIAL_NOT_CURRENT",  # commitment-time credential currency fails
    "CODEC_UNAVAILABLE",       # the isolated codec component did not answer
    "EXECUTABLE_IDENTITY_MISMATCH",  # authorization-time executable identity
}

# Remediation round 2 (Stage 3 Requalification Review No. 2):
# additional refusal reasons. Q3-R01: the commitment resolves one
# persisted, authenticated approval binding; every failure of that
# resolution is a named refusal, never a silent skip. Q3-R02: a
# residue event whose original authenticated request is not retained
# cannot be reconciled.
REASONS |= {
    "EVALUATION_MISSING",        # no granted evaluation binds this operation
    "APPROVAL_BINDING_AMBIGUOUS",  # conflicting bindings for one operation
    "ISSUANCE_INCOMPLETE",       # no completed authenticated issuance
    "CODEC_BINDING_MISSING",     # the binding carries no codec binding
    "TIP_UNAVAILABLE",           # no authoritative tip for the expiry check
    "EVALUATION_UNANCHORED",     # the bound evaluation is not anchored
    "REQUEST_ARCHIVE_MISSING",   # the original request was not retained
}

# Response classes (Stage 3 Q3-F01 remediation). A writer response is
# exactly one of these, at the protocol/type level:
#   (a) evaluation-granted-not-durable — an evaluation outcome before
#       the event transaction commits; never published to a caller
#       as a final response and never actionable;
#   (b) durable-not-anchored — the event is committed but the anchor
#       step failed; the writer is suspended; NOT permission;
#   (c) anchored-historical-disposition — the recorded disposition of
#       an already-decided request (all replays, and anchored
#       refusals / non-receipt grants); evidence only, NOT a fresh
#       permission;
#   (d) anchored-authorization — an anchored grant of a receipt class
#       carrying a valid, unconsumed authorization receipt bound to
#       its anchor. ONLY this class may authorize production/release.
RESPONSE_CLASSES = {
    "evaluation-granted-not-durable",
    "evaluation-refused-not-durable",
    "durable-not-anchored",
    "anchored-historical-disposition",
    "anchored-authorization",
}

# Classes whose grant publishes an authorization receipt (addendum
# section 3.3).
RECEIPT_CLASSES = {
    "commitment.record", "gate.claim", "gate.production",
    "production.claim", "gate.release", "delivery.attempt",
    "recovery.claim",
}


def _lp(data: bytes) -> bytes:
    return len(data).to_bytes(4, "big") + data


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def frame_event(seq: int, cls: str, actor_digest: bytes, generation: int,
                request_digest: bytes, operation_id: bytes,
                payload: bytes, decision: int, reason: str,
                prev_chain: bytes) -> bytes:
    """The complete framed COVEVT1 representation of one event."""
    if decision not in DECISIONS:
        raise ValueError(f"decision byte {decision} not in the closed registry")
    if decision == DECISION_REFUSAL and reason not in REASONS:
        raise ValueError(f"refusal reason {reason!r} not in the closed registry")
    if decision != DECISION_REFUSAL and reason:
        raise ValueError("a non-refusal event carries no refusal reason")
    if len(actor_digest) != 32 or len(request_digest) != 32:
        raise ValueError("actor/request digests are 32 bytes")
    if len(operation_id) != 32 or len(prev_chain) != 32:
        raise ValueError("operation/previous-chain digests are 32 bytes")
    return b"".join([
        TAG,
        seq.to_bytes(8, "big"),
        _lp(cls.encode()),
        actor_digest,
        generation.to_bytes(8, "big"),
        request_digest,
        operation_id,
        _lp(payload),
        bytes([decision]),
        _lp(reason.encode()),
        prev_chain,
    ])


def chain_digest(framed: bytes) -> bytes:
    return hashlib.sha256(framed).digest()


def event_digest(seq: int, cls: str, actor_digest: bytes, generation: int,
                 request_digest: bytes, operation_id: bytes,
                 payload: bytes, decision: int, reason: str,
                 prev_chain: bytes) -> bytes:
    return chain_digest(frame_event(
        seq, cls, actor_digest, generation, request_digest, operation_id,
        payload, decision, reason, prev_chain,
    ))


class _Reader:
    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0

    def take(self, n: int) -> bytes:
        if self.pos + n > len(self.data):
            raise ValueError("COVEVT1 field overruns the frame")
        out = self.data[self.pos:self.pos + n]
        self.pos += n
        return out

    def lp(self) -> bytes:
        n = int.from_bytes(self.take(4), "big")
        return self.take(n)

    def done(self) -> bool:
        return self.pos == len(self.data)


def parse_event(framed: bytes) -> dict:
    """Strict decode of a framed COVEVT1 event. Rejects trailing
    bytes and invalid lengths."""
    r = _Reader(framed)
    if r.take(len(TAG)) != TAG:
        raise ValueError("bad COVEVT1 tag")
    seq = int.from_bytes(r.take(8), "big")
    cls = r.lp().decode()
    actor_digest = r.take(32)
    generation = int.from_bytes(r.take(8), "big")
    request_digest = r.take(32)
    operation_id = r.take(32)
    payload = r.lp()
    decision = r.take(1)[0]
    reason = r.lp().decode()
    prev_chain = r.take(32)
    if not r.done():
        raise ValueError("trailing bytes in COVEVT1 frame")
    if decision not in DECISIONS:
        raise ValueError("decision byte outside the closed registry")
    return {
        "seq": seq, "class": cls, "actor_digest": actor_digest,
        "generation": generation, "request_digest": request_digest,
        "operation_id": operation_id, "payload": payload,
        "decision": decision, "reason": reason, "prev_chain": prev_chain,
        "chain_digest": chain_digest(framed),
    }
