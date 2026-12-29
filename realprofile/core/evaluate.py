"""COV-POL evaluation (spec section 6): the interpreter's
decision function over a parsed policy, an approval body, the
transaction facts, and decision-time state.

New candidate code (milestone 2D), written against the adopted
COVPOL1 parser (realprofile/core/policy.py). One implementation,
consumed by both the approval tool (which pre-evaluates what it
displays) and the authority writer (whose evaluation is the
recorded act): two runs of one interpreter over the same inputs
must reach the same decision, and any disagreement between them
is itself a refusal condition in the flow.

Rules implemented, each named in the per-dimension outcomes:
COV-POL-02..15 (construction and interpretation discipline, via
the parser), COV-POL-16 (no wildcards or expressions — the
parser's closed field set and literal value forms), COV-POL-17
(deterministic evaluation; the observation is recorded with the
decision), COV-POL-18 (intersection semantics: every applicable
restriction must independently hold; an absent mandatory
restriction refuses, never implicitly permits), COV-POL-23
(freshness: the decision observation's ledger index must EQUAL
the validated tip — any lag refuses as stale, a negative lag as
inconsistent; the tip is never caller-asserted, it is compared
against the evaluator's own authoritative tip when one is
configured).

The freshness provenance rule (D2-T15): the observation and its
tip arrive as one recorded observation from the requester, but
the tip is checked against the authoritative tip held by the
evaluator through its own configuration channel. One channel
cannot supply both the observation and its own freshness
assertion.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Evaluation:
    permitted: bool
    refusal_reason: str | None      # writer REASONS vocabulary
    rule: str | None                # the COV-POL rule that refused
    outcomes: dict = field(default_factory=dict)


def evaluate(policy, body_fields: dict, facts: dict, state: dict,
             observation: dict,
             authoritative_tip: int | None) -> Evaluation:
    """policy: a parsed core.policy.Policy. body_fields: the
    COVAP1 body's fields. facts: the transaction facts of the
    validated R1 (txlayer.representations.tx_facts). state: the
    decision-time state {mandate_active, committed, reserved}.
    observation: {ledger, tip, provenance} — the recorded
    decision observation. authoritative_tip: the evaluator's own
    tip from its configuration channel, or None when the profile
    does not configure one."""
    out: dict[str, str] = {}

    def refuse(reason, rule, dim):
        out[dim] = f"refused ({rule})"
        return Evaluation(False, reason, rule, out)

    # --- Freshness first (COV-POL-23): a decision on a stale or
    # self-asserted observation decides nothing.
    ledger = observation.get("ledger")
    tip = observation.get("tip")
    if not isinstance(ledger, int) or not isinstance(tip, int) \
            or ledger < 0 or tip < 0:
        return refuse("OBSERVATION_STALE", "COV-POL-23", "freshness")
    if ledger > tip:
        return refuse("OBSERVATION_STALE", "COV-POL-23", "freshness")
    if ledger < tip:
        return refuse("OBSERVATION_STALE", "COV-POL-23", "freshness")
    out["freshness"] = "observation equals the asserted tip"
    if authoritative_tip is not None and tip != authoritative_tip:
        return refuse("OBSERVATION_PROVENANCE", "COV-POL-23",
                      "freshness_provenance")
    out["freshness_provenance"] = (
        "tip agrees with the evaluator's authoritative tip"
        if authoritative_tip is not None else
        "no authoritative tip configured in this profile")

    # --- Mandate state (the writer's own record).
    if not state.get("mandate_active"):
        return refuse("MANDATE_NOT_ACTIVE", "COV-POL-18", "mandate")
    out["mandate"] = "active"

    # --- Body <-> policy agreement (COV-POL-18: every applicable
    # restriction holds independently).
    checks = [
        ("principal", body_fields["principal_id"],
         policy.fields["principal_id"]),
        ("approver", body_fields["approver"],
         policy.fields["approver_id"]),
        ("network", body_fields["network"], policy.network),
        ("source", body_fields["source"], policy.source),
        ("signature_mode", body_fields["signature_mode"],
         policy.signature_mode),
        ("signing_authority", body_fields["signing_authority_digest"],
         policy.signing_authority_digest),
        ("policy_id", body_fields["policy_id"], policy.policy_id),
        ("policy_digest", body_fields["policy_digest"], policy.digest),
    ]
    for dim, got, want in checks:
        if got != want:
            return refuse("POLICY_SUPERSEDED" if dim.startswith("policy")
                          else "PAYLOAD_INVALID", "COV-POL-18", dim)
        out[dim] = "agrees with the policy of record"

    # --- Transaction facts against the body (the approved
    # transaction must be the evaluated transaction).
    amount = int(body_fields["amount"])
    fee_cap = int(body_fields["fee_cap"])
    expiry = int(body_fields["expiry"])
    if facts["amount"] != amount:
        return refuse("TX_MISMATCH", "COV-POL-18", "amount_facts")
    if facts["account"] != body_fields["source"]:
        return refuse("TX_MISMATCH", "COV-POL-18", "source_facts")
    if facts["fee"] > fee_cap:
        return refuse("TX_MISMATCH", "COV-POL-18", "fee_facts")
    if facts["last_ledger_sequence"] > expiry:
        return refuse("TX_MISMATCH", "COV-POL-18", "expiry_facts")
    out["facts"] = "transaction facts agree with the approval body"

    # --- Destination set and tag mode (policy dimensions over
    # the transaction facts).
    if facts["destination"] not in policy.destinations:
        return refuse("POLICY_DESTINATION", "COV-POL-18", "destination")
    out["destination"] = "in the policy destination set"
    tag = facts.get("destination_tag")
    mode = policy.destination_tag_mode
    if mode == "prohibited" and tag is not None:
        return refuse("POLICY_TAG", "COV-POL-18", "destination_tag")
    if mode == "required" and (
            tag is None or tag not in policy.destination_tags):
        return refuse("POLICY_TAG", "COV-POL-18", "destination_tag")
    if mode == "permitted" and (
            tag is not None and tag not in policy.destination_tags):
        return refuse("POLICY_TAG", "COV-POL-18", "destination_tag")
    out["destination_tag"] = f"satisfies mode {mode}"

    # --- Amount bounds (exact integer arithmetic, COV-POL-13).
    if amount > policy.max_amount_per_op:
        return refuse("CAP_EXCEEDED", "COV-POL-18", "amount_per_op")
    out["amount_per_op"] = "within the per-operation bound"
    consumed = state.get("committed", 0) + state.get("reserved", 0)
    if consumed + amount > policy.max_amount_cumulative:
        return refuse("CAP_EXCEEDED", "COV-POL-18", "amount_cumulative")
    out["amount_cumulative"] = "within the cumulative bound"

    # --- Fee bounds. The approval's fee cap is the fee exposure
    # the policy bounds per operation; the actual fee is checked
    # against the cap above (facts step).
    if fee_cap > policy.max_fee_per_op:
        return refuse("CAP_EXCEEDED", "COV-POL-18", "fee_per_op")
    out["fee_per_op"] = "fee cap within the per-operation bound"
    if fee_cap > policy.max_fee_cumulative:
        return refuse("CAP_EXCEEDED", "COV-POL-18", "fee_cumulative")
    out["fee_cumulative"] = "fee cap within the cumulative bound"

    # --- Expiry and approval age.
    if expiry <= ledger:
        return refuse("APPROVAL_EXPIRED", "COV-POL-18", "expiry")
    out["expiry"] = "commitment ledger is strictly below expiry"
    issuance_ledger = observation.get("issuance_ledger")
    if issuance_ledger is not None:
        age = ledger - issuance_ledger
        if age < 0:
            return refuse("OBSERVATION_STALE", "COV-POL-23",
                          "approval_age")
        if age > policy.max_approval_age_ledgers:
            return refuse("APPROVAL_AGE", "COV-POL-18", "approval_age")
        out["approval_age"] = f"age {age} within the policy bound"
    return Evaluation(True, None, None, out)
