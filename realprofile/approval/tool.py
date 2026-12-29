"""The approval tool (milestone 2D): the COV-ATH-07 approval
sequence, implemented as an explicit state machine.

The tool's inputs are exactly the three COV-ATH-07 names: the
canonical unsigned COVAP1 body, R1, and the authenticated
context (the mandate, policy, signing-configuration, and
credential-of-record records, each resolved from its
authenticated source and verified by digest against the body's
digests BEFORE any use). The complete COVART1 is the tool's
output, never its input; no unsigned COVART1 variant exists.

Sequence (COV-ATH-07 as restated in the v0.4 closure draft):

1. Parse and validate R1 (closed class, final form).
2. Recompute R2 from R1.
3. Compare R2 with the body's tx_id — a mismatch refuses before
   anything is displayed and before any signature exists.
4. Verify the duplicated facts agree (amount, source, the
   RESOLVED configuration's authorized key against R1's
   SigningPubKey, fee against the cap, last-ledger bound against
   expiry) — disagreement refuses.
5. Display the transaction's contents, decoded from R1 and from
   no other source.
6. Display the restrictions from the RESOLVED records, expressly
   distinguishing: actual fee (R1) from the approved fee cap
   (body + policy); transaction expiry (the body's expiry, which
   is R1's last-ledger bound) from mandate expiry and the
   policy's maximum approval age; the transaction's signing key
   (R1) from the authorized signing configuration (the resolved
   record); and the actual DestinationTag or its absence.
7. Capture the authenticated approval decision over exactly what
   steps 5–6 displayed. Any change to the body or to R1 after
   display voids the decision (the session is invalidated; the
   sequence restarts at step 1) — D2-T17's display-instance
   binding, enforced structurally: the decision token binds the
   body digest, R2, the display digest, and every context digest.
8. (The harness preserves the issuance intent with the writer —
   the writer-bound step between decision and signature.)
9. (Milestone 2E's step. In 2D the signature over the payload is
   produced by the custody component under the enrolled
   credential — the 2C pattern; the tool itself holds no key and
   signs nothing.)
10. Assemble the COVART1 from the body, the recomputed oath/1
    binding, the credential reference, and the COVSIG1 evidence —
    after strict-verifying (COV-ENV-16) the presented signature
    over the session's exact payload bytes.

The display document is canonical bytes; its SHA-256 digest is
the display digest the writer records BEFORE the approval act
(in the policy evaluation and the issuance intent), and the
completion must carry the same digest or the writer refuses.
"""

from __future__ import annotations

import hashlib
import json

from realprofile.core import envelope as env_mod
from realprofile.core import evaluate as eval_mod
from realprofile.core import policy as policy_mod
from realprofile.core.canon import Refusal, sha256_hex
from realprofile.strictsig import strictsig
from realprofile.txlayer import representations


def _canon(obj) -> bytes:
    return json.dumps(obj, sort_keys=True,
                      separators=(",", ":")).encode()


class ToolRefusal(Exception):
    def __init__(self, step: str, reason: str):
        super().__init__(f"{step}: {reason}")
        self.step = step
        self.reason = reason


class Session:
    def __init__(self, session_id: str):
        self.id = session_id
        self.state = "new"      # new -> begun -> displayed ->
        # decided -> assembled; or voided
        self.body = None
        self.envelope = None
        self.r1 = None
        self.tx = None
        self.facts = None
        self.r2 = None
        self.context = None
        self.policy = None
        self.evaluation = None
        self.display = None
        self.display_digest = None
        self.token = None
        self.decision = None
        self.payload = None


class ApprovalTool:
    def __init__(self):
        self.sessions: dict[str, Session] = {}

    # -- steps 1–4 -------------------------------------------------
    def begin(self, session_id: str, body: bytes, r1: bytes,
              context: dict) -> dict:
        s = Session(session_id)
        self.sessions[session_id] = s
        # Parse the body strictly (COV-ENV-01).
        try:
            envelope = env_mod.parse_body(body)
        except Refusal as exc:
            raise ToolRefusal("input", f"body refused: {exc}")
        s.body = body
        s.envelope = envelope
        # Step 1: parse and validate R1.
        try:
            tx = representations.validate_r1(r1)
        except Refusal as exc:
            raise ToolRefusal("step 1", str(exc))
        s.r1 = r1
        s.tx = tx
        s.facts = representations.tx_facts(tx)
        # Step 2 + 3: recompute R2; compare with the body's tx_id.
        s.r2 = representations.r2_of(r1)
        if s.r2 != envelope.tx_id:
            raise ToolRefusal(
                "step 3",
                "recomputed R2 does not equal the body's tx_id; "
                "refused before display (COV-A25)")
        # Resolve the authenticated context by digest, before use.
        mandate = context.get("mandate") or {}
        policy_text = context.get("policy") or ""
        config = context.get("config") or {}
        credential = context.get("credential") or {}
        if mandate.get("digest") != envelope.mandate_digest:
            raise ToolRefusal(
                "context", "mandate record digest does not equal "
                           "the body's mandate_digest")
        if mandate.get("mandate_id") != envelope.mandate_id:
            raise ToolRefusal("context", "mandate id disagreement")
        if mandate.get("policy_id") != envelope.policy_id:
            raise ToolRefusal("context", "mandate's policy id "
                                         "disagrees with the body")
        try:
            policy = policy_mod.parse_policy(policy_text)
        except Refusal as exc:
            raise ToolRefusal("context", f"policy refused: {exc}")
        if policy.digest != envelope.policy_digest:
            raise ToolRefusal(
                "context", "policy record digest does not equal "
                           "the body's policy_digest")
        if mandate.get("policy_digest") != envelope.policy_digest:
            raise ToolRefusal("context", "mandate's policy digest "
                                         "disagrees with the body")
        if config.get("digest") != envelope.signing_authority_digest:
            raise ToolRefusal(
                "context", "signing-configuration digest does not "
                           "equal the body's signing_authority_digest")
        if credential.get("approver") != envelope.approver:
            raise ToolRefusal("context", "credential record's "
                                         "approver disagrees with "
                                         "the body")
        s.context = context
        s.policy = policy
        # Step 4: duplicated-fact agreement.
        f = s.facts
        if f["amount"] != envelope.amount_int:
            raise ToolRefusal("step 4", "R1 Amount differs from "
                                        "the body's amount (COV-A26)")
        if f["account"] != envelope.source:
            raise ToolRefusal("step 4", "R1 Account differs from "
                                        "the body's source (COV-A26)")
        authorized = (config.get("authorized_public_key") or "").upper()
        if f["signing_pub_key"] != authorized:
            raise ToolRefusal(
                "step 4",
                "R1 SigningPubKey is not the resolved "
                "configuration's authorized key (COV-A26)")
        if f["fee"] > envelope.fee_cap_int:
            raise ToolRefusal("step 4", "R1 Fee exceeds the body's "
                                        "fee cap (COV-A26)")
        if f["last_ledger_sequence"] > envelope.expiry_int:
            raise ToolRefusal("step 4", "R1 LastLedgerSequence "
                                        "exceeds the body's expiry "
                                        "(COV-A26)")
        # Pre-evaluation for the restrictions display (the same
        # interpreter the writer runs; its decision is displayed,
        # and an approver decision to approve is refused by the
        # tool when the evaluation refuses).
        observation = context.get("observation") or {}
        state = context.get("state") or {}
        s.evaluation = eval_mod.evaluate(
            policy, envelope.fields, f, state,
            {**observation,
             "issuance_ledger": observation.get("ledger")},
            context.get("authoritative_tip"))
        s.state = "begun"
        return {"session": session_id, "state": s.state,
                "r2": s.r2, "envelope_digest": envelope.digest,
                "evaluation_permitted": s.evaluation.permitted,
                "evaluation_outcomes": s.evaluation.outcomes}

    # -- steps 5–6 -------------------------------------------------
    def display(self, session_id: str) -> dict:
        s = self.sessions[session_id]
        if s.state != "begun":
            raise ToolRefusal("step 5", f"session is {s.state}, "
                                        "not begun")
        e = s.envelope
        f = s.facts
        m = s.context["mandate"]
        p = s.policy
        cfg = s.context["config"]
        lines = [
            "COVDISPLAY1",
            "section=transaction_from_R1",
            f"destination={f['destination']}",
            f"amount_drops={f['amount']}",
            f"fee_drops_actual={f['fee']}",
            f"sequence={f['sequence']}",
            f"last_ledger_sequence_R1={f['last_ledger_sequence']}",
            f"signing_pub_key_R1={f['signing_pub_key']}",
            "destination_tag=" + (
                str(f["destination_tag"])
                if f["destination_tag"] is not None else "absent"),
            f"tx_id_R2={s.r2}",
            "section=approval_body",
            f"envelope_digest={e.digest}",
            f"fee_cap_approved={e.fee_cap_int}",
            f"expiry_envelope={e.expiry_int}",
            f"nonce={e.nonce}",
            f"audience={e.audience}",
            "section=mandate_resolved",
            f"mandate_id={m['mandate_id']}",
            f"mandate_digest={m['digest']}",
            f"mandate_expiry={m['expiry']}",
            f"mandate_principal={m['principal_id']}",
            f"mandate_approver={m['approver_id']}",
            "section=policy_resolved",
            f"policy_id={p.policy_id}",
            f"policy_digest={p.digest}",
            f"policy_max_amount_per_op={p.max_amount_per_op}",
            f"policy_max_amount_cumulative={p.max_amount_cumulative}",
            f"policy_max_fee_per_op={p.max_fee_per_op}",
            f"policy_max_approval_age_ledgers="
            f"{p.max_approval_age_ledgers}",
            f"policy_destination_tag_mode={p.destination_tag_mode}",
            "policy_destinations=" + ";".join(p.destinations),
            "section=signing_configuration_resolved",
            f"config_digest={cfg['digest']}",
            f"authorized_public_key={cfg['authorized_public_key']}",
            "section=distinctions",
            "fee_actual_is_R1_fee; fee_cap_is_body_and_policy_bound",
            "expiry_envelope_is_R1_last_ledger_bound; "
            "mandate_expiry_is_separate; "
            "policy_max_approval_age_is_separate",
            "signing_key_R1_is_transaction_key; "
            "authorized_key_is_configuration_record",
            "section=evaluation",
            f"evaluation_permitted={str(s.evaluation.permitted).lower()}",
        ]
        for dim in sorted(s.evaluation.outcomes):
            lines.append(f"eval_{dim}={s.evaluation.outcomes[dim]}")
        s.display = ("\n".join(lines)).encode()
        s.display_digest = sha256_hex(s.display)
        token_material = {
            "session": s.id,
            "body_digest": e.digest,
            "r2": s.r2,
            "display_digest": s.display_digest,
            "mandate_digest": m["digest"],
            "policy_digest": p.digest,
            "config_digest": cfg["digest"],
            "credential_digest":
                s.context["credential"].get("digest"),
        }
        s.token = sha256_hex(_canon(token_material))
        s.state = "displayed"
        return {"session": session_id,
                "display": s.display.decode(),
                "display_digest": s.display_digest,
                "decision_token": s.token}

    # -- step 7 ------------------------------------------------------
    def decide(self, session_id: str, token: str,
               decision: str) -> dict:
        s = self.sessions[session_id]
        if s.state == "voided":
            raise ToolRefusal("step 7", "session was voided by a "
                                        "post-display input change")
        if s.state != "displayed":
            raise ToolRefusal("step 7", f"session is {s.state}, "
                                        "not displayed")
        if token != s.token:
            raise ToolRefusal("step 7", "decision token does not "
                                        "bind the displayed inputs")
        if decision not in ("approve", "reject"):
            raise ToolRefusal("step 7", "decision is not approve "
                                        "or reject")
        s.decision = decision
        s.state = "decided"
        if decision == "reject":
            return {"session": session_id, "decision": "reject"}
        if not s.evaluation.permitted:
            raise ToolRefusal(
                "step 7",
                "the policy evaluation refuses this operation "
                f"({s.evaluation.rule}: "
                f"{s.evaluation.refusal_reason}); the tool does "
                "not produce an approval over a refused evaluation")
        observation = s.context["observation"]
        issuance_ledger = observation["ledger"]
        s.payload = env_mod.build_payload(
            s.context["credential"]["credential_ref"],
            s.envelope.digest, issuance_ledger)
        return {
            "session": session_id, "decision": "approve",
            "credential_ref":
                s.context["credential"]["credential_ref"],
            "envelope_digest": s.envelope.digest,
            "issuance_ledger": issuance_ledger,
            "payload": s.payload.decode(),
            "payload_hash": sha256_hex(s.payload),
            "display_digest": s.display_digest,
        }

    # -- D2-T17: post-display input change ---------------------------
    def modify(self, session_id: str, body: bytes = None,
               r1: bytes = None) -> dict:
        s = self.sessions[session_id]
        if s.state in ("displayed", "decided", "assembled"):
            s.state = "voided"
            return {"session": session_id, "voided": True,
                    "effect": "the approval decision is void; "
                              "the sequence restarts at step 1 "
                              "(COV-ATH-07 step 7)"}
        return {"session": session_id, "voided": False,
                "effect": "inputs changed before display; begin "
                          "again at step 1"}

    # -- step 10 -----------------------------------------------------
    def assemble(self, session_id: str, signature_hex: str,
                 issuance_ledger: int) -> dict:
        s = self.sessions[session_id]
        if s.state != "decided" or s.decision != "approve":
            raise ToolRefusal("step 10", "no approved decision in "
                                         "this session")
        observation = s.context["observation"]
        if issuance_ledger != observation["ledger"]:
            raise ToolRefusal("step 10", "issuance ledger differs "
                                         "from the session's "
                                         "issuance observation")
        cred = s.context["credential"]
        verdict = strictsig.verify(
            bytes.fromhex(cred["public_key"]), s.payload,
            bytes.fromhex(signature_hex))
        if not verdict.accepted:
            raise ToolRefusal(
                "step 10",
                f"presented signature refused by the strict layer "
                f"at step {verdict.step}: {verdict.reason}")
        evidence = env_mod.build_evidence(
            cred["credential_ref"], s.envelope.digest,
            issuance_ledger, signature_hex.lower())
        binding = env_mod.oath_binding(s.body, cred["digest"])
        artifact = env_mod.build_artifact(
            s.body, binding, cred["credential_ref"], evidence)
        s.state = "assembled"
        return {"session": session_id,
                "artifact": artifact.decode(),
                "artifact_bytes": len(artifact),
                "binding": binding}
