"""The signing boundary and lifecycle engine (spec §4, §5, §9–§13).

Phase 1 scope, stated plainly: this engine makes authorization
*decisions* and records commitments. There is NO signer and NO
submission component in this phase — a "commitment" here is the
durable authorization commit of COV-SGN-01 recorded in the evidence
record and anchored; post-commit progression is driven only by
synthetic settlement evidence supplied by the harness (§11 rows).
No key material exists anywhere in this codebase.

State follows COV-PER-02's three dimensions per approval:
permission / economic authority / execution outcome. Accounting
follows §10's four balance categories; unresolved expenditure is a
derived annotation (COV-ACN-01), never a stored balance.

The synthetic providers reach this module only by injection: the
constructor takes ``binding_fn`` and ``attestation_fn`` callables
and an issuance-record object. This module imports nothing from
``synthetic_providers``.
"""

import hashlib
import json
import threading

from .canon import Refusal, sha256_hex
from .envelope import parse_artifact, parse_body, parse_evidence
from .evidence import Anchor, EvidenceRecord
from .mandate import Mandate, parse_mandate
from .policy import parse_policy
from .tx import validate_transaction

SPEC_IDENTITY = "COVENANT-FRAMEWORK-SPEC-v0.3"
PROFILE_IDENTITY = "cov-profile/1 (xrpl-testnet, native Payment, sequence-based)"


class ReleaseManifest:
    """Trusted release manifest (COV-EXE-01), Phase 1 form.

    Component digests are measured from the actual module files at
    construction and re-measured at every decision (COV-EXE-02).
    The attestation is the synthetic operator-trust construction of
    COV-EVD-11: SHA-256 over the operator trust digest's raw bytes
    followed by the manifest digest — a nonsecret synthetic value,
    standing in for an operator signature in this offline phase.
    """

    def __init__(self, authority, revision, component_digests, policy_id,
                 policy_digest, mandate_id, mandate_digest, network_profile,
                 anchor_identity, config_digest, signing_authority_digest):
        self.fields = {
            "authority": authority,
            "revision": revision,
            "component_digests": component_digests,
            "policy_id": policy_id,
            "policy_digest": policy_digest,
            "mandate_id": mandate_id,
            "mandate_digest": mandate_digest,
            "network_profile": network_profile,
            "anchor_identity": anchor_identity,
            "config_digest": config_digest,
            "signing_authority_digest": signing_authority_digest,
            "signing_credentials_ref": signing_authority_digest,
            "recovery_identity": "phase1-local-snapshot",
        }
        self.digest = sha256_hex(self._canonical())

    def _canonical(self):
        return json.dumps(self.fields, sort_keys=True,
                          separators=(",", ":")).encode("utf-8")

    def attest(self, operator_trust_digest_hex):
        return sha256_hex(bytes.fromhex(operator_trust_digest_hex)
                          + bytes.fromhex(self.digest))

    def to_dict(self):
        return {"fields": self.fields, "digest": self.digest}

    @classmethod
    def from_dict(cls, d):
        m = cls.__new__(cls)
        m.fields = d["fields"]
        m.digest = d["digest"]
        return m


class ApprovalRecord:
    def __init__(self, op_id, envelope, mandate_id, issuance_ledger):
        self.op_id = op_id
        self.envelope_digest = envelope.digest
        self.nonce = envelope.nonce
        self.mandate_id = mandate_id
        self.policy_digest = envelope.policy_digest
        self.mandate_digest = envelope.mandate_digest
        self.tx_id = envelope.tx_id
        self.amount = envelope.amount_int
        self.fee_cap = envelope.fee_cap_int
        self.expiry = envelope.expiry_int
        self.issuance_ledger = issuance_ledger
        # The three dimensions of COV-PER-02.
        self.permission = "issued"
        self.economic = "available"
        self.outcome = "not_started"
        self.fee_actual = None
        self.last_event = "issued"
        self.settlement = None

    @property
    def unresolved(self):
        """COV-ACN-01: the derived annotation, never a balance."""
        return self.permission == "committed" and self.outcome in ("pending", "unknown")

    def to_dict(self):
        return {k: v for k, v in self.__dict__.items()}

    @classmethod
    def from_dict(cls, d):
        r = cls.__new__(cls)
        r.__dict__.update(d)
        return r


class MandateState:
    def __init__(self, mandate: Mandate):
        self.mandate = mandate
        self.lineage = [mandate]
        self.status = "live"  # live | stop_pending | stopped | revoked
        self.reserved_principal = 0
        self.consumed_principal = 0
        self.reserved_fees = 0
        self.consumed_fees = 0

    def accounting(self):
        return {
            "reserved_principal": self.reserved_principal,
            "consumed_principal": self.consumed_principal,
            "reserved_fees": self.reserved_fees,
            "consumed_fees": self.consumed_fees,
        }


class Decision:
    def __init__(self, granted, rule=None, reason=None, op_id=None):
        self.granted = granted
        self.rule = rule
        self.reason = reason
        self.op_id = op_id

    def __repr__(self):
        if self.granted:
            return f"Decision(GRANT op={self.op_id})"
        return f"Decision(REFUSE {self.rule}: {self.reason})"


class Boundary:
    def __init__(self, boundary_id, observation, binding_fn, attestation_fn,
                 issuance_record, manifest: ReleaseManifest,
                 measure_components, anchor_identity):
        self.boundary_id = boundary_id
        self.observation = observation
        self.binding_fn = binding_fn
        self.attestation_fn = attestation_fn
        self.issuance_record = issuance_record
        self.manifest = manifest
        self.measure_components = measure_components
        self.policies = {}          # (policy_id, version) -> Policy
        self.policy_current = {}    # policy_id -> version
        self.policy_head = {}       # policy_id -> highest version ever current
        self.mandates = {}          # mandate_id -> MandateState
        self.signing_configs = {}   # config digest -> signature mode (authorized set)
        self.credential_history = []  # COV-ENV-07(6) entries
        self.nonce_registry = {}    # (mandate_id, nonce) -> envelope digest
        self.approvals = {}         # op_id -> ApprovalRecord
        self.evidence = EvidenceRecord()
        self.anchor = Anchor(anchor_identity)
        self.anchor_available = True
        self.store_available = True
        self.suspended = False      # COV-PER-05 continuity suspension
        self._lock = threading.RLock()

    # -- registration of context -------------------------------------------

    def add_policy(self, policy):
        key = (policy.policy_id, policy.version)
        self.policies[key] = policy
        cur = self.policy_current.get(policy.policy_id)
        if cur is None:
            self.policy_current[policy.policy_id] = policy.version
            self.policy_head[policy.policy_id] = policy.version

    def current_policy(self, policy_id):
        ver = self.policy_current.get(policy_id)
        return self.policies.get((policy_id, ver)) if ver else None

    def add_mandate(self, mandate: Mandate):
        self.mandates[mandate.mandate_id] = MandateState(mandate)

    def add_signing_config(self, digest, mode):
        self.signing_configs[digest] = mode

    def remove_signing_config(self, digest):
        self.signing_configs.pop(digest, None)

    def add_credential(self, approver_id, credential_ref, credential_digest,
                       effective_from, superseded_at=None, revoked_at=None):
        self.credential_history.append({
            "approver_id": approver_id,
            "credential_ref": credential_ref,
            "credential_digest": credential_digest,
            "effective_from": effective_from,
            "superseded_at": superseded_at,
            "revoked_at": revoked_at,
        })

    def credential_of_record(self, approver_id, credential_ref, at_ledger):
        for e in self.credential_history:
            if e["approver_id"] == approver_id and e["credential_ref"] == credential_ref:
                if e["effective_from"] > at_ledger:
                    return None
                if e["superseded_at"] is not None and e["superseded_at"] <= at_ledger:
                    return None
                if e["revoked_at"] is not None and e["revoked_at"] <= at_ledger:
                    return None
                return e
        return None

    # -- the decision pipeline ---------------------------------------------

    def present(self, artifact_bytes, tx_fields, decision_observation=None,
                before_commit=None):
        """Present an approval for evaluation, reservation, and — if
        every condition of COV-I01 holds — the durable authorization
        commit. Returns a Decision; refusals are recorded (§15).

        Decisions are serialized under the boundary lock: reservation
        and commitment are atomic against the accounting, so
        concurrent requests cannot jointly exceed a bound (COV-I04)
        and one approval cannot be consumed twice (COV-A06/A07)."""
        with self._lock:
            try:
                return self._present(artifact_bytes, tx_fields,
                                     decision_observation, before_commit)
            except Refusal as r:
                self._record("refusal", {"rule": r.rule, "reason": r.reason})
                return Decision(False, r.rule, r.reason)

    def _present(self, artifact_bytes, tx_fields, decision_observation, before_commit):
        if not self.store_available:
            raise Refusal("COV-A11", "durable store unavailable")
        if self.suspended:
            raise Refusal("COV-PER-05", "new grants suspended: state continuity unestablished")
        self._check_release()

        artifact = parse_artifact(artifact_bytes)
        env = artifact.envelope

        ms = self.mandates.get(env.mandate_id)
        if ms is None:
            raise Refusal("COV-ENV-01", "mandate not found")
        mandate = ms.mandate

        # The boundary's own fresh tip (COV-POL-23); a caller-supplied
        # or cached observation cannot ground a decision.
        tip = self.observation.obtain_tip()
        obs = tip if decision_observation is None else decision_observation
        lag = tip - obs
        if lag != 0:
            raise Refusal("COV-POL-23",
                          f"decision observation lag is {lag}; the first profile permits zero")

        # Nonce registration (COV-ENV-09): first accepted presentation
        # binds the nonce permanently to this envelope digest.
        key = (env.mandate_id, env.nonce)
        op_id = f"{env.digest}|{env.nonce}"
        registered = self.nonce_registry.get(key)
        if registered is not None and registered != env.digest:
            raise Refusal("SUB-10", "nonce is registered to a different approval")
        if registered is None:
            self.nonce_registry[key] = env.digest
            self._record("nonce_registration",
                         {"mandate": env.mandate_id, "nonce": env.nonce,
                          "envelope_digest": env.digest})
        rec = self.approvals.get(op_id)
        if rec is not None and rec.permission not in ("issued",):
            # Continuation of the same registered operation follows its
            # existing lifecycle; it is never a new permission.
            raise Refusal("SUB-10",
                          f"operation already {rec.permission}; no new execution permission")

        # Field agreement with mandate, policy, configuration (§8 table).
        if env.principal_id != mandate.principal_id:
            raise Refusal("COV-A01", "principal mismatch")
        if env.mandate_digest != mandate.digest:
            raise Refusal("COV-A03", "mandate digest is not the mandate of record")
        if env.approver != mandate.approver_id:
            raise Refusal("COV-A02", "approver claim is not the approver of record")
        if env.audience != self.boundary_id:
            raise Refusal("COV-ENV-01", "approval is addressed to a different audience")
        policy = self.current_policy(env.policy_id)
        if policy is None or env.policy_id != mandate.policy_id:
            raise Refusal("COV-A03", "policy is not the mandate's policy")
        if env.policy_digest != policy.digest:
            raise Refusal("COV-A03", "policy digest is not the authoritative current digest")
        if policy.principal_id != mandate.principal_id or policy.source != mandate.source \
                or policy.network != mandate.network_profile:
            raise Refusal("COV-A03", "policy and mandate disagree")
        if env.network != mandate.network_profile:
            raise Refusal("COV-A20", "network is not the mandate's network profile")
        if env.source != mandate.source:
            raise Refusal("COV-ENV-01", "source is not the mandate's source account")
        cfg_mode = self.signing_configs.get(env.signing_authority_digest)
        if cfg_mode is None or cfg_mode != env.signature_mode \
                or env.signing_authority_digest != policy.signing_authority_digest \
                or env.signature_mode != policy.signature_mode:
            raise Refusal("COV-A23", "signing configuration mismatch")

        # The presented finalized transaction (§7).
        tx = validate_transaction(tx_fields)
        if tx.fields["Account"] != env.source:
            raise Refusal("COV-TXN-05", "transaction account is not the envelope source")
        if tx.digest != env.tx_id:
            raise Refusal("COV-I02", "presented transaction is not the approved transaction")
        if env.amount_int != tx.amount:
            raise Refusal("COV-I02", "transaction amount differs from the approval amount")
        if tx.fields["Destination"] not in policy.destinations:
            raise Refusal("COV-TXN-05", "destination is outside the policy's set")
        self._check_tag(policy, tx)
        if tx.fields["LastLedgerSequence"] > env.expiry_int:
            raise Refusal("COV-TXN-05", "last-ledger bound beyond the approval expiry")
        if tx.fee > env.fee_cap_int:
            raise Refusal("COV-A14", "transaction fee exceeds the approval fee cap")
        if tx.fee > policy.max_fee_per_op:
            raise Refusal("COV-A14", "transaction fee exceeds the policy fee bound")

        # Authentication (COV-ENV-05): binding AND evidence, both.
        cred = self.credential_of_record(mandate.approver_id,
                                         artifact.credential_ref, obs)
        if cred is None:
            raise Refusal("COV-A02",
                          "credential is not the credential of record at the decision ledger")
        if self.binding_fn(cred["credential_digest"], env.body) != artifact.binding:
            raise Refusal("COV-A02", "binding does not recompute under the credential of record")
        ev_fields, _ev_body, ev_prefix = parse_evidence(artifact.auth_evidence)
        if ev_fields["credential_ref"] != artifact.credential_ref:
            raise Refusal("COV-A02", "evidence names a different credential")
        if ev_fields["envelope_digest"] != env.digest:
            raise Refusal("COV-A02", "evidence attests a different envelope")
        if int(ev_fields["attested_ledger"]) != obs:
            raise Refusal("COV-A02", "evidence is attested for a different decision context")
        if self.attestation_fn(cred["credential_digest"], ev_prefix) != ev_fields["attestation"]:
            raise Refusal("COV-A02", "attestation does not recompute")
        issuance = self.issuance_record.lookup(artifact.credential_ref, env.digest)
        if issuance is None or issuance != int(ev_fields["issuance_ledger"]):
            raise Refusal("COV-ENV-08", "no attested issuance observation for this envelope")
        age = obs - issuance
        if age < 0:
            raise Refusal("COV-ENV-08", "negative approval age")
        if age > policy.max_approval_age_ledgers:
            raise Refusal("COV-A03", "approval age exceeds the policy bound")

        # Expiry and mandate liveness at the decision ledger.
        if obs >= env.expiry_int:
            raise Refusal("SUB-09", "approval expired at the decision ledger")
        if obs >= mandate.expiry:
            raise Refusal("COV-I06", "mandate expired at the decision ledger")
        if ms.status != "live":
            raise Refusal("COV-I06", f"mandate is {ms.status}; no new commitments")

        if rec is None:
            rec = ApprovalRecord(op_id, env, env.mandate_id, issuance)
            # The presented artifact and transaction, retained
            # verbatim for evidence-package assembly (COV-EVD-08).
            rec.artifact = artifact_bytes.decode("ascii")
            rec.tx_fields = dict(tx_fields)
            rec.signing_authority_digest = env.signing_authority_digest
            self.approvals[op_id] = rec

        # Reservation, final check, and the durable commit — atomically
        # ordered under the lock (COV-I04, COV-SGN-01).
        with self._lock:
            self._reserve(ms, policy, mandate, rec)
            try:
                if before_commit is not None:
                    before_commit(self)
                self._final_check(ms, policy, rec)
            except Refusal:
                # A pre-commit refusal releases the reservation; the
                # approval returns to issued (COV-ACN-04) — except a
                # stale approval, which amendment has invalidated.
                self._release_reservation(ms, rec)
                if rec.permission != "stale":
                    rec.permission = "issued"
                    rec.economic = "available"
                    rec.last_event = "issued"
                raise
            if not self.anchor_available:
                self._release_reservation(ms, rec)
                rec.permission = "issued"
                rec.economic = "available"
                raise Refusal("COV-A21", "evidence anchor unavailable; no new commitments")
            # The commit is durable before it is effective: evidence
            # entry, then the anchor over it, then the state flip
            # (COV-EVD-09, COV-PER-01).
            self._record("commitment", {"op": op_id, "envelope_digest": env.digest,
                                        "mandate": env.mandate_id,
                                        "ledger": obs, "amount": rec.amount,
                                        "fee_cap": rec.fee_cap})
            self.anchor.commit(self.evidence)
            rec.permission = "committed"
            rec.outcome = "pending"
            rec.last_event = "commitment"
        self._record("decision", {"op": op_id, "result": "grant", "ledger": obs})
        return Decision(True, op_id=op_id)

    def _check_tag(self, policy, tx):
        has_tag = "DestinationTag" in tx.fields
        mode = policy.destination_tag_mode
        if mode == "prohibited" and has_tag:
            raise Refusal("COV-TXN-05", "destination tag present under prohibited mode")
        if mode == "required" and not has_tag:
            raise Refusal("COV-TXN-05", "destination tag required by policy")
        if has_tag and tx.fields["DestinationTag"] not in policy.destination_tags:
            raise Refusal("COV-TXN-05", "destination tag outside the permitted set")

    def _reserve(self, ms, policy, mandate, rec):
        # Intersection (COV-POL-18): every applicable bound holds.
        if rec.amount > policy.max_amount_per_op or rec.amount > mandate.max_amount_per_op:
            raise Refusal("COV-POL-18", "amount exceeds a per-operation bound")
        cum = min(policy.max_amount_cumulative, mandate.max_amount_cumulative)
        if ms.reserved_principal + ms.consumed_principal + rec.amount > cum:
            raise Refusal("COV-POL-18", "amount exceeds the remaining cumulative authority")
        fee_cum = min(policy.max_fee_cumulative, mandate.max_fee_cumulative)
        if ms.reserved_fees + ms.consumed_fees + rec.fee_cap > fee_cum:
            raise Refusal("COV-POL-18", "fee cap exceeds the remaining cumulative fee authority")
        ms.reserved_principal += rec.amount
        ms.reserved_fees += rec.fee_cap
        rec.permission = "reserved"
        rec.economic = "reserved"
        rec.last_event = "reservation"
        self._record("reservation", {"op": rec.op_id, "amount": rec.amount,
                                     "fee_cap": rec.fee_cap})

    def _release_reservation(self, ms, rec):
        if rec.economic == "reserved":
            ms.reserved_principal -= rec.amount
            ms.reserved_fees -= rec.fee_cap
            rec.economic = "available"

    def _final_check(self, ms, policy_now_holder, rec):
        """COV-SGN-01 step 2: immediately before the commit, every
        condition is re-verified — liveness, currency, and expiry
        against a freshly obtained tip."""
        ms_now = self.mandates[rec.mandate_id]
        if ms_now.status != "live":
            raise Refusal("COV-I06", f"mandate became {ms_now.status} before commitment")
        cur = self.current_policy(self.mandates[rec.mandate_id].mandate.policy_id)
        if cur is None or cur.digest != rec.policy_digest:
            rec.permission = "stale"
            raise Refusal("COV-A03", "policy superseded before commitment; approval is stale")
        if self.mandates[rec.mandate_id].mandate.digest != rec.mandate_digest:
            raise Refusal("COV-A03", "mandate amended before commitment")
        fresh_tip = self.observation.obtain_tip()
        if fresh_tip >= rec.expiry:
            raise Refusal("SUB-09", "approval expired before commitment")
        if fresh_tip >= ms_now.mandate.expiry:
            raise Refusal("COV-I06", "mandate expired before commitment")

    def _check_release(self):
        measured = self.measure_components()
        if measured != self.manifest.fields["component_digests"]:
            raise Refusal("COV-A12", "executable or configuration changed since release")

    def _record(self, kind, data):
        if self.store_available:
            self.evidence.append(kind, data)

    # -- post-commit progression (synthetic settlement evidence) -----------

    def record_signature_progress(self, op_id, tx_fields):
        """Signature production is progress evidence only (COV-SGN-01
        step 4). The representation fed to the signing step must be
        the committed one (SUB-14). No signing occurs in Phase 1."""
        rec = self.approvals[op_id]
        if rec.permission != "committed":
            raise Refusal("COV-SGN-01", "no commitment exists for this operation")
        tx = validate_transaction(tx_fields)
        if tx.digest != rec.tx_id:
            raise Refusal("SUB-14", "signer input differs from the canonical approval artifact")
        rec.last_event = "signature_progress"
        self._record("signature_progress", {"op": op_id})
        return True

    def apply_settlement(self, op_id, outcome):
        """Apply one row of the §11 settlement table, by evidence.

        ``outcome`` kinds: validated_success {delivered, fee},
        validated_failure {fee}, conclusive_non_execution
        {established_costs}, missing / conflicting (no change).
        Success requires the crossing: a non-committed approval
        refuses settlement (OQ-16). Repeated application returns the
        recorded result without changing authority (COV-PER-03).
        """
        rec = self.approvals[op_id]
        ms = self.mandates[rec.mandate_id]
        kind = outcome.get("kind")
        if rec.settlement is not None:
            return {"applied": False, "recorded": rec.settlement}
        if kind in ("missing", "conflicting"):
            rec.outcome = "unknown"
            rec.last_event = "settlement_uncertain"
            self._record("settlement_uncertain", {"op": op_id, "kind": kind})
            return {"applied": False, "recorded": None}
        if rec.permission != "committed":
            raise Refusal("COV-SET-02",
                          "settlement requires a committed approval (success requires crossing)")
        if kind == "validated_success":
            delivered = outcome["delivered"]
            fee = outcome["fee"]
            ms.reserved_principal -= rec.amount
            ms.consumed_principal += delivered
            ms.reserved_fees -= rec.fee_cap
            ms.consumed_fees += fee
            rec.permission = "consumed"
            rec.economic = "consumed"
            rec.outcome = "successful"
            rec.fee_actual = fee
        elif kind == "validated_failure":
            fee = outcome["fee"]
            ms.reserved_principal -= rec.amount
            ms.reserved_fees -= rec.fee_cap
            ms.consumed_fees += fee
            rec.permission = "spent"
            rec.economic = "released"
            rec.outcome = "failed"
            rec.fee_actual = fee
        elif kind == "conclusive_non_execution":
            costs = outcome.get("established_costs", 0)
            ms.reserved_principal -= rec.amount
            ms.reserved_fees -= rec.fee_cap
            ms.consumed_fees += costs
            rec.permission = "spent"
            rec.economic = "released"
            rec.outcome = "failed"
            rec.fee_actual = costs
        else:
            raise Refusal("COV-SET-02", f"unknown settlement evidence kind: {kind}")
        rec.settlement = {"kind": kind, "fee": rec.fee_actual}
        rec.last_event = "settlement"
        self._record("settlement", {"op": op_id, **rec.settlement})
        return {"applied": True, "recorded": rec.settlement}

    def cancel(self, op_id):
        rec = self.approvals[op_id]
        ms = self.mandates[rec.mandate_id]
        if rec.permission == "committed" or rec.permission in ("consumed", "spent"):
            raise Refusal("COV-SGN-04", "cancellation after commitment is impossible")
        if rec.permission == "reserved":
            self._release_reservation(ms, rec)
            rec.economic = "released"
        rec.permission = "cancelled"
        rec.last_event = "cancellation"
        self._record("cancellation", {"op": op_id})
        return True

    # -- mandate-level acts --------------------------------------------------

    def request_stop(self, mandate_id):
        ms = self.mandates[mandate_id]
        if ms.status == "live":
            ms.status = "stop_pending"  # blocks grants immediately (COV-G02)
            self._record("stop_requested", {"mandate": mandate_id})
        return ms.status

    def apply_stop(self, mandate_id):
        ms = self.mandates[mandate_id]
        if ms.status == "stop_pending":
            ms.status = "stopped"
            self._record("stop_applied", {"mandate": mandate_id})
        return ms.status

    def revoke_mandate(self, mandate_id):
        ms = self.mandates[mandate_id]
        ms.status = "revoked"
        self._record("revocation", {"mandate": mandate_id})
        return ms.status

    def amend_policy(self, new_policy):
        """Amendment is a new version in the lineage (§17): monotone
        version, predecessor = current digest. Uncommitted approvals
        bound to the superseded digest become stale and their
        reservations are released; committed work is untouched and
        settles under its original terms (COV-VER-01(7))."""
        cur = self.current_policy(new_policy.policy_id)
        if cur is not None:
            if new_policy.version != cur.version + 1:
                raise Refusal("COV-VER-01", "amendment version is not the lineage successor")
            if new_policy.predecessor_digest != cur.digest:
                raise Refusal("COV-VER-01", "amendment predecessor is not the current digest")
        self.add_policy(new_policy)
        self.policy_current[new_policy.policy_id] = new_policy.version
        self.policy_head[new_policy.policy_id] = max(
            self.policy_head.get(new_policy.policy_id, 0), new_policy.version)
        if cur is not None:
            for rec in self.approvals.values():
                if rec.policy_digest == cur.digest and rec.permission in ("issued", "reserved"):
                    ms = self.mandates[rec.mandate_id]
                    if rec.permission == "reserved":
                        self._release_reservation(ms, rec)
                        rec.economic = "released"
                    rec.permission = "stale"
                    rec.last_event = "stale"
            self._record("policy_amendment",
                         {"policy": new_policy.policy_id, "version": new_policy.version,
                          "digest": new_policy.digest})
        return new_policy

    def restore_policy_current(self, policy_id, version):
        """A restore that would move the current pointer backwards is
        refused: version progression is monotone (COV-A18, §17)."""
        if version < self.policy_head.get(policy_id, 0):
            raise Refusal("COV-A18", "stale policy restore refused: version currency fails")
        self.policy_current[policy_id] = version

    def amend_mandate(self, new_mandate: Mandate):
        ms = self.mandates[new_mandate.mandate_id]
        if new_mandate.version != ms.mandate.version + 1:
            raise Refusal("COV-VER-01", "mandate amendment version is not the successor")
        ms.lineage.append(new_mandate)
        ms.mandate = new_mandate  # accounting carries: it lives on the state
        self._record("mandate_amendment",
                     {"mandate": new_mandate.mandate_id, "version": new_mandate.version,
                      "digest": new_mandate.digest})
        return new_mandate

    # -- durability: snapshot / restore / recovery ---------------------------

    def snapshot(self):
        return {
            "policies": {f"{pid}|{v}": p.body.decode()
                         for (pid, v), p in self.policies.items()},
            "policy_current": dict(self.policy_current),
            "policy_head": dict(self.policy_head),
            "mandates": {
                mid: {
                    "lineage": [m.body.decode() for m in ms.lineage],
                    "digests": [m.digest for m in ms.lineage],
                    "status": ms.status,
                    "accounting": ms.accounting(),
                } for mid, ms in self.mandates.items()
            },
            "signing_configs": dict(self.signing_configs),
            "credential_history": [dict(e) for e in self.credential_history],
            "nonce_registry": {f"{m}|{n}": d for (m, n), d in self.nonce_registry.items()},
            "approvals": {k: v.to_dict() for k, v in self.approvals.items()},
            "evidence": self.evidence.to_dict(),
            "anchor": self.anchor.to_dict(),
            "manifest": self.manifest.to_dict(),
            "issuance": self.issuance_record.to_dict(),
        }

    @classmethod
    def restore(cls, snap, boundary_id, observation, binding_fn, attestation_fn,
                issuance_record, measure_components, acknowledged_anchor=None):
        manifest = ReleaseManifest.from_dict(snap["manifest"])
        b = cls(boundary_id, observation, binding_fn, attestation_fn,
                issuance_record, manifest, measure_components,
                snap["anchor"]["identity"])
        for key, body in snap["policies"].items():
            pid, _, ver = key.rpartition("|")
            b.policies[(pid, int(ver))] = parse_policy(body)
        b.policy_current = dict(snap["policy_current"])
        b.policy_head = dict(snap["policy_head"])
        for mid, md in snap["mandates"].items():
            lineage = []
            for body, digest in zip(md["lineage"], md["digests"]):
                m = parse_mandate(body)
                if m.digest != digest:  # context-supplied digest (fixtures)
                    m = Mandate(m.fields, m.body, digest=digest)
                lineage.append(m)
            ms = MandateState(lineage[-1])
            ms.lineage = lineage
            ms.status = md["status"]
            for k, v in md["accounting"].items():
                setattr(ms, k, v)
            b.mandates[mid] = ms
        b.signing_configs = dict(snap["signing_configs"])
        b.credential_history = [dict(e) for e in snap["credential_history"]]
        b.nonce_registry = {}
        for k, d in snap["nonce_registry"].items():
            mid, _, nonce = k.rpartition("|")
            b.nonce_registry[(mid, nonce)] = d
        b.approvals = {k: ApprovalRecord.from_dict(v)
                       for k, v in snap["approvals"].items()}
        b.evidence = EvidenceRecord.from_dict(snap["evidence"])
        b.anchor = Anchor.from_dict(snap["anchor"])
        if not b.evidence.verify_chain() or not b.anchor.verify_chain():
            b.suspended = True
        # COV-A22: an approval whose evidence shows a commitment may
        # not reappear as un-committed after recovery.
        committed_ops = {e["data"].get("op") for e in b.evidence.entries
                         if e["kind"] == "commitment"}
        for op_id in committed_ops:
            rec = b.approvals.get(op_id)
            if rec is not None and rec.permission in ("issued", "reserved", "cancelled"):
                raise Refusal("COV-A22",
                              "recovery would recreate a consumed approval; defect class")
        # COV-PER-05: continuity against the operator-acknowledged anchor.
        if acknowledged_anchor is not None and not b.anchor.extends(acknowledged_anchor):
            b.suspended = True
        # Restore the provider's issuance records into the injected object.
        restored = issuance_record.__class__.from_dict(snap["issuance"])
        issuance_record._records = restored._records
        return b

    def export_package(self, op_id, manifest_attestation):
        """Assemble the COV-EVD-08 verification package for one
        operation. This is an operator export act: the caller
        supplies the release manifest's attestation under the
        operator trust identity (COV-EVD-11); the trust identity
        itself never enters the package or this codebase."""
        rec = self.approvals[op_id]
        ms = self.mandates[rec.mandate_id]
        mandate = next((m for m in ms.lineage if m.digest == rec.mandate_digest),
                       ms.mandate)
        policy = next(p for p in self.policies.values()
                      if p.digest == rec.policy_digest)
        commit = next(e for e in self.evidence.entries
                      if e["kind"] == "commitment" and e["data"].get("op") == op_id)
        manifest = self.manifest.to_dict()
        manifest["attestation"] = manifest_attestation
        return {
            "spec_identity": "COVENANT-FRAMEWORK-SPEC-v0.3",
            "profile_identity": "sequence-only/1",
            "release_manifest": manifest,
            "anchor": self.anchor.to_dict(),
            "evidence_record": self.evidence.to_dict(),
            "mandate_artifact": mandate.body.decode(),
            "mandate_digest": mandate.digest,
            "policy_artifact": policy.body.decode(),
            "approval_artifact": rec.artifact,
            "tx_fields": rec.tx_fields,
            "signing_configuration": {
                "digest": rec.signing_authority_digest,
                "mode": self.signing_configs.get(rec.signing_authority_digest),
            },
            "credential_history": [dict(e) for e in self.credential_history],
            "issuance_record": self.issuance_record.to_dict(),
            "observations": {
                "decision_observation": commit["data"]["ledger"],
                "tip": commit["data"]["ledger"],
            },
        }

    def recovery_plan(self):
        """COV-PER-03: the permitted recovery per in-flight operation,
        from its last durable event."""
        plan = {}
        for op_id, rec in self.approvals.items():
            if rec.permission == "issued":
                action = "re-evaluate its current validity"
            elif rec.permission == "reserved":
                action = "re-evaluate or cancel before commitment"
            elif rec.permission == "committed":
                action = "reconcile the existing commitment only"
            elif rec.permission in ("consumed", "spent"):
                action = "return the recorded result without changing authority"
            elif rec.permission == "cancelled":
                action = "none — void"
            else:  # stale
                action = "none — fresh approval required"
            plan[op_id] = {"last_event": rec.last_event, "recovery": action}
        return plan
