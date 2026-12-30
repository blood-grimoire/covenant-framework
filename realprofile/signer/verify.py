"""The signer's independent replay of the authority order.

The signer does not trust its caller, and it does not trust the
writer's summary of the order either. What it accepts is the
framed export — the COVEVT1 event chain plus the anchor keeper's
signed records — and it recomputes everything it relies on:

- the COVEVT1 chain linkage, event by event;
- every anchor record's keeper signature and the records'
  own prev-digest linkage, and each record's agreement with
  the event it covers;
- the mandate state digest at the commitment's position,
  tracked through the mandate transitions in the order (the
  published construction: SHA-256 over the canonical
  {lineage, state, cap, version} object), so the commitment
  digest is recomputed from the mandate state the commitment
  was recorded under — not accepted from any presented value;
- the policy of record at the commitment's position, parsed
  from its registered body;
- the credential of record at the commitment's position and at
  the current head (COV-ENV-17 rule 4(f) currency, half-open
  intervals over positions in the order);
- the completed issuance for the approval the commitment
  consumes, and the granted policy evaluation that precedes
  the commitment.

Currency (COV-SGN-07(d)): the export's head must equal the
position the anchor keeper itself reports as covered over the
signer's own keeper channel, and the export's last anchor
record must be the keeper's current head. Stale evidence is
EVIDENCE_UNAVAILABLE, never a decision on old facts.
"""

from __future__ import annotations

import hashlib
import json

from realprofile.authority import events as evt
from realprofile.core import policy as policy_mod
from realprofile.core.canon import Refusal
from realprofile.trustroots import records as records_mod


class SignerRefusal(Exception):
    """A named refusal disposition of the signer."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def mandate_state_digest(lineage: str, state: str, cap: int,
                         version: int) -> str:
    """The mandate state digest construction (the store's
    published formula, recomputed here independently)."""
    return hashlib.sha256(evt.canonical({
        "lineage": lineage, "state": state, "cap": cap,
        "version": version,
    })).hexdigest()


def expected_commitment_digest(operation_id: str, amount: int,
                               mandate_state: str) -> str:
    """The COV-SGN-10 commitment recomputation: the digest a
    commitment.record payload must carry, over the operation,
    the amount, and the mandate state digest at its position."""
    return hashlib.sha256(evt.canonical({
        "operation": operation_id,
        "amount": amount,
        "mandate_state": mandate_state,
    })).hexdigest()


class Replay:
    """The recomputed facts of one export, verified."""

    def __init__(self, export: dict, anchor_pub: bytes,
                 keeper_anchor_seq: int,
                 keeper_head_digest: str | None):
        events_raw = export.get("events") or []
        self.events: list[dict] = []
        prev = b"\x00" * 32
        by_seq: dict[int, str] = {}
        # The framed order opens with the genesis event (seq 0);
        # the chain is contiguous from there.
        expect_seq = None
        for framed_hex in events_raw:
            try:
                parsed = evt.parse_event(bytes.fromhex(framed_hex))
            except Exception:
                raise SignerRefusal("EVIDENCE_UNAVAILABLE")
            if expect_seq is None:
                expect_seq = parsed["seq"]
            if parsed["seq"] != expect_seq \
                    or parsed["prev_chain"] != prev:
                raise SignerRefusal("EVIDENCE_UNAVAILABLE")
            expect_seq += 1
            prev = parsed["chain_digest"]
            by_seq[parsed["seq"]] = parsed["chain_digest"].hex()
            try:
                payload = json.loads(parsed["payload"].decode()) \
                    if parsed["payload"] else {}
            except Exception:
                raise SignerRefusal("EVIDENCE_UNAVAILABLE")
            parsed["payload_obj"] = payload
            self.events.append(parsed)
        self.head_seq = self.events[-1]["seq"] if self.events else 0
        self.head_chain = prev.hex() if self.events else None
        # Anchor coverage: every record verifies under the keeper
        # key, the records chain among themselves, each record
        # agrees with the event it covers, the head event is
        # covered, and the export's last record IS the keeper's
        # current head — the head the keeper itself reports over
        # the signer's own channel (same anchor_seq, same
        # digest). An export behind the keeper's head is stale
        # evidence.
        anchor_records = export.get("anchor_records") or []
        covered: dict[int, dict] = {}
        last_digest = None
        for rec in anchor_records:
            if not records_mod.verify_head_record(anchor_pub, rec):
                raise SignerRefusal("EVIDENCE_UNAVAILABLE")
            if last_digest is not None \
                    and rec["prev_anchor_digest"] != last_digest:
                raise SignerRefusal("EVIDENCE_UNAVAILABLE")
            last_digest = rec["anchor_digest"]
            if rec["event_seq"] >= 1:
                # Records at event_seq 0 are the genesis records;
                # like the milestone 2B export check, the
                # chain-match applies from the first real event.
                if by_seq.get(rec["event_seq"]) != rec["chain_digest"]:
                    raise SignerRefusal("EVIDENCE_UNAVAILABLE")
                covered[rec["event_seq"]] = rec
        if self.events:
            if self.head_seq not in covered:
                raise SignerRefusal("EVIDENCE_UNAVAILABLE")
            if not anchor_records \
                    or anchor_records[-1]["anchor_seq"] \
                    != keeper_anchor_seq \
                    or keeper_head_digest is None \
                    or anchor_records[-1]["anchor_digest"] \
                    != keeper_head_digest:
                raise SignerRefusal("EVIDENCE_UNAVAILABLE")
        self.covered = covered
        self._index()

    # -- fact extraction over granted events -------------------------
    def _granted(self):
        return [ev for ev in self.events
                if ev["decision"] == evt.DECISION_GRANT]

    def _index(self) -> None:
        self.mandates: dict[str, dict] = {}
        self.policies: dict[str, list[dict]] = {}
        self.credentials: dict[str, dict] = {}
        self.evaluations: list[dict] = []
        self.issuances: dict[tuple[str, str], dict] = {}
        self.commitments: dict[str, dict] = {}
        self.op_events: dict[str, list[dict]] = {}
        self.global_stop_seq: int | None = None
        self.mandate_stop_seq: dict[str, int] = {}
        for ev in self.events:
            cls = ev["class"]
            p = ev["payload_obj"]
            op_hex = ev["operation_id"].hex()
            self.op_events.setdefault(op_hex, []).append(ev)
            if ev["decision"] != evt.DECISION_GRANT:
                continue
            if cls == "mandate.grant":
                self.mandates[p["lineage"]] = {
                    "state": "active", "cap": p["cap"], "version": 1,
                    "state_digest": mandate_state_digest(
                        p["lineage"], "active", p["cap"], 1),
                    "seq": ev["seq"],
                }
            elif cls in ("mandate.amend", "mandate.suspend",
                         "mandate.lift", "mandate.stop"):
                m = self.mandates.get(p["lineage"])
                if m is not None:
                    state = {"mandate.amend": m["state"],
                             "mandate.suspend": "suspended",
                             "mandate.lift": "active",
                             "mandate.stop": "stopped"}[cls]
                    cap = p["cap"] if cls == "mandate.amend" \
                        else m["cap"]
                    version = m["version"] + 1
                    m.update({
                        "state": state, "cap": cap,
                        "version": version,
                        "state_digest": mandate_state_digest(
                            p["lineage"], state, cap, version),
                        "seq": ev["seq"],
                    })
                    if cls == "mandate.stop":
                        self.mandate_stop_seq[p["lineage"]] = ev["seq"]
            elif cls == "authority.stop":
                if self.global_stop_seq is None:
                    self.global_stop_seq = ev["seq"]
            elif cls == "policy.register":
                try:
                    pol = policy_mod.parse_policy(p["body"])
                except Refusal:
                    raise SignerRefusal("EVIDENCE_UNAVAILABLE")
                self.policies.setdefault(p["lineage"], []).append({
                    "seq": ev["seq"], "policy_digest": p["policy_digest"],
                    "body": p["body"], "parsed": pol,
                })
            elif cls == "credential.enroll":
                self.credentials[p["credential_ref"]] = {
                    "approver": p["approver"],
                    "digest": p["credential_digest"],
                    "block": p["block"],
                    "enrolled_seq": ev["seq"],
                    "closed_seq": None, "close_class": None,
                }
            elif cls == "credential.supersede":
                old = self.credentials.get(p["predecessor_ref"])
                if old is not None and old["closed_seq"] is None:
                    old["closed_seq"] = ev["seq"]
                    old["close_class"] = "superseded"
                self.credentials[p["credential_ref"]] = {
                    "approver": p["approver"],
                    "digest": p["credential_digest"],
                    "block": p["block"],
                    "enrolled_seq": ev["seq"],
                    "closed_seq": None, "close_class": None,
                }
            elif cls in ("credential.revoke",
                         "credential.emergency_revoke"):
                cred = self.credentials.get(p["credential_ref"])
                if cred is not None and cred["closed_seq"] is None:
                    cred["closed_seq"] = ev["seq"]
                    cred["close_class"] = cls
            elif cls == "policy.evaluate":
                try:
                    body_digest = hashlib.sha256(
                        p["body"].encode()).hexdigest()
                except Exception:
                    continue
                self.evaluations.append({
                    "seq": ev["seq"], "lineage": p.get("lineage"),
                    "policy_digest": p.get("policy_digest"),
                    "envelope_digest": body_digest,
                    "display_digest": p.get("display_digest"),
                })
            elif cls == "issuance.preserve":
                key = (p["credential_ref"], p["envelope_digest"])
                rec = self.issuances.setdefault(key, {})
                rec.update({
                    "preserve_seq": ev["seq"],
                    "issuance_ledger": p.get("issuance_ledger"),
                    "payload_hash": p.get("payload_hash"),
                    "display_digest": p.get("display_digest"),
                })
            elif cls == "issuance.complete":
                key = (p["credential_ref"], p["envelope_digest"])
                rec = self.issuances.setdefault(key, {})
                rec.update({
                    "seq": ev["seq"],
                    "payload": p.get("payload"),
                    "signature": p.get("signature"),
                })
            elif cls == "commitment.record":
                self.commitments[p["operation"]] = {
                    "seq": ev["seq"], "amount": p["amount"],
                    "commitment_digest": p["commitment_digest"],
                    # Q3-R01: the approval envelope the commitment
                    # names in its own payload — the binding every
                    # consumer of the order enforces.
                    "envelope_digest": p.get("envelope_digest"),
                }
        # The mandate state digest at each commitment's position:
        # recomputed by re-tracking the mandate transitions up to
        # that position (the digest the commitment was recorded
        # under, not the mandate's current digest).
        for op_id, com in self.commitments.items():
            lineage = None
            for ev in self.events:
                if ev["class"] == "nonce.register" \
                        and ev["decision"] == evt.DECISION_GRANT:
                    cand = hashlib.sha256(
                        b"COVOP1" + ev["payload_obj"]["lineage"].encode()
                        + bytes.fromhex(ev["payload_obj"]["nonce"])
                    ).hexdigest()
                    if cand == op_id:
                        lineage = ev["payload_obj"]["lineage"]
            com["lineage"] = lineage
            com["mandate_state_digest"] = self._mandate_digest_at(
                lineage, com["seq"]) if lineage else None

    def _mandate_digest_at(self, lineage: str, upto_seq: int) -> str | None:
        state = None
        for ev in self.events:
            if ev["seq"] > upto_seq:
                break
            if ev["decision"] != evt.DECISION_GRANT:
                continue
            cls = ev["class"]
            p = ev["payload_obj"]
            if p.get("lineage") != lineage:
                continue
            if cls == "mandate.grant":
                state = ("active", p["cap"], 1)
            elif cls in ("mandate.amend", "mandate.suspend",
                         "mandate.lift", "mandate.stop"):
                if state is None:
                    continue
                cur_state, cur_cap, cur_ver = state
                new_state = {"mandate.amend": cur_state,
                             "mandate.suspend": "suspended",
                             "mandate.lift": "active",
                             "mandate.stop": "stopped"}[cls]
                cap = p["cap"] if cls == "mandate.amend" else cur_cap
                state = (new_state, cap, cur_ver + 1)
        if state is None:
            return None
        return mandate_state_digest(lineage, state[0], state[1],
                                    state[2])

    # -- queries -------------------------------------------------------
    def policy_at(self, lineage: str, pos: int) -> dict | None:
        """The policy of record at a position: the latest granted
        registration at or before it."""
        out = None
        for rec in self.policies.get(lineage, []):
            if rec["seq"] <= pos:
                out = rec
        return out

    def policy_now(self, lineage: str) -> dict | None:
        return self.policy_at(lineage, self.head_seq)

    def credential_of_record(self, ref: str, pos: int) -> bool:
        """COV-ENV-15 rule 3 over positions in the order: the
        half-open interval [enrolled, closed) contains pos."""
        cred = self.credentials.get(ref)
        if cred is None:
            return False
        if cred["enrolled_seq"] > pos:
            return False
        return cred["closed_seq"] is None or pos < cred["closed_seq"]

    def op_facts(self, operation_id: str) -> dict:
        """The operation's gate facts, from granted events only."""
        facts = {
            "claim": None, "production": None, "prod_claim": None,
            "release": None, "attempt": None, "recovery": None,
        }
        for ev in self.op_events.get(operation_id, []):
            if ev["decision"] != evt.DECISION_GRANT:
                continue
            p = ev["payload_obj"]
            entry = {"seq": ev["seq"],
                     "actor": ev["actor_digest"].hex(),
                     "payload": p}
            if ev["class"] == "gate.claim":
                facts["claim"] = entry
            elif ev["class"] == "gate.production":
                facts["production"] = entry
            elif ev["class"] == "production.claim":
                facts["prod_claim"] = entry
            elif ev["class"] == "gate.release":
                facts["release"] = entry
            elif ev["class"] == "delivery.attempt":
                facts["attempt"] = entry
            elif ev["class"] == "recovery.claim":
                facts["recovery"] = entry
        return facts

    def stop_before(self, pos: int, lineage: str) -> bool:
        """A stop (global, or of this lineage's mandate) recorded
        at or before a position."""
        if self.global_stop_seq is not None \
                and self.global_stop_seq <= pos:
            return True
        stop = self.mandate_stop_seq.get(lineage)
        return stop is not None and stop <= pos
