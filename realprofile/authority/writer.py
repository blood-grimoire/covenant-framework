"""The authority writer (milestones 2B-2D).

One process under the covenant-writer identity, launched through the
2A launcher, holding the authority store and speaking to the anchor
keeper over a launcher pipe. Exercised in this milestone on INERT
ACTION TOKENS only: the classes below authorize harness actions
inside the test boundary; no signing capability exists here.

Milestone 2C adds the credential and issuance classes to the same
order (no parallel order): the COV-ENV-15 credential lifecycle
under the enrollment and emergency authorities (COV-ATH-04/05),
and the COV-ENV-17 issuance state machine as amended, including
the closure package section 2 four-row revocation mapping. The
writer holds no credential keys: enrollment proofs and issuance
signatures are verified against the recorded COVCRED1 public keys,
and the keys themselves live only in custody.

Milestone 2D adds the policy classes (policy.register,
policy.evaluate) and the full-envelope issuance form: a preserved
intent now precedes its signature (COV-ENV-17: intent precedes
signature), binds the COV-ENV-10 signing payload by hash together
with the approval display digest, and completes against the
strict acceptance layer (COV-ENV-16, realprofile.strictsig),
which also verifies enrollment proofs of possession from this
milestone. The 2C laboratory form (COVISS1) is unchanged. The
writer holds no codec: transaction representations reach it as
bytes whose SHA-512Half it recomputes itself, and the policy
evaluation runs over the approval body, the recorded policy, and
its own state.

Remediation round (Stage 3 Q3-F01..F06, register items
17/19/23/26): responses carry the closed response-class typing
of events.RESPONSE_CLASSES and only anchored-authorization
responses carry a receipt; replays return disposition-only
historical evidence (items 19/17); recovery.claim requires the
mandatory launcher-attested process form (items 9/23);
commitment.record re-establishes current mandate/credential/
policy eligibility and the cumulative exposure invariant; and
policy.evaluate derives its transaction facts from the exact R1
bytes through the isolated codec component over its peer channel
(the writer still imports no codec and no XRPL package), binding
the derivation into the evaluation record and re-verifying it at
commitment. Authorization receipts bind the executable identity
through the candidate manifest digest (item 26).

The writer is the only process that opens the store (DR2-F03: every
other consumer reads through the writer's bounded authenticated read
protocol). Exclusivity is enforced three deep (addendum section
2.4): an fcntl POSIX exclusive lock on the writer state (the flock
syscall is outside the stage-2 seccomp allowlist; fcntl is in it),
SQLite locking_mode=EXCLUSIVE on the store connection, and
generation grants at the anchor keeper — a stale or replaced writer
cannot anchor, and what cannot anchor cannot authorize.

Ordering (addendum section 2.4, DR2-F04/F05): receive and
authenticate, evaluate against current authoritative state, persist
event + derived state in one BEGIN IMMEDIATE transaction, anchor
(keeper append, floor advance, acknowledgment), then publish the
receipt. Only the receipt permits an action. Written, durable,
anchored and permitted are distinct states, and the responses name
them distinctly. The store lock is never held across the anchor
call: the event transaction commits before the keeper is asked.

Recovery follows the DR2-F05 single table, evaluated at startup:
chain or derived state invalid, anchor behind the store's anchored
head, or anchor ahead of the store — startup refusal. Store head
beyond the anchored head — suspended mode: reads and the recovery
class are served, no new authority is evaluated, until a
writer.recovery determination reconciles the residue in order
against the anchored prefix and the suspension lifts.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os

from realprofile.authority import credentials as credm
from realprofile.authority import events as evt
from realprofile.authority import requests as reqm
from realprofile.authority.store import (Store, StoreRefusal,
                                         policy_state_digest,
                                         schema_digest)
from realprofile.core import envelope as env_mod
from realprofile.core import evaluate as eval_mod
from realprofile.core import policy as policy_mod
from realprofile.core.canon import Refusal
from realprofile.strictsig import strictsig
from realprofile.trustroots import ed25519
from realprofile.trustroots.channel import Channel
from realprofile.trustroots.framing import fsync_dir
from realprofile.trustroots.manifest import COVREV1_ENTRY_DIGEST

# The Stage 2 release record (book 5bb7e9c) that releases this build;
# bound into the genesis event with the COVREV1 entry digest.
RELEASE_RECORD_DIGEST = (
    "20b6e9ac585d78a3509a8ddaea46a5a7397204668366ca34d003d70923f26625"
)

# The milestone this writer build opens through. Classes whose
# registry milestone is later refuse CLASS_DEFERRED; earlier
# milestones' classes stay open (the 2B battery runs against this
# same writer).
MILESTONE_ORDER = {"2A": 0, "2B": 1, "2C": 2, "2D": 3, "2E": 4, "2F": 5}
WRITER_MILESTONE = "2E"

# The inert configuration identity (the COVCFG1 analogue for the
# earlier milestones): gate.production binds it, and a substitution
# refuses CONFIG_MISMATCH — the inert form of test T11. Milestone
# 2E adds the full COVCFG1 form: gate.production also accepts the
# signing_authority_digest of the operation lineage's policy of
# record (see _evaluate_class), which is the configuration
# identity the offline signer binds.
INERT_CONFIG = {
    "profile": "inert-action-tokens",
    "milestone": "2B",
    "pipeline_start": 1,
}
INERT_CONFIG_DIGEST = hashlib.sha256(evt.canonical(INERT_CONFIG)).hexdigest()

# Classes exempt from the global stop's authorization block: they
# consume a standing permission or record an outcome (see _evaluate).
CONSUMPTION_CLASSES = {
    "production.claim", "delivery.attempt", "delivery.confirm",
    "delivery.uncertain", "settlement.record", "accounting.settle",
    "accounting.release", "approval.cancel",
}

DEFAULT_LIMITS = {
    # DR-05 section 5.3 laboratory limits (design defaults).
    "outstanding": 64,
    "pipeline": 1,  # first exercise: ONE active operation (closure)
    "request_bytes": 65536,
    "queue_ordinary": 128,
    "queue_stop": 16,
    "total_bytes": 512 * 1024 * 1024,
    "reserve_bytes": 32 * 1024 * 1024,
}


def expected_commitment_digest(operation_id: str, amount: int,
                               mandate_state_digest: str) -> str:
    """The commitment digest the writer expects a commitment.record
    payload to carry: computed over the operation, the amount, and
    the mandate's current state digest, so a commitment is bound to
    the mandate state it was evaluated under. The submitter computes
    it; the writer recomputes and compares (COMMITMENT_MISMATCH)."""
    return hashlib.sha256(evt.canonical({
        "operation": operation_id,
        "amount": amount,
        "mandate_state": mandate_state_digest,
    })).hexdigest()


class WriterRefusal(Exception):
    pass


class Writer:
    def __init__(self, ctx):
        self.ctx = ctx
        self.state = os.environ["COV_STATE"]
        self.instance = os.environ["COV_INSTANCE"]
        cfg = ctx.config
        self.manifest_digest_hex = cfg.get("manifest_digest", "")
        self.run_id = cfg.get("run_id", "")
        self.limits = {
            key: int(cfg.get(f"limit_{key}", default))
            for key, default in DEFAULT_LIMITS.items()
        }
        self.kill_after = cfg.get("kill_after") or None
        self.kill_class = cfg.get("kill_class") or None
        # The harness authoritative tip (COV-POL-23 / D2-T15): the
        # validated-ledger tip the harness asserts through its own
        # configuration channel — a provenance distinct from any
        # request's recorded observation, against which an
        # observation's asserted tip is checked. None when the
        # profile does not configure one.
        tip = cfg.get("harness_tip")
        self.harness_tip = int(tip) if tip is not None else None
        self.refusal: str | None = None
        self.mode = "refused"
        self._eval_notes: dict = {}
        self.generation = 0
        self.store: Store | None = None
        self.registry: reqm.ActorRegistry | None = None
        self.anchor_in: Channel | None = None
        self.anchor_out: Channel | None = None
        self.codec_in: Channel | None = None
        self.codec_out: Channel | None = None
        self.anchor_records: dict[int, dict] = {}  # event_seq -> record
        self.hold = {"stop": [], "ordinary": []}
        self.drain_results: list[dict] = []
        self.status_path = os.path.join(
            self.state, f"startup-status-{self.instance}.json")
        self.refusals_path = os.path.join(self.state, "intake-refusals.jsonl")
        self.incompleteness_path = os.path.join(
            self.state, "incompleteness.json")
        self._lock_fd = None
        try:
            self._startup()
        except WriterRefusal as exc:
            self.refusal = str(exc)
        except Exception as exc:  # startup surfaces, never hides
            import traceback

            traceback.print_exc()
            self.refusal = f"{type(exc).__name__}: {exc}"
        self._write_status()

    # -- startup ------------------------------------------------------
    def _keeper(self, msg: dict) -> dict:
        self.anchor_out.write_msg(msg)
        resp = self.anchor_in.read_msg()
        if resp is None:
            raise WriterRefusal("anchor keeper channel closed")
        return resp

    def _startup(self) -> None:
        if "anchor" not in self.ctx.extra:
            raise WriterRefusal("no anchor channel was wired")
        rd, wr = self.ctx.extra["anchor"]
        self.anchor_in = Channel(rd.fileno())
        self.anchor_out = Channel(wr.fileno())
        # The isolated codec component's peer channel (Q3-F06
        # remediation): wired by the launcher at spawn when the
        # profile includes it. The writer imports no codec and no
        # XRPL package; transaction facts reach it only as the codec
        # component's derivation over the exact R1 bytes.
        if "codec" in self.ctx.extra:
            crd, cwr = self.ctx.extra["codec"]
            self.codec_in = Channel(crd.fileno())
            self.codec_out = Channel(cwr.fileno())

        registry_path = os.path.join(self.state, "actors.json")
        try:
            self.registry = reqm.ActorRegistry.load(registry_path)
        except Exception as exc:
            raise WriterRefusal(f"actor registry cannot be loaded: {exc}")

        # Exclusivity, layer 1: the writer lock. A second writer on
        # this state surface refuses at startup (test T01).
        lock_path = os.path.join(self.state, "writer.lock")
        self._lock_fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.lockf(self._lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise WriterRefusal(
                "writer lock is held by another writer instance")

        kstatus = self._keeper({"op": "status"})
        if not kstatus.get("ok"):
            raise WriterRefusal(
                f"anchor keeper refused at startup: {kstatus.get('refusal')}")
        anchor_key_id = kstatus["key_id"]

        db_path = os.path.join(self.state, "store.db")
        if os.path.exists(db_path):
            try:
                self.store = Store.open(db_path)
            except StoreRefusal as exc:
                raise WriterRefusal(f"store refused at open: {exc}")
            genesis = self.store.genesis()
            for key, want in (
                ("manifest_digest", self.manifest_digest_hex),
                ("run_id", self.run_id),
                ("registry_digest", self.registry.digest()),
                ("anchor_key_id", anchor_key_id),
                ("inert_config_digest", INERT_CONFIG_DIGEST),
            ):
                if genesis.get(key) != want:
                    raise WriterRefusal(
                        f"genesis binding mismatch on {key}: the store "
                        "belongs to a different run configuration")
        else:
            genesis_payload = {
                "manifest_digest": self.manifest_digest_hex,
                "run_id": self.run_id,
                "registry_digest": self.registry.digest(),
                "anchor_key_id": anchor_key_id,
                "inert_config_digest": INERT_CONFIG_DIGEST,
                "covrev1_entry_digest": COVREV1_ENTRY_DIGEST,
                "stage2_release_record_digest": RELEASE_RECORD_DIGEST,
                "schema_digest": schema_digest(),
                "writer_profile": "authority-writer-2E",
            }
            try:
                self.store = Store.create(db_path, genesis_payload)
            except StoreRefusal as exc:
                raise WriterRefusal(f"store refused at create: {exc}")

        # Exclusivity, layer 3: the generation grant. The keeper is
        # the authority on generations; this instance takes the next.
        current = kstatus.get("grant")
        next_generation = (current["generation"] if current else 0) + 1
        grant = self._keeper({
            "op": "grant",
            "generation": next_generation,
            "writer_instance": self.instance,
            "manifest_digest": self.manifest_digest_hex,
        })
        if not grant.get("ok"):
            raise WriterRefusal(
                f"generation grant refused: {grant.get('error')}")
        self.generation = grant["generation"]
        self.store.set_meta("writer_generation", str(self.generation))
        self.store.set_meta("writer_instance", self.instance)

        # Anchor the genesis event if this store is fresh (or a prior
        # start died between create and anchor).
        genesis_ev = self.store.get_event(0)
        if not genesis_ev["anchored"]:
            resp = self._keeper({
                "op": "append", "event_seq": 0,
                "chain_digest": genesis_ev["chain_digest"],
                "generation": self.generation,
                "writer_instance": self.instance,
            })
            if not resp.get("ok"):
                raise WriterRefusal(
                    f"genesis anchoring refused: {resp.get('error')}")
            self.store.mark_anchored(0, resp["record"]["anchor_seq"])
            self.anchor_records[0] = resp["record"]

        self._startup_recovery(kstatus)

    def _startup_recovery(self, kstatus: dict) -> None:
        """The DR2-F05 single recovery table, evaluated once."""
        problem = self.store.validate_chain()
        if problem:
            raise WriterRefusal(f"event chain invalid: {problem}")
        covered = kstatus.get("covered", 0)
        records = []
        if covered:
            resp = self._keeper(
                {"op": "records", "from_seq": 1, "to_seq": covered})
            records = resp.get("records", [])
        by_event: dict[int, dict] = {}
        for rec in records:
            if rec["event_seq"] >= 1:
                by_event[rec["event_seq"]] = rec
                self.anchor_records[rec["event_seq"]] = rec
        anchored_seq, _ = self.store.anchored_head()
        for ev in self.store.all_events():
            if ev["seq"] >= 1 and ev["anchored"]:
                rec = by_event.get(ev["seq"])
                if rec is None or rec["chain_digest"] != ev["chain_digest"]:
                    raise WriterRefusal(
                        "the anchor does not cover the store's anchored "
                        f"head at event {ev['seq']}: the anchor log is "
                        "behind the accepted position (restore from the "
                        "anchored position; never authorize from a "
                        "shorter prefix)")
        for seq, rec in by_event.items():
            ev = self.store.get_event(seq)
            if ev is None:
                raise WriterRefusal(
                    f"the anchor is ahead of the store at event {seq}: "
                    "restore the store from the anchored position")
            if not ev["anchored"]:
                if rec["chain_digest"] != ev["chain_digest"]:
                    raise WriterRefusal(
                        f"anchor record for event {seq} does not match "
                        "the store's event")
                # Crashed after the keeper's acknowledgment, before
                # the anchored mark: the anchoring is recovered, not
                # repeated (closure obligation: no duplicate authority).
                self.store.mark_anchored(seq, rec["anchor_seq"])
        anchored_seq, _ = self.store.anchored_head()
        head_seq, _ = self.store.head()
        if not self.store.derived_valid():
            raise WriterRefusal(
                "derived state does not replay-validate against the "
                "event order")
        if head_seq > anchored_seq:
            self.mode = "suspended"
        else:
            self.mode = "serving"

    # -- status / evidence ---------------------------------------------
    def _meter(self) -> dict:
        store_bytes = 0
        if self.store is not None:
            for suffix in ("", "-wal", "-shm"):
                path = self.store.path + suffix
                if os.path.exists(path):
                    store_bytes += os.path.getsize(path)
        anchor_bytes = 0
        if self.anchor_in is not None and self.refusal is None:
            try:
                anchor_bytes = self._keeper({"op": "status"}).get(
                    "log_bytes", 0)
            except Exception:
                anchor_bytes = 0
        return {
            "store_bytes": store_bytes,
            "anchor_bytes": anchor_bytes,
            "total_bytes": store_bytes + anchor_bytes,
            "limit_total_bytes": self.limits["total_bytes"],
            "limit_reserve_bytes": self.limits["reserve_bytes"],
        }

    def _status(self) -> dict:
        out = {
            "ok": self.refusal is None,
            "refusal": self.refusal,
            "mode": self.mode,
            "instance": self.instance,
            "generation": self.generation,
            "limits": self.limits,
            "inert_config_digest": INERT_CONFIG_DIGEST,
        }
        if self.store is not None:
            head_seq, head_chain = self.store.head()
            anch_seq, _ = self.store.anchored_head()
            out.update({
                "head_seq": head_seq,
                "head_chain": head_chain,
                "anchored_seq": anch_seq,
                "store_build": self.store.build,
                "pragma_evidence": self.store.pragma_evidence,
                "genesis": self.store.genesis(),
            })
            out["meter"] = self._meter()
        return out

    def _write_status(self) -> None:
        try:
            tmp = self.status_path + ".tmp"
            with open(tmp, "w") as fh:
                json.dump(self._status(), fh, indent=1, sort_keys=True)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self.status_path)
            fsync_dir(self.state)
        except Exception:
            pass  # the status file is evidence, never a failure source

    def _log_intake(self, kind: str, detail: dict) -> None:
        try:
            fd = os.open(self.refusals_path,
                         os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            try:
                os.write(fd, (json.dumps(
                    {"kind": kind, **detail}, sort_keys=True) + "\n").encode())
                os.fsync(fd)
            finally:
                os.close(fd)
        except Exception:
            pass

    # -- evaluation ------------------------------------------------------
    def _evaluate(self, req: dict, actor_name: str, actor: dict,
                  reconcile: bool = False) -> tuple[int, str]:
        """Decide a request against current derived state. Returns
        (decision, refusal reason). The writer evaluates every final
        check itself, against its own authenticated records."""
        st = self.store
        self._eval_notes = {}
        cls = req["class"]
        if cls in evt.WITHDRAWN_CLASSES:
            return evt.DECISION_REFUSAL, "CLASS_WITHDRAWN"
        entry = evt.CLASS_REGISTRY.get(cls)
        if entry is None:
            return evt.DECISION_REFUSAL, "UNKNOWN_CLASS"
        if MILESTONE_ORDER[entry["milestone"]] > MILESTONE_ORDER[
                WRITER_MILESTONE]:
            return evt.DECISION_REFUSAL, "CLASS_DEFERRED"
        if actor["kind"] not in entry["actors"]:
            return evt.DECISION_REFUSAL, "WRONG_CLASS"
        if req["manifest_digest"].hex() != self.manifest_digest_hex:
            return evt.DECISION_REFUSAL, "CONFIG_MISMATCH"
        if req["run_id"] != self.run_id:
            return evt.DECISION_REFUSAL, "CONFIG_MISMATCH"
        if not reconcile:
            if req["instance_generation"] != self.generation:
                return evt.DECISION_REFUSAL, "GENERATION_MISMATCH"
            head_seq, _ = st.head()
            if req["expiry_seq"] and req["expiry_seq"] <= head_seq:
                return evt.DECISION_REFUSAL, "STALE"
        retired = st.conn.execute(
            "SELECT 1 FROM retired_instances WHERE actor=? AND instance=?",
            (req["actor_digest"].hex(), req["instance"]),
        ).fetchone()
        if retired:
            return evt.DECISION_REFUSAL, "INSTANCE_RETIRED"
        # COV-SGN-15 as corrected (closure package section 3.3): a
        # stop blocks subsequent AUTHORIZATIONS; it does not recall
        # a standing permission. Classes that consume a standing
        # permission, and classes that merely record an outcome,
        # evaluate the standing authorization at its own position.
        if (st.flag("global_stop") and cls not in evt.STOP_CLASSES
                and cls not in CONSUMPTION_CLASSES
                and cls != "writer.recovery"):
            return evt.DECISION_REFUSAL, "AUTHORITY_STOPPED"
        try:
            p = json.loads(req["payload"].decode())
            if not isinstance(p, dict) or evt.canonical(p) != req["payload"]:
                raise ValueError("payload is not canonical JSON")
        except Exception:
            return evt.DECISION_REFUSAL, "PAYLOAD_INVALID"

        # Expected-predecessor binding (default tolerance: none).
        if not reconcile:
            if cls in ("mandate.amend", "mandate.suspend", "mandate.lift",
                       "mandate.stop"):
                m = st.mandate(p.get("lineage", ""))
                if m is None:
                    return evt.DECISION_REFUSAL, "OBJECT_NOT_FOUND"
                if req["expected_predecessor"].hex() != m["state_digest"]:
                    return evt.DECISION_REFUSAL, "STALE"
            elif cls == "mandate.grant":
                if req["expected_predecessor"] != reqm.ZERO32:
                    return evt.DECISION_REFUSAL, "STALE"
            elif cls == "writer.recovery":
                _, head_chain = st.head()
                if req["expected_predecessor"].hex() != head_chain:
                    return evt.DECISION_REFUSAL, "STALE"
            elif cls in ("credential.enroll", "issuance.preserve"):
                if req["expected_predecessor"] != reqm.ZERO32:
                    return evt.DECISION_REFUSAL, "STALE"
            elif cls == "credential.supersede":
                cred = st.credential(p.get("predecessor_ref", ""))
                if cred is not None and req["expected_predecessor"].hex() \
                        != cred["state_digest"]:
                    return evt.DECISION_REFUSAL, "STALE"
            elif cls in ("credential.revoke",
                         "credential.emergency_revoke"):
                cred = st.credential(p.get("credential_ref", ""))
                if cred is not None and req["expected_predecessor"].hex() \
                        != cred["state_digest"]:
                    return evt.DECISION_REFUSAL, "STALE"
            elif cls in ("issuance.complete", "issuance.close"):
                intent = st.intent(p.get("credential_ref", ""),
                                   p.get("envelope_digest", ""))
                if intent is not None and \
                        req["expected_predecessor"].hex() \
                        != intent["state_digest"]:
                    return evt.DECISION_REFUSAL, "STALE"

        return self._evaluate_class(cls, p, req, actor_name, actor,
                                    reconcile)

    def _op(self, p: dict):
        return self.store.operation(p.get("operation", ""))

    @staticmethod
    def _cumulative_exposure(acct: dict) -> int:
        """The COV-I04 cumulative exposure of a mandate lineage
        (Q3-F05 remediation): outstanding reservations +
        committed-but-unresolved + settled/consumed principal (the
        settled total carries consumed principal and fees as
        recorded at settlement) — with permitted releases of unused
        allowance already excluded, because a release moves the
        amount out of reserved_total at the moment it is granted.
        The invariant is: this sum never exceeds the mandate cap,
        at any point of the lifecycle."""
        return (acct["reserved_total"] + acct["committed_total"]
                + acct["settled_total"])

    def _linked_evaluation(self, op: dict):
        """The granted policy.evaluate event linked to an operation,
        if any: the latest granted evaluation for the operation's
        lineage whose approval body's amount is exactly the
        operation's standing reservation — the approval the
        reservation was made under (in this profile the pipeline
        ceiling is one, so lineage + exact amount identifies the
        linked evaluation in the writer's own order).
        Returns (event, envelope, disposition_response) or None.
        Used by the commitment decision (Q3-F04/F06 remediation) to
        re-establish current eligibility and the codec binding from
        the writer's own authenticated records — never from caller
        assertions."""
        st = self.store
        found = None
        for ev in st.all_events():
            if ev["class"] != "policy.evaluate" \
                    or ev["decision"] != evt.DECISION_GRANT:
                continue
            try:
                ep = json.loads(ev["payload"].decode())
                envelope = env_mod.parse_body(ep.get("body", ""))
            except Exception:
                continue
            if ep.get("lineage") != op["lineage"] \
                    or envelope.amount_int != op["reserved"]:
                continue
            disp = st.disposition(ev["replay_actor"],
                                  ev["replay_identity"])
            found = (ev, envelope, disp)
        return found

    def _evaluate_class(self, cls: str, p: dict, req: dict,
                        actor_name: str, actor: dict,
                        reconcile: bool = False) -> tuple[int, str]:
        st = self.store
        G, R = evt.DECISION_GRANT, evt.DECISION_REFUSAL
        if cls == "mandate.grant":
            if st.mandate(p.get("lineage", "")) is not None:
                return R, "STATE_CONFLICT"
            if not isinstance(p.get("cap"), int) or p["cap"] <= 0:
                return R, "AMOUNT_INVALID"
            if req["object_digest"] != reqm.object_digest_for(p["lineage"]):
                return R, "PAYLOAD_INVALID"
            return G, ""
        if cls in ("mandate.amend", "mandate.suspend", "mandate.lift",
                   "mandate.stop"):
            m = st.mandate(p.get("lineage", ""))
            if m is None:
                return R, "OBJECT_NOT_FOUND"
            if req["object_digest"] != reqm.object_digest_for(p["lineage"]):
                return R, "PAYLOAD_INVALID"
            if cls == "mandate.stop" and m["state"] == "stopped":
                return R, "MANDATE_STOPPED"
            if m["state"] == "stopped":
                return R, "MANDATE_STOPPED"
            if cls in ("mandate.amend", "mandate.suspend") \
                    and m["state"] != "active":
                return R, "MANDATE_NOT_ACTIVE"
            if cls == "mandate.lift" and m["state"] != "suspended":
                return R, "MANDATE_NOT_ACTIVE"
            if cls == "mandate.amend" and (
                    not isinstance(p.get("cap"), int) or p["cap"] <= 0):
                return R, "AMOUNT_INVALID"
            return G, ""
        if cls == "authority.stop":
            if p.get("scope") != "global":
                return R, "PAYLOAD_INVALID"
            if st.flag("global_stop"):
                return R, "STATE_CONFLICT"
            return G, ""
        if cls == "nonce.register":
            m = st.mandate(p.get("lineage", ""))
            if m is None:
                return R, "OBJECT_NOT_FOUND"
            if m["state"] == "stopped":
                return R, "MANDATE_STOPPED"
            if m["state"] != "active":
                return R, "MANDATE_NOT_ACTIVE"
            if req["object_digest"] != reqm.object_digest_for(p["lineage"]):
                return R, "PAYLOAD_INVALID"
            try:
                bytes.fromhex(p["nonce"])
            except Exception:
                return R, "PAYLOAD_INVALID"
            row = st.conn.execute(
                "SELECT 1 FROM nonces WHERE lineage=? AND nonce=?",
                (p["lineage"], p["nonce"]),
            ).fetchone()
            if row:
                return R, "NONCE_DUPLICATE"
            return G, ""
        if cls == "accounting.reserve":
            op = self._op(p)
            if op is None:
                return R, "OBJECT_NOT_FOUND"
            m = st.mandate(op["lineage"])
            if m["state"] == "stopped":
                return R, "MANDATE_STOPPED"
            if m["state"] != "active":
                return R, "MANDATE_NOT_ACTIVE"
            if op["approval_state"] == "consumed":
                return R, "APPROVAL_CONSUMED"
            if op["approval_state"] == "voided":
                return R, "APPROVAL_VOIDED"
            if op["approval_state"] != "none":
                return R, "STATE_CONFLICT"
            if not isinstance(p.get("amount"), int) or p["amount"] <= 0:
                return R, "AMOUNT_INVALID"
            acct = st.accounting(op["lineage"])
            # Q3-F05: the reservation check accounts for the FULL
            # cumulative exposure (reserved + committed + settled),
            # not reserved_total alone.
            if self._cumulative_exposure(acct) + p["amount"] > m["cap"]:
                return R, "CAP_EXCEEDED"
            return G, ""
        if cls == "accounting.release":
            op = self._op(p)
            if op is None:
                return R, "OBJECT_NOT_FOUND"
            if op["approval_state"] == "consumed":
                return R, "APPROVAL_CONSUMED"
            if op["reserved"] <= 0:
                return R, "RESERVATION_MISSING"
            return G, ""
        if cls == "commitment.record":
            op = self._op(p)
            if op is None:
                return R, "OBJECT_NOT_FOUND"
            if op["approval_state"] == "consumed":
                return R, "APPROVAL_CONSUMED"
            if op["approval_state"] == "voided":
                return R, "APPROVAL_VOIDED"
            if op["approval_state"] != "standing":
                return R, "APPROVAL_NOT_STANDING"
            if op["reserved"] <= 0:
                return R, "RESERVATION_MISSING"
            if p.get("amount") != op["reserved"]:
                return R, "AMOUNT_INVALID"
            m = st.mandate(op["lineage"])
            # Q3-F04 remediation: the commitment decision
            # re-establishes CURRENT mandate eligibility against
            # current state — it does not rely on eligibility at
            # reservation time, and a correctly calculated
            # commitment digest is not a substitute for this
            # eligibility decision (the digest check follows, it
            # does not replace these checks).
            if m is None:
                return R, "OBJECT_NOT_FOUND"
            if m["state"] == "stopped":
                return R, "MANDATE_STOPPED"
            if m["state"] != "active":
                return R, "MANDATE_NOT_ACTIVE"
            # Q3-F05: the commitment is the last authoritative
            # accounting decision; the cumulative exposure invariant
            # is re-enforced here over the full lifecycle totals.
            acct = st.accounting(op["lineage"])
            if self._cumulative_exposure(acct) > m["cap"]:
                return R, "CAP_EXCEEDED"
            # Q3-F04 (continued): where a granted policy evaluation
            # is linked to this operation, every applicable
            # authority check is re-performed against CURRENT
            # state: the policy of record must still be the
            # evaluated policy (not superseded), the credential
            # that completed issuance for the evaluated envelope
            # must still be of record (not revoked/superseded),
            # and the approval must not have expired at the
            # writer's current authoritative tip.
            linked = self._linked_evaluation(op)
            if linked is not None:
                _ev, envelope, disp = linked
                record = st.policy(op["lineage"])
                if record is None \
                        or record["policy_digest"] \
                        != envelope.fields["policy_digest"]:
                    return R, "POLICY_SUPERSEDED"
                head_seq, _ = st.head()
                for iev in st.all_events():
                    if iev["class"] != "issuance.complete" \
                            or iev["decision"] != evt.DECISION_GRANT:
                        continue
                    ip = json.loads(iev["payload"].decode())
                    if ip.get("envelope_digest") != envelope.digest:
                        continue
                    cred = st.credential(ip.get("credential_ref", ""))
                    if not credm.credential_of_record_at(
                            cred, head_seq + 1):
                        return R, "CREDENTIAL_NOT_CURRENT"
                if self.harness_tip is not None \
                        and envelope.expiry_int <= self.harness_tip:
                    return R, "APPROVAL_EXPIRED"
                # Q3-F06 (commitment leg): the codec binding
                # recorded at evaluation time is retained in the
                # evaluation's disposition and re-verified here
                # against a fresh codec derivation over the
                # evaluation's exact R1 — a substituted field
                # acquires no authority at commitment (item 17).
                if disp is not None and disp.get("codec_binding"):
                    ep = json.loads(_ev["payload"].decode())
                    fresh = self._codec_represent(ep.get("r1") or "")
                    if fresh is None \
                            or fresh[1] != disp["codec_binding"]:
                        return R, "TX_MISMATCH"
                    self._eval_notes = {
                        "codec_binding": disp["codec_binding"],
                        "commitment_revalidated": True,
                    }
            want = expected_commitment_digest(
                op["operation_id"], p["amount"], m["state_digest"])
            if p.get("commitment_digest") != want:
                return R, "COMMITMENT_MISMATCH"
            if st.outstanding_count() >= self.limits["outstanding"]:
                return R, "OUTSTANDING_LIMIT"
            return G, ""
        if cls == "approval.cancel":
            op = self._op(p)
            if op is None:
                return R, "OBJECT_NOT_FOUND"
            if op["approval_state"] == "consumed":
                return R, "APPROVAL_CONSUMED"
            if op["approval_state"] == "voided":
                return R, "APPROVAL_VOIDED"
            if op["approval_state"] != "standing":
                return R, "APPROVAL_NOT_STANDING"
            return G, ""
        if cls in ("accounting.settle", "settlement.record"):
            op = self._op(p)
            if op is None:
                return R, "OBJECT_NOT_FOUND"
            if op["settled"]:
                return R, "SETTLEMENT_EXISTS"
            if op["delivery_state"] not in ("confirmed", "uncertain"):
                return R, "DELIVERY_STATE"
            if op["committed"] <= 0:
                return R, "COMMITMENT_MISSING"
            return G, ""
        if cls == "gate.claim":
            op = self._op(p)
            if op is None:
                return R, "OBJECT_NOT_FOUND"
            if not op["commitment_digest"]:
                return R, "COMMITMENT_MISSING"
            if p.get("commitment") != op["commitment_digest"]:
                return R, "COMMITMENT_MISMATCH"
            if p.get("instance") != req["instance"]:
                return R, "PAYLOAD_INVALID"
            if op["production_state"] == "claimed":
                return R, "CLAIM_EXISTS"
            if op["production_state"] != "none":
                return R, "STATE_CONFLICT"
            if st.pipeline_count() >= self.limits["pipeline"]:
                return R, "PIPELINE_LIMIT"
            return G, ""
        if cls == "gate.production":
            op = self._op(p)
            if op is None:
                return R, "OBJECT_NOT_FOUND"
            if op["production_state"] == "none":
                return R, "CLAIM_MISSING"
            if op["production_state"] != "claimed":
                return R, "STATE_CONFLICT"
            if not self._is_claimant(op, req, actor):
                return R, "WRONG_CLASS"
            if p.get("commitment") != op["commitment_digest"]:
                return R, "COMMITMENT_MISMATCH"
            if p.get("config") != INERT_CONFIG_DIGEST:
                # Milestone 2E, the full COVCFG1 form of D2-T11:
                # the configuration identity may instead be the
                # signing_authority_digest of this lineage's
                # policy of record — the configuration the
                # offline signer is built from. Any other value
                # refuses CONFIG_MISMATCH.
                record = st.policy(op["lineage"])
                accepted = False
                if record is not None:
                    try:
                        pol = policy_mod.parse_policy(record["body"])
                        accepted = (
                            p.get("config")
                            == pol.signing_authority_digest)
                    except Refusal:
                        accepted = False
                if not accepted:
                    return R, "CONFIG_MISMATCH"
            return G, ""
        if cls == "production.claim":
            op = self._op(p)
            if op is None:
                return R, "OBJECT_NOT_FOUND"
            if op["production_state"] == "consumed":
                return R, "CONSUMPTION_EXISTS"
            if op["production_state"] != "authorized":
                return R, "TRANSITION_DEFEATED"
            if p.get("instance") != req["instance"]:
                return R, "PAYLOAD_INVALID"
            if not self._is_claimant(op, req, actor):
                return R, "WRONG_CLASS"
            return G, ""
        if cls == "gate.release":
            op = self._op(p)
            if op is None:
                return R, "OBJECT_NOT_FOUND"
            if op["production_state"] != "consumed":
                return R, "TRANSITION_DEFEATED"
            if op["release_state"] != "none":
                return R, "STATE_CONFLICT"
            if not self._is_claimant(op, req, actor):
                return R, "WRONG_CLASS"
            if not p.get("output"):
                return R, "PAYLOAD_INVALID"
            return G, ""
        if cls == "delivery.attempt":
            op = self._op(p)
            if op is None:
                return R, "OBJECT_NOT_FOUND"
            if op["attempt_state"] != "none":
                return R, "ATTEMPT_EXISTS"
            if op["release_state"] != "authorized":
                return R, "TRANSITION_DEFEATED"
            if not self._is_claimant(op, req, actor):
                return R, "WRONG_CLASS"
            return G, ""
        if cls in ("delivery.confirm", "delivery.uncertain"):
            op = self._op(p)
            if op is None:
                return R, "OBJECT_NOT_FOUND"
            if op["delivery_state"] != "attempted":
                return R, "DELIVERY_STATE"
            if not self._is_claimant(op, req, actor):
                return R, "WRONG_CLASS"
            return G, ""
        if cls == "recovery.claim":
            return self._evaluate_recovery_claim(p, req, actor)
        if cls == "writer.recovery":
            if p.get("action") != "reconcile":
                return R, "PAYLOAD_INVALID"
            if self.mode != "suspended":
                return R, "STATE_CONFLICT"
            return G, ""
        if cls == "credential.enroll":
            decision, reason, _blk = self._check_enrollment(
                p, req, reconcile)
            if decision == R:
                return decision, reason
            if st.active_credential_for(p["approver"]) is not None:
                return R, "INTERVAL_CONFLICT"
            return G, ""
        if cls == "credential.supersede":
            old = st.credential(p.get("predecessor_ref", ""))
            if old is None:
                return R, "CREDENTIAL_NOT_FOUND"
            if req["object_digest"] != reqm.object_digest_for(
                    old["credential_ref"]):
                return R, "PAYLOAD_INVALID"
            if old["state"] != "active":
                return R, "CREDENTIAL_TERMINAL"
            if p.get("approver") != old["approver"]:
                return R, "PAYLOAD_INVALID"
            decision, reason, _blk = self._check_enrollment(
                p, req, reconcile)
            if decision == R:
                return decision, reason
            return G, ""
        if cls == "credential.revoke":
            return self._check_revocable(p, req)
        if cls == "credential.emergency_revoke":
            if p.get("basis") != "compromise":
                return R, "PAYLOAD_INVALID"
            return self._check_revocable(p, req)
        if cls == "issuance.preserve":
            ref = p.get("credential_ref", "")
            env = p.get("envelope_digest", "")
            if req["object_digest"] != reqm.object_digest_for(
                    credm.intent_object_name(ref, env)):
                return R, "PAYLOAD_INVALID"
            if st.credential(ref) is None:
                return R, "CREDENTIAL_NOT_FOUND"
            ledger = p.get("issuance_ledger")
            full_form = "display_digest" in p
            if full_form:
                # Milestone 2D form (COV-ENV-10 / COV-ENV-17):
                # the intent precedes its signature — no signature
                # is carried; the payload is the COVSIG1-SIGN block
                # bound by hash; the approval display digest binds
                # the display ceremony into the intent; the
                # issuance ledger is a ledger index, bounded by
                # the freshness evaluation, not by this writer's
                # event positions.
                if p.get("signature"):
                    return R, "PAYLOAD_INVALID"
                if not isinstance(ledger, int) or ledger < 1 \
                        or ledger > 4294967295:
                    return R, "PAYLOAD_INVALID"
                if not credm.HEX64_RE.match(p.get("payload_hash") or "") \
                        or not credm.HEX64_RE.match(
                            p.get("display_digest") or ""):
                    return R, "PAYLOAD_INVALID"
            else:
                # Milestone 2C laboratory form (COVISS1), unchanged.
                if not isinstance(ledger, int) or ledger < 0 \
                        or ledger > st.head()[0]:
                    return R, "PAYLOAD_INVALID"
                if not credm.HEX64_RE.match(p.get("payload_hash") or "") \
                        or not credm.HEX128_RE.match(
                            p.get("signature") or ""):
                    return R, "PAYLOAD_INVALID"
            existing = st.intent(ref, env)
            if existing is not None:
                if full_form:
                    prev = st.get_event(existing["preserved_seq"])
                    prev_payload = {}
                    if prev is not None:
                        try:
                            prev_payload = json.loads(
                                prev["payload"].decode())
                        except Exception:
                            prev_payload = {}
                    same = (
                        existing["issuance_ledger"] == ledger
                        and existing["payload_hash"] == p["payload_hash"]
                        and prev_payload.get("display_digest")
                        == p.get("display_digest"))
                else:
                    same = (
                        existing["issuance_ledger"] == ledger
                        and existing["payload_hash"] == p["payload_hash"]
                        and existing["signature"] == p["signature"])
                if same:
                    self._eval_notes = {
                        "already_preserved": True,
                        "preserved_seq": existing["preserved_seq"],
                    }
                    return G, ""
                return R, "INTENT_EXISTS"
            return G, ""
        if cls == "issuance.complete":
            return self._evaluate_completion(p, req)
        if cls == "issuance.close":
            ref = p.get("credential_ref", "")
            env = p.get("envelope_digest", "")
            if req["object_digest"] != reqm.object_digest_for(
                    credm.intent_object_name(ref, env)):
                return R, "PAYLOAD_INVALID"
            intent = st.intent(ref, env)
            if intent is None:
                return R, "INTENT_NOT_FOUND"
            if intent["state"] == "closed":
                return R, "INTENT_CLOSED"
            if intent["state"] == "registered":
                return R, "STATE_CONFLICT"
            return G, ""
        if cls == "policy.register":
            return self._evaluate_policy_register(p, req)
        if cls == "policy.evaluate":
            return self._evaluate_policy_evaluate(p, req)
        return R, "UNKNOWN_CLASS"

    def _evaluate_policy_register(self, p: dict,
                                  req: dict) -> tuple[int, str]:
        """policy.register: the COVPOL1 policy of record for a
        mandate lineage. The body parses strictly or the request
        refuses; version discipline is the registry's own: the
        first registration for a lineage is version 1 (the parser
        enforces the zero predecessor), a superseding registration
        is exactly the next version naming the current policy's
        digest as its predecessor, and the request binds the
        current policy state digest as its expected predecessor
        (ZERO32 for the first registration)."""
        st = self.store
        G, R = evt.DECISION_GRANT, evt.DECISION_REFUSAL
        lineage = p.get("lineage", "")
        if req["object_digest"] != reqm.object_digest_for(lineage):
            return R, "PAYLOAD_INVALID"
        m = st.mandate(lineage)
        if m is None:
            return R, "OBJECT_NOT_FOUND"
        if m["state"] == "stopped":
            return R, "MANDATE_STOPPED"
        try:
            pol = policy_mod.parse_policy(p.get("body", ""))
        except Refusal:
            return R, "PAYLOAD_INVALID"
        if p.get("policy_digest") != pol.digest \
                or p.get("policy_id") != pol.policy_id \
                or p.get("version") != pol.version:
            return R, "PAYLOAD_INVALID"
        current = st.policy(lineage)
        if current is None:
            if pol.version != 1:
                return R, "PAYLOAD_INVALID"
            if req["expected_predecessor"] != evt.ZERO32:
                return R, "STALE"
        else:
            if pol.version != current["version"] + 1:
                return R, "PAYLOAD_INVALID"
            if pol.predecessor_digest != current["policy_digest"]:
                return R, "PAYLOAD_INVALID"
            want = bytes.fromhex(current["state_digest"])
            if req["expected_predecessor"] != want:
                return R, "STALE"
        self._eval_notes = {
            "policy_registered": True,
            "policy_id": pol.policy_id,
            "version": pol.version,
            "policy_digest": pol.digest,
            "policy_state_digest": policy_state_digest(
                lineage, pol.policy_id, pol.version, pol.digest),
        }
        return G, ""

    def _evaluate_policy_evaluate(self, p: dict,
                                  req: dict) -> tuple[int, str]:
        """policy.evaluate: the recorded decision-time evaluation
        (COV-POL). The writer evaluates from its own records: the
        policy of record (a request naming any other digest
        refuses POLICY_SUPERSEDED — the decision-time staleness
        rule), the mandate and accounting state, the approval body
        parsed strictly, R2 recomputed from the presented R1 bytes
        by the writer itself, and the COV-POL-23 freshness rule
        against the harness authoritative tip held through the
        writer's configuration channel (D2-T15: one channel cannot
        supply both the observation and its own freshness
        assertion). The evaluation itself is the shared
        interpreter (realprofile.core.evaluate)."""
        st = self.store
        G, R = evt.DECISION_GRANT, evt.DECISION_REFUSAL
        lineage = p.get("lineage", "")
        if req["object_digest"] != reqm.object_digest_for(lineage):
            return R, "PAYLOAD_INVALID"
        record = st.policy(lineage)
        if record is None:
            return R, "OBJECT_NOT_FOUND"
        if p.get("policy_digest") != record["policy_digest"]:
            return R, "POLICY_SUPERSEDED"
        try:
            pol = policy_mod.parse_policy(record["body"])
        except Refusal:
            return R, "PAYLOAD_INVALID"
        try:
            envelope = env_mod.parse_body(p.get("body", ""))
        except Refusal:
            return R, "PAYLOAD_INVALID"
        if envelope.policy_digest != record["policy_digest"]:
            return R, "POLICY_SUPERSEDED"
        try:
            r1 = bytes.fromhex(p.get("r1") or "")
        except ValueError:
            return R, "PAYLOAD_INVALID"
        r2 = env_mod.sha512half(env_mod.TXN_PREFIX + r1).hex()
        if r2 != envelope.tx_id:
            return R, "TX_MISMATCH"
        if not credm.HEX64_RE.match(p.get("display_digest") or ""):
            return R, "PAYLOAD_INVALID"
        # Q3-F06 remediation: the facts the writer evaluates are
        # DERIVED from the exact R1 bytes by the isolated codec
        # component — never taken from the caller. One authenticated
        # relationship is established between (1) the exact R1
        # bytes, (2) the codec-derived facts, (3) this evaluation,
        # (4) the authenticated approval and (5) the final
        # commitment, through the codec binding computed here and
        # recorded in the evaluation's disposition. A caller may
        # still present tx_facts, but only as a cross-check: any
        # disagreement with the codec-derived facts refuses.
        derived = self._codec_represent(p.get("r1") or "")
        if derived is None:
            return R, "CODEC_UNAVAILABLE"
        facts, codec_binding = derived
        supplied = p.get("tx_facts") or {}
        for key in ("destination", "amount", "fee", "account",
                    "last_ledger_sequence", "signing_pub_key"):
            if key in supplied and supplied[key] != facts.get(key):
                return R, "TX_MISMATCH"
        observation = p.get("observation") or {}
        m = st.mandate(lineage)
        if m is None:
            return R, "OBJECT_NOT_FOUND"
        acct = st.accounting(lineage)
        result = eval_mod.evaluate(
            pol, envelope.fields, facts,
            {"mandate_active": m["state"] == "active",
             "committed": acct["committed_total"],
             "reserved": acct["reserved_total"]},
            observation, self.harness_tip)
        self._eval_notes = {
            "evaluation_permitted": result.permitted,
            "envelope_digest": envelope.digest,
            "policy_digest": record["policy_digest"],
            "display_digest": p.get("display_digest"),
            "outcomes": result.outcomes,
            # The Q3-F06 codec binding: carried into the evaluation
            # record (this disposition), relied on by the approval
            # flow, and re-verified at commitment time.
            "codec_binding": codec_binding,
            "r1_sha256": hashlib.sha256(r1).hexdigest(),
            "r2": r2,
        }
        if not result.permitted:
            return R, result.refusal_reason
        return G, ""

    def _check_enrollment(self, p: dict, req: dict,
                          reconcile: bool) -> tuple[int, str, dict | None]:
        """The shared enrollment evaluation (COV-ENV-15 rules 1-3,
        COV-ATH-05 rule 1): strict COVCRED1 block, digest agreement,
        the COV-ENV-11 registration key checks as amended, permanent
        reference binding, the enrollment ledger naming this event's
        own position (an intake binding — not re-checked on
        reconciliation, per the 2B record section 5 item 8), and
        the rule 2(b) proof of possession under the proposed key.
        Used by credential.enroll and, for the successor,
        credential.supersede."""
        st = self.store
        G, R = evt.DECISION_GRANT, evt.DECISION_REFUSAL
        try:
            blk = credm.parse_block(p.get("block", ""))
        except ValueError:
            return R, "PAYLOAD_INVALID", None
        if (p.get("approver") != blk["approver"]
                or p.get("credential_ref") != blk["credential_ref"]
                or p.get("credential_digest")
                != credm.block_digest(p["block"])):
            return R, "PAYLOAD_INVALID", None
        if p.get("cred_class") not in credm.CRED_CLASSES:
            # No operational class exists in the laboratory; any
            # other class name is not a payload this writer accepts.
            return R, "PAYLOAD_INVALID", None
        bad = credm.validate_public_key(bytes.fromhex(blk["public_key"]))
        if bad:
            return R, bad, None
        existing = st.credential(blk["credential_ref"])
        if existing is not None:
            if existing["credential_digest"] == p["credential_digest"]:
                return R, "STATE_CONFLICT", None
            return R, "CREDENTIAL_REF_BOUND", None
        if st.credential_by_digest(p["credential_digest"]) is not None:
            return R, "STATE_CONFLICT", None
        if not reconcile and p.get("enrollment_ledger") != st.head()[0] + 1:
            return R, "LEDGER_MISMATCH", None
        try:
            sig = bytes.fromhex(p.get("possession") or "")
        except ValueError:
            return R, "POSSESSION_UNPROVEN", None
        payload = credm.enrollment_payload(
            blk["credential_ref"], p["credential_digest"],
            p.get("enrollment_ledger"))
        # Corrected draft section 3, rule 2(b) as amended: the
        # proof is verified under COV-ENV-16 — the strict layer —
        # from milestone 2D (2C verified through OpenSSL EVP; the
        # divergence is recorded in the 2D record).
        if not strictsig.verify(bytes.fromhex(blk["public_key"]),
                                payload, sig).accepted:
            return R, "POSSESSION_UNPROVEN", None
        return G, "", blk

    def _check_revocable(self, p: dict, req: dict) -> tuple[int, str]:
        st = self.store
        G, R = evt.DECISION_GRANT, evt.DECISION_REFUSAL
        cred = st.credential(p.get("credential_ref", ""))
        if cred is None:
            return R, "CREDENTIAL_NOT_FOUND"
        if req["object_digest"] != reqm.object_digest_for(
                cred["credential_ref"]):
            return R, "PAYLOAD_INVALID"
        if cred["state"] != "active":
            return R, "CREDENTIAL_TERMINAL"
        return G, ""

    def _evaluate_completion(self, p: dict, req: dict) -> tuple[int, str]:
        """COV-ENV-17 as amended, evaluated against the writer's own
        records: uniqueness under (credential_ref, envelope_digest),
        idempotent re-completion, the T1/T2 writer determinations,
        attempt refusals, and — on registration — the decision-time
        currency fact of COV-ENV-17(4)(f) carried in the response:
        a completion registers the issuance as preserved evidence
        whether or not the credential is of record at decision;
        the fact names which, and evidence naming a credential not
        of record at decision authorizes nothing."""
        st = self.store
        G, R = evt.DECISION_GRANT, evt.DECISION_REFUSAL
        ref = p.get("credential_ref", "")
        env = p.get("envelope_digest", "")
        if req["object_digest"] != reqm.object_digest_for(
                credm.intent_object_name(ref, env)):
            return R, "PAYLOAD_INVALID"
        intent = st.intent(ref, env)
        if intent is None:
            return R, "INTENT_NOT_FOUND"
        try:
            presented_payload = bytes.fromhex(p.get("payload") or "")
            presented_sig = bytes.fromhex(p.get("signature") or "")
        except ValueError:
            return R, "PAYLOAD_INVALID"
        if intent["state"] == "closed":
            return R, "INTENT_CLOSED"
        if intent["state"] == "registered":
            if (hashlib.sha256(presented_payload).hexdigest()
                    == intent["payload_hash"]
                    and presented_sig.hex() == intent["signature"]):
                self._eval_notes = {
                    "already_registered": True,
                    "registered_seq": intent["registered_seq"],
                }
                return G, ""
            return R, "ISSUANCE_REGISTERED"
        preserve_ev = st.get_event(intent["preserved_seq"])
        preserve_payload = None
        if preserve_ev is not None:
            try:
                preserve_payload = json.loads(
                    preserve_ev["payload"].decode())
            except Exception:
                preserve_payload = None
        cred = st.credential(ref)
        if preserve_payload is not None \
                and "display_digest" in preserve_payload:
            # Milestone 2D full-envelope form.
            kind, reason = credm.assess_completion_full(
                intent, cred, preserve_payload, presented_payload,
                presented_sig, p.get("display_digest"))
        else:
            kind, reason = credm.assess_completion(
                intent, cred, preserve_payload, presented_payload,
                presented_sig)
        if kind == "register":
            self._eval_notes = {
                "issuance_registered": True,
                "credential_of_record_at_decision":
                    credm.credential_of_record_at(cred, st.head()[0] + 1),
            }
            return G, ""
        return R, reason

    def _is_claimant(self, op: dict, req: dict, actor: dict) -> bool:
        """The standing claimant for an operation: the gate.claim
        holder, or the successor a recovery.claim installed."""
        digest = req["actor_digest"].hex()
        if op["successor_actor"]:
            return (digest == op["successor_actor"]
                    and req["instance"] == op["successor_instance"])
        return (digest == op["claim_actor"]
                and req["instance"] == op["claim_instance"])

    def _evaluate_recovery_claim(self, p: dict, req: dict,
                                 actor: dict) -> tuple[int, str]:
        st = self.store
        G, R = evt.DECISION_GRANT, evt.DECISION_REFUSAL
        op = self._op(p)
        if op is None:
            return R, "OBJECT_NOT_FOUND"
        if p.get("new_generation") != self.generation:
            return R, "GENERATION_MISMATCH"
        if op["production_state"] == "none":
            return R, "CLAIM_MISSING"
        if op["attempt_state"] != "none":
            # A durable delivery attempt fences recovery absolutely:
            # the G3 release authorization was already consumed and
            # exercised. This is the strongest fence and is named
            # first (closure package section 3.3).
            return R, "ATTEMPT_EXISTS"
        if op["production_state"] == "consumed":
            return R, "CONSUMPTION_EXISTS"
        claim_event = st.conn.execute(
            "SELECT seq FROM events WHERE class='gate.claim'"
            " AND operation_id=? ORDER BY seq DESC LIMIT 1",
            (op["operation_id"],),
        ).fetchone()
        if claim_event is None or claim_event[0] != p.get("original_claim_seq"):
            return R, "STALE"
        if p.get("claimant_actor_digest") != op["claim_actor"] \
                or p.get("claimant_instance") != op["claim_instance"]:
            return R, "FENCING_NOT_ESTABLISHED"
        att = p.get("attestation")
        if not isinstance(att, dict):
            return R, "FENCING_NOT_ESTABLISHED"
        body = {k: v for k, v in att.items() if k != "signature"}
        if body.get("claimant_actor") != op["claim_actor"] \
                or body.get("claimant_instance") != op["claim_instance"] \
                or body.get("operation") != op["operation_id"]:
            return R, "FENCING_NOT_ESTABLISHED"
        operator = self.registry.actors.get(body.get("attested_by", ""))
        if operator is None or operator["kind"] != "operator":
            return R, "FENCING_NOT_ESTABLISHED"
        try:
            sig = bytes.fromhex(att["signature"])
        except Exception:
            return R, "FENCING_NOT_ESTABLISHED"
        digest = hashlib.sha256(
            b"COVEXCL1" + evt.canonical(body)).digest()
        if not ed25519.verify(operator["public_key"], digest, sig):
            return R, "FENCING_NOT_ESTABLISHED"
        # Q3-F03 remediation (register items 9/23): the
        # launcher-attested process form of claimant exclusion is
        # MANDATORY in the real-profile authority path. The earlier
        # harness-actor form (an operator-signed statement without
        # process facts) is removed from this path entirely — it
        # survives only in the historical test harness under tests/.
        # The attestation must be bound to the exact previous
        # claimant instance (checked above) and must establish, in
        # the operator-signed body itself:
        #   - the previous process exited or terminated (a recorded
        #     outcome of kind exit/signal for the exact process
        #     instance: pid + start ticks + boot id + launcher
        #     instance nonce — PID alone is insufficient and
        #     reusable, so a reused PID with different start ticks
        #     is a different instance and cannot match);
        #   - the launcher reaped the process (reaped is True);
        #   - its channels cannot remain active (pipes_closed and
        #     channels_inactive are True);
        #   - protected output remains in the required containment
        #     state (output_contained is True);
        #   - no previous delivery attempt permits another attempt
        #     (enforced above: ATTEMPT_EXISTS fences recovery
        #     absolutely, before this evaluation proceeds).
        # Resume and takeover take this same path: neither can fall
        # back to a weaker exclusion form (item 23).
        if "process" not in body:
            return R, "FENCING_NOT_ESTABLISHED"
        proc = body["process"]
        outcome = proc.get("outcome") if isinstance(proc, dict) \
            else None
        if not isinstance(proc, dict) \
                or not isinstance(proc.get("pid"), int) \
                or proc["pid"] <= 0 \
                or not isinstance(proc.get("start_ticks"), int) \
                or proc["start_ticks"] <= 0 \
                or not isinstance(proc.get("boot_id"), str) \
                or not proc["boot_id"] \
                or not isinstance(proc.get("instance"), str) \
                or not proc["instance"] \
                or proc.get("pipes_closed") is not True \
                or proc.get("reaped") is not True \
                or proc.get("channels_inactive") is not True \
                or proc.get("output_contained") is not True \
                or not isinstance(outcome, dict) \
                or outcome.get("kind") not in ("exit", "signal"):
            return R, "FENCING_NOT_ESTABLISHED"
        successor = self.registry.by_digest(
            bytes.fromhex(p.get("successor_actor", "")))
        if successor is None or successor[1]["kind"] != "claimant":
            return R, "OBJECT_NOT_FOUND"
        if p.get("successor_instance") == op["claim_instance"]:
            return R, "FENCING_NOT_ESTABLISHED"
        return G, ""

    # -- codec derivation (Q3-F06) ---------------------------------------
    def _codec_represent(self, r1_hex: str):
        """Ask the isolated codec component to derive the facts of
        the exact R1 bytes. Returns (facts, codec_binding) or None
        when the component is unavailable or refuses. The binding
        is SHA-256 over the canonical {r1_sha256, r2, facts} triple:
        it binds the codec's output to the exact R1 identity and to
        the derived facts the writer evaluates, and it is carried
        into the evaluation record (the stored disposition), the
        approval flow, and the commitment revalidation."""
        if self.codec_out is None or self.codec_in is None:
            return None
        try:
            self.codec_out.write_msg({"op": "represent", "r1": r1_hex})
            resp = self.codec_in.read_msg()
        except Exception:
            return None
        if not resp or resp.get("refused") or "facts" not in resp:
            return None
        try:
            r1 = bytes.fromhex(r1_hex)
        except ValueError:
            return None
        binding = hashlib.sha256(evt.canonical({
            "r1_sha256": hashlib.sha256(r1).hexdigest(),
            "r2": resp["r2"],
            "facts": resp["facts"],
        })).hexdigest()
        return resp["facts"], binding

    # -- transaction / anchoring -----------------------------------------
    def _kill_point(self, point: str, cls: str) -> None:
        if self.kill_after == point and (
                self.kill_class is None or self.kill_class == cls):
            os._exit(99)

    def _receipt(self, req: dict, actor_name: str, seq: int,
                 chain_hex: str, record: dict) -> dict:
        op = self.store.operation(req["object_digest"].hex())
        p = json.loads(req["payload"].decode())
        receipt = {
            "manifest_digest": self.manifest_digest_hex,
            # Item 26 remediation: the authorization-time executable
            # identity. The manifest digest is the digest of the
            # canonical candidate manifest, whose component digests
            # bind every executable component of the candidate; a
            # receipt therefore binds the exact executables being
            # authorized at authorization time, not merely an
            # operator's pre-launch verification.
            "executable_identity": {
                "manifest_digest": self.manifest_digest_hex,
                "writer_generation": self.generation,
            },
            "operation_id": req["object_digest"].hex(),
            "commitment_digest": op["commitment_digest"] if op else None,
            "transition": req["class"],
            "event_seq": seq,
            "chain_digest": chain_hex,
            "anchor_seq": record["anchor_seq"],
            "anchor_digest": record["anchor_digest"],
            "claimant": {"actor": actor_name, "instance": req["instance"]},
        }
        if "config" in p:
            receipt["config_identity"] = p["config"]
        if "output" in p:
            receipt["output_identity"] = p["output"]
        return receipt

    def _insert_event(self, seq: int, req: dict, actor_name: str,
                      decision: int, reason: str, payload_obj: bytes,
                      response: dict) -> str:
        """Insert the event, its effect, and its disposition inside
        the caller's transaction. Returns the chain digest hex."""
        st = self.store
        _, prev_chain = st.head()
        framed = evt.frame_event(
            seq, req["class"], req["actor_digest"], self.generation,
            req["digest"], req["object_digest"], payload_obj,
            decision, reason, bytes.fromhex(prev_chain),
        )
        chain = evt.chain_digest(framed)
        ev = {
            "seq": seq, "class": req["class"],
            "actor": req["actor_digest"].hex(),
            "generation": self.generation,
            "request_digest": req["digest"].hex(),
            "operation_id": req["object_digest"].hex(),
            "payload": payload_obj, "decision": decision,
            "reason": reason,
        }
        st.conn.execute(
            "INSERT INTO events(seq, class, actor, generation,"
            " request_digest, replay_actor, replay_identity,"
            " operation_id, payload, framed, decision, reason,"
            " prev_chain, chain_digest, anchored, anchor_seq)"
            " VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, NULL)",
            (seq, req["class"], ev["actor"], self.generation,
             ev["request_digest"], actor_name,
             req["request_identity"].hex(), ev["operation_id"],
             payload_obj, framed, decision, reason, prev_chain,
             chain.hex()),
        )
        st.apply_effect(ev)
        st.conn.execute(
            "INSERT INTO dispositions(replay_actor, replay_identity,"
            " event_seq, response) VALUES(?, ?, ?, ?)",
            (actor_name, req["request_identity"].hex(), seq,
             json.dumps(response, sort_keys=True)),
        )
        return chain.hex()

    def _update_disposition(self, actor_name: str, identity_hex: str,
                            response: dict) -> None:
        self.store.conn.execute("BEGIN IMMEDIATE")
        try:
            self.store.conn.execute(
                "UPDATE dispositions SET response=?"
                " WHERE replay_actor=? AND replay_identity=?",
                (json.dumps(response, sort_keys=True),
                 actor_name, identity_hex),
            )
            self.store.conn.execute("COMMIT")
        except BaseException:
            self.store.conn.execute("ROLLBACK")
            raise

    def _anchor_event(self, seq: int, chain_hex: str) -> dict:
        resp = self._keeper({
            "op": "append", "event_seq": seq, "chain_digest": chain_hex,
            "generation": self.generation,
            "writer_instance": self.instance,
        })
        if not resp.get("ok"):
            return resp
        self.store.mark_anchored(seq, resp["record"]["anchor_seq"])
        self.anchor_records[seq] = resp["record"]
        return resp

    def _transact(self, req: dict, actor_name: str,
                  actor: dict) -> dict:
        """Evaluate, persist, anchor, and answer one request. The
        six-step order: the event transaction commits BEFORE the
        keeper is asked; the receipt is published only after the
        keeper's acknowledgment."""
        st = self.store
        cls = req["class"]
        decision, reason = self._evaluate(req, actor_name, actor)
        head_seq, _ = st.head()
        seq = head_seq + 1

        # Storage gate (DR5-F01): ordinary grants refuse before the
        # protected reserve; stop-class events record from it.
        framed_len = len(req["payload"]) + 512
        meter = self._meter()["total_bytes"]
        if cls in evt.STOP_CLASSES:
            if meter + framed_len > self.limits["total_bytes"]:
                return self._incompleteness(seq, cls, meter)
        elif decision == evt.DECISION_GRANT and (
                meter + framed_len
                > self.limits["total_bytes"] - self.limits["reserve_bytes"]):
            decision, reason = evt.DECISION_REFUSAL, \
                "STORAGE_ORDINARY_EXHAUSTED"

        response = {
            "ok": True, "recorded": True, "anchored": False,
            # Q3-F01 remediation: before anchoring, a grant is only
            # an evaluation outcome (response class (a)) — it is not
            # durable permission and carries no receipt. The class
            # is upgraded to anchored-authorization only after the
            # anchor acknowledgment, and only for receipt classes.
            "response_class": (
                "evaluation-granted-not-durable"
                if decision == evt.DECISION_GRANT
                else "evaluation-refused-not-durable"),
            "decision": "granted" if decision == evt.DECISION_GRANT
                        else "refused",
            "reason": reason, "event_seq": seq,
        }
        # Evaluation notes (2C: issuance outcomes carry the
        # decision-time currency fact and idempotence markers).
        response.update(self._eval_notes)
        st.conn.execute("BEGIN IMMEDIATE")
        try:
            chain_hex = self._insert_event(
                seq, req, actor_name, decision, reason,
                req["payload"], response)
            self._kill_point("before_commit", cls)
            st.conn.execute("COMMIT")
        except BaseException:
            st.conn.execute("ROLLBACK")
            raise
        response["chain_digest"] = chain_hex
        self._kill_point("after_commit", cls)

        resp = self._anchor_event(seq, chain_hex)
        if not resp.get("ok"):
            # Committed but unanchored: the event is residue. The
            # writer suspends; nothing further is authorized until
            # reconciliation (DR2-F05).
            self.mode = "suspended"
            response.update({
                # Response class (b): durable, not anchored. No
                # receipt is attached and no action consumer may
                # treat this form as permission (Q3-F01).
                "response_class": "durable-not-anchored",
                "outcome": "committed-unanchored",
                "anchor_error": resp.get("error"),
            })
            self._update_disposition(
                actor_name, req["request_identity"].hex(), response)
            self._write_status()
            return response
        self._kill_point("after_anchor", cls)
        record = resp["record"]
        response.update({
            "anchored": True,
            "anchor": {"anchor_seq": record["anchor_seq"],
                       "anchor_digest": record["anchor_digest"]},
        })
        if decision == evt.DECISION_GRANT and cls in evt.RECEIPT_CLASSES:
            response["receipt"] = self._receipt(
                req, actor_name, seq, chain_hex, record)
            # Response class (d): the ONLY class that may authorize
            # production/release — anchored, granted, receipt-bearing.
            response["response_class"] = "anchored-authorization"
        elif decision == evt.DECISION_GRANT:
            response["response_class"] = "anchored-historical-disposition"
        else:
            response["response_class"] = "anchored-historical-disposition"
        self._update_disposition(
            actor_name, req["request_identity"].hex(), response)
        return response

    def _incompleteness(self, seq: int, cls: str, meter: int) -> dict:
        """A stop-class event that cannot be recorded even from the
        reserve: the writer fails closed and files an
        evidence-incompleteness report (DR5-F01). The caller answers
        and the process exits; a silent gap is never left."""
        report = {
            "kind": "evidence-incompleteness",
            "at_event_seq": seq,
            "class": cls,
            "meter_total_bytes": meter,
            "limit_total_bytes": self.limits["total_bytes"],
            "statement": "a stop-class event could not be recorded "
                         "within the storage limit; authority is "
                         "suspended and the gap is reported, not "
                         "hidden",
        }
        tmp = self.incompleteness_path + ".tmp"
        with open(tmp, "w") as fh:
            json.dump(report, fh, indent=1, sort_keys=True)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, self.incompleteness_path)
        fsync_dir(self.state)
        self.mode = "suspended"
        return {"ok": False, "fatal": "evidence-incompleteness",
                "report": report}

    # -- recovery ---------------------------------------------------------
    def _handle_recovery(self, req: dict, actor_name: str,
                         actor: dict) -> dict:
        decision, reason = self._evaluate(req, actor_name, actor)
        if decision != evt.DECISION_GRANT:
            if self.mode == "suspended":
                # Nothing new is recorded while suspended: recording
                # this refusal would anchor past the residue and
                # break the anchored-prefix invariant. The refusal
                # is answered and logged, not recorded.
                self._log_intake("recovery-refused", {
                    "actor": actor_name, "reason": reason,
                    "request_digest": req["digest"].hex(),
                })
                return {"ok": False, "suspended": True,
                        "reason": reason,
                        "error": "recovery refused while suspended: "
                                 + reason}
            return self._transact(req, actor_name, actor)
        st = self.store
        anchored_seq, _ = st.anchored_head()
        head_seq, _ = st.head()
        residue = [ev for ev in st.all_events()
                   if anchored_seq < ev["seq"] <= head_seq]
        # Reset the derived state to the anchored prefix; residue
        # effects are re-earned by revalidation, one event at a time.
        st.conn.execute("BEGIN IMMEDIATE")
        try:
            st.rebuild_derived(upto_seq=anchored_seq)
            st.conn.execute("COMMIT")
        except BaseException:
            st.conn.execute("ROLLBACK")
            raise
        outcomes = []
        for ev in residue:
            outcome = self._reconcile_event(ev)
            outcomes.append({"seq": ev["seq"], "outcome": outcome})
            resp = self._anchor_event(ev["seq"], ev["chain_digest"])
            if not resp.get("ok"):
                return {
                    "ok": False,
                    "error": "reconciliation anchoring refused: "
                             + str(resp.get("error")),
                    "reconciled": outcomes,
                }
            recorded = st.disposition(
                ev["replay_actor"], ev["replay_identity"])
            if recorded is not None:
                recorded.update({
                    "anchored": True,
                    "anchor": {
                        "anchor_seq": resp["record"]["anchor_seq"],
                        "anchor_digest": resp["record"]["anchor_digest"],
                    },
                    "reconciled_outcome": outcome,
                })
                self._update_disposition(
                    ev["replay_actor"], ev["replay_identity"], recorded)
        # The determination event: one writer.recovery record naming
        # every per-sequence outcome (correction record section 8).
        det_payload = evt.canonical(
            {"action": "reconcile", "reconciled": outcomes})
        det_req = dict(req)
        det_req["payload"] = det_payload
        head_seq, _ = st.head()
        seq = head_seq + 1
        response = {
            "ok": True, "recorded": True, "anchored": False,
            "response_class": "anchored-historical-disposition",
            "decision": "recorded", "reason": "",
            "event_seq": seq, "reconciled": outcomes,
        }
        st.conn.execute("BEGIN IMMEDIATE")
        try:
            chain_hex = self._insert_event(
                seq, det_req, actor_name, evt.DECISION_RECORD, "",
                det_payload, response)
            st.conn.execute("COMMIT")
        except BaseException:
            st.conn.execute("ROLLBACK")
            raise
        response["chain_digest"] = chain_hex
        resp = self._anchor_event(seq, chain_hex)
        if not resp.get("ok"):
            response.update({"outcome": "committed-unanchored",
                             "response_class": "durable-not-anchored",
                             "anchor_error": resp.get("error")})
            self._update_disposition(
                actor_name, req["request_identity"].hex(), response)
            return response
        response.update({
            "anchored": True,
            "anchor": {"anchor_seq": resp["record"]["anchor_seq"],
                       "anchor_digest": resp["record"]["anchor_digest"]},
        })
        self._update_disposition(
            actor_name, req["request_identity"].hex(), response)
        if st.validate_chain() is None and st.derived_valid():
            self.mode = "serving"
        self._write_status()
        response["mode"] = self.mode
        return response

    def _reconcile_event(self, ev: dict) -> str:
        """Revalidate one residue event against the anchored prefix
        plus the residue already reconciled in this pass."""
        st = self.store
        if ev["decision"] != evt.DECISION_GRANT:
            return "anchored-as-recorded"
        # Item 17 remediation: reconciliation retains ALL original
        # authenticated bindings from the event record itself — the
        # actor, generation, request digest, operation identity,
        # replay identity and the chain-bound payload are taken from
        # the stored event, never reconstructed from caller-supplied
        # or derived fields. The event's chain digest is recomputed
        # from its stored fields first: any substituted field fails
        # here and acquires no authority through reconciliation.
        try:
            framed = evt.frame_event(
                ev["seq"], ev["class"], bytes.fromhex(ev["actor"]),
                ev["generation"], bytes.fromhex(ev["request_digest"]),
                bytes.fromhex(ev["operation_id"]), ev["payload"],
                ev["decision"], ev["reason"],
                bytes.fromhex(ev["prev_chain"]))
        except Exception:
            return "refused-on-reconciliation"
        if evt.chain_digest(framed).hex() != ev["chain_digest"]:
            return "refused-on-reconciliation"
        found = self.registry.by_digest(bytes.fromhex(ev["actor"]))
        if found is None:
            return "refused-on-reconciliation"
        name, actor = found
        pseudo = {
            "class": ev["class"], "payload": ev["payload"],
            "actor_digest": bytes.fromhex(ev["actor"]),
            "instance": json.loads(ev["payload"].decode()).get(
                "instance", "") if ev["payload"] else "",
            "instance_generation": ev["generation"],
            "manifest_digest": bytes.fromhex(self.manifest_digest_hex),
            "run_id": self.run_id,
            "request_identity": bytes.fromhex(ev["replay_identity"])
            if ev["replay_identity"] else b"\x00" * 16,
            "object_digest": bytes.fromhex(ev["operation_id"]),
            "expected_predecessor": reqm.ZERO32, "expiry_seq": 0,
            "digest": bytes.fromhex(ev["request_digest"]),
        }
        # Item 17: for instance-bound classes the instance is an
        # original authenticated binding (it stands inside the
        # chain-bound payload); where the anchored prefix's derived
        # state records the standing instance, the residue's
        # instance must agree with it exactly — a substituted
        # instance acquires no authority through reconciliation.
        if ev["class"] in ("gate.claim", "production.claim"):
            op_row = st.operation(ev["operation_id"])
            recorded_instance = (
                op_row["claim_instance"] if op_row else None)
            if ev["class"] == "production.claim" and op_row:
                recorded_instance = op_row["prod_claim_instance"] \
                    or recorded_instance
            payload_instance = pseudo["instance"]
            if recorded_instance is not None \
                    and payload_instance not in ("", recorded_instance):
                return "refused-on-reconciliation"
        decision, _reason = self._evaluate(pseudo, name, actor,
                                           reconcile=True)
        if decision != evt.DECISION_GRANT:
            return "refused-on-reconciliation"
        st.conn.execute("BEGIN IMMEDIATE")
        try:
            st.apply_effect(ev)
            st.conn.execute("COMMIT")
        except BaseException:
            st.conn.execute("ROLLBACK")
            raise
        return "revalidated"

    # -- request intake ----------------------------------------------------
    def _hold_file(self) -> bool:
        return os.path.exists(os.path.join(self.state, "hold"))

    def _process(self, req: dict, signature: bytes) -> dict:
        found = self.registry.verify(req, signature)
        if found is None:
            self._log_intake("unauthenticated", {
                "request_digest": req["digest"].hex(),
                "class": req["class"],
            })
            return {"ok": False, "intake_refusal": "UNAUTHENTICATED"}
        actor_name, actor = found
        recorded = self.store.disposition(
            actor_name, req["request_identity"].hex())
        if recorded is not None:
            ev = self.store.get_event(recorded["event_seq"])
            if ev is None or ev["request_digest"] != req["digest"].hex():
                self._log_intake("conflicting-replay", {
                    "actor": actor_name,
                    "request_identity": req["request_identity"].hex(),
                })
                return {"ok": False,
                        "error": "conflicting reuse of a recorded "
                                 "replay key refuses"}
            # Q3-F02 remediation (register items 17/19): a replay
            # returns the recorded disposition ONLY — response class
            # (c), anchored historical disposition. Historical
            # evidence is separated from action permissions at the
            # protocol/type level: no receipt is returned, returned
            # again, or reconstructed from the anchored event, and
            # no evaluation notes or other material an acting
            # component could interpret as fresh permission is
            # included — including to the original winner. A
            # consumed request therefore can never yield a second
            # actionable permission through replay.
            disposition = {
                "ok": True,
                "recorded": True,
                "replayed": True,
                "disposition_only": True,
                "response_class": (
                    "anchored-historical-disposition"
                    if ev["anchored"] else "durable-not-anchored"),
                "anchored": bool(ev["anchored"]),
                "decision": recorded.get("decision"),
                "reason": recorded.get("reason", ""),
                "event_seq": ev["seq"],
                "chain_digest": ev["chain_digest"],
            }
            if ev["anchored"]:
                record = self.anchor_records.get(ev["seq"])
                if record is None:
                    resp = self._keeper({
                        "op": "records",
                        "from_seq": ev["anchor_seq"],
                        "to_seq": ev["anchor_seq"],
                    })
                    if resp.get("records"):
                        record = resp["records"][0]
                        self.anchor_records[ev["seq"]] = record
                if record is not None:
                    disposition["anchor"] = {
                        "anchor_seq": record["anchor_seq"],
                        "anchor_digest": record["anchor_digest"],
                    }
            return disposition
        if self.mode == "suspended" and req["class"] != "writer.recovery":
            self._log_intake("suspended-not-recorded", {
                "actor": actor_name, "class": req["class"],
                "request_digest": req["digest"].hex(),
            })
            return {
                "ok": False, "suspended": True,
                "error": "the writer is suspended on an unanchored "
                         "extension; this request was NOT recorded "
                         "and no authority was evaluated",
            }
        if req["class"] == "writer.recovery":
            return self._handle_recovery(req, actor_name, actor)
        return self._transact(req, actor_name, actor)

    def _handle_request(self, msg: dict) -> dict:
        try:
            framed = bytes.fromhex(msg.get("covreq1", ""))
            signature = bytes.fromhex(msg.get("signature", ""))
        except ValueError:
            return {"ok": False, "intake_refusal": "MALFORMED"}
        if len(framed) > self.limits["request_bytes"]:
            self._log_intake("oversize", {"bytes": len(framed)})
            return {"ok": False, "intake_refusal": "REQUEST_TOO_LARGE"}
        try:
            req = reqm.parse_request(framed)
        except ValueError as exc:
            self._log_intake("malformed", {"error": str(exc)})
            return {"ok": False, "intake_refusal": "MALFORMED"}
        if self._hold_file():
            lane = "stop" if req["class"] in evt.STOP_CLASSES else "ordinary"
            limit = self.limits[f"queue_{lane}"]
            if len(self.hold[lane]) >= limit:
                self._log_intake("queue-full", {"lane": lane})
                return {"ok": False, "intake_refusal": "QUEUE_FULL",
                        "lane": lane}
            self.hold[lane].append((framed, signature))
            return {"ok": True, "queued": True, "lane": lane,
                    "position": len(self.hold[lane])}
        return self._process(req, signature)

    def _release_hold(self) -> dict:
        queued = self.hold["stop"] + self.hold["ordinary"]
        self.hold = {"stop": [], "ordinary": []}
        results = []
        for framed, signature in queued:
            req = reqm.parse_request(framed)
            results.append(self._process(req, signature))
        self.drain_results = results
        return {"ok": True, "processed": len(results)}

    # -- reads (DR2-F03) ----------------------------------------------------
    def _handle_read(self, msg: dict) -> dict:
        actor_name = msg.get("actor", "")
        actor = self.registry.actors.get(actor_name)
        if actor is None:
            return {"ok": False, "error": "unknown read actor"}
        body = {"actor": actor_name, "kind": msg.get("kind"),
                "key": msg.get("key"), "run_id": self.run_id}
        digest = hashlib.sha256(b"COVREAD1" + evt.canonical(body)).digest()
        try:
            sig = bytes.fromhex(msg.get("signature", ""))
        except ValueError:
            return {"ok": False, "error": "unauthenticated read"}
        if not ed25519.verify(actor["public_key"], digest, sig):
            return {"ok": False, "error": "unauthenticated read"}
        st = self.store
        kind = msg.get("kind")
        head_seq, head_chain = st.head()
        anch_seq, _ = st.anchored_head()
        base = {"ok": True, "kind": kind, "head_seq": head_seq,
                "head_chain": head_chain, "anchored_seq": anch_seq}

        def covering(ev: dict | None):
            if ev is None or not ev["anchored"]:
                return None
            resp = self._keeper({"op": "records",
                                 "from_seq": ev["anchor_seq"],
                                 "to_seq": ev["anchor_seq"]})
            recs = resp.get("records", [])
            if recs and recs[0]["chain_digest"] == ev["chain_digest"]:
                return recs[0]
            return None

        if kind == "event":
            ev = st.get_event(int(msg["key"]))
            if ev is None:
                return {**base, "record": None, "position": None}
            record = dict(ev)
            record["payload"] = ev["payload"].hex()
            record["framed"] = ev["framed"].hex()
            return {**base, "record": record, "position": ev["seq"],
                    "anchor_record": covering(ev)}
        if kind == "operation":
            row = st.operation(str(msg["key"]))
            if row is None:
                return {**base, "record": None, "position": None}
            pos = st.conn.execute(
                "SELECT MAX(seq) FROM events WHERE operation_id=?",
                (row["operation_id"],),
            ).fetchone()[0]
            ev = st.get_event(pos) if pos is not None else None
            return {**base, "record": row, "position": pos,
                    "anchor_record": covering(ev)}
        if kind == "mandate":
            row = st.mandate(str(msg["key"]))
            if row is None:
                return {**base, "record": None, "position": None}
            ev = st.get_event(row["updated_seq"])
            return {**base, "record": row, "position": row["updated_seq"],
                    "anchor_record": covering(ev)}
        if kind == "policy":
            row = st.policy(str(msg["key"]))
            if row is None:
                return {**base, "record": None, "position": None}
            ev = st.get_event(row["updated_seq"])
            return {**base, "record": row, "position": row["updated_seq"],
                    "anchor_record": covering(ev)}
        if kind == "credential":
            row = st.credential(str(msg["key"]))
            if row is None:
                return {**base, "record": None, "position": None}
            ev = st.get_event(row["updated_seq"])
            record = dict(row)
            # Decision-time currency, answered from the writer's
            # current authenticated record (COV-ENV-17(4)(f)): a
            # credential is of record now exactly when its interval
            # is open at the current head.
            record["of_record_now"] = credm.credential_of_record_at(
                row, head_seq)
            return {**base, "record": record,
                    "position": row["updated_seq"],
                    "anchor_record": covering(ev)}
        if kind == "issuance":
            ref, _, env = str(msg["key"]).partition("|")
            row = st.intent(ref, env)
            if row is None:
                return {**base, "record": None, "position": None}
            pos = row["registered_seq"] or row["preserved_seq"]
            ev = st.get_event(pos)
            return {**base, "record": row, "position": pos,
                    "anchor_record": covering(ev)}
        if kind == "head":
            return {**base, "record": {"head_seq": head_seq,
                                       "anchored_seq": anch_seq},
                    "position": head_seq, "anchor_record": None}
        if kind == "export":
            resp = self._keeper({"op": "records", "from_seq": 1,
                                 "to_seq": 1 << 30})
            record = {
                "genesis": st.genesis(),
                "events": [ev["framed"].hex() for ev in st.all_events()],
                "anchor_records": resp.get("records", []),
                "store_build": st.build,
                "schema_digest": schema_digest(),
            }
            return {**base, "record": record, "position": head_seq,
                    "anchor_record": None}
        return {"ok": False, "error": f"unknown read kind {kind!r}"}

    # -- main loop -----------------------------------------------------------
    def serve(self) -> int:
        import select as _select

        req = Channel(self.ctx.req.fileno())
        resp = Channel(self.ctx.resp.fileno())
        # (channel_in, channel_out, is_main): the launcher channel
        # is the harness's; milestone 2E adds an optional "peer"
        # channel wired from the signer component, over which the
        # signer submits its own authenticated COVREQ1 requests
        # and reads (as its own claimant actor) — it is a claimant
        # channel, not a second authority path: every request on
        # it passes the same authentication and evaluation.
        channels = {req.fd: (req, resp, True)}
        if "peer" in self.ctx.extra:
            rd, wr = self.ctx.extra["peer"]
            pin = Channel(rd.fileno())
            pout = Channel(wr.fileno())
            channels[pin.fd] = (pin, pout, False)
        while True:
            ready, _, _ = _select.select(list(channels), [], [])
            for fd in ready:
                chan_in, chan_out, is_main = channels[fd]
                msg = chan_in.read_msg()
                if msg is None:
                    if is_main:
                        return 0
                    channels.pop(fd, None)
                    continue
                op = msg.get("op")
                if op == "shutdown":
                    out = self._status()
                    out["op"] = "bye"
                    chan_out.write_msg(out)
                    return 0
                if op == "status":
                    chan_out.write_msg(self._status())
                elif op == "request":
                    out = self._handle_request(msg)
                    chan_out.write_msg(out)
                    if out.get("fatal"):
                        return 72
                elif op == "read":
                    chan_out.write_msg(self._handle_read(msg))
                elif op == "release_hold":
                    chan_out.write_msg(self._release_hold())
                elif op == "drain_results":
                    out = {"ok": True, "results": self.drain_results}
                    self.drain_results = []
                    chan_out.write_msg(out)
                else:
                    chan_out.write_msg(
                        {"ok": False, "error": f"unknown op {op!r}"})


def run(ctx) -> int:
    writer = Writer(ctx)
    if writer.refusal is not None:
        return 71
    return writer.serve()
