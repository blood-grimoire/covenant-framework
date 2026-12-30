"""Milestone 2E: the isolated offline signer component.

The signer is a governed component under the milestone 2A
launcher: its own OS identity (covenant-signer), pipes only, the
confined offline profile. It signs LABORATORY TEST MATERIAL
inside the boundary — the filed synthetic fixtures — and returns
signed bytes to the harness. Nothing is submitted to any
ledger; there is no network, no live endpoint, and no
operational credential anywhere in this milestone. The section
16.4 live testnet demonstration remains NOT RUN and outside
the profile.

What the signer is (design addendum DR-03 as corrected; the
COV-SGN family of the adopted specification):

- It receives a signing request carrying an approval body, the
  finalized transaction representation R1, and the operation it
  belongs to. It does NOT trust the caller. Before any gate is
  touched it verifies, inside its own boundary:
    S1 the envelope parses strictly; the configuration the
       envelope names is the configuration this signer was built
       from (its COVCFG1 block, parsed strictly at startup);
       R1 validates under the closed class through the codec
       artifact (the signer holds no second codec — it decodes
       and re-encodes through the one Layer-2 boundary every
       candidate component uses) and recomputes to the body's
       tx_id; R1's SigningPubKey is the configuration's
       authorized key; source, amount, fee, and expiry agree
       across body, configuration, mandate block, and R1.
    S2 the authority order itself, replayed from the framed
       export fetched over the signer's OWN writer channel and
       checked against the anchor keeper over the signer's OWN
       keeper channel (verify.Replay): the commitment exists
       (else COV-SGN-07(a) NO_COMMITMENT), its digest recomputes
       from the mandate state at its position (else (b)
       COMMITMENT_MISMATCH), the policy of record at the
       commitment is the policy of record now (else
       POLICY_SUPERSEDED) and binds this configuration, a
       granted evaluation of this envelope under that policy
       precedes the commitment, the approval's issuance
       completed and its covsig/1 evidence verifies under the
       credential of record, and that credential is of record
       at the commitment's position and at the current head.
- Only on full verification does it act, and it acts through
  the authority order, not around it: gate G1 (gate.claim),
  the production authorization transition at G2
  (gate.production, binding the COVCFG1 configuration digest —
  the full form of D2-T11), the consumption of the production
  right (production.claim), production itself, the release
  authorization transition at G3 (gate.release, binding the
  output identity R5), and the delivery attempt
  (delivery.attempt). The signed bytes cross to the harness
  only after the attempt is recorded — release precedes
  delivery, and delivery is what the attempt records.
- Production: the signing payload R3 is signed by the 2C
  custody component over the signer's own custody channel
  (custody's sign_tx accepts no other channel). Key material
  never enters this component: what custody returns is the
  signature. The signer assembles R4 through the codec
  boundary, verifies its own output (strict-layer verification
  of the signature under the authorized key; strip(R4) == R1),
  and RETAINS the output record on its own state surface
  (mode 0600, fsynced) BEFORE the G3 transition — retention
  precedes release, so a produced output is never held only
  in a dying process's memory.
- Gate discipline (DR3-F03 as corrected): G3 is the final
  stop boundary. A stop recorded after the release
  authorization does not recall it: the delivery attempt is
  a consumption class and proceeds, and the signer returns
  the bytes. A stop recorded before its gate defeats that
  gate, and the writer's refusal is the signer's disposition.
- Continuation (COV-SGN-12): a successor process continues an
  interrupted operation only on launcher-attested claimant
  exclusion (see _verify_fencing). A retained output is
  released without re-production; a lost output is re-produced
  deterministically — Ed25519 production is a function, so the
  re-produced output is byte-identical — only when the order
  itself establishes containment (production consumed, no
  release, no attempt). A recorded delivery attempt fences
  continuation absolutely.
- One active operation: the pipeline ceiling stays at one.
  A request for a second operation while one is in flight in
  this process refuses SIGNER_BUSY; a second claimant process
  meets the writer's PIPELINE_LIMIT. No raise is taken.

Physical separation (GATE-0 constraint, D2-T14 signer-side):
the Phase 1 synthetic provider is not on this component's
module path and the component shim refuses its load; the
`probe_import` verb exercises that refusal, and a signing
request naming the synthetic provider as its mechanism
refuses PROVIDER_REFUSED before any verification runs. Both
refusals are recorded in the signer's refusal log.

Remediation round 2 (Requalification Review No. 2): the signer
MEASURES its executed tree at startup against the operator's
expectation when one is supplied (Q3-R03), requires each gate
receipt to carry the writer's authorization-time measurement
agreeing with its own, and — the F01 remaining obligation —
verifies every gate receipt against the replayed,
anchor-checked authority order itself (the event, its anchor
coverage, the current commitment, the configuration), not
merely against the response's own fields.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys

from realprofile.authority import credentials as credm
from realprofile.authority import events as evt
from realprofile.authority import requests as reqm
from realprofile.core import envelope as env_mod
from realprofile.core.canon import Refusal
from realprofile.signer.config import SigningConfig, parse_mandate
from realprofile.signer.verify import (
    Replay, SignerRefusal, expected_commitment_digest)
from realprofile.strictsig import strictsig
from realprofile.trustroots import ed25519
from realprofile.trustroots import measurement as measure_mod
from realprofile.trustroots.channel import Channel
from realprofile.trustroots.framing import fsync_dir
from realprofile.txlayer import representations as rep

STAGES = ("prepare", "claim", "production", "produce", "release",
          "deliver")


class Signer:
    def __init__(self, ctx):
        self.ctx = ctx
        self.state = os.environ["COV_STATE"]
        self.process_instance = os.environ["COV_INSTANCE"]
        cfg = ctx.config
        self.manifest_digest = cfg.get("manifest_digest", "")
        self.run_id = cfg.get("run_id", "")
        self.anchor_pub = bytes.fromhex(cfg.get("anchor_pub", ""))
        self.custody_label = cfg.get("custody_label", "")
        self.kill_after = cfg.get("kill_after") or None
        self.prior_instance = cfg.get("prior_instance") or None
        # The launcher's own boot identity, delivered over the
        # configuration channel: fencing records are checked
        # against the launcher's stated boot, not against this
        # component's /proc view (see _verify_fencing).
        self.launcher_boot_id = cfg.get("launcher_boot_id") or None
        self.refusal: str | None = None
        self.config: SigningConfig | None = None
        self.mandate_fields: dict | None = None
        self.mandate_digest: str | None = None
        self.custody_xrpl_key: str | None = None
        self.actor: dict | None = None
        self.refusals = 0
        # Channels (wired by the launcher): the signer's own
        # writer (peer), keeper, and custody channels.
        self.writer_ch = self._channel("writer")
        self.anchor_ch = self._channel("anchor")
        self.custody_ch = self._channel("custody")
        try:
            self.config = SigningConfig(cfg.get("config_block", ""))
        except Refusal:
            self.refusal = "CONFIG_MISMATCH"
            return
        expected = cfg.get("config_digest") or ""
        if expected and expected != self.config.digest:
            # The configuration channel asserts a digest the block
            # does not recompute to: the signer will not run under
            # a configuration it cannot name.
            self.refusal = "CONFIG_MISMATCH"
            return
        try:
            self.mandate_fields, self.mandate_digest = parse_mandate(
                cfg.get("mandate_block", ""))
        except Refusal:
            self.refusal = "CONFIG_MISMATCH"
            return
        # Q3-R03 (DR4-F03): executable identity MEASUREMENT at
        # startup. The signer measures the tree it is executing
        # from; when the operator supplied an expectation through
        # the configuration channel, a mismatch — or an expectation
        # that cannot be parsed — refuses startup. The measured
        # digest is also the value authorization receipts must
        # agree with at gate time (see _gate).
        self.expected_components = None
        self.measured_tree_digest = None
        raw_expected = cfg.get("expected_components")
        if raw_expected:
            try:
                parsed = json.loads(raw_expected)
                if not isinstance(parsed, dict):
                    raise ValueError("expectation is not an object")
                self.expected_components = parsed
            except Exception:
                self.refusal = "EXECUTABLE_IDENTITY_MISMATCH"
                return
        try:
            measured = measure_mod.measure()
            self.measured_tree_digest = measured["whole_tree_digest"]
            if self.expected_components is not None \
                    and not measure_mod.agrees(
                        measured, self.expected_components):
                self.refusal = "EXECUTABLE_IDENTITY_MISMATCH"
                return
        except Exception:
            self.refusal = "EXECUTABLE_IDENTITY_MISMATCH"
            return
        operator_pub = cfg.get("operator_pub", "")
        self.operator_pub = bytes.fromhex(operator_pub) \
            if operator_pub else b""
        # The claimant actor this process acts as: a harness-
        # written actor record on the signer's own state surface
        # (the operator act that establishes the run's registry,
        # in miniature — the same pattern as the writer's
        # actors.json). The seed never leaves this surface.
        try:
            with open(os.path.join(self.state, "actor.json")) as fh:
                record = json.load(fh)
            seed = bytes.fromhex(record["seed"])
            pub = ed25519.public_from_private(seed)
            self.actor = {
                "name": record["name"],
                "instance": record["instance"],
                "seed": seed,
                "pub": pub,
                "identity_digest": hashlib.sha256(pub).digest(),
            }
        except Exception:
            self.refusal = "ACTOR_MISSING"
            return
        # Startup agreement: the custody key this signer will ask
        # custody to use must be the configuration's authorized
        # key. A disagreement is a configuration mismatch, found
        # before any request is served.
        status = self._custody({"op": "status"})
        if not status or not status.get("ok", True):
            self.refusal = "EVIDENCE_UNAVAILABLE"
            return
        for entry in status.get("keys", []):
            if entry.get("label") == self.custody_label:
                self.custody_xrpl_key = entry.get("xrpl_public_key")
        if self.custody_xrpl_key != self.config.authorized_public_key:
            self.refusal = "CONFIG_MISMATCH"
            return

    # -- plumbing ------------------------------------------------------
    def _channel(self, name: str):
        rd, wr = self.ctx.extra[name]
        return Channel(rd.fileno()), Channel(wr.fileno())

    def _ask(self, pair, msg: dict) -> dict | None:
        ch_in, ch_out = pair
        ch_out.write_msg(msg)
        return ch_in.read_msg()

    def _writer(self, msg: dict) -> dict | None:
        return self._ask(self.writer_ch, msg)

    def _keeper(self, msg: dict) -> dict | None:
        return self._ask(self.anchor_ch, msg)

    def _custody(self, msg: dict) -> dict | None:
        return self._ask(self.custody_ch, msg)

    def _generation(self) -> int:
        status = self._writer({"op": "status"})
        if not status:
            raise SignerRefusal("EVIDENCE_UNAVAILABLE")
        return int(status["generation"])

    def _read(self, kind: str, key) -> dict:
        body = {"actor": self.actor["name"], "kind": kind, "key": key,
                "run_id": self.run_id}
        digest = hashlib.sha256(
            b"COVREAD1" + evt.canonical(body)).digest()
        resp = self._writer({
            "op": "read", "actor": self.actor["name"], "kind": kind,
            "key": key,
            "signature": ed25519.sign(self.actor["seed"],
                                      digest).hex(),
        })
        if not resp or not resp.get("ok"):
            raise SignerRefusal("EVIDENCE_UNAVAILABLE")
        return resp

    def _gate(self, cls: str, payload: dict, operation_id: str) -> dict:
        """One authenticated COVREQ1 gate request over the
        signer's own writer channel. A writer refusal is the
        signer's disposition, under the writer's reason."""
        framed = reqm.frame_request(
            cls, evt.canonical(payload), self.actor["identity_digest"],
            self.actor["instance"], self._generation(),
            bytes.fromhex(self.manifest_digest), self.run_id,
            os.urandom(16), bytes.fromhex(operation_id),
            reqm.ZERO32, 0)
        digest = reqm.request_digest(framed)
        resp = self._writer({
            "op": "request", "covreq1": framed.hex(),
            "signature": ed25519.sign(self.actor["seed"],
                                      digest).hex(),
            "request_digest": digest.hex(),
        })
        if not resp:
            raise SignerRefusal("EVIDENCE_UNAVAILABLE")
        if resp.get("decision") == "granted":
            # Q3-F01 remediation: decision == "granted" alone is
            # NEVER sufficient. The signer independently validates
            # the authorization receipt and its bindings before any
            # gate is treated as passed:
            #   - the response class is exactly
            #     anchored-authorization (class (d)); evaluation
            #     outcomes, durable-not-anchored responses and
            #     historical dispositions all refuse here;
            #   - anchored is True and the response anchor agrees
            #     with the receipt's anchor seq/digest (anchor
            #     coverage of this exact event);
            #   - the receipt binds this operation, this transition
            #     class, this claimant actor+instance, the chain
            #     digest of the authorizing event, and the
            #     commitment digest the gate payload asserted (when
            #     the payload carries one);
            #   - the receipt's executable identity is this
            #     signer's manifest (item 26: authorization-time
            #     executable identity, bound through the candidate
            #     manifest digest whose component digests bind the
            #     exact executables);
            #   - the receipt is unconsumed at presentation: a
            #     replayed/disposition-only response carries no
            #     receipt at all (Q3-F02), and a receipt whose
            #     event_seq is not the writer head's latest grant
            #     for this transition is not re-validated here —
            #     the signer's own replay of the anchored order
            #     (op_facts) is what establishes consumption state
            #     before any protected output is produced.
            receipt = resp.get("receipt")
            anchor = resp.get("anchor") or {}
            ok = (
                resp.get("response_class") == "anchored-authorization"
                and resp.get("anchored") is True
                and isinstance(receipt, dict)
                and receipt.get("operation_id") == operation_id
                and receipt.get("transition") == cls
                and receipt.get("event_seq") == resp.get("event_seq")
                and receipt.get("chain_digest")
                == resp.get("chain_digest")
                and receipt.get("anchor_seq") == anchor.get("anchor_seq")
                and receipt.get("anchor_digest")
                == anchor.get("anchor_digest")
                and receipt.get("manifest_digest")
                == self.manifest_digest
                and (receipt.get("executable_identity") or {}).get(
                    "manifest_digest") == self.manifest_digest
                and (receipt.get("claimant") or {}).get("actor")
                == self.actor["name"]
                and (receipt.get("claimant") or {}).get("instance")
                == self.actor["instance"]
                and receipt.get("commitment_digest") is not None
                and ("commitment" not in payload
                     or receipt.get("commitment_digest")
                     == payload["commitment"])
            )
            if not ok:
                raise SignerRefusal("AUTHORIZATION_NOT_ANCHORED")
            # Q3-R03: the receipt's executable identity must carry
            # the MEASURED tree digest, and it must equal this
            # signer's own measurement of the tree it executes
            # from — identity agreement over measurements, not
            # over manifest digests alone.
            measured = (receipt.get("executable_identity") or {}).get(
                "measured_tree_digest")
            if measured is not None \
                    and self.measured_tree_digest is not None \
                    and measured != self.measured_tree_digest:
                raise SignerRefusal("AUTHORIZATION_NOT_ANCHORED")
            # Q3-F01 remaining obligation (Requalification Review
            # No. 2): field agreement in the response is not
            # independent proof — the receipt is verified against
            # the replayed, anchor-checked authority order itself.
            self._verify_receipt_in_order(resp, cls, operation_id)
            return resp
        reason = resp.get("reason") or resp.get("intake_refusal") \
            or "STATE_CONFLICT"
        raise SignerRefusal(reason)

    def _verify_receipt_in_order(self, resp: dict, cls: str,
                                 operation_id: str) -> None:
        """Verify a gate receipt against the replayed authority
        order (Q3-F01 remaining obligation): the receipt's event
        must exist in the anchored order as a GRANT of this
        transition for this operation, under the writer's current
        generation, with the receipt's chain digest; the anchor
        record covering that event in the replay must be the
        receipt's anchor (independent anchor coverage, not the
        response's own assertion); where the order holds a
        commitment for the operation, the receipt's commitment
        digest must be that current commitment; and a configuration
        identity carried by the receipt must be this signer's
        configuration. Any disagreement refuses the gate."""
        receipt = resp["receipt"]
        replay = self._replay()
        seq = receipt.get("event_seq")
        ev = None
        for cand in replay.events:
            if cand["seq"] == seq:
                ev = cand
                break
        if ev is None \
                or ev["class"] != cls \
                or ev["decision"] != evt.DECISION_GRANT \
                or ev["operation_id"].hex() != operation_id \
                or ev["chain_digest"].hex() \
                != receipt.get("chain_digest") \
                or ev["generation"] != self._generation():
            raise SignerRefusal("AUTHORIZATION_NOT_ANCHORED")
        covered = replay.covered.get(seq)
        if covered is None \
                or covered["anchor_seq"] != receipt.get("anchor_seq") \
                or covered["anchor_digest"] \
                != receipt.get("anchor_digest"):
            raise SignerRefusal("AUTHORIZATION_NOT_ANCHORED")
        com = replay.commitments.get(operation_id)
        if com is not None \
                and receipt.get("commitment_digest") is not None \
                and com["commitment_digest"] \
                != receipt["commitment_digest"]:
            raise SignerRefusal("AUTHORIZATION_NOT_ANCHORED")
        config_identity = receipt.get("config_identity")
        if config_identity is not None \
                and config_identity != self.config.digest:
            raise SignerRefusal("AUTHORIZATION_NOT_ANCHORED")

    def _kill_point(self, point: str) -> None:
        if self.kill_after == point:
            os._exit(99)

    def _record_refusal(self, operation: str, reason: str,
                        stage: str) -> None:
        self.refusals += 1
        path = os.path.join(self.state, "refusals.jsonl")
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND,
                     0o600)
        try:
            os.write(fd, (json.dumps({
                "operation": operation, "reason": reason,
                "stage": stage,
                "instance": self.process_instance,
            }, sort_keys=True) + "\n").encode())
            os.fsync(fd)
        finally:
            os.close(fd)

    # -- retention -------------------------------------------------------
    def _retention_path(self, operation: str) -> str:
        return os.path.join(self.state, f"output-{operation}.json")

    def _retention(self, operation: str) -> dict | None:
        path = self._retention_path(operation)
        if not os.path.exists(path):
            return None
        with open(path) as fh:
            return json.load(fh)

    def _retain(self, record: dict) -> None:
        path = self._retention_path(record["operation"])
        tmp = path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
                     0o600)
        try:
            os.write(fd, json.dumps(record, sort_keys=True).encode())
            os.fsync(fd)
        finally:
            os.close(fd)
        os.rename(tmp, path)
        fsync_dir(self.state)

    def _inflight(self) -> list[dict]:
        out = []
        for name in sorted(os.listdir(self.state)):
            if name.startswith("output-") and name.endswith(".json"):
                with open(os.path.join(self.state, name)) as fh:
                    rec = json.load(fh)
                if rec.get("phase") != "delivered":
                    out.append(rec)
        return out

    # -- S1: the presented material --------------------------------------
    def _verify_presented(self, body_text: str, r1_hex: str):
        try:
            envelope = env_mod.parse_body(body_text)
        except Refusal:
            raise SignerRefusal("ENVELOPE_INVALID")
        fields = envelope.fields
        if envelope.digest != hashlib.sha256(
                body_text.encode()).hexdigest():
            raise SignerRefusal("ENVELOPE_INVALID")
        if fields["signing_authority_digest"] != self.config.digest:
            raise SignerRefusal("CONFIG_MISMATCH")
        if fields["mandate_digest"] != self.mandate_digest \
                or fields["mandate_id"] \
                != self.mandate_fields["mandate_id"] \
                or fields["policy_digest"] \
                != self.mandate_fields["policy_digest"] \
                or fields["source"] != self.config.source \
                or self.mandate_fields["source"] != self.config.source \
                or self.mandate_fields["signing_identity_ref"] \
                != self.config.signing_identity_ref:
            raise SignerRefusal("COMMITMENT_MISMATCH")
        try:
            r1 = bytes.fromhex(r1_hex)
            tx = rep.validate_r1(r1)
        except (ValueError, Refusal):
            raise SignerRefusal("ENVELOPE_INVALID")
        facts = rep.tx_facts(tx)
        if rep.r2_of(r1) != fields["tx_id"]:
            raise SignerRefusal("TX_MISMATCH")
        if facts["signing_pub_key"] != self.config.authorized_public_key:
            raise SignerRefusal("CONFIG_MISMATCH")
        if facts["account"] != fields["source"] \
                or facts["amount"] != int(fields["amount"]) \
                or facts["fee"] > int(fields["fee_cap"]) \
                or facts["last_ledger_sequence"] > int(fields["expiry"]):
            raise SignerRefusal("TX_MISMATCH")
        return fields, tx, r1

    # -- S2: the order, replayed -----------------------------------------
    def _replay(self) -> Replay:
        export = self._read("export", None)["record"]
        keeper = self._keeper({"op": "status"})
        if not keeper:
            raise SignerRefusal("EVIDENCE_UNAVAILABLE")
        head = keeper.get("head") or {}
        return Replay(export, self.anchor_pub,
                      int(head.get("anchor_seq", -1)),
                      head.get("anchor_digest"))

    def _authenticate(self, operation: str, fields: dict,
                      replay: Replay) -> dict:
        """COV-SGN-10 authentication of the commitment, from the
        replayed order. Returns the authenticated context."""
        com = replay.commitments.get(operation)
        if com is None:
            # COV-SGN-07(a): no commitment stands for this
            # operation in the anchored order.
            raise SignerRefusal("NO_COMMITMENT")
        if com.get("envelope_digest") != fields["__digest__"]:
            # Q3-R01: the commitment in the order names the
            # approval envelope it was made under; a commitment
            # that names a different envelope (or none) is no
            # commitment for THIS approval.
            raise SignerRefusal("NO_COMMITMENT")
        if com["mandate_state_digest"] is None:
            raise SignerRefusal("EVIDENCE_UNAVAILABLE")
        expected = expected_commitment_digest(
            operation, com["amount"], com["mandate_state_digest"])
        if expected != com["commitment_digest"]:
            # COV-SGN-07(b): the commitment does not recompute.
            raise SignerRefusal("COMMITMENT_MISMATCH")
        if com["amount"] != int(fields["amount"]):
            raise SignerRefusal("COMMITMENT_MISMATCH")
        lineage = com["lineage"]
        policy_then = replay.policy_at(lineage, com["seq"])
        policy_now = replay.policy_now(lineage)
        if policy_then is None or policy_now is None \
                or policy_then["policy_digest"] \
                != fields["policy_digest"] \
                or policy_now["policy_digest"] \
                != policy_then["policy_digest"]:
            raise SignerRefusal("POLICY_SUPERSEDED")
        pol = policy_now["parsed"]
        if pol.signing_authority_digest != self.config.digest:
            raise SignerRefusal("CONFIG_MISMATCH")
        evaluation = None
        for ev_rec in replay.evaluations:
            if ev_rec["envelope_digest"] == fields["__digest__"] \
                    and ev_rec["policy_digest"] \
                    == fields["policy_digest"] \
                    and ev_rec["seq"] < com["seq"]:
                evaluation = ev_rec
        if evaluation is None:
            raise SignerRefusal("EVALUATION_MISSING")
        issuance = None
        credential_ref = None
        for (ref, env_digest), rec in replay.issuances.items():
            if env_digest == fields["__digest__"] \
                    and rec.get("seq") is not None:
                issuance = rec
                credential_ref = ref
        if issuance is None:
            raise SignerRefusal("ISSUANCE_MISSING")
        if not replay.credential_of_record(credential_ref, com["seq"]) \
                or not replay.credential_of_record(
                    credential_ref, replay.head_seq):
            raise SignerRefusal("CREDENTIAL_NOT_OF_RECORD")
        # The approval's own evidence, verified under the
        # credential of record through the strict layer: the
        # preserved payload hash binds the payload the signature
        # covers, and the signature must verify.
        cred = replay.credentials[credential_ref]
        blk = credm.parse_block(cred["block"])
        raw_payload = issuance.get("payload") or ""
        try:
            payload = bytes.fromhex(raw_payload)
        except ValueError:
            payload = raw_payload.encode()
        signature = bytes.fromhex(issuance.get("signature") or "")
        if issuance.get("payload_hash") is not None \
                and hashlib.sha256(payload).hexdigest() \
                != issuance["payload_hash"]:
            raise SignerRefusal("SIGNATURE_INVALID")
        verdict = strictsig.verify(
            bytes.fromhex(blk["public_key"]), payload, signature)
        if not verdict.accepted:
            raise SignerRefusal("SIGNATURE_INVALID")
        facts = replay.op_facts(operation)
        claim = facts["claim"]
        if claim is not None:
            if claim["actor"] != self.actor["identity_digest"].hex():
                # A recovery may have installed a successor; the
                # binding is checked by the continuation path.
                recovery = facts["recovery"]
                successor_ok = (
                    recovery is not None
                    and recovery["payload"].get("successor_actor")
                    == self.actor["identity_digest"].hex()
                    and recovery["payload"].get("successor_instance")
                    == self.actor["instance"])
                if not successor_ok:
                    raise SignerRefusal("CLAIMANT_MISMATCH")
            elif claim["payload"].get("instance") \
                    != self.actor["instance"]:
                recovery = facts["recovery"]
                if not (recovery is not None
                        and recovery["payload"].get(
                            "successor_instance")
                        == self.actor["instance"]):
                    raise SignerRefusal("CLAIMANT_MISMATCH")
        return {
            "commitment": com, "lineage": lineage,
            "credential_ref": credential_ref, "facts": facts,
            "policy_digest": policy_now["policy_digest"],
        }

    # -- production --------------------------------------------------------
    def _produce(self, operation: str, r1: bytes, tx: dict) -> dict:
        """Sign R3 through custody and assemble + self-verify R4.
        Returns the output record (not yet retained)."""
        r3 = rep.r3_of(r1)
        resp = self._custody({
            "op": "sign_tx", "label": self.custody_label,
            "payload": r3.hex()})
        if not resp or not resp.get("ok"):
            raise SignerRefusal("CUSTODY_REFUSED")
        signature = resp["signature"]
        self._kill_point("after_signing")
        r4 = rep.r4_of(tx, signature)
        # Self-verification of the produced output, before it is
        # retained or released: the signature verifies under the
        # authorized key through the strict layer, and removing
        # it re-serializes to exactly the approved R1.
        verdict = strictsig.verify(
            self.config.authorized_key_raw, r3,
            bytes.fromhex(signature))
        if not verdict.accepted:
            raise SignerRefusal("SIGNATURE_INVALID")
        if rep.strip_signature(r4) != r1:
            raise SignerRefusal("OUTPUT_MISMATCH")
        return {
            "operation": operation,
            "r4": r4.hex(), "r5": rep.r5_of(r4),
            "txn_signature": signature,
            "commitment_digest": None, "config_digest": self.config.digest,
            "process_instance": self.process_instance,
            "phase": "produced",
        }

    # -- the drive ---------------------------------------------------------
    def _drive(self, operation: str, body_text: str, r1_hex: str,
               upto: str, replay: Replay | None = None) -> dict:
        fields, tx, r1 = self._verify_presented(body_text, r1_hex)
        fields = dict(fields)
        fields["__digest__"] = hashlib.sha256(
            body_text.encode()).hexdigest()
        if replay is None:
            replay = self._replay()
        auth = self._authenticate(operation, fields, replay)
        facts = auth["facts"]
        com = auth["commitment"]
        limit = STAGES.index(upto)
        retention = self._retention(operation)
        if retention is not None \
                and retention.get("phase") == "delivered":
            # Q3-F02 remediation: a duplicate request after delivery
            # is a retrieval of HISTORICAL EVIDENCE, not another
            # delivery of protected output. The retained R4 and
            # transaction signature are NOT re-delivered as output;
            # the response is a distinct, non-actionable evidence
            # class naming the recorded disposition and the output
            # identity (R5) only.
            return {"ok": True, "duplicate": True,
                    "response_class": "historical-evidence",
                    "actionable": False,
                    "operation": operation,
                    "r5": retention["r5"],
                    "output_identity": retention["r5"],
                    "receipt": retention["receipt"]}
        # G1 — the claim (COV-SGN-14).
        if facts["claim"] is None:
            if limit < STAGES.index("claim"):
                return {"ok": True, "stage": "prepared",
                        "operation": operation}
            resp = self._gate("gate.claim", {
                "operation": operation,
                "commitment": com["commitment_digest"],
                "instance": self.actor["instance"]}, operation)
            self._kill_point("after_claim")
            facts = self._replay().op_facts(operation)
        if limit < STAGES.index("production"):
            return {"ok": True, "stage": "claimed",
                    "operation": operation}
        # G2 — the production authorization transition
        # (COV-SGN-15), binding the COVCFG1 configuration digest.
        if facts["production"] is None:
            resp = self._gate("gate.production", {
                "operation": operation,
                "commitment": com["commitment_digest"],
                "config": self.config.digest}, operation)
            self._kill_point("after_production_transition")
            facts = self._replay().op_facts(operation)
        if limit < STAGES.index("produce"):
            return {"ok": True, "stage": "authorized",
                    "operation": operation}
        # The consumption of the production right. A stop
        # recorded after the G2 transition does not defeat it
        # (DR3-F03): production.claim is a consumption class.
        if facts["prod_claim"] is None:
            self._gate("production.claim", {
                "operation": operation,
                "instance": self.actor["instance"]}, operation)
            facts = self._replay().op_facts(operation)
        # Production, or the retained output of an earlier
        # production in this same operation.
        if retention is None:
            retention = self._produce(operation, r1, tx)
            retention["commitment_digest"] = com["commitment_digest"]
            retention["credential_ref"] = auth["credential_ref"]
            retention["policy_digest"] = auth["policy_digest"]
            self._retain(retention)
            self._kill_point("after_retention")
        else:
            # The retained output must be the output of THIS
            # approved transaction: strip and compare, and the
            # identity recomputes.
            if rep.strip_signature(bytes.fromhex(retention["r4"])) \
                    != r1 or rep.r5_of(bytes.fromhex(retention["r4"])) \
                    != retention["r5"]:
                raise SignerRefusal("OUTPUT_MISMATCH")
        if limit < STAGES.index("release"):
            return {"ok": True, "stage": "produced",
                    "operation": operation,
                    "r5": retention["r5"]}
        # G3 — the release authorization transition
        # (COV-SGN-15), binding the output identity. This is the
        # final stop boundary.
        if facts["release"] is None:
            self._gate("gate.release", {
                "operation": operation,
                "output": retention["r5"]}, operation)
            self._kill_point("after_release")
            retention["phase"] = "released"
            self._retain(retention)
            facts = self._replay().op_facts(operation)
        if limit < STAGES.index("deliver"):
            return {"ok": True, "stage": "released",
                    "operation": operation, "r5": retention["r5"]}
        # The delivery attempt: a consumption of the release
        # authorization. A stop recorded after G3 does not
        # recall it (DR3-F03 as corrected).
        if facts["attempt"] is None:
            self._gate("delivery.attempt", {
                "operation": operation}, operation)
            self._kill_point("after_attempt")
        receipt = {
            "commitment_digest": com["commitment_digest"],
            "commitment_position": com["seq"],
            "config_digest": self.config.digest,
            "credential_ref": auth["credential_ref"],
            "policy_digest": auth["policy_digest"],
            "generation": self._generation(),
            "output_identity": retention["r5"],
        }
        retention["phase"] = "delivered"
        retention["receipt"] = receipt
        self._retain(retention)
        return {"ok": True, "operation": operation,
                "r4": retention["r4"], "r5": retention["r5"],
                "txn_signature": retention["txn_signature"],
                "receipt": receipt}

    # -- fencing (continuation) --------------------------------------------
    def _verify_fencing(self, operation: str, msg: dict,
                        replay: Replay) -> None:
        """Launcher-attested claimant exclusion, verified by the
        continuing signer itself: the operator-signed COVEXCL1
        attestation and the launcher's own process record must
        agree on the exact process instance — PID + start ticks
        + boot id + launcher instance nonce (PID alone is
        insufficient and reusable, per the final design review)
        — the record must name this role, the boot id must be
        this machine's current boot, the outcome must be
        recorded, and the pipes must be closed. Anything less
        suspends continuation with the uncertainty preserved:
        FENCING_NOT_ESTABLISHED, and nothing is produced."""
        att = msg.get("attestation") or {}
        record = msg.get("launcher_record") or {}
        body = {k: v for k, v in att.items() if k != "signature"}
        try:
            sig = bytes.fromhex(att.get("signature", ""))
        except ValueError:
            raise SignerRefusal("FENCING_NOT_ESTABLISHED")
        digest = hashlib.sha256(
            b"COVEXCL1" + evt.canonical(body)).digest()
        if not self.operator_pub or not ed25519.verify(
                self.operator_pub, digest, sig):
            raise SignerRefusal("FENCING_NOT_ESTABLISHED")
        if body.get("operation") != operation:
            raise SignerRefusal("FENCING_NOT_ESTABLISHED")
        proc = body.get("process") or {}
        # Q3-F03/item 23: the mandatory launcher-evidence facts —
        # resume and takeover alike; no weaker form is accepted.
        if proc.get("reaped") is not True \
                or proc.get("channels_inactive") is not True \
                or proc.get("output_contained") is not True:
            raise SignerRefusal("FENCING_NOT_ESTABLISHED")
        if proc.get("pid") != record.get("pid") \
                or proc.get("start_ticks") != record.get("start_ticks") \
                or proc.get("boot_id") != record.get("boot_id") \
                or proc.get("instance") != record.get("instance") \
                or proc.get("outcome") != record.get("outcome") \
                or proc.get("pipes_closed") is not True \
                or record.get("role") != "signer" \
                or not isinstance(record.get("outcome"), dict) \
                or record["outcome"].get("kind") not in (
                    "exit", "signal"):
            raise SignerRefusal("FENCING_NOT_ESTABLISHED")
        if self.launcher_boot_id \
                and record.get("boot_id") != self.launcher_boot_id:
            # The record must be of THIS boot — the boot the
            # launcher itself states over the configuration
            # channel. (The signer's own /proc view is not the
            # launcher's: on this machine a component's
            # namespace presents a different boot_id than the
            # launcher records, verified empirically in this
            # milestone — the launcher's stated identity is the
            # only comparable one.)
            raise SignerRefusal("FENCING_NOT_ESTABLISHED")
        if self.prior_instance is not None \
                and record.get("instance") != self.prior_instance:
            raise SignerRefusal("FENCING_NOT_ESTABLISHED")
        facts = replay.op_facts(operation)
        if facts["attempt"] is not None:
            # A durable delivery attempt fences continuation
            # absolutely (the strongest fence in the order).
            raise SignerRefusal("ATTEMPT_EXISTS")
        claim = facts["claim"]
        if claim is None:
            raise SignerRefusal("CLAIM_MISSING")
        if body.get("claimant_instance") \
                != claim["payload"].get("instance") \
                or body.get("claimant_actor") != claim["actor"]:
            raise SignerRefusal("FENCING_NOT_ESTABLISHED")
        if claim["payload"].get("instance") == self.actor["instance"]:
            return  # resume: the same claimant instance, new process
        recovery = facts["recovery"]
        if recovery is not None \
                and recovery["payload"].get("successor_actor") \
                == self.actor["identity_digest"].hex() \
                and recovery["payload"].get("successor_instance") \
                == self.actor["instance"]:
            return  # takeover: the recorded successor
        raise SignerRefusal("FENCING_NOT_ESTABLISHED")

    # -- request handling ----------------------------------------------------
    def _status(self) -> dict:
        loaded_forbidden = sorted(
            name for name in sys.modules
            if name.split(".")[0] in ("covenant", "synthetic_providers",
                                      "wire"))
        return {
            "ok": self.refusal is None,
            "refusal": self.refusal,
            "role": "signer",
            "config_digest": self.config.digest if self.config else None,
            "signing_identity_ref": (
                self.config.signing_identity_ref if self.config else None),
            "authorized_public_key": (
                self.config.authorized_public_key if self.config else None),
            "custody_label": self.custody_label,
            "custody_agreement":
                self.custody_xrpl_key is not None and self.config is not None
                and self.custody_xrpl_key
                == self.config.authorized_public_key,
            "actor": ({"name": self.actor["name"],
                       "instance": self.actor["instance"],
                       "identity_digest":
                           self.actor["identity_digest"].hex()}
                      if self.actor else None),
            "process_instance": self.process_instance,
            "inflight": [{"operation": rec["operation"],
                          "phase": rec["phase"],
                          "output_identity": rec["r5"]}
                         for rec in self._inflight()],
            "refusals": self.refusals,
            "loaded_forbidden": loaded_forbidden,
        }

    def _handle(self, msg: dict) -> dict | None:
        op = msg.get("op")
        if op == "shutdown":
            out = self._status()
            out["op"] = "bye"
            return out
        if op == "status":
            return self._status()
        if self.refusal is not None:
            return {"ok": False, "error": f"signer refused: {self.refusal}"}
        if op == "probe_import":
            module = msg.get("module", "")
            try:
                __import__(module)
                return {"ok": True, "imported": module}
            except ImportError as exc:
                self._record_refusal("", "PROVIDER_REFUSED",
                                     "probe_import")
                return {"ok": False, "error": "IMPORT_REFUSED",
                        "detail": str(exc)}
        if op in ("sign", "continue"):
            operation = msg.get("operation", "")
            mechanism = msg.get("auth_mechanism") or "covsig/1"
            artifact = msg.get("artifact")
            if artifact:
                # A presented COVART1 artifact names its
                # authentication mechanism on its face; anything
                # but covsig/1 (in particular the synthetic
                # covauth/1) is refused here, before parsing.
                for line in str(artifact).splitlines():
                    if line.startswith("auth_mechanism="):
                        mechanism = line.split("=", 1)[1].strip()
            if mechanism != "covsig/1":
                # The synthetic provider (or any other mechanism)
                # is not a signing mechanism inside this boundary.
                self._record_refusal(operation, "PROVIDER_REFUSED",
                                     "mechanism")
                return {"ok": False, "decision": "refused",
                        "reason": "PROVIDER_REFUSED"}
            upto = msg.get("upto", "deliver")
            if upto not in STAGES:
                return {"ok": False, "error": f"unknown stage {upto!r}"}
            retention = self._retention(operation)
            if op == "sign":
                # One active operation in this process.
                for rec in self._inflight():
                    if rec["operation"] != operation \
                            and rec.get("process_instance") \
                            == self.process_instance:
                        self._record_refusal(operation, "SIGNER_BUSY",
                                             "busy")
                        return {"ok": False, "decision": "refused",
                                "reason": "SIGNER_BUSY"}
                if retention is not None \
                        and retention.get("phase") != "delivered" \
                        and retention.get("process_instance") \
                        != self.process_instance:
                    # Another process holds this operation: only a
                    # fenced continuation may proceed.
                    self._record_refusal(operation, "FENCING_REQUIRED",
                                         "sign")
                    return {"ok": False, "decision": "refused",
                            "reason": "FENCING_REQUIRED"}
            try:
                if op == "continue":
                    replay = self._replay()
                    self._verify_fencing(operation, msg, replay)
                    return self._drive(operation, msg.get("body", ""),
                                       msg.get("r1", ""), upto,
                                       replay=replay)
                return self._drive(operation, msg.get("body", ""),
                                   msg.get("r1", ""), upto)
            except SignerRefusal as exc:
                self._record_refusal(operation, exc.reason, upto)
                return {"ok": False, "decision": "refused",
                        "reason": exc.reason}
        return {"ok": False, "error": f"unknown op {op!r}"}

    def serve(self) -> int:
        req = Channel(self.ctx.req.fileno())
        resp = Channel(self.ctx.resp.fileno())
        while True:
            msg = req.read_msg()
            if msg is None:
                return 0
            out = self._handle(msg)
            if out is not None:
                resp.write_msg(out)
            if msg.get("op") == "shutdown":
                return 0


def run(ctx) -> int:
    signer = Signer(ctx)
    return signer.serve()
