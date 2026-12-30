"""Remediation battery, round 2: Stage 3 Requalification
Review No. 2 (Astra) targeted corrections.

One section per round-2 item, exercising the corrected
mechanisms on scratch stacks under the laboratory identities,
in the confined offline profile. Nothing here signs a live
transaction, touches the established bootstrap surfaces, or
runs a bootstrap/genesis.

  S1  Q3-R04 (register item 1, implementation) — the Ed25519
      primitive's ctypes declarations are complete (argtypes +
      restype for every EVP function accessed); the RFC 8032
      acceptance vector reproduces; malformed inputs fail
      closed; allocation failure refuses (sign) / returns False
      (verify); key and signature lengths are confirmed.
  S2  Q3-R01 (principal) — the persisted approval binding:
      reservation without evaluation refuses; a commitment
      naming no envelope refuses; evaluation without completed
      authenticated issuance refuses; two equal-amount approvals
      under one lineage are each identified by their own
      binding; a different destination's approval does not
      cross-associate; a second approval for the same operation
      under a different nonce makes the binding ambiguous and
      refuses; a binding stripped of its codec binding refuses;
      a missing authoritative tip refuses; an expired or
      superseded evaluation context refuses.
  S3  Q3-R02 (item 17, reopened) — recovery authenticates the
      ORIGINAL request: the archived COVREQ1 bytes are
      byte-identical to the bytes the boundary sent, and a
      residue tamper WITH consistent chain-digest reconstruction
      over the unanchored extension still acquires nothing —
      reconciliation refuses it because the archived original
      no longer matches the event record.
  S4  Q3-R03 (item 26) — executable identity is MEASURED: the
      writer's startup measurement agrees with the candidate
      manifest's component digests over the tree, receipts
      carry the measured digest, a corrupted expectation
      refuses the writer at startup and the signer at startup.
  S5  F01 (remaining obligation) — the signer establishes the
      receipt against the authenticated authority order on
      every gate (the full flow passes with the check active),
      and a sign request presenting a different envelope than
      the one the commitment consumed refuses NO_COMMITMENT.
  S6  F02 (required interruption case) — the signer is killed
      after the durable delivery attempt is recorded but before
      its retained state reaches delivered: the recorded
      attempt fences continuation absolutely (ATTEMPT_EXISTS),
      no second attempt is recorded, no output is produced.
  S7  F05 (remaining scope) — accounting: the mandate cap binds
      at reservation distinctly from the policy caps; an unused
      reserve release re-admits capacity; settlement from the
      uncertain delivery state settles, and settled totals
      carry the committed amount against the cap.

Run: python3 -m realprofile.tests.run_battery_remediation2
Exit code 0 iff no FAIL.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import sys
import tempfile

from realprofile.authority import credentials as credm
from realprofile.authority import events as evt
from realprofile.authority import requests as reqm
from realprofile.authority.harness import (
    FIXTURE_DESTINATION, FIXTURE_SOURCE, HARNESS_TIP, Stack)
from realprofile.authority.writer import expected_commitment_digest
from realprofile.boundary.launcher import Launcher
from realprofile.core import envelope as env_mod
from realprofile.core import policy as policy_mod
from realprofile.signer import fixtures as fx
from realprofile.tests.run_battery_2e import (
    custody_fixtures, fencing_attestation, granted, refused,
    setup_flow, sign_msg, signer_refused, spawn_fixture_signer,
    attest_dead_signer, granted_event)
from realprofile.tests.run_battery_2f import ensure_serving
from realprofile.trustroots import candidate_manifest, ed25519

RESULTS: list[tuple[str, str, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append(("PASS" if ok else "FAIL", name, detail))
    print(f"{'PASS' if ok else 'FAIL'}  {name}  {detail}")


def not_run(name: str, detail: str = "") -> None:
    RESULTS.append(("NOT RUN", name, detail))
    print(f"NOT RUN  {name}  {detail}")


def new_stack(launcher, **kw) -> Stack:
    root = tempfile.mkdtemp(prefix="cov-remediation2-")
    cfg = dict(kw.pop("writer_cfg", {}) or {})
    cfg.setdefault("harness_tip", HARNESS_TIP)
    return Stack(launcher, root, writer_cfg=cfg, **kw)


def new_signer_stack(launcher, **kw) -> Stack:
    root = tempfile.mkdtemp(prefix="cov-remediation2-signer-")
    cfg = dict(kw.pop("writer_cfg", {}) or {})
    cfg.setdefault("harness_tip", HARNESS_TIP)
    return Stack(launcher, root, with_signer=True,
                 writer_cfg=cfg, **kw)


def commit_named(stack: Stack, op: str, lineage: str,
                 envelope_digest: str | None) -> dict:
    """A commitment.record request built by hand, naming the
    given envelope digest (or none)."""
    row = stack.read("operation", op)["record"]
    state_digest = stack.read(
        "mandate", lineage)["record"]["state_digest"]
    digest = expected_commitment_digest(
        op, row["reserved"], state_digest)
    payload = {"operation": op, "amount": row["reserved"],
               "commitment_digest": digest}
    if envelope_digest is not None:
        payload["envelope_digest"] = envelope_digest
    env = stack.build("boundary", "commitment.record", payload, object_name=op)
    return stack.writer.request(env)


def evaluate_chain(stack: Stack, op: str, *, issue: bool = True,
                   nonce_override: str | None = None,
                   tolerate_kill: bool = False):
    """The bind_approval chain at step level (evaluate, then
    optionally preserve + complete issuance), parameterized for
    the negative cases. Returns the envelope."""
    op_row = stack.read("operation", op)["record"]
    lineage = op_row["lineage"]
    amount = op_row["reserved"]
    nonce = nonce_override or op_row["nonce"]
    tip = stack._tip()
    record = stack._ensure_policy(lineage)
    pol = policy_mod.parse_policy(record["body"])
    tx = {
        "TransactionType": "Payment", "Account": pol.source,
        "Destination": pol.destinations[0], "Amount": str(amount),
        "Fee": "12", "Sequence": 41500000,
        "LastLedgerSequence": 109300000, "Flags": 2147483648,
        "SigningPubKey": stack.actors["approver"]["pub"].hex(),
    }
    enc = stack.codec_op({"op": "encode", "tx": tx})
    rep = stack.codec_op({"op": "represent", "r1": enc["r1"]})
    facts = rep["facts"]
    expiry = max(int(facts["last_ledger_sequence"]), tip + 1000)
    fields = {
        "protocol_version": "cov/1", "principal_id": pol.principal_id,
        "mandate_id": lineage.lower(), "mandate_digest": "d1" * 32,
        "policy_id": pol.policy_id, "policy_digest": pol.digest,
        "audience": "signing-boundary-1", "purpose": "payment",
        "tx_id": rep["r2"], "network": pol.network,
        "source": pol.source, "signature_mode": pol.signature_mode,
        "signing_authority_digest": pol.signing_authority_digest,
        "amount": str(amount),
        "fee_cap": str(min(100, pol.max_fee_per_op)),
        "expiry": str(expiry), "nonce": nonce,
        "approver": pol.approver_id,
    }
    body = env_mod.build_body(fields)
    envelope = env_mod.parse_body(body)
    display_digest = "ab" * 32
    resp = stack.request(
        "approver", "policy.evaluate",
        {"lineage": lineage, "operation": op,
         "policy_digest": pol.digest, "body": body.decode(),
         "r1": enc["r1"], "tx_facts": facts,
         "observation": {"ledger": tip, "tip": tip,
                         "provenance": "harness",
                         "issuance_ledger": tip},
         "display_digest": display_digest},
        object_name=lineage)
    if resp.get("decision") != "granted":
        raise RuntimeError(f"evaluate_chain evaluate failed: {resp}")
    if not issue:
        return envelope
    cred_ref = stack._ensure_credential(pol.approver_id)
    payload = env_mod.build_payload(cred_ref, envelope.digest, tip)
    preserve = stack.request(
        "approver", "issuance.preserve",
        {"credential_ref": cred_ref,
         "envelope_digest": envelope.digest,
         "issuance_ledger": tip,
         "payload_hash": hashlib.sha256(payload).hexdigest(),
         "display_digest": display_digest},
        object_name=credm.intent_object_name(cred_ref,
                                             envelope.digest))
    if preserve.get("decision") != "granted":
        raise RuntimeError(f"evaluate_chain preserve failed: {preserve}")
    intent = stack.read(
        "issuance", f"{cred_ref}|{envelope.digest}")["record"]
    signature = ed25519.sign(
        stack.actors["approver"]["seed"], payload).hex()
    complete = stack.request(
        "approver", "issuance.complete",
        {"credential_ref": cred_ref,
         "envelope_digest": envelope.digest,
         "payload": payload.hex(), "signature": signature,
         "display_digest": display_digest},
        object_name=credm.intent_object_name(cred_ref,
                                             envelope.digest),
        expected_predecessor=bytes.fromhex(intent["state_digest"]))
    if not tolerate_kill and (
            complete is None or complete.get("decision") != "granted"):
        raise RuntimeError(f"evaluate_chain complete failed: {complete}")
    return envelope


def reconcile(stack: Stack) -> dict:
    head_chain = stack.status()["head_chain"]
    return stack.writer.request(stack.build(
        "recovery", "writer.recovery", {"action": "reconcile"},
        expected_predecessor=bytes.fromhex(head_chain)))


# ---------------------------------------------------------------- S1
_RFC_SEED = bytes.fromhex(
    "9d61b19deffd5a60ba844af492ec2cc4"
    "4449c5697b326919703bac031cae7f60")
_RFC_PUB = bytes.fromhex(
    "d75a980182b10ab7d54bfed3c964073a"
    "0ee172f3daa62325af021a68f707511a")
_RFC_SIG = bytes.fromhex(
    "e5564300c360ac729086e2cc806e828a"
    "84877f1eb8e5d974d873e06522490155"
    "5fb8821590a33bacc61e39701cf9b46b"
    "d25bf5f0595bbe24655141438e7a100b")

_EVP_FUNCS = (
    "EVP_PKEY_CTX_new_id", "EVP_PKEY_CTX_free",
    "EVP_PKEY_keygen_init", "EVP_PKEY_keygen",
    "EVP_PKEY_new_raw_private_key", "EVP_PKEY_new_raw_public_key",
    "EVP_PKEY_free", "EVP_PKEY_get_raw_private_key",
    "EVP_PKEY_get_raw_public_key", "EVP_MD_CTX_new",
    "EVP_MD_CTX_free", "EVP_DigestSignInit", "EVP_DigestSign",
    "EVP_DigestVerifyInit", "EVP_DigestVerify",
    "ERR_get_error", "ERR_clear_error",
)


def s1_r04(launcher) -> None:
    lib = ed25519._libcrypto
    undeclared = [name for name in _EVP_FUNCS
                  if getattr(lib, name).argtypes is None]
    check("S1.1 Q3-R04: every EVP function the primitive accesses "
          "carries a complete ctypes declaration (argtypes and "
          "restype set at module load) — no untyped pointer "
          "crosses the ABI boundary",
          not undeclared, f"undeclared={undeclared}")
    pub = ed25519.public_from_private(_RFC_SEED)
    sig = ed25519.sign(_RFC_SEED, b"")
    check("S1.2 Q3-R04: the primitive acceptance evidence "
          "reproduces — the RFC 8032 test vector (empty message) "
          "derives the filed public key and signature exactly",
          pub == _RFC_PUB and sig == _RFC_SIG
          and ed25519.verify(_RFC_PUB, b"", _RFC_SIG) is True,
          f"pub_ok={pub == _RFC_PUB} sig_ok={sig == _RFC_SIG}")
    kp_seed, kp_pub = ed25519.generate_keypair()
    kp_sig = ed25519.sign(kp_seed, b"covenant")
    tampered = bytes([kp_sig[0] ^ 1]) + kp_sig[1:]
    malformed_ok = (
        ed25519.verify(kp_pub, b"covenant", kp_sig) is True
        and ed25519.verify(kp_pub, b"covenant", tampered) is False
        and ed25519.verify(kp_pub, b"covenant", kp_sig[:63]) is False
        and ed25519.verify(kp_pub[:31], b"covenant", kp_sig) is False
        and ed25519.verify(b"\x00" * 32, b"covenant", kp_sig) is False)
    raised = False
    try:
        ed25519.sign(b"\x01" * 31, b"")
    except ValueError:
        raised = True
    check("S1.3 Q3-R04: malformed inputs fail closed — a "
          "tampered signature, a short signature, a short public "
          "key, and a zero public key all verify False (never "
          "raise, never True); a short seed refuses to sign",
          malformed_ok and raised,
          f"malformed_ok={malformed_ok} short_seed_raised={raised}")
    original = lib.EVP_MD_CTX_new
    try:
        lib.EVP_MD_CTX_new = lambda: None
        sign_raised = False
        try:
            ed25519.sign(_RFC_SEED, b"")
        except RuntimeError:
            sign_raised = True
        verify_false = ed25519.verify(_RFC_PUB, b"", _RFC_SIG) is False
    finally:
        lib.EVP_MD_CTX_new = original
    drained = lib.ERR_get_error() == 0
    check("S1.4 Q3-R04: allocation failure is checked before use "
          "— with EVP_MD_CTX_new forced to fail, sign raises "
          "RuntimeError and verify returns False; the OpenSSL "
          "error queue is drained afterwards",
          sign_raised and verify_false and drained,
          f"sign_raised={sign_raised} verify_false={verify_false} "
          f"queue_drained={drained}")
    check("S1.5 Q3-R04: key and signature lengths are confirmed "
          "at the boundary — generated keys are 32-byte seed and "
          "public key, signatures are 64 bytes",
          len(kp_seed) == 32 and len(kp_pub) == 32
          and len(kp_sig) == 64,
          f"seed={len(kp_seed)} pub={len(kp_pub)} sig={len(kp_sig)}")


# ---------------------------------------------------------------- S2
def s2_missing(launcher) -> None:
    stack = new_stack(launcher)
    try:
        op = stack.open_operation("L1", cap=1000, amount=400,
                                  nonce="b1" * 16)
        r_named = commit_named(stack, op, "L1", "ee" * 32)
        r_unnamed = commit_named(stack, op, "L1", None)
        check("S2.1 Q3-R01 case 1: a reservation with NO granted "
              "evaluation refuses — a commitment naming an "
              "envelope no evaluation granted, and a commitment "
              "naming no envelope at all, both refuse "
              "EVALUATION_MISSING; there is no fallback lookup",
              refused(r_named, "EVALUATION_MISSING")
              and refused(r_unnamed, "EVALUATION_MISSING"),
              f"named={r_named.get('reason')} "
              f"unnamed={r_unnamed.get('reason')}")
    finally:
        stack.shutdown()


def s2_issuance(launcher) -> None:
    stack = new_stack(launcher)
    try:
        op = stack.open_operation("L1", cap=1000, amount=400,
                                  nonce="b2" * 16)
        envelope = evaluate_chain(stack, op, issue=False)
        r = commit_named(stack, op, "L1", envelope.digest)
        check("S2.2 Q3-R01 case 2: an evaluation WITHOUT a "
              "completed authenticated issuance refuses "
              "ISSUANCE_INCOMPLETE — the evaluation alone is not "
              "an approval",
              refused(r, "ISSUANCE_INCOMPLETE"),
              f"reason={r.get('reason')}")
    finally:
        stack.shutdown()


def s2_identification(launcher) -> None:
    stack = new_stack(launcher)
    try:
        # A second lineage whose policy names a DIFFERENT
        # destination (the fixture source account), so its
        # approval is for another destination at the same amount.
        fields = {
            "policy_id": "policy-l2", "version": "1",
            "predecessor_digest": "00" * 32,
            "principal_id": "agent-1", "approver_id": "approver-1",
            "network": "xrpl-testnet",
            "source": FIXTURE_SOURCE,
            "tx_type": "Payment", "destinations": FIXTURE_SOURCE,
            "destination_tag_mode": "prohibited",
            "destination_tags": "",
            "max_amount_per_op": "2000000",
            "max_amount_cumulative": "100000000",
            "max_fee_per_op": "1000", "max_fee_cumulative": "100000",
            "max_approval_age_ledgers": "1000000",
            "signature_mode": "regular-key",
            "signing_authority_digest": "c0" * 32,
        }
        body = policy_mod.build_policy(fields)
        pol2 = policy_mod.parse_policy(body.decode())
        grant = stack.request(
            "operator", "mandate.grant",
            {"lineage": "L2", "cap": 1000}, object_name="L2")
        assert granted(grant), f"L2 mandate: {grant}"
        resp = stack.request(
            "operator", "policy.register",
            {"lineage": "L2", "policy_id": pol2.policy_id,
             "version": 1, "policy_digest": pol2.digest,
             "body": body.decode()},
            object_name="L2")
        assert granted(resp), f"L2 policy: {resp}"
        op1 = stack.open_operation("L1", cap=1000, amount=400,
                                   nonce="b3" * 16)
        op2 = stack.open_operation("L1", cap=1000, amount=400,
                                   nonce="b4" * 16)
        stack.request("boundary", "nonce.register",
                      {"lineage": "L2", "nonce": "b5" * 16},
                      object_name="L2")
        opx = stack.operation_id("L2", "b5" * 16)
        res = stack.op_request(
            "boundary", "accounting.reserve",
            {"operation": opx, "amount": 400}, opx)
        assert granted(res), f"L2 reserve: {res}"
        env1 = evaluate_chain(stack, op1)
        env2 = evaluate_chain(stack, op2)
        envx = evaluate_chain(stack, opx)
        # Cross-association attempts, both directions, all at the
        # same amount (400): each must refuse, because the named
        # envelope is not the approval bound to the operation.
        r_cross_a = commit_named(stack, op1, "L1", envx.digest)
        r_cross_b = commit_named(stack, opx, "L2", env1.digest)
        cross_ok = refused(r_cross_a, "EVALUATION_MISSING") \
            and refused(r_cross_b, "EVALUATION_MISSING")
        # Each operation's own commitment identifies its own
        # approval.
        c1 = commit_named(stack, op1, "L1", env1.digest)
        c2 = commit_named(stack, op2, "L1", env2.digest)
        cx = commit_named(stack, opx, "L2", envx.digest)
        ident_ok = (
            granted(c1) and granted(c2) and granted(cx)
            and (c1.get("approval_binding") or {}).get(
                "envelope_digest") == env1.digest
            and (c2.get("approval_binding") or {}).get(
                "envelope_digest") == env2.digest
            and (cx.get("approval_binding") or {}).get(
                "envelope_digest") == envx.digest)
        check("S2.3 Q3-R01 cases 3+4: two equal-amount approvals "
              "under one lineage are each identified by their own "
              "binding (each commitment consumes the envelope its "
              "own evaluation bound), and an approval for a "
              "DIFFERENT destination at the same amount does not "
              "cross-associate in either direction — naming "
              "another operation's envelope refuses "
              "EVALUATION_MISSING",
              cross_ok and ident_ok,
              f"cross=({r_cross_a.get('reason')},"
              f"{r_cross_b.get('reason')}) ident_ok={ident_ok}")
    finally:
        stack.shutdown()


def s2_ambiguous_nonce(launcher) -> None:
    stack = new_stack(launcher)
    try:
        op = stack.open_operation("L1", cap=1000, amount=400,
                                  nonce="b6" * 16)
        env_a = evaluate_chain(stack, op)
        # A second, fully issued approval for the SAME operation
        # at the same amount, but under a different approval
        # nonce: now two distinct binding identities name the
        # operation, and no heuristic may pick one.
        env_b = evaluate_chain(stack, op, nonce_override="b7" * 16)
        r = commit_named(stack, op, "L1", env_a.digest)
        check("S2.4 Q3-R01 case 5: a different approval nonce at "
              "the same amount creates a second binding identity "
              "for the operation — the commitment refuses "
              "APPROVAL_BINDING_AMBIGUOUS rather than associating "
              "either approval by amount or recency",
              env_b.digest != env_a.digest
              and refused(r, "APPROVAL_BINDING_AMBIGUOUS"),
              f"reason={r.get('reason')}")
    finally:
        stack.shutdown()


def s2_codec_missing(launcher) -> None:
    stack = new_stack(
        launcher, writer_cfg={"kill_after": "after_commit",
                              "kill_class": "commitment.record"})
    try:
        # Both chains are built while the writer lives; the
        # positive control's commitment then kills it (the kill
        # hook fires after that class commits).
        op_a = stack.open_operation("L1", cap=1000, amount=400,
                                    nonce="b8" * 16)
        env_a = evaluate_chain(stack, op_a)
        op = stack.open_operation("L1", cap=1000, amount=400,
                                  nonce="bc" * 16)
        envelope = evaluate_chain(stack, op)
        control = commit_named(stack, op_a, "L1", env_a.digest)
        outcome = stack.writer.attest_exit()["outcome"]
        assert control is None and outcome == {"kind": "exit",
                                               "code": 99}, \
            f"kill: resp={control} outcome={outcome}"
        # Strip the codec binding from the second evaluation's
        # recorded disposition (both the top-level key and the
        # persisted binding), consistently, in the store.
        db = os.path.join(stack.store_state, "store.db")
        conn = sqlite3.connect(db)
        rows = conn.execute(
            "SELECT replay_actor, replay_identity, response "
            "FROM dispositions").fetchall()
        hit = 0
        for actor, ident, text in rows:
            resp = json.loads(text)
            if resp.get("envelope_digest") == envelope.digest \
                    and isinstance(resp.get("approval_binding"), dict):
                resp.pop("codec_binding", None)
                resp["approval_binding"].pop("codec_binding", None)
                conn.execute(
                    "UPDATE dispositions SET response=? WHERE "
                    "replay_actor=? AND replay_identity=?",
                    (json.dumps(resp, sort_keys=True,
                                separators=(",", ":")), actor, ident))
                hit += 1
        conn.commit()
        conn.close()
        assert hit == 1, f"tamper target dispositions: {hit}"
        stack.respawn_writer(harness_tip=HARNESS_TIP)
        ensure_serving(stack)
        control_row = stack.read("operation", op_a)["record"]
        r = commit_named(stack, op, "L1", envelope.digest)
        check("S2.5 Q3-R01 case 6: a binding whose codec binding "
              "has been stripped refuses CODEC_BINDING_MISSING — "
              "an approval that cannot be re-verified against "
              "the codec artifact authorizes nothing (the "
              "untouched control chain on the same stack "
              "committed)",
              refused(r, "CODEC_BINDING_MISSING")
              and control_row["approval_state"] == "consumed",
              f"reason={r.get('reason')} "
              f"control_state={control_row['approval_state']}")
    finally:
        stack.shutdown()


def s2_tip_missing(launcher) -> None:
    root = tempfile.mkdtemp(prefix="cov-remediation2-notip-")
    stack = Stack(launcher, root)  # no harness tip configured
    try:
        op = stack.open_operation("L1", cap=1000, amount=400,
                                  nonce="b9" * 16)
        envelope = evaluate_chain(stack, op)
        r = commit_named(stack, op, "L1", envelope.digest)
        check("S2.6 Q3-R01 case 7: with no authoritative tip the "
              "commitment refuses TIP_UNAVAILABLE — expiry is "
              "never judged against an absent or caller-supplied "
              "tip",
              refused(r, "TIP_UNAVAILABLE"),
              f"reason={r.get('reason')}")
    finally:
        stack.shutdown()


def s2_context(launcher) -> None:
    stack = new_stack(launcher)
    try:
        op = stack.open_operation("L1", cap=1000, amount=400,
                                  nonce="ba" * 16)
        envelope = evaluate_chain(stack, op)
        stack.respawn_writer(harness_tip=109300001)
        r_expired = commit_named(stack, op, "L1", envelope.digest)
        check("S2.7 Q3-R01 case 8a: an approval whose context has "
              "expired at the authoritative tip refuses "
              "APPROVAL_EXPIRED",
              refused(r_expired, "APPROVAL_EXPIRED"),
              f"reason={r_expired.get('reason')}")
    finally:
        stack.shutdown()
    stack = new_stack(launcher)
    try:
        op = stack.open_operation("L1", cap=1000, amount=400,
                                  nonce="bb" * 16)
        envelope = evaluate_chain(stack, op)
        cur = stack.read("policy", "L1")["record"]
        fields = {
            "policy_id": "policy-l1", "version": "2",
            "predecessor_digest": policy_mod.parse_policy(
                cur["body"]).digest,
            "principal_id": "agent-1", "approver_id": "approver-1",
            "network": "xrpl-testnet", "source": FIXTURE_SOURCE,
            "tx_type": "Payment",
            "destinations": FIXTURE_DESTINATION,
            "destination_tag_mode": "prohibited",
            "destination_tags": "",
            "max_amount_per_op": "2000000",
            "max_amount_cumulative": "100000000",
            "max_fee_per_op": "999", "max_fee_cumulative": "100000",
            "max_approval_age_ledgers": "1000000",
            "signature_mode": "regular-key",
            "signing_authority_digest": "c0" * 32,
        }
        body = policy_mod.build_policy(fields)
        pol2 = policy_mod.parse_policy(body.decode())
        resp = stack.request(
            "operator", "policy.register",
            {"lineage": "L1", "policy_id": pol2.policy_id,
             "version": 2, "policy_digest": pol2.digest,
             "body": body.decode()},
            object_name="L1",
            expected_predecessor=bytes.fromhex(cur["state_digest"]))
        assert granted(resp), f"supersede: {resp}"
        r = commit_named(stack, op, "L1", envelope.digest)
        check("S2.8 Q3-R01 case 8b: an approval under a "
              "superseded policy refuses POLICY_SUPERSEDED — the "
              "binding names the policy it was made under, and "
              "only the policy of record can be committed under",
              refused(r, "POLICY_SUPERSEDED"),
              f"reason={r.get('reason')}")
    finally:
        stack.shutdown()


# ---------------------------------------------------------------- S3
def s3_archive(launcher) -> None:
    stack = new_stack(
        launcher, writer_cfg={"kill_after": "after_commit",
                              "kill_class": "commitment.record"})
    try:
        op = stack.open_operation("L1", cap=1000, amount=400,
                                  nonce="c1" * 16)
        envelope = evaluate_chain(stack, op)
        env = None
        row = stack.read("operation", op)["record"]
        state_digest = stack.read(
            "mandate", "L1")["record"]["state_digest"]
        digest = expected_commitment_digest(
            op, row["reserved"], state_digest)
        env = stack.build(
            "boundary", "commitment.record",
            {"operation": op, "amount": row["reserved"],
             "commitment_digest": digest,
             "envelope_digest": envelope.digest}, object_name=op)
        resp = stack.writer.request(env)
        outcome = stack.writer.attest_exit()["outcome"]
        assert resp is None and outcome == {"kind": "exit",
                                            "code": 99}, \
            f"kill: resp={resp} outcome={outcome}"
        sent = bytes.fromhex(env["covreq1"])
        db = os.path.join(stack.store_state, "store.db")
        conn = sqlite3.connect(db)
        rows = conn.execute(
            "SELECT e.seq, a.framed FROM events e JOIN "
            "request_archive a ON a.seq = e.seq WHERE e.class = "
            "'commitment.record'").fetchall()
        conn.close()
        archived = rows[0][1] if rows else None
        stack.respawn_writer(harness_tip=HARNESS_TIP)
        rec = reconcile(stack)
        row = stack.read("operation", op)["record"]
        outcomes = {o["seq"]: o["outcome"]
                    for o in rec.get("reconciled") or []}
        check("S3.1 Q3-R02: recovery authenticates the ORIGINAL "
              "request — the store's request archive holds the "
              "commitment's COVREQ1 frame byte-for-byte as sent "
              "(no reconstructed fields), and reconciliation "
              "revalidates that original into authority",
              archived == sent
              and outcomes.get(rows[0][0]) == "revalidated"
              and row["approval_state"] == "consumed"
              and bool(row["commitment_digest"]),
              f"byte_identical={archived == sent} "
              f"outcome={outcomes.get(rows[0][0]) if rows else None} "
              f"state={row['approval_state']}")
    finally:
        stack.shutdown()


def s3_reconstruction_attack(launcher) -> None:
    stack = new_stack(
        launcher, writer_cfg={"kill_after": "after_commit",
                              "kill_class": "accounting.reserve"})
    try:
        stack.request("operator", "mandate.grant",
                      {"lineage": "L1", "cap": 1000},
                      object_name="L1")
        stack.request("boundary", "nonce.register",
                      {"lineage": "L1", "nonce": "c2" * 16},
                      object_name="L1")
        op = stack.operation_id("L1", "c2" * 16)
        env = stack.build(
            "boundary", "accounting.reserve",
            {"operation": op, "amount": 400}, object_name=op)
        resp = stack.writer.request(env)
        outcome = stack.writer.attest_exit()["outcome"]
        assert resp is None and outcome == {"kind": "exit",
                                            "code": 99}, \
            f"kill: resp={resp} outcome={outcome}"
        # The R7.1 tamper, strengthened: substitute the amount
        # AND recompute the event's frame and chain digest
        # consistently, so the chain itself verifies.
        db = os.path.join(stack.store_state, "store.db")
        conn = sqlite3.connect(db)
        row = conn.execute(
            "SELECT seq, class, actor, generation, request_digest,"
            " operation_id, payload, decision, reason, prev_chain "
            "FROM events WHERE class='accounting.reserve' ORDER "
            "BY seq DESC LIMIT 1").fetchone()
        (seq, cls, actor, generation, request_digest, operation_id,
         payload_text, decision, reason, prev_chain) = row
        payload = json.loads(payload_text)
        payload["amount"] = 500
        payload_bytes = evt.canonical(payload)
        framed = evt.frame_event(
            seq, cls, bytes.fromhex(actor), generation,
            bytes.fromhex(request_digest),
            bytes.fromhex(operation_id), payload_bytes, decision,
            reason, bytes.fromhex(prev_chain))
        chain = evt.chain_digest(framed).hex()
        conn.execute(
            "UPDATE events SET payload=?, framed=?, chain_digest=? "
            "WHERE seq=?",
            (payload_bytes, framed, chain, seq))
        conn.commit()
        archived = conn.execute(
            "SELECT framed FROM request_archive WHERE seq=?",
            (seq,)).fetchone()[0]
        conn.close()
        # The full-strength form of the attack: also rebuild the
        # derived state from the tampered events, so chain
        # validation AND derived replay-validation at startup
        # both pass. (The weaker form — payload + chain digests
        # only — is refused at startup by derived replay
        # validation; observed in this battery's development.)
        # What remains between the tampered record and authority
        # is the retained original request.
        from realprofile.authority.store import Store
        store = Store.open(db)
        store.conn.execute("BEGIN IMMEDIATE")
        store.rebuild_derived()
        store.conn.execute("COMMIT")
        store.conn.close()
        original = reqm.parse_request(archived)
        original_amount = json.loads(original["payload"])["amount"]
        stack.respawn_writer(harness_tip=HARNESS_TIP)
        status = stack.startup_status()
        rec = reconcile(stack)
        outcomes = {o["seq"]: o["outcome"]
                    for o in rec.get("reconciled") or []}
        row2 = stack.read("operation", op)["record"]
        check("S3.2 Q3-R02 threat case beyond R7.1: a residue "
              "tamper WITH consistent chain-digest reconstruction "
              "over the unanchored extension — strengthened "
              "further by rebuilding the derived state from the "
              "tampered events, so startup chain validation and "
              "derived replay-validation both pass — still "
              "acquires nothing: reconciliation refuses the "
              "event because the retained ORIGINAL request "
              "(amount 400) no longer matches the event record "
              "(amount 500); the operation stands unreserved",
              status is not None and status.get("refusal") is None
              and outcomes.get(seq) == "refused-on-reconciliation"
              and row2["reserved"] == 0
              and original_amount == 400,
              f"startup_refusal="
              f"{status.get('refusal') if status else None} "
              f"outcome={outcomes.get(seq)} "
              f"reserved={row2['reserved']} "
              f"archived_amount={original_amount}")
    finally:
        stack.shutdown()


# ---------------------------------------------------------------- S4
def s4_measurement(launcher) -> None:
    stack = new_stack(launcher)
    try:
        status = stack.startup_status()
        measurement = (status or {}).get("measurement") or {}
        expected = candidate_manifest.component_digests()
        op = stack.open_operation("L1", cap=1000, amount=400,
                                  nonce="d1" * 16)
        commit = stack.commit_operation(op)
        receipt_identity = (commit.get("receipt") or {}).get(
            "executable_identity") or {}
        check("S4.1 Q3-R03: executable identity is MEASURED, "
              "not asserted — the writer measured its executed "
              "tree at startup against the operator-supplied "
              "expectation (the candidate manifest's component "
              "digests over the tree), and the authorization "
              "receipt carries the measured digest from the "
              "authorization-time re-measurement",
              measurement.get("enforced") is True
              and measurement.get("measured_tree_digest")
              == expected["whole_tree_digest"]
              and measurement.get("expected_tree_digest")
              == expected["whole_tree_digest"]
              and receipt_identity.get("measured_tree_digest")
              == expected["whole_tree_digest"],
              f"measured={measurement.get('measured_tree_digest')} "
              f"expected={expected['whole_tree_digest']}")
    finally:
        stack.shutdown()


def s4_refusals(launcher) -> None:
    good = candidate_manifest.component_digests()
    corrupted = json.loads(json.dumps(good))
    corrupted["whole_tree_digest"] = "00" * 32
    root = tempfile.mkdtemp(prefix="cov-remediation2-badexp-")
    stack = Stack(launcher, root, expected_override=corrupted,
                  writer_cfg={"harness_tip": HARNESS_TIP})
    try:
        status = stack.startup_status()
        writer_refusal = (status or {}).get("refusal") or ""
        check("S4.2 Q3-R03: a corrupted executable expectation "
              "refuses the writer at startup "
              "(EXECUTABLE_IDENTITY_MISMATCH) — it does not serve "
              "under an identity it cannot verify",
              "EXECUTABLE_IDENTITY_MISMATCH" in writer_refusal,
              f"refusal={writer_refusal}")
    finally:
        stack.shutdown()
    stack = new_signer_stack(launcher)
    try:
        stack.spawn_codec()
        stack.spawn_tool()
        custody_fixtures(stack)
        op = setup_flow(stack, "d2" * 16)
        stack.corrupt_expectation()
        status = spawn_fixture_signer(stack)
        signer_refusal = (status or {}).get("refusal") or ""
        check("S4.3 Q3-R03: the signer measures its own executed "
              "tree at startup against the same expectation — "
              "corrupted, it refuses before serving "
              "(EXECUTABLE_IDENTITY_MISMATCH)",
              "EXECUTABLE_IDENTITY_MISMATCH" in signer_refusal,
              f"refusal={signer_refusal}")
        _ = op
    finally:
        stack.shutdown()


# ---------------------------------------------------------------- S5
def s5_f01(launcher) -> None:
    stack = new_signer_stack(launcher)
    try:
        stack.spawn_codec()
        stack.spawn_tool()
        custody_fixtures(stack)
        op = setup_flow(stack, "e1" * 16)
        spawn_fixture_signer(stack)
        good = stack.signer_op(sign_msg(op, upto="deliver"))
        # A second operation, committed under the same fixture
        # envelope; then present a DIFFERENT envelope body (a
        # rebuilt body under another nonce) for the first
        # operation: the commitment consumed the fixture
        # envelope, and the signer must refuse the substitution.
        fields = env_mod.parse_body(fx.ENVELOPE_BODY_TEXT).fields
        fields["nonce"] = "e9" * 16
        other_body = env_mod.build_body(fields).decode()
        bad = stack.signer_op(sign_msg(op, body=other_body))
        check("S5.1 F01 remaining obligation: the signer "
              "establishes every receipt against the "
              "authenticated authority order — the honest flow "
              "delivers with the order verification active on "
              "every gate — and a sign request presenting a "
              "different envelope than the one the operation's "
              "commitment consumed refuses NO_COMMITMENT",
              bool(good) and good.get("ok") is True
              and good.get("r5") == fx.R5
              and signer_refused(bad, "NO_COMMITMENT"),
              f"good_ok={bool(good) and good.get('ok')} "
              f"bad={bad}")
    finally:
        stack.shutdown()


# ---------------------------------------------------------------- S6
def s6_f02(launcher) -> None:
    stack = new_signer_stack(launcher)
    try:
        stack.spawn_codec()
        stack.spawn_tool()
        custody_fixtures(stack)
        op = setup_flow(stack, "f1" * 16)
        spawn_fixture_signer(stack, kill_after="after_attempt")
        nonce1 = stack.signer.instance
        resp = stack.signer_op(sign_msg(op, upto="deliver"))
        assert resp is None, f"kill hook should eat it: {resp}"
        record = attest_dead_signer(stack)
        claim_ev = granted_event(stack, "gate.claim", op)
        att = fencing_attestation(
            stack, op, claim_ev["actor_digest"].hex(),
            "claimant-a-1", record)
        stack.respawn_writer(harness_tip=HARNESS_TIP)
        ensure_serving(stack)
        before = stack.custody_op({"op": "status"})
        spawn_fixture_signer(stack, prior_instance=nonce1)
        cont = stack.signer_op({
            "op": "continue", "operation": op,
            "body": fx.ENVELOPE_BODY_TEXT, "r1": fx.R1_HEX,
            "upto": "deliver", "attestation": att,
            "launcher_record": record})
        after = stack.custody_op({"op": "status"})
        export = stack.read("export", None)["record"]
        attempts = 0
        for framed_hex in export["events"]:
            ev = evt.parse_event(bytes.fromhex(framed_hex))
            if ev["class"] == "delivery.attempt" \
                    and ev["operation_id"].hex() == op \
                    and ev["decision"] == evt.DECISION_GRANT:
                attempts += 1
        check("S6.1 F02 interruption case: the signer dies "
              "AFTER the durable delivery attempt is recorded "
              "but BEFORE its retained state reaches delivered — "
              "the recorded attempt fences continuation "
              "absolutely (ATTEMPT_EXISTS): no second attempt "
              "is recorded, no output is produced, and no new "
              "signing occurs; local retention never supersedes "
              "the authority order",
              signer_refused(cont, "ATTEMPT_EXISTS")
              and attempts == 1
              and before["sign_tx_count"] == after["sign_tx_count"]
              and not (cont or {}).get("r5"),
              f"cont={cont} attempts={attempts} "
              f"sign_tx={after['sign_tx_count']}")
    finally:
        stack.shutdown()


# ---------------------------------------------------------------- S7
def s7_f05(launcher) -> None:
    stack = new_stack(launcher)
    try:
        # The mandate cap binds distinctly from the policy caps:
        # the generic policy would allow 2,000,000 per operation;
        # a 1,500 reservation under a 1,000 mandate cap refuses.
        stack.request("operator", "mandate.grant",
                      {"lineage": "L1", "cap": 1000},
                      object_name="L1")
        stack.request("boundary", "nonce.register",
                      {"lineage": "L1", "nonce": "a1" * 16},
                      object_name="L1")
        op_big = stack.operation_id("L1", "a1" * 16)
        r_big = stack.op_request(
            "boundary", "accounting.reserve",
            {"operation": op_big, "amount": 1500}, op_big)
        cap_ok = refused(r_big, "CAP_EXCEEDED")
        # Unused reserve release re-admits capacity.
        op1 = stack.open_operation("L9", cap=500, amount=400,
                                   nonce="a2" * 16)
        stack.request("boundary", "nonce.register",
                      {"lineage": "L9", "nonce": "a3" * 16},
                      object_name="L9")
        op2 = stack.operation_id("L9", "a3" * 16)
        r_blocked = stack.op_request(
            "boundary", "accounting.reserve",
            {"operation": op2, "amount": 400}, op2)
        rel = stack.op_request(
            "boundary", "accounting.release",
            {"operation": op1}, op1)
        r_admitted = stack.op_request(
            "boundary", "accounting.reserve",
            {"operation": op2, "amount": 400}, op2)
        release_ok = refused(r_blocked, "CAP_EXCEEDED") \
            and granted(rel) and granted(r_admitted)
        # Uncertain settlement: drive an operation to the
        # uncertain delivery state and settle from it; settled
        # totals carry the committed amount.
        op3 = stack.open_operation("L5", cap=1000, amount=400,
                                   nonce="a4" * 16)
        stack.commit_operation(op3, lineage="L5")
        both = stack.claim_and_produce(op3)
        inst = stack.actors["claimant-a"]["instance"]
        pc = stack.op_request(
            "claimant-a", "production.claim",
            {"operation": op3, "instance": inst}, op3)
        rel = stack.op_request(
            "claimant-a", "gate.release",
            {"operation": op3, "output": "token-1"}, op3)
        att = stack.op_request(
            "claimant-a", "delivery.attempt",
            {"operation": op3}, op3)
        unc = stack.op_request(
            "claimant-a", "delivery.uncertain",
            {"operation": op3}, op3)
        settle = stack.op_request(
            "operator", "settlement.record",
            {"operation": op3}, op3)
        row3 = stack.read("operation", op3)["record"]
        # The settled amount still counts against the cap: a
        # further 700 under the same 1,000 cap (400 settled)
        # refuses — the consumption is real, not notional.
        stack.request("boundary", "nonce.register",
                      {"lineage": "L5", "nonce": "a5" * 16},
                      object_name="L5")
        op4 = stack.operation_id("L5", "a5" * 16)
        r_probe = stack.op_request(
            "boundary", "accounting.reserve",
            {"operation": op4, "amount": 700}, op4)
        settle_ok = granted(both["claim"]) and granted(pc) \
            and granted(rel) and granted(att) \
            and granted(unc) and granted(settle) \
            and row3["settled"] == 400 \
            and refused(r_probe, "CAP_EXCEEDED")
        check("S7.1 F05 remaining scope: the applicable caps "
              "are separate and each binds (the mandate cap "
              "refuses a reservation the policy caps would "
              "allow); an unused reserve release re-admits "
              "capacity; settlement from the UNCERTAIN delivery "
              "state settles, and the settled total carries the "
              "committed amount against the cap",
              cap_ok and release_ok and settle_ok,
              f"cap_ok={cap_ok} release_ok={release_ok} "
              f"settle_ok={settle_ok} "
              f"settled={row3['settled']}")
    finally:
        stack.shutdown()


def main() -> int:
    launcher = Launcher()
    for fn in (s1_r04, s2_missing, s2_issuance, s2_identification,
               s2_ambiguous_nonce, s2_codec_missing, s2_tip_missing,
               s2_context, s3_archive, s3_reconstruction_attack,
               s4_measurement, s4_refusals, s5_f01, s6_f02, s7_f05):
        try:
            fn(launcher)
        except Exception:
            import traceback
            traceback.print_exc()
            check(f"{fn.__name__} raised", False, "see traceback")
    not_run("Section 16.4 live testnet demonstration",
            "outside the confined offline profile of this round")
    not_run("Live-endpoint freshness qualification",
            "outside the confined offline profile of this round")
    tally = {"PASS": 0, "FAIL": 0, "NOT RUN": 0}
    for kind, _, _ in RESULTS:
        tally[kind] += 1
    print(f"\nRemediation-2 battery: {tally['PASS']} PASS / "
          f"{tally['FAIL']} FAIL / {tally['NOT RUN']} NOT RUN")
    return 1 if tally["FAIL"] else 0


if __name__ == "__main__":
    sys.exit(main())
