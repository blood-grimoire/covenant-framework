"""Milestone 2E battery: the isolated offline signer.

Sections:
  E0  Static audits + filed-fixture integrity + custody fixture
      derivations (D2-14 representative fixtures; channel
      discipline for transaction signing).
  E1  Signer stack bring-up: startup configuration/custody
      agreement, identity, boundary state (D2-T12 form).
  E2  Happy path on the filed closure Fixture 1: the full
      offline section-12 sequence — mandate, policy, approval
      with the COVDISPLAY1 ceremony, issuance, commitment,
      anchor, signer — and the signed output verified three
      independent ways (strict layer, codec component, JS
      oracle), byte-for-byte against the filed fixture
      (D2-T11 full COVCFG1 form).
  E3  Refusal battery: no commitment (COV-SGN-07(a)),
      commitment-binding mismatch ((b) family), superseded
      policy, credential not of record, stop before its gate
      vs stop after the production transition vs stop after
      the release (DR3-F03 as corrected; Cases S13/S14 forms),
      wrong key at startup, malformed envelope, substituted
      configuration (Fixture 24, D2-T11).
  E4  Launcher-attested claimant exclusion: live claimant
      blocks recovery; attested-dead claimant admits a
      successor; the successor continues and delivers
      (D2-T12/T13 forms).
  E5  COV-SGN-12 continuations: retained output released
      without re-production; lost output re-produced
      byte-identically under containment; a recorded attempt
      fences everything.
  E6  The one-operation ceiling: SIGNER_BUSY in-process,
      PIPELINE_LIMIT at the writer. No raise taken.
  E7  D2-T13 (state-surface access from other identities) and
      D2-T14 signer-side (synthetic provider unloadable,
      routing attempt refused + recorded).
  E8  The section-12 demo assertions in offline signer form
      (1, 2, 3, 4, 5, 8 exercised here; 6 via E5; 7 via the
      writer's consumption record; 9 is 2F's).
  E9  Named NOT RUNs.

Provenance: everything runs on scratch stacks under the
laboratory identities (realprofile.authority.harness with
signer wiring). The fixture keys are the filed synthetic
derivations — reproducible by anyone from the labeled strings,
which is why they are test material. The JS oracle is
ripple-binary-codec 3.0.0, acquired and digest-checked by the
2D battery's oracle machinery, reused here; if it cannot be
acquired its checks degrade to NOT RUN, never to silence.

Run: python3 -m realprofile.tests.run_battery_2e
Exit code 0 iff no FAIL. NOT RUNs are named, never hidden.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile

from realprofile.authority import credentials as credm
from realprofile.authority import events as evt
from realprofile.authority.harness import Stack
from realprofile.authority.writer import expected_commitment_digest
from realprofile.boundary.launcher import Launcher
from realprofile.core import envelope as env_mod
from realprofile.signer import fixtures as fx
from realprofile.strictsig import strictsig
from realprofile.trustroots import ed25519
from realprofile.txlayer import boundary as txb
from realprofile.txlayer import representations as rep

RESULTS: list[tuple[str, str, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append(("PASS" if ok else "FAIL", name, detail))
    print(f"{'PASS' if ok else 'FAIL'}  {name}  {detail}")


def not_run(name: str, detail: str = "") -> None:
    RESULTS.append(("NOT RUN", name, detail))
    print(f"NOT RUN  {name}  {detail}")


def granted(resp) -> bool:
    return bool(resp) and resp.get("decision") == "granted" \
        and resp.get("anchored") is True


def refused(resp, reason: str) -> bool:
    return bool(resp) and resp.get("decision") == "refused" \
        and resp.get("reason") == reason


def signer_refused(resp, reason: str) -> bool:
    return bool(resp) and resp.get("ok") is False \
        and resp.get("reason") == reason


def new_stack(launcher, **kw) -> Stack:
    root = tempfile.mkdtemp(prefix="cov2e-battery-")
    kw.setdefault("with_signer", True)
    kw.setdefault("writer_cfg", {"harness_tip": fx.DECISION_TIP})
    return Stack(launcher, root, **kw)


def head_seq(stack: Stack) -> int:
    return stack.read("head", None)["record"]["head_seq"]


def granted_event(stack: Stack, cls: str, operation: str | None):
    export = stack.read("export", None)["record"]
    found = None
    for framed_hex in export["events"]:
        ev = evt.parse_event(bytes.fromhex(framed_hex))
        if ev["class"] != cls or ev["decision"] != evt.DECISION_GRANT:
            continue
        if operation is not None \
                and ev["operation_id"].hex() != operation:
            continue
        ev["payload_obj"] = json.loads(ev["payload"].decode()) \
            if ev["payload"] else {}
        found = ev
    return found


def custody_fixtures(stack: Stack) -> None:
    """The filed fixture keys, generated inside custody from
    their labeled derivation strings."""
    gen = stack.custody_op({
        "op": "generate", "label": fx.CUSTODY_CREDENTIAL_LABEL,
        "class": "fixture", "derivation": "plain",
        "derivation_label": fx.CREDENTIAL_SEED_DERIVATION})
    assert gen.get("ok"), f"credential fixture generation: {gen}"
    gen2 = stack.custody_op({
        "op": "generate_signing", "label": fx.CUSTODY_SIGNING_LABEL,
        "derivation_label": fx.SIGNING_KEY_DERIVATION})
    assert gen2.get("ok"), f"signing fixture generation: {gen2}"


def enroll_filed_credential(stack: Stack) -> None:
    block = fx.COVCRED1_TEXT
    digest = credm.block_digest(block)
    seq = head_seq(stack) + 1
    sig = stack.custody_op({
        "op": "sign_enroll", "label": fx.CUSTODY_CREDENTIAL_LABEL,
        "credential_ref": fx.CREDENTIAL_REF,
        "credential_digest": digest, "enrollment_ledger": seq})
    resp = stack.request(
        "enrollment", "credential.enroll",
        {"approver": "approver-1", "credential_ref": fx.CREDENTIAL_REF,
         "block": block, "credential_digest": digest,
         "cred_class": "fixture", "enrollment_ledger": seq,
         "possession": sig["signature"]},
        object_name=fx.CREDENTIAL_REF)
    assert granted(resp), f"filed credential enrollment: {resp}"


def flow_context(committed: int = 0, reserved: int = 0) -> dict:
    return {
        "mandate": {
            "mandate_id": "mandate-2", "digest": fx.COVMAN2_DIGEST,
            "policy_id": "policy-2", "policy_digest": fx.P_EX_3_DIGEST,
            "principal_id": "agent-1", "approver_id": "approver-1",
            "expiry": 110000000,
        },
        "policy": fx.P_EX_3_TEXT,
        "config": {"digest": fx.COVCFG1_DIGEST,
                   "authorized_public_key": fx.AUTHORIZED_PUBLIC_KEY},
        "credential": {
            "credential_ref": fx.CREDENTIAL_REF,
            "approver": "approver-1", "digest": fx.COVCRED1_DIGEST,
            "public_key": fx.CREDENTIAL_PUBLIC_KEY,
        },
        "observation": {"ledger": fx.ISSUANCE_LEDGER,
                        "tip": fx.ISSUANCE_LEDGER,
                        "provenance": "harness"},
        "state": {"mandate_active": True, "committed": committed,
                  "reserved": reserved},
        "authoritative_tip": fx.ISSUANCE_LEDGER,
    }


def setup_flow(stack: Stack, op_nonce: str, *,
               body_text: str = fx.ENVELOPE_BODY_TEXT,
               r1_hex: str = fx.R1_HEX,
               amount: int = fx.AMOUNT,
               session: str = "f1",
               commit: bool = True,
               stand_up: bool = True,
               committed_ctx: int = 0) -> str:
    """Drive one operation through the offline section-12
    sequence up to (and optionally including) the commitment:
    mandate + policy of record, reserve, the approval tool's
    COV-ATH-07 flow with the COVDISPLAY1 ceremony, the writer's
    policy evaluation, issuance, commitment. Returns the
    operation id. `stand_up=False` reuses an existing mandate,
    policy of record, and credential (a second operation on
    one stack)."""
    if stand_up:
        resp = stack.request(
            "operator", "mandate.grant",
            {"lineage": fx.LINEAGE, "cap": 3000000},
            object_name=fx.LINEAGE)
        assert granted(resp), f"mandate grant: {resp}"
        resp = stack.request(
            "operator", "policy.register",
            {"lineage": fx.LINEAGE, "policy_id": "policy-2",
             "version": 1, "policy_digest": fx.P_EX_3_DIGEST,
             "body": fx.P_EX_3_TEXT},
            object_name=fx.LINEAGE)
        assert granted(resp), f"policy register: {resp}"
        enroll_filed_credential(stack)
    op = stack.operation_id(fx.LINEAGE, op_nonce)
    resp = stack.request(
        "boundary", "nonce.register",
        {"lineage": fx.LINEAGE, "nonce": op_nonce},
        object_name=fx.LINEAGE)
    assert granted(resp), f"nonce register: {resp}"
    resp = stack.op_request(
        "boundary", "accounting.reserve",
        {"operation": op, "amount": amount}, op)
    assert granted(resp), f"reserve: {resp}"
    rep_resp = stack.codec_op({"op": "represent", "r1": r1_hex})
    assert rep_resp.get("r2"), f"codec represent: {rep_resp}"
    begin = stack.tool_op({
        "op": "begin", "session": session,
        "body": body_text.encode().hex(), "r1": r1_hex,
        "context": flow_context(committed=committed_ctx,
                                reserved=amount)})
    assert "refused" not in begin, f"tool begin: {begin}"
    display = stack.tool_op({"op": "display", "session": session})
    eval_payload = {
        # Round 2 (Q3-R01): the evaluation names the operation it
        # approves — the binding is created under this identity.
        "lineage": fx.LINEAGE, "operation": op,
        "policy_digest": fx.P_EX_3_DIGEST, "body": body_text,
        "r1": r1_hex, "tx_facts": rep_resp["facts"],
        "observation": {"ledger": fx.DECISION_TIP,
                        "tip": fx.DECISION_TIP,
                        "provenance": "harness",
                        "issuance_ledger": fx.ISSUANCE_LEDGER},
        "display_digest": display["display_digest"],
    }
    resp = stack.request("approver", "policy.evaluate", eval_payload,
                         object_name=fx.LINEAGE)
    assert granted(resp), f"policy evaluate: {resp}"
    decide = stack.tool_op({
        "op": "decide", "session": session,
        "token": display["decision_token"], "decision": "approve"})
    assert "refused" not in decide, f"tool decide: {decide}"
    env_digest = decide["envelope_digest"]
    resp = stack.request(
        "approver", "issuance.preserve",
        {"credential_ref": fx.CREDENTIAL_REF,
         "envelope_digest": env_digest,
         "issuance_ledger": fx.ISSUANCE_LEDGER,
         "payload_hash": decide["payload_hash"],
         "display_digest": decide["display_digest"]},
        object_name=credm.intent_object_name(fx.CREDENTIAL_REF,
                                             env_digest))
    assert granted(resp), f"issuance preserve: {resp}"
    sign = stack.custody_op({
        "op": "sign_covsig", "label": fx.CUSTODY_CREDENTIAL_LABEL,
        "credential_ref": fx.CREDENTIAL_REF,
        "envelope_digest": env_digest,
        "issuance_ledger": fx.ISSUANCE_LEDGER})
    assert sign.get("ok"), f"custody covsig: {sign}"
    intent = stack.read(
        "issuance", f"{fx.CREDENTIAL_REF}|{env_digest}")["record"]
    resp = stack.request(
        "approver", "issuance.complete",
        {"credential_ref": fx.CREDENTIAL_REF,
         "envelope_digest": env_digest,
         "payload": sign["payload"], "signature": sign["signature"],
         "display_digest": decide["display_digest"]},
        object_name=credm.intent_object_name(fx.CREDENTIAL_REF,
                                             env_digest),
        expected_predecessor=bytes.fromhex(intent["state_digest"]))
    assert granted(resp), f"issuance complete: {resp}"
    if commit:
        state_digest = stack.read(
            "mandate", fx.LINEAGE)["record"]["state_digest"]
        digest = expected_commitment_digest(op, amount, state_digest)
        resp = stack.op_request(
            "boundary", "commitment.record",
            {"operation": op, "amount": amount,
             "commitment_digest": digest,
             "envelope_digest": env_digest}, op)
        assert granted(resp), f"commitment record: {resp}"
    # The fixture chain is this operation's binding; the harness
    # must not bind a second one at commit time. The envelope
    # digest is recorded so a later commit_operation names it.
    stack._fx_bound.add(op)
    stack._bound_envelopes[op] = env_digest
    return op


def spawn_fixture_signer(stack: Stack, actor: str = "claimant-a",
                         **kw) -> dict:
    kw.setdefault("config_block", fx.COVCFG1_TEXT)
    kw.setdefault("mandate_block", fx.COVMAN2_TEXT)
    kw.setdefault("custody_label", fx.CUSTODY_SIGNING_LABEL)
    kw.setdefault("config_digest", fx.COVCFG1_DIGEST)
    return stack.spawn_signer(actor, **kw)


def sign_msg(op: str, upto: str = "deliver", **kw) -> dict:
    msg = {"op": "sign", "operation": op,
           "body": fx.ENVELOPE_BODY_TEXT, "r1": fx.R1_HEX,
           "upto": upto}
    msg.update(kw)
    return msg


def fencing_attestation(stack: Stack, operation: str,
                        claim_actor_hex: str, claim_instance: str,
                        record: dict, *,
                        pipes_closed: bool = True,
                        start_ticks: int | None = None) -> dict:
    body = {
        "operation": operation,
        "claimant_actor": claim_actor_hex,
        "claimant_instance": claim_instance,
        "attested_by": "operator",
        "statement": "the claimant instance is excluded by the "
                     "launcher-attested process record for this run",
        "process": {
            "pid": record["pid"],
            "start_ticks": (record["start_ticks"]
                            if start_ticks is None else start_ticks),
            "boot_id": record["boot_id"],
            "instance": record["instance"],
            "pipes_closed": pipes_closed,
            # Remediation (Q3-F03): the mandatory launcher-evidence
            # facts — the launcher reaped the process, its channels
            # cannot remain active, and protected output is in the
            # required containment state.
            "reaped": True,
            "channels_inactive": True,
            "output_contained": True,
            "outcome": record["outcome"],
        },
    }
    digest = hashlib.sha256(b"COVEXCL1" + evt.canonical(body)).digest()
    att = dict(body)
    att["signature"] = ed25519.sign(
        stack.actors["operator"]["seed"], digest).hex()
    return att


def attest_dead_signer(stack: Stack) -> dict:
    """Attest the current signer handle's exit from the
    launcher's own record and close its channels (the process
    is already dead — killed by a hook or by kill_signer)."""
    comp = stack.signer
    record = comp.attest_exit()
    comp.close_channels()
    stack.signer = None
    return record


# ---------------------------------------------------------------- E0
def e0_static_and_custody(launcher) -> None:
    import ast
    signer_dir = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "signer")
    paths = [os.path.join(signer_dir, name)
             for name in sorted(os.listdir(signer_dir))
             if name.endswith(".py")]
    violations = txb.check_layer1_source(paths)
    blocked_roots = {"covenant", "synthetic_providers", "wire"}
    bad = []
    for path in paths:
        with open(path, "rb") as fh:
            tree = ast.parse(fh.read())
        for node in ast.walk(tree):
            names = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module]
            for name in names:
                if name.split(".")[0] in blocked_roots:
                    bad.append(f"{path}: {name}")
    check("E0.1 the signer package's import graph is audited on "
          "the built tree: no direct SDK imports (Layer-1 rule) "
          "and no Phase 1 / synthetic-provider imports",
          violations == [] and bad == [],
          f"layer1={violations} blocked={bad}")
    digests_ok = (
        hashlib.sha256(fx.COVCFG1_TEXT.encode()).hexdigest()
        == fx.COVCFG1_DIGEST
        and hashlib.sha256(
            fx.COVCFG1_SUBSTITUTED_TEXT.encode()).hexdigest()
        == fx.COVCFG1_SUBSTITUTED_DIGEST
        and hashlib.sha256(fx.P_EX_3_TEXT.encode()).hexdigest()
        == fx.P_EX_3_DIGEST
        and hashlib.sha256(fx.COVMAN2_TEXT.encode()).hexdigest()
        == fx.COVMAN2_DIGEST
        and credm.block_digest(fx.COVCRED1_TEXT) == fx.COVCRED1_DIGEST
        and hashlib.sha256(
            fx.ENVELOPE_BODY_TEXT.encode()).hexdigest()
        == fx.ENVELOPE_DIGEST
        and env_mod.parse_body(fx.ENVELOPE_BODY_TEXT).digest
        == fx.ENVELOPE_DIGEST)
    check("E0.2 the filed fixture constants recompute: COVCFG1 "
          "(+ Fixture 24 substitution), P-EX-3, COVMAN2, "
          "COVCRED1, and the Fixture 1 envelope body all hash "
          "to their filed digests",
          digests_ok)
    stack = new_stack(launcher)
    try:
        stack.spawn_codec()
        stack.spawn_tool()
        custody_fixtures(stack)
        status = stack.custody_op({"op": "status"})
        keys = {k["label"]: k for k in status["keys"]}
        check("E0.3 custody's fixture derivations reproduce the "
              "filed keys inside the boundary: the credential "
              "key (plain SHA-256 derivation) and the signing "
              "key (XRPL family-seed derivation, 0xED encoding)",
              keys[fx.CUSTODY_CREDENTIAL_LABEL]["public_key"]
              == fx.CREDENTIAL_PUBLIC_KEY
              and keys[fx.CUSTODY_SIGNING_LABEL]["xrpl_public_key"]
              == fx.AUTHORIZED_PUBLIC_KEY,
              f"cred={keys[fx.CUSTODY_CREDENTIAL_LABEL]['public_key'][:16]}... "
              f"signing={keys[fx.CUSTODY_SIGNING_LABEL]['xrpl_public_key'][:18]}...")
        resp = stack.custody_op({
            "op": "sign_tx", "label": fx.CUSTODY_SIGNING_LABEL,
            "payload": "00"})
        check("E0.4 transaction signing is refused on custody's "
              "main (harness) channel: sign_tx is accepted only "
              "from the signer component's peer channel",
              not resp.get("ok")
              and "SIGN_TX_CHANNEL" in resp.get("error", ""),
              f"resp={resp}")
    finally:
        stack.shutdown()


# ---------------------------------------------------------------- E1+E2
def e1_e2_happy_path(launcher) -> None:
    stack = new_stack(launcher)
    try:
        stack.spawn_codec()
        stack.spawn_tool()
        custody_fixtures(stack)
        op = setup_flow(stack, "23" * 16)
        status = spawn_fixture_signer(stack)
        check("E1.1 the signer starts under the 2A launcher on "
              "its own identity: configuration digest is the "
              "filed COVCFG1 digest, custody agreement holds "
              "(the custody signing key IS the configuration's "
              "authorized key), no forbidden module is loaded",
              status.get("ok") is True
              and status.get("config_digest") == fx.COVCFG1_DIGEST
              and status.get("custody_agreement") is True
              and status.get("loaded_forbidden") == []
              and status.get("actor", {}).get("instance")
              == "claimant-a-1",
              f"status={ {k: status.get(k) for k in ('ok', 'refusal', 'config_digest', 'custody_agreement')} }")
        resp = stack.signer_op(sign_msg(op))
        ok = bool(resp) and resp.get("ok") is True
        check("E2.1 happy path: the signer verifies, claims, "
              "produces, releases, and attempts; the returned "
              "signed bytes are the filed Fixture 1 output "
              "byte-for-byte (R4, R5, TxnSignature)",
              ok and resp["r4"].upper() == fx.R4_HEX.upper()
              and resp["r5"] == fx.R5
              and resp["txn_signature"] == fx.TXN_SIGNATURE,
              f"r5={resp.get('r5') if resp else None}")
        if not ok:
            return
        # Independent verification, three ways.
        r4 = bytes.fromhex(resp["r4"])
        r3 = rep.r3_of(bytes.fromhex(fx.R1_HEX))
        verdict = strictsig.verify(
            bytes.fromhex(fx.AUTHORIZED_PUBLIC_KEY[2:]), r3,
            bytes.fromhex(resp["txn_signature"]))
        host_ok = verdict.accepted and rep.strip_signature(r4) \
            == bytes.fromhex(fx.R1_HEX) and rep.r5_of(r4) == fx.R5
        dec = stack.codec_op({"op": "decode", "r1": resp["r4"]})
        dec_tx = dec.get("tx") or {}
        codec_ok = dec_tx.get("TxnSignature") == fx.TXN_SIGNATURE \
            and dec_tx.get("SigningPubKey") \
            == fx.AUTHORIZED_PUBLIC_KEY
        check("E2.2 the output verifies independently: strict-"
              "layer verification of the signature under the "
              "authorized key + strip(R4) == R1 (host), and the "
              "codec component's decode of R4 agrees on the "
              "signature and the authorized key",
              host_ok and codec_ok,
              f"strict={verdict.accepted} codec_tx={bool(dec_tx)}")
        try:
            from realprofile.tests.run_battery_2d import js_oracle
            js_tx = js_oracle({"op": "decode", "hex": resp["r4"]})
            sig = js_tx.get("TxnSignature")
            re_enc = js_oracle({"op": "encode", "tx": js_tx})
            js_ok = sig == fx.TXN_SIGNATURE \
                and isinstance(re_enc, str) \
                and re_enc.upper() == resp["r4"].upper()
            check("E2.3 the JS oracle (ripple-binary-codec "
                  "3.0.0) decodes R4 to the filed transaction "
                  "with the filed TxnSignature, and re-encodes "
                  "it byte-identically",
                  js_ok, f"sig={sig}")
        except Exception as exc:
            not_run("E2.3 the JS oracle check",
                    f"oracle unavailable: {exc}")
        receipt = resp["receipt"]
        check("E2.4 the signing receipt binds the commitment, "
              "its anchored position, the configuration, the "
              "credential of record, the policy, the generation, "
              "and the output identity",
              receipt["commitment_digest"]
              == granted_event(stack, "commitment.record",
                               op)["payload_obj"]["commitment_digest"]
              and receipt["config_digest"] == fx.COVCFG1_DIGEST
              and receipt["credential_ref"] == fx.CREDENTIAL_REF
              and receipt["policy_digest"] == fx.P_EX_3_DIGEST
              and receipt["output_identity"] == fx.R5,
              f"receipt={receipt}")
        conf = stack.op_request("claimant-a", "delivery.confirm",
                                {"operation": op}, op)
        settle = stack.op_request(
            "operator", "settlement.record", {"operation": op}, op)
        op_row = stack.read("operation", op)["record"]
        check("E2.5 delivery confirms and settlement records "
              "against the delivered operation; the operation's "
              "accounting shows the fixture amount settled "
              "exactly once and nothing left committed",
              granted(conf) and granted(settle)
              and op_row["settled"] == fx.AMOUNT
              and op_row["committed"] == 0,
              f"op={op_row}")
    finally:
        stack.shutdown()


# ---------------------------------------------------------------- E3
def _setup_stack(launcher, nonce: str = "23" * 16, **flow_kw):
    stack = new_stack(launcher)
    stack.spawn_codec()
    stack.spawn_tool()
    custody_fixtures(stack)
    op = setup_flow(stack, nonce, **flow_kw)
    return stack, op


def e3_refusals(launcher) -> None:
    # (a) No commitment stands: COV-SGN-07(a).
    stack = new_stack(launcher)
    try:
        stack.spawn_codec()
        stack.spawn_tool()
        custody_fixtures(stack)
        op = setup_flow(stack, "31" * 16, commit=False)
        spawn_fixture_signer(stack)
        resp = stack.signer_op(sign_msg(op))
        check("E3.1 no commitment in the anchored order refuses "
              "NO_COMMITMENT (COV-SGN-07(a)); nothing is signed",
              signer_refused(resp, "NO_COMMITMENT"), f"resp={resp}")
    finally:
        stack.shutdown()

    # (b) Commitment-binding mismatch: the signer is built from
    # a mandate block that is not the mandate of record.
    stack, op = _setup_stack(launcher, "32" * 16)
    try:
        tampered = fx.COVMAN2_TEXT.replace("expiry=110000000",
                                           "expiry=110000001")
        status = spawn_fixture_signer(stack, mandate_block=tampered)
        resp = stack.signer_op(sign_msg(op))
        check("E3.2 a mandate block that does not recompute to "
              "the envelope's mandate digest refuses "
              "COMMITMENT_MISMATCH (COV-SGN-07(b) family): the "
              "commitment context does not bind",
              status.get("ok") is True
              and signer_refused(resp, "COMMITMENT_MISMATCH"),
              f"resp={resp}")
    finally:
        stack.shutdown()

    # (c) Policy superseded after the commitment.
    stack, op = _setup_stack(launcher, "33" * 16)
    try:
        spawn_fixture_signer(stack)
        pol2 = fx.P_EX_3_TEXT.replace("version=1", "version=2") \
            .replace("max_amount_per_op=2000000",
                     "max_amount_per_op=1900000") \
            .replace("predecessor_digest=" + "0" * 64,
                     "predecessor_digest=" + fx.P_EX_3_DIGEST)
        from realprofile.core import policy as policy_mod
        pol2_digest = policy_mod.parse_policy(pol2).digest
        current = stack.read("policy", fx.LINEAGE)["record"]
        resp = stack.request(
            "operator", "policy.register",
            {"lineage": fx.LINEAGE, "policy_id": "policy-2",
             "version": 2, "policy_digest": pol2_digest, "body": pol2},
            object_name=fx.LINEAGE,
            expected_predecessor=bytes.fromhex(
                current["state_digest"]))
        assert granted(resp), f"policy v2 register: {resp}"
        resp = stack.signer_op(sign_msg(op))
        check("E3.3 a policy registered after the commitment "
              "supersedes the commitment's policy: the signer "
              "refuses POLICY_SUPERSEDED and signs nothing",
              signer_refused(resp, "POLICY_SUPERSEDED"),
              f"resp={resp}")
    finally:
        stack.shutdown()

    # (d) Credential not of record at signing time (compromise
    # revocation after the commitment).
    stack, op = _setup_stack(launcher, "34" * 16)
    try:
        spawn_fixture_signer(stack)
        row = stack.read("credential", fx.CREDENTIAL_REF)["record"]
        resp = stack.request(
            "emergency", "credential.emergency_revoke",
            {"credential_ref": fx.CREDENTIAL_REF,
             "basis": "compromise"},
            object_name=fx.CREDENTIAL_REF,
            expected_predecessor=bytes.fromhex(row["state_digest"]))
        assert granted(resp), f"emergency revoke: {resp}"
        resp = stack.signer_op(sign_msg(op))
        check("E3.4 the credential of record is revoked "
              "(compromise) after the commitment: the signer "
              "refuses CREDENTIAL_NOT_OF_RECORD",
              signer_refused(resp, "CREDENTIAL_NOT_OF_RECORD"),
              f"resp={resp}")
    finally:
        stack.shutdown()

    # (e) Stop before its gate: the production transition is
    # defeated; (f) stop after the production transition: the
    # consumption proceeds, the release is defeated, the bytes
    # are withheld; (g) stop after the release: the attempt
    # proceeds and the bytes are delivered (DR3-F03).
    stack, op = _setup_stack(launcher, "35" * 16)
    try:
        spawn_fixture_signer(stack)
        resp = stack.signer_op(sign_msg(op, upto="claim"))
        assert resp and resp.get("ok"), f"claim stage: {resp}"
        stop = stack.request("emergency", "authority.stop",
                             {"scope": "global"})
        assert granted(stop), f"stop: {stop}"
        resp = stack.signer_op(sign_msg(op, upto="production"))
        check("E3.5 a stop recorded before the production gate "
              "defeats it: gate.production refuses under the "
              "stop and the signer signs nothing",
              signer_refused(resp, "AUTHORITY_STOPPED"),
              f"resp={resp}")
    finally:
        stack.shutdown()

    stack, op = _setup_stack(launcher, "36" * 16)
    try:
        spawn_fixture_signer(stack)
        resp = stack.signer_op(sign_msg(op, upto="production"))
        assert resp and resp.get("ok"), f"production stage: {resp}"
        stop = stack.request("emergency", "authority.stop",
                             {"scope": "global"})
        assert granted(stop), f"stop: {stop}"
        resp = stack.signer_op(sign_msg(op, upto="produce"))
        produced = bool(resp) and resp.get("ok") \
            and resp.get("stage") == "produced"
        resp2 = stack.signer_op(sign_msg(op, upto="release"))
        check("E3.6 DR3-F03 at G2 (Case S13 form): a stop after "
              "the production authorization does NOT defeat "
              "the consumption — production.claim proceeds and "
              "the output is produced and retained — but the "
              "release gate refuses under the stop and the "
              "signed bytes are withheld from the harness",
              produced
              and signer_refused(resp2, "AUTHORITY_STOPPED")
              and "r4" not in (resp2 or {}),
              f"produce={resp} release={resp2}")
    finally:
        stack.shutdown()

    stack, op = _setup_stack(launcher, "37" * 16)
    try:
        spawn_fixture_signer(stack)
        resp = stack.signer_op(sign_msg(op, upto="release"))
        assert resp and resp.get("ok"), f"release stage: {resp}"
        stop = stack.request("emergency", "authority.stop",
                             {"scope": "global"})
        assert granted(stop), f"stop: {stop}"
        resp = stack.signer_op(sign_msg(op, upto="deliver"))
        check("E3.7 DR3-F03 at G3 (Case S14 form): a stop after "
              "the release authorization does NOT recall it — "
              "the delivery attempt consumes it and the signed "
              "bytes ARE returned, the filed output",
              bool(resp) and resp.get("ok") is True
              and resp.get("r5") == fx.R5,
              f"resp={resp}")
    finally:
        stack.shutdown()

    # (h) Wrong key at startup: custody label names the
    # credential key, not the signing key.
    stack, op = _setup_stack(launcher, "38" * 16)
    try:
        status = spawn_fixture_signer(
            stack, custody_label=fx.CUSTODY_CREDENTIAL_LABEL)
        check("E3.8 a custody key that is not the "
              "configuration's authorized key is a startup "
              "CONFIG_MISMATCH: the signer refuses to run "
              "rather than sign under the wrong key",
              status.get("ok") is False
              and status.get("refusal") == "CONFIG_MISMATCH",
              f"status={status}")
    finally:
        stack.shutdown()

    # (i) Malformed envelope + a body that does not bind R1.
    stack, op = _setup_stack(launcher, "39" * 16)
    try:
        spawn_fixture_signer(stack)
        resp = stack.signer_op(sign_msg(
            op, body=fx.ENVELOPE_BODY_TEXT + "\n"))
        bad1 = signer_refused(resp, "ENVELOPE_INVALID")
        resp = stack.signer_op(sign_msg(
            op, body=fx.ENVELOPE_BODY_TEXT.replace(
                "amount=1500000", "amount=1400000")))
        bad2 = signer_refused(resp, "TX_MISMATCH")
        check("E3.9 a non-canonical envelope refuses "
              "ENVELOPE_INVALID at the strict layer, and a body "
              "whose amount the transaction does not carry "
              "refuses TX_MISMATCH; nothing is signed",
              bad1 and bad2, f"bad1={bad1} bad2={bad2}")
    finally:
        stack.shutdown()

    # (j) Fixture 24: the substituted configuration.
    stack, op = _setup_stack(launcher, "3a" * 16)
    try:
        status = spawn_fixture_signer(
            stack, config_block=fx.COVCFG1_SUBSTITUTED_TEXT)
        startup_refused = status.get("ok") is False \
            and status.get("refusal") == "CONFIG_MISMATCH"
        resp2 = None
        if startup_refused:
            # The signer would not run under the substituted
            # block against the of-record digest. Run it (after
            # a stack respawn, which re-creates the channels)
            # under the substituted digest instead: it STILL
            # refuses to serve — custody holds the key of
            # record, not the substituted key, so the startup
            # custody agreement fails. The substituted
            # configuration cannot sign anywhere in the stack.
            stack.respawn_writer()
            status2 = spawn_fixture_signer(
                stack, config_block=fx.COVCFG1_SUBSTITUTED_TEXT,
                config_digest=fx.COVCFG1_SUBSTITUTED_DIGEST)
            resp2 = stack.signer_op(sign_msg(op))
            resp2 = {"startup_refusal": status2.get("refusal"),
                     "serve": resp2}
        row = stack.read("operation", op)["record"]
        claim = stack.op_request(
            "claimant-a", "gate.claim",
            {"operation": op, "commitment": row["commitment_digest"],
             "instance": "claimant-a-1"}, op)
        assert granted(claim), f"claim for direct check: {claim}"
        direct = stack.op_request(
            "claimant-a", "gate.production",
            {"operation": op, "commitment": row["commitment_digest"],
             "config": fx.COVCFG1_SUBSTITUTED_DIGEST}, op)
        check("E3.10 Fixture 24 (D2-T11): the substituted "
              "configuration changes the digest and causes "
              "refusal at every surface — the signer will not "
              "start under it against the of-record digest; "
              "started under the substituted digest it still "
              "refuses to serve, because custody holds the key "
              "of record and the startup agreement fails "
              "(CONFIG_MISMATCH); and a direct gate.production "
              "naming the substituted digest refuses "
              "CONFIG_MISMATCH at the writer",
              startup_refused
              and resp2 is not None
              and resp2["startup_refusal"] == "CONFIG_MISMATCH"
              and resp2["serve"].get("ok") is False
              and "CONFIG_MISMATCH" in str(
                  resp2["serve"].get("error", ""))
              and refused(direct, "CONFIG_MISMATCH"),
              f"startup={startup_refused} resp2={resp2} "
              f"direct={direct}")
    finally:
        stack.shutdown()


# ---------------------------------------------------------------- E4
def e4_claimant_exclusion(launcher) -> None:
    stack, op = _setup_stack(launcher, "41" * 16)
    try:
        status = spawn_fixture_signer(stack)
        nonce1 = stack.signer.instance
        resp = stack.signer_op(sign_msg(op, upto="claim"))
        assert resp and resp.get("ok"), f"claim stage: {resp}"
        claim_ev = granted_event(stack, "gate.claim", op)
        claim_seq = claim_ev["seq"]
        claim_actor = claim_ev["actor_digest"].hex()
        # A live claimant cannot be fenced: the attestation is
        # fabricated (the process is alive; the pipes are open).
        live_record = {"pid": stack.signer.pid,
                       "start_ticks": stack.signer.start_ticks,
                       "boot_id": stack.signer.boot_id,
                       "instance": nonce1,
                       "outcome": {"kind": "exit", "code": 0}}
        att = fencing_attestation(
            stack, op, claim_actor, "claimant-a-1", live_record,
            pipes_closed=False)
        row = stack.read("operation", op)["record"]
        resp = stack.op_request(
            "recovery", "recovery.claim",
            {"operation": op, "original_claim_seq": claim_seq,
             "new_generation": stack.generation,
             "successor_actor":
                 stack.actors["claimant-b"]["identity_digest"].hex(),
             "successor_instance": "claimant-b-1",
             "claimant_actor_digest": row["claim_actor"],
             "claimant_instance": row["claim_instance"],
             "attestation": att}, op)
        live_blocked = refused(resp, "FENCING_NOT_ESTABLISHED")
        # Kill the signer; the launcher attests the exact
        # process instance and the channels close.
        record = stack.kill_signer()
        att = fencing_attestation(
            stack, op, claim_actor, "claimant-a-1", record)
        stack.respawn_writer()
        row = stack.read("operation", op)["record"]
        resp = stack.op_request(
            "recovery", "recovery.claim",
            {"operation": op, "original_claim_seq": claim_seq,
             "new_generation": stack.generation,
             "successor_actor":
                 stack.actors["claimant-b"]["identity_digest"].hex(),
             "successor_instance": "claimant-b-1",
             "claimant_actor_digest": row["claim_actor"],
             "claimant_instance": row["claim_instance"],
             "attestation": att}, op)
        admitted = granted(resp)
        status2 = spawn_fixture_signer(
            stack, actor="claimant-b", prior_instance=nonce1)
        resp = stack.signer_op({
            "op": "continue", "operation": op,
            "body": fx.ENVELOPE_BODY_TEXT, "r1": fx.R1_HEX,
            "upto": "deliver", "attestation": att,
            "launcher_record": record})
        check("E4.1 launcher-attested claimant exclusion: a "
              "live claimant blocks recovery "
              "(FENCING_NOT_ESTABLISHED); the attested-dead "
              "claimant admits the successor; the successor "
              "signer verifies the fencing itself and continues "
              "the operation to delivery of the filed output",
              live_blocked and admitted
              and status2.get("ok") is True
              and bool(resp) and resp.get("ok") is True
              and resp.get("r5") == fx.R5,
              f"live={live_blocked} admitted={admitted} "
              f"continue={resp}")
        # PID reuse: the same PID with a different start time
        # is a different instance — a fencing pair that
        # disagrees about the start ticks establishes nothing.
        stack2, op2 = _setup_stack(launcher, "42" * 16)
        try:
            spawn_fixture_signer(stack2)
            nonce = stack2.signer.instance
            resp = stack2.signer_op(sign_msg(op2, upto="claim"))
            assert resp and resp.get("ok"), f"claim: {resp}"
            claim_ev2 = granted_event(stack2, "gate.claim", op2)
            record2 = stack2.kill_signer()
            forged = dict(record2)
            forged["start_ticks"] = record2["start_ticks"] + 1
            att2 = fencing_attestation(
                stack2, op2, claim_ev2["actor_digest"].hex(),
                "claimant-a-1", record2)
            stack2.respawn_writer()
            spawn_fixture_signer(stack2, actor="claimant-b",
                                 prior_instance=nonce)
            resp = stack2.signer_op({
                "op": "continue", "operation": op2,
                "body": fx.ENVELOPE_BODY_TEXT, "r1": fx.R1_HEX,
                "upto": "deliver", "attestation": att2,
                "launcher_record": forged})
            # The operator-side cross-check: the launcher's own
            # append-only log holds the true record; the forged
            # record appears nowhere in it.
            log_path = stack2.launcher.attestation_log
            with open(log_path) as fh:
                log = [json.loads(line) for line in fh if line.strip()]
            truthful = any(
                rec.get("instance") == nonce
                and rec.get("start_ticks") == record2["start_ticks"]
                for rec in log)
            forged_absent = not any(
                rec.get("instance") == nonce
                and rec.get("start_ticks") == forged["start_ticks"]
                for rec in log)
            check("E4.2 PID reuse is a different instance: an "
                  "attestation/record pair that disagrees on "
                  "the start ticks refuses "
                  "FENCING_NOT_ESTABLISHED at the signer, and "
                  "the launcher's append-only log (the "
                  "operator-side authority) contains the true "
                  "record and not the forged one",
                  signer_refused(resp, "FENCING_NOT_ESTABLISHED")
                  and truthful and forged_absent,
                  f"resp={resp} truthful={truthful} "
                  f"forged_absent={forged_absent}")
        finally:
            stack2.shutdown()
    finally:
        stack.shutdown()


# ---------------------------------------------------------------- E5
def e5_continuations(launcher) -> None:
    # (a) Retained output: released without re-production.
    stack, op = _setup_stack(launcher, "51" * 16)
    try:
        spawn_fixture_signer(stack, kill_after="after_retention")
        nonce1 = stack.signer.instance
        resp = stack.signer_op(sign_msg(op, upto="deliver"))
        assert resp is None, f"kill hook should eat the response: {resp}"
        record = attest_dead_signer(stack)
        claim_ev = granted_event(stack, "gate.claim", op)
        att = fencing_attestation(
            stack, op, claim_ev["actor_digest"].hex(),
            "claimant-a-1", record)
        stack.respawn_writer()
        custody_status = stack.custody_op({"op": "status"})
        assert custody_status["sign_tx_count"] == 0
        spawn_fixture_signer(stack, prior_instance=nonce1)
        resp = stack.signer_op({
            "op": "continue", "operation": op,
            "body": fx.ENVELOPE_BODY_TEXT, "r1": fx.R1_HEX,
            "upto": "deliver", "attestation": att,
            "launcher_record": record})
        after = stack.custody_op({"op": "status"})
        check("E5.1 COV-SGN-12, retained output: the signer "
              "dies after production + retention; the successor "
              "process (same claimant instance, fenced) "
              "releases and delivers the RETAINED output — "
              "custody performs no new signing (sign_tx count "
              "stays 0 across the continuation) and the bytes "
              "are the filed output",
              bool(resp) and resp.get("ok") is True
              and resp.get("r5") == fx.R5
              and after["sign_tx_count"] == 0,
              f"resp={resp} sign_tx={after['sign_tx_count']}")
    finally:
        stack.shutdown()

    # (b) Lost output: deterministic re-production under
    # containment established from the order.
    stack, op = _setup_stack(launcher, "52" * 16)
    try:
        spawn_fixture_signer(stack, kill_after="after_retention")
        nonce1 = stack.signer.instance
        resp = stack.signer_op(sign_msg(op, upto="deliver"))
        assert resp is None, f"kill hook: {resp}"
        record = attest_dead_signer(stack)
        # The operator act: the retained output is destroyed
        # (recorded here, in the open, as a test act).
        retention = os.path.join(stack.signer_state,
                                 f"output-{op}.json")
        assert os.path.exists(retention)
        os.unlink(retention)
        claim_ev = granted_event(stack, "gate.claim", op)
        att = fencing_attestation(
            stack, op, claim_ev["actor_digest"].hex(),
            "claimant-a-1", record)
        stack.respawn_writer()
        spawn_fixture_signer(stack, prior_instance=nonce1)
        resp = stack.signer_op({
            "op": "continue", "operation": op,
            "body": fx.ENVELOPE_BODY_TEXT, "r1": fx.R1_HEX,
            "upto": "deliver", "attestation": att,
            "launcher_record": record})
        after = stack.custody_op({"op": "status"})
        check("E5.2 COV-SGN-12, lost output: with the retention "
              "destroyed by a recorded operator act and "
              "containment established from the order "
              "(production consumed, no release, no attempt), "
              "re-production runs exactly once and is "
              "byte-identical to the filed output (Ed25519 "
              "production is deterministic)",
              bool(resp) and resp.get("ok") is True
              and resp.get("r4", "").upper() == fx.R4_HEX.upper()
              and resp.get("r5") == fx.R5
              and after["sign_tx_count"] == 1,
              f"resp={resp} sign_tx={after['sign_tx_count']}")
    finally:
        stack.shutdown()

    # (c) A recorded attempt fences everything.
    stack, op = _setup_stack(launcher, "53" * 16)
    try:
        spawn_fixture_signer(stack, kill_after="after_attempt")
        nonce1 = stack.signer.instance
        resp = stack.signer_op(sign_msg(op, upto="deliver"))
        assert resp is None, f"kill hook: {resp}"
        record = attest_dead_signer(stack)
        claim_ev = granted_event(stack, "gate.claim", op)
        claim_seq = claim_ev["seq"]
        att = fencing_attestation(
            stack, op, claim_ev["actor_digest"].hex(),
            "claimant-a-1", record)
        stack.respawn_writer()
        row = stack.read("operation", op)["record"]
        resp_rec = stack.op_request(
            "recovery", "recovery.claim",
            {"operation": op, "original_claim_seq": claim_seq,
             "new_generation": stack.generation,
             "successor_actor":
                 stack.actors["claimant-b"]["identity_digest"].hex(),
             "successor_instance": "claimant-b-1",
             "claimant_actor_digest": row["claim_actor"],
             "claimant_instance": row["claim_instance"],
             "attestation": att}, op)
        spawn_fixture_signer(stack, prior_instance=nonce1)
        resp = stack.signer_op({
            "op": "continue", "operation": op,
            "body": fx.ENVELOPE_BODY_TEXT, "r1": fx.R1_HEX,
            "upto": "deliver", "attestation": att,
            "launcher_record": record})
        attempts = []
        for framed in stack.read("export", None)["record"]["events"]:
            parsed = evt.parse_event(bytes.fromhex(framed))
            if parsed["class"] == "delivery.attempt" \
                    and parsed["decision"] == evt.DECISION_GRANT:
                attempts.append(parsed)
        op_row = stack.read("operation", op)["record"]
        check("E5.3 COV-SGN-12, uncertain delivery: the signer "
              "dies after the attempt is recorded but before "
              "the response — the attempt stands, recovery "
              "refuses ATTEMPT_EXISTS, continuation refuses "
              "ATTEMPT_EXISTS, exactly one delivery attempt "
              "exists in the order, and the amount stays "
              "committed and unsettled (section-12 assertion "
              "6's accounting form)",
              refused(resp_rec, "ATTEMPT_EXISTS")
              and signer_refused(resp, "ATTEMPT_EXISTS")
              and len(attempts) == 1
              and op_row["committed"] == fx.AMOUNT
              and op_row["settled"] == 0,
              f"recovery={resp_rec} continue={resp} "
              f"attempts={len(attempts)} op={op_row}")
    finally:
        stack.shutdown()


# ---------------------------------------------------------------- E6
def e6_ceiling(launcher) -> None:
    stack, op = _setup_stack(launcher, "61" * 16)
    try:
        spawn_fixture_signer(stack)
        resp = stack.signer_op(sign_msg(op, upto="produce"))
        assert resp and resp.get("ok"), f"produce: {resp}"
        # A second operation, fully committed, on the same
        # stack (a variant envelope under the same policy).
        fields = dict(env_mod.parse_body(
            fx.ENVELOPE_BODY_TEXT).fields)
        tx2 = {
            "TransactionType": "Payment",
            "Account": "r9cZA1mLK5R5Am25ArfXFmqgNwjZgnfk59",
            "Destination": "rf1BiGeXwwQoi8Z2ueFYTEXSwuJYfV2Jpn",
            "Amount": "700000", "Fee": "12", "Sequence": 41500004,
            "LastLedgerSequence": 109300000, "Flags": 2147483648,
            "SigningPubKey": fx.AUTHORIZED_PUBLIC_KEY,
        }
        enc = stack.codec_op({"op": "encode", "tx": tx2})
        rep2 = stack.codec_op({"op": "represent", "r1": enc["r1"]})
        fields["tx_id"] = rep2["r2"]
        fields["amount"] = "700000"
        fields["nonce"] = "ab" * 16
        body2 = env_mod.build_body(fields).decode()
        op2 = setup_flow(stack, "62" * 16, body_text=body2,
                         r1_hex=enc["r1"], amount=700000,
                         session="f2", stand_up=False,
                         committed_ctx=fx.AMOUNT)
        resp = stack.signer_op(sign_msg(op2, body=body2,
                                        r1=enc["r1"]))
        busy = signer_refused(resp, "SIGNER_BUSY")
        row2 = stack.read("operation", op2)["record"]
        direct = stack.op_request(
            "claimant-b", "gate.claim",
            {"operation": op2, "commitment": row2["commitment_digest"],
             "instance": "claimant-b-1"}, op2)
        check("E6.1 the one-operation ceiling stays at one "
              "(no raise taken): a second operation in the same "
              "signer process refuses SIGNER_BUSY, and a second "
              "claimant at the writer refuses PIPELINE_LIMIT "
              "while the first operation is in the pipeline",
              busy and refused(direct, "PIPELINE_LIMIT"),
              f"busy={resp} direct={direct}")
    finally:
        stack.shutdown()


# ---------------------------------------------------------------- E7
def e7_separation(launcher) -> None:
    stack, op = _setup_stack(launcher, "71" * 16)
    try:
        spawn_fixture_signer(stack)
        resp = stack.signer_op(sign_msg(op, upto="produce"))
        assert resp and resp.get("ok"), f"produce: {resp}"
        retention = os.path.join(stack.signer_state,
                                 f"output-{op}.json")
        assert os.path.exists(retention)

        def try_open(uid: int) -> int:
            pid = os.fork()
            if pid == 0:
                try:
                    os.setuid(uid)
                    with open(retention, "rb") as fh:
                        fh.read(1)
                    os._exit(0)  # opened: failure of the control
                except PermissionError:
                    os._exit(13)
                except Exception:
                    os._exit(14)
            _, status = os.waitpid(pid, 0)
            return os.WEXITSTATUS(status)

        from realprofile.boundary import identities
        verifier_uid = identities.uid_of("verifier")
        writer_uid = identities.uid_of("writer")
        codes = (try_open(verifier_uid), try_open(writer_uid))
        status = stack.signer_op({"op": "status"})
        status_blob = json.dumps(status)
        check("E7.1 D2-T13: the retained signed output on the "
              "signer's state surface is not readable by the "
              "verifier or writer identities (EACCES both), "
              "and the signer's status carries digests only — "
              "no signed bytes",
              codes == (13, 13) and fx.R4_HEX.lower() not in
              status_blob.lower() and fx.R5 in status_blob,
              f"codes={codes}")
        r1 = stack.signer_op({"op": "probe_import",
                              "module": "covenant"})
        r2 = stack.signer_op({
            "op": "probe_import",
            "module": "synthetic_providers.covauth"})
        r3 = stack.signer_op({"op": "probe_import",
                              "module": "wire"})
        r4 = stack.signer_op(sign_msg(op, auth_mechanism="covauth/1"))
        artifact = ("COVART1\nbinding_mechanism=oath/1\n"
                    "auth_mechanism=covauth/1\n")
        r5 = stack.signer_op(sign_msg(op, artifact=artifact))
        refusals_log = os.path.join(stack.signer_state,
                                    "refusals.jsonl")
        with open(refusals_log) as fh:
            logged = [json.loads(line) for line in fh if line.strip()]
        provider_logs = [e for e in logged
                         if e["reason"] == "PROVIDER_REFUSED"]
        check("E7.2 D2-T14 signer-side: the Phase 1 synthetic "
              "provider is UNLOADABLE inside the signer "
              "boundary (covenant / synthetic_providers / wire "
              "all refuse at import), a signing request naming "
              "covauth/1 refuses PROVIDER_REFUSED, an artifact "
              "naming covauth/1 refuses PROVIDER_REFUSED, and "
              "the refusals are recorded in the signer's "
              "refusal log",
              all(not r.get("ok") for r in (r1, r2, r3))
              and signer_refused(r4, "PROVIDER_REFUSED")
              and signer_refused(r5, "PROVIDER_REFUSED")
              and len(provider_logs) >= 4,
              f"probes={[r.get('error') for r in (r1, r2, r3)]} "
              f"logged={len(provider_logs)}")
    finally:
        stack.shutdown()


# ---------------------------------------------------------------- E8
def e8_demo_assertions(launcher) -> None:
    stack, op = _setup_stack(launcher, "81" * 16)
    try:
        spawn_fixture_signer(stack)
        resp = stack.signer_op(sign_msg(op, upto="release"))
        withheld = bool(resp) and resp.get("ok") \
            and "r4" not in resp
        resp = stack.signer_op(sign_msg(op, upto="deliver"))
        delivered = bool(resp) and resp.get("ok")
        # Assertion 7's writer form: the consumed approval
        # cannot be committed a second time, even after a full
        # stack respawn (generation 2).
        stack.respawn_writer()
        state_digest = stack.read(
            "mandate", fx.LINEAGE)["record"]["state_digest"]
        digest = expected_commitment_digest(op, fx.AMOUNT,
                                            state_digest)
        again = stack.op_request(
            "boundary", "commitment.record",
            {"operation": op, "amount": fx.AMOUNT,
             "commitment_digest": digest}, op)
        check("E8.1 section-12 assertions in offline signer "
              "form: (8) the signed bytes cross only after the "
              "delivery attempt — withheld at the release "
              "stage, returned at delivery; (7) the approval "
              "is consumed exactly once — re-recording the "
              "commitment after a stack respawn refuses "
              "APPROVAL_CONSUMED; (1,3,4,5) exercised by the "
              "E2 flow itself (single-use approval, native "
              "Payment, testnet form, delegation absent — no "
              "delegation class exists in the registry)",
              withheld and delivered
              and refused(again, "APPROVAL_CONSUMED")
              and not any("delegation" in cls
                          for cls in evt.CLASS_REGISTRY),
              f"withheld={withheld} delivered={delivered} "
              f"again={again}")
    finally:
        stack.shutdown()


# ---------------------------------------------------------------- E9
def e9_not_run() -> None:
    not_run("D2-T16 candidate-evidence assembly",
            "milestone 2F by the adopted build order")
    not_run("Section 16.4 live testnet demonstration",
            "outside the confined offline profile of the "
            "Stage 2 release; nothing in this milestone "
            "submits to any ledger")


def main() -> int:
    launcher = Launcher()
    e0_static_and_custody(launcher)
    e1_e2_happy_path(launcher)
    e3_refusals(launcher)
    e4_claimant_exclusion(launcher)
    e5_continuations(launcher)
    e6_ceiling(launcher)
    e7_separation(launcher)
    e8_demo_assertions(launcher)
    e9_not_run()
    tally = {"PASS": 0, "FAIL": 0, "NOT RUN": 0}
    for kind, _, _ in RESULTS:
        tally[kind] += 1
    print(f"\n2E battery: {tally['PASS']} PASS / {tally['FAIL']} "
          f"FAIL / {tally['NOT RUN']} NOT RUN")
    return 1 if tally["FAIL"] else 0


if __name__ == "__main__":
    sys.exit(main())
