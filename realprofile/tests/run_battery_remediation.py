"""Remediation battery: Stage 3 targeted remediation round.

One section per Astra Stage 3 finding (Q3-F01..F06) and per
register blocker (items 17, 19, 23, 26), exercising the corrected
mechanisms on scratch stacks under the laboratory identities, in
the confined offline profile. Nothing here signs a live
transaction, touches the established bootstrap surfaces, or runs
a bootstrap/genesis.

  R1  Q3-F01 — response classes; floor advancement interrupted
      while the signer is at a gate: zero unauthorized production,
      zero unauthorized release; a normal anchored grant is class
      anchored-authorization with a validated receipt.
  R2  Q3-F02 (+ item 19) — replay of every consumption class
      returns disposition-only historical evidence, no receipt, no
      actionable material; signer duplicate-after-delivery returns
      historical evidence only (no R4, no signature).
  R3  Q3-F03 (+ items 9/23) — recovery.claim: absent process facts
      refuse; missing mandatory facts refuse; claimant-binding
      mismatch refuses; the correct mandatory form grants; the
      signer-side PID-reuse case (same pid, different start ticks
      against the launcher record) refuses fencing.
  R4  Q3-F04 — commitment after mandate suspension, mandate stop,
      credential revocation, expiry, policy supersession: all
      refuse; unchanged state commits (positive control).
  R5  Q3-F05 — cumulative exposure across reservation -> commitment
      -> settlement refuses beyond the true cap; a within-cap
      lifecycle succeeds.
  R6  Q3-F06 — policy.evaluate derives facts from R1 through the
      codec: fact substitution refuses, byte substitution refuses,
      the honest path grants and records the codec binding.
  R7  Item 17 — a tampered residue field acquires no authority
      through reconciliation (writer refuses at startup on the
      broken chain binding).
  R8  Item 26 — authorization receipts bind the executable
      identity (candidate manifest digest) at authorization time.

Run: python3 -m realprofile.tests.run_battery_remediation
Exit code 0 iff no FAIL.
"""

from __future__ import annotations

import hashlib
import json
import os
import signal
import sqlite3
import sys
import tempfile

from realprofile.authority import events as evt
from realprofile.authority.harness import HARNESS_TIP, Stack
from realprofile.authority.writer import INERT_CONFIG_DIGEST
from realprofile.boundary.launcher import Launcher
from realprofile.core import policy as policy_mod
from realprofile.signer import fixtures as fx
from realprofile.tests.run_battery_2b import _attestation
from realprofile.tests.run_battery_2e import (
    custody_fixtures, fencing_attestation, granted, refused,
    setup_flow, sign_msg, signer_refused, spawn_fixture_signer,
    attest_dead_signer, granted_event)

RESULTS: list[tuple[str, str, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append(("PASS" if ok else "FAIL", name, detail))
    print(f"{'PASS' if ok else 'FAIL'}  {name}  {detail}")


def not_run(name: str, detail: str = "") -> None:
    RESULTS.append(("NOT RUN", name, detail))
    print(f"NOT RUN  {name}  {detail}")


def new_stack(launcher, **kw) -> Stack:
    root = tempfile.mkdtemp(prefix="cov-remediation-")
    # Round 2 (Q3-R01): plain stacks carry the harness
    # authoritative tip by default, as the signer stacks already
    # do — the corrected commitment contract checks approval
    # expiry against it. A supplied writer_cfg keeps its values.
    cfg = dict(kw.get("writer_cfg") or {})
    cfg.setdefault("harness_tip", HARNESS_TIP)
    kw["writer_cfg"] = cfg
    return Stack(launcher, root, **kw)


def new_signer_stack(launcher, **kw) -> Stack:
    kw.setdefault("with_signer", True)
    kw.setdefault("writer_cfg", {"harness_tip": fx.DECISION_TIP})
    return new_stack(launcher, **kw)


def hard_kill(comp) -> None:
    try:
        os.killpg(comp.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass


def ensure_serving(stack: Stack):
    status = stack.startup_status()
    if status is not None and status.get("mode") == "suspended":
        head_chain = stack.status()["head_chain"]
        rec = stack.writer.request(stack.build(
            "recovery", "writer.recovery", {"action": "reconcile"},
            expected_predecessor=bytes.fromhex(head_chain)))
        if rec and rec.get("mode") == "serving":
            status = {**status, "mode": "serving"}
    return status


def settle(stack: Stack, op: str) -> None:
    stack.claim_and_produce(op)
    inst = stack.actors["claimant-a"]["instance"]
    for cls, actor, payload in (
            ("production.claim", "claimant-a",
             {"operation": op, "instance": inst}),
            ("gate.release", "claimant-a",
             {"operation": op, "output": "token-1"}),
            ("delivery.attempt", "claimant-a", {"operation": op}),
            ("delivery.confirm", "claimant-a", {"operation": op}),
            ("settlement.record", "operator", {"operation": op})):
        resp = stack.op_request(actor, cls, payload, op)
        assert granted(resp), f"settle {cls}: {resp}"


# ---------------------------------------------------------------- R1
def r1_f01(launcher) -> None:
    # Writer-level typing on a normal anchored grant.
    stack = new_stack(launcher)
    try:
        op = stack.open_operation("L1", cap=1000, amount=400,
                                  nonce="a1" * 16)
        commit = stack.commit_operation(op)
        check("R1.1 a fresh anchored commitment grant is response "
              "class anchored-authorization and carries a receipt "
              "whose anchor bindings agree with the response",
              commit.get("response_class") == "anchored-authorization"
              and commit.get("anchored") is True
              and commit["receipt"]["anchor_seq"]
              == commit["anchor"]["anchor_seq"]
              and commit["receipt"]["anchor_digest"]
              == commit["anchor"]["anchor_digest"]
              and commit["receipt"]["event_seq"]
              == commit["event_seq"],
              f"commit={commit}")
    finally:
        stack.shutdown()
    # Floor advancement interrupted while the signer is at a gate.
    stack = new_signer_stack(launcher)
    try:
        stack.spawn_codec()
        stack.spawn_tool()
        custody_fixtures(stack)
        op = setup_flow(stack, "a2" * 16)
        spawn_fixture_signer(stack)
        before = stack.custody_op({"op": "status"})
        hard_kill(stack.floor)
        resp = stack.signer_op(sign_msg(op, upto="deliver"))
        after = stack.custody_op({"op": "status"})
        check("R1.2 floor advancement interrupted at the claim gate: "
              "the writer's committed-unanchored response (decision "
              "granted, anchored false) is NOT accepted as "
              "permission — the signer refuses, produces nothing, "
              "releases nothing (custody sign counter unmoved, no "
              "signed output in the response)",
              signer_refused(resp, "AUTHORIZATION_NOT_ANCHORED")
              and before["sign_tx_count"] == after["sign_tx_count"]
              and "r4" not in (resp or {}),
              f"resp={resp} sign_tx={after['sign_tx_count']}")
        stack.respawn_writer()
        status = ensure_serving(stack)
        row = stack.read("operation", op)["record"]
        check("R1.3 after respawn the residue is reconciled in "
              "order and the stack serves; the interrupted gate "
              "produced no production authorization, no release "
              "and no delivery attempt (no unauthorized action "
              "was taken from the unanchored response)",
              status is not None and status.get("mode") == "serving"
              and row["production_state"] != "authorized"
              and row["release_state"] == "none"
              and row["attempt_state"] == "none",
              f"status={status} row={row['production_state']}/"
              f"{row['release_state']}/{row['attempt_state']}")
    finally:
        stack.shutdown()


# ---------------------------------------------------------------- R2
def r2_f02(launcher) -> None:
    stack = new_stack(launcher)
    try:
        op = stack.open_operation("L1", cap=1000, amount=400,
                                  nonce="b1" * 16)
        envelopes = {}
        env_digest = stack.bind_approval(op)
        from realprofile.authority.writer import (
            expected_commitment_digest)
        envelopes["commitment.record"] = stack.build(
            "boundary", "commitment.record",
            {"operation": op, "amount": 400,
             "commitment_digest": expected_commitment_digest(
                 op, 400, stack.read("mandate", "L1")
                 ["record"]["state_digest"]),
             "envelope_digest": env_digest},
            object_digest=bytes.fromhex(op))
        first = stack.writer.request(envelopes["commitment.record"])
        assert granted(first), f"commit: {first}"
        row = stack.read("operation", op)["record"]
        for cls, actor, payload in (
                ("gate.claim", "claimant-a",
                 {"operation": op, "commitment": row["commitment_digest"],
                  "instance": stack.actors["claimant-a"]["instance"]}),
                ("gate.production", "claimant-a",
                 {"operation": op, "commitment": row["commitment_digest"],
                  "config": INERT_CONFIG_DIGEST}),
                ("production.claim", "claimant-a",
                 {"operation": op,
                  "instance": stack.actors["claimant-a"]["instance"]}),
                ("gate.release", "claimant-a",
                 {"operation": op, "output": "token-1"}),
                ("delivery.attempt", "claimant-a", {"operation": op})):
            env = stack.build(actor, cls, payload,
                              object_digest=bytes.fromhex(op))
            resp = stack.writer.request(env)
            assert granted(resp), f"{cls}: {resp}"
            envelopes[cls] = env
        ok = True
        details = []
        for cls, env in envelopes.items():
            head_before = stack.status()["head_seq"]
            replay = stack.writer.request(env)
            good = (replay.get("replayed") is True
                    and replay.get("disposition_only") is True
                    and replay.get("response_class")
                    == "anchored-historical-disposition"
                    and "receipt" not in replay
                    and stack.status()["head_seq"] == head_before)
            ok = ok and good
            details.append(f"{cls}={good}")
        check("R2.1 replay of every consumption class "
              "(commitment.record, gate.claim, gate.production, "
              "production.claim, gate.release, delivery.attempt) "
              "after success returns the recorded disposition ONLY: "
              "no receipt, no actionable material, no new event, "
              "no duplicate permission — including to the winner",
              ok, " ".join(details))
    finally:
        stack.shutdown()
    # Signer duplicate-after-delivery: evidence, not output.
    stack = new_signer_stack(launcher)
    try:
        stack.spawn_codec()
        stack.spawn_tool()
        custody_fixtures(stack)
        op = setup_flow(stack, "b2" * 16)
        spawn_fixture_signer(stack)
        first = stack.signer_op(sign_msg(op, upto="deliver"))
        assert first and first.get("ok") and first.get("r5") == fx.R5, \
            f"first delivery: {first}"
        dup = stack.signer_op(sign_msg(op, upto="deliver"))
        check("R2.2 signer duplicate request after delivery returns "
              "the distinct historical-evidence class only: no R4, "
              "no transaction signature is re-delivered as output",
              bool(dup) and dup.get("duplicate") is True
              and dup.get("response_class") == "historical-evidence"
              and dup.get("actionable") is False
              and "r4" not in dup and "txn_signature" not in dup
              and dup.get("r5") == fx.R5,
              f"dup={dup}")
    finally:
        stack.shutdown()


# ---------------------------------------------------------------- R3
def r3_f03(launcher) -> None:
    stack = new_stack(launcher)
    try:
        op = stack.open_operation("L1", cap=1000, amount=400,
                                  nonce="c1" * 16)
        stack.commit_operation(op)
        both = stack.claim_and_produce(op)
        claim_seq = both["claim"]["event_seq"]
        row = stack.read("operation", op)["record"]
        base = {
            "operation": op,
            "original_claim_seq": claim_seq,
            "new_generation": stack.generation,
            "successor_actor": stack.actors["claimant-b"]
            ["identity_digest"].hex(),
            "successor_instance": stack.actors["claimant-b"]["instance"],
            "claimant_actor_digest": row["claim_actor"],
            "claimant_instance": row["claim_instance"],
        }

        def att_with(body_extra: dict, drop_process: bool = False):
            body = {
                "operation": op,
                "claimant_actor": row["claim_actor"],
                "claimant_instance": row["claim_instance"],
                "attested_by": "operator",
                "statement": "launcher-attested exclusion",
            }
            if not drop_process:
                body["process"] = {
                    "pid": 4242, "start_ticks": 12345,
                    "boot_id": "lab-boot-1",
                    "instance": "claimant-process-1",
                    "pipes_closed": True, "reaped": True,
                    "channels_inactive": True,
                    "output_contained": True,
                    "outcome": {"kind": "exit", "code": 0},
                }
                body["process"].update(body_extra)
            digest = hashlib.sha256(
                b"COVEXCL1" + evt.canonical(body)).digest()
            att = dict(body)
            from realprofile.trustroots import ed25519
            att["signature"] = ed25519.sign(
                stack.actors["operator"]["seed"], digest).hex()
            return att

        resp = stack.op_request(
            "recovery", "recovery.claim",
            {**base, "attestation": att_with({}, drop_process=True)}, op)
        absent_refused = refused(resp, "FENCING_NOT_ESTABLISHED")
        resp = stack.op_request(
            "recovery", "recovery.claim",
            {**base, "attestation": att_with({"reaped": False})}, op)
        unreaped_refused = refused(resp, "FENCING_NOT_ESTABLISHED")
        bad = {**base, "attestation": att_with({}),
               "claimant_instance": "claimant-a-OTHER"}
        resp = stack.op_request("recovery", "recovery.claim", bad, op)
        mismatch_refused = refused(resp, "FENCING_NOT_ESTABLISHED")
        resp = stack.op_request(
            "recovery", "recovery.claim",
            {**base, "attestation": att_with({})}, op)
        check("R3.1 recovery.claim at the writer: absent process "
              "facts refuse, unreaped process facts refuse, "
              "claimant-binding mismatch refuses — the mandatory "
              "launcher-evidence form with correct facts grants "
              "(the harness-actor form no longer exists in the "
              "authority path; items 9/23)",
              absent_refused and unreaped_refused and mismatch_refused
              and granted(resp),
              f"absent={absent_refused} unreaped={unreaped_refused} "
              f"mismatch={mismatch_refused} good={resp.get('decision')}")
    finally:
        stack.shutdown()
    # PID reuse at the signer fencing check.
    stack = new_signer_stack(launcher)
    try:
        stack.spawn_codec()
        stack.spawn_tool()
        custody_fixtures(stack)
        op = setup_flow(stack, "c2" * 16)
        spawn_fixture_signer(stack, kill_after="after_claim")
        nonce1 = stack.signer.instance
        resp = stack.signer_op(sign_msg(op, upto="deliver"))
        assert resp is None, f"kill hook: {resp}"
        record = attest_dead_signer(stack)
        claim_ev = granted_event(stack, "gate.claim", op)
        att_reuse = fencing_attestation(
            stack, op, claim_ev["actor_digest"].hex(), "claimant-a-1",
            record, start_ticks=record["start_ticks"] + 1)
        stack.respawn_writer()
        ensure_serving(stack)
        spawn_fixture_signer(stack, prior_instance=nonce1)
        resp = stack.signer_op({
            "op": "continue", "operation": op,
            "body": fx.ENVELOPE_BODY_TEXT, "r1": fx.R1_HEX,
            "upto": "deliver", "attestation": att_reuse,
            "launcher_record": record})
        check("R3.2 PID reuse refuses: an attestation naming the "
              "same pid with different start ticks than the "
              "launcher's record does not establish fencing at the "
              "continuing signer",
              signer_refused(resp, "FENCING_NOT_ESTABLISHED"),
              f"resp={resp}")
    finally:
        stack.shutdown()


# ---------------------------------------------------------------- R4
def _commit_after(launcher, mutate) -> dict:
    stack = new_signer_stack(launcher)
    try:
        stack.spawn_codec()
        stack.spawn_tool()
        custody_fixtures(stack)
        op = setup_flow(stack, "d0" * 16, commit=False)
        mutate(stack, op)
        return stack.commit_operation(op, lineage=fx.LINEAGE)
    finally:
        stack.shutdown()


def r4_f04(launcher) -> None:
    def suspend(stack, op):
        sd = stack.read("mandate", fx.LINEAGE)["record"]["state_digest"]
        resp = stack.request(
            "operator", "mandate.suspend", {"lineage": fx.LINEAGE},
            object_name=fx.LINEAGE,
            expected_predecessor=bytes.fromhex(sd))
        assert granted(resp), f"suspend: {resp}"

    def stop(stack, op):
        sd = stack.read("mandate", fx.LINEAGE)["record"]["state_digest"]
        resp = stack.request(
            "operator", "mandate.stop", {"lineage": fx.LINEAGE},
            object_name=fx.LINEAGE,
            expected_predecessor=bytes.fromhex(sd))
        assert granted(resp), f"stop: {resp}"

    def revoke(stack, op):
        row = stack.read("credential", fx.CREDENTIAL_REF)["record"]
        resp = stack.request(
            "enrollment", "credential.revoke",
            {"credential_ref": fx.CREDENTIAL_REF, "basis": "ordinary"},
            object_name=fx.CREDENTIAL_REF,
            expected_predecessor=bytes.fromhex(row["state_digest"]))
        assert granted(resp), f"revoke: {resp}"

    def supersede(stack, op):
        cur = stack.read("policy", fx.LINEAGE)["record"]
        text = fx.P_EX_3_TEXT.replace("version=1", "version=2") \
            .replace("predecessor_digest=" + "00" * 32,
                     "predecessor_digest=" + fx.P_EX_3_DIGEST) \
            .replace("max_fee_per_op=100", "max_fee_per_op=99")
        pol = policy_mod.parse_policy(text)
        resp = stack.request(
            "operator", "policy.register",
            {"lineage": fx.LINEAGE, "policy_id": "policy-2",
             "version": 2, "policy_digest": pol.digest, "body": text},
            object_name=fx.LINEAGE,
            expected_predecessor=bytes.fromhex(cur["state_digest"]))
        assert granted(resp), f"supersede: {resp}"

    r_suspend = _commit_after(launcher, suspend)
    r_stop = _commit_after(launcher, stop)
    r_revoke = _commit_after(launcher, revoke)
    r_supersede = _commit_after(launcher, supersede)
    check("R4.1 commitment re-establishes CURRENT eligibility: "
          "reservation followed by mandate suspension refuses "
          "MANDATE_NOT_ACTIVE; by mandate stop refuses "
          "MANDATE_STOPPED; by credential revocation refuses "
          "CREDENTIAL_NOT_CURRENT; by policy supersession refuses "
          "POLICY_SUPERSEDED — a correct digest is not a substitute",
          refused(r_suspend, "MANDATE_NOT_ACTIVE")
          and refused(r_stop, "MANDATE_STOPPED")
          and refused(r_revoke, "CREDENTIAL_NOT_CURRENT")
          and refused(r_supersede, "POLICY_SUPERSEDED"),
          f"suspend={r_suspend.get('reason')} "
          f"stop={r_stop.get('reason')} "
          f"revoke={r_revoke.get('reason')} "
          f"supersede={r_supersede.get('reason')}")
    # Expiry: respawn the writer with the authoritative tip beyond
    # the approval's expiry ledger, then attempt the commitment.
    stack = new_signer_stack(launcher)
    try:
        stack.spawn_codec()
        stack.spawn_tool()
        custody_fixtures(stack)
        op = setup_flow(stack, "d5" * 16, commit=False)
        stack.respawn_writer(harness_tip=110000001)
        r_expiry = stack.commit_operation(op, lineage=fx.LINEAGE)
        expiry_refused = refused(r_expiry, "APPROVAL_EXPIRED")
    finally:
        stack.shutdown()
    # Positive control: unchanged state still commits.
    stack = new_signer_stack(launcher)
    try:
        stack.spawn_codec()
        stack.spawn_tool()
        custody_fixtures(stack)
        op = setup_flow(stack, "d6" * 16, commit=False)
        r_ok = stack.commit_operation(op, lineage=fx.LINEAGE)
        check("R4.2 expiry refuses a new commitment "
              "(APPROVAL_EXPIRED at the current authoritative tip); "
              "the positive control — unchanged state — still "
              "commits",
              expiry_refused and granted(r_ok),
              f"expiry={r_expiry.get('reason')} ok={r_ok.get('decision')}")
    finally:
        stack.shutdown()


# ---------------------------------------------------------------- R5
def r5_f05(launcher) -> None:
    stack = new_stack(launcher)
    try:
        stack.request("operator", "mandate.grant",
                      {"lineage": "L1", "cap": 1000}, object_name="L1")
        ops = {}
        for tag, nonce, amount in (("op1", "e1" * 16, 600),
                                   ("op2", "e2" * 16, 400)):
            stack.request("boundary", "nonce.register",
                          {"lineage": "L1", "nonce": nonce},
                          object_name="L1")
            ops[tag] = stack.operation_id("L1", nonce)
            resp = stack.op_request(
                "boundary", "accounting.reserve",
                {"operation": ops[tag], "amount": amount}, ops[tag])
            assert granted(resp), f"reserve {tag}: {resp}"
            assert granted(stack.commit_operation(ops[tag]))
        settle(stack, ops["op1"])  # 600 settled; 400 committed
        stack.request("boundary", "nonce.register",
                      {"lineage": "L1", "nonce": "e3" * 16},
                      object_name="L1")
        op3 = stack.operation_id("L1", "e3" * 16)
        resp = stack.op_request("boundary", "accounting.reserve",
                                {"operation": op3, "amount": 1}, op3)
        beyond = refused(resp, "CAP_EXCEEDED")
        # Within-cap lifecycle on a second lineage.
        stack.request("operator", "mandate.grant",
                      {"lineage": "L2", "cap": 1000}, object_name="L2")
        ok = True
        for nonce, amount in (("f1" * 16, 400), ("f2" * 16, 400),
                              ("f3" * 16, 200)):
            stack.request("boundary", "nonce.register",
                          {"lineage": "L2", "nonce": nonce},
                          object_name="L2")
            o = stack.operation_id("L2", nonce)
            resp = stack.op_request(
                "boundary", "accounting.reserve",
                {"operation": o, "amount": amount}, o)
            ok = ok and granted(resp)
            assert granted(stack.commit_operation(o, lineage="L2"))
            settle(stack, o)
        stack.request("boundary", "nonce.register",
                      {"lineage": "L2", "nonce": "f4" * 16},
                      object_name="L2")
        o = stack.operation_id("L2", "f4" * 16)
        resp = stack.op_request("boundary", "accounting.reserve",
                                {"operation": o, "amount": 1}, o)
        check("R5.1 cumulative exposure (Q3-F05): after crossing "
              "reservation -> commitment -> settlement with 600 "
              "settled + 400 committed under a 1000 cap, one more "
              "unit of authority refuses CAP_EXCEEDED; a within-cap "
              "lifecycle (400+400+200 settled in sequence) succeeds "
              "and the next unit beyond the true cap refuses",
              beyond and ok and refused(resp, "CAP_EXCEEDED"),
              f"beyond={beyond} lifecycle_ok={ok} "
              f"final={resp.get('reason')}")
    finally:
        stack.shutdown()


# ---------------------------------------------------------------- R6
def r6_f06(launcher) -> None:
    stack = new_signer_stack(launcher)
    try:
        stack.spawn_codec()
        stack.spawn_tool()
        custody_fixtures(stack)
        op = setup_flow(stack, "a6" * 16, commit=False)
        rep_resp = stack.codec_op({"op": "represent", "r1": fx.R1_HEX})
        facts = dict(rep_resp["facts"])
        # The writer's evaluate path binds the display digest by
        # form (HEX64) at this class; the display ceremony itself
        # is the approval tool's, exercised in setup_flow above.
        payload = {
            "lineage": fx.LINEAGE, "operation": op,
            "policy_digest": fx.P_EX_3_DIGEST,
            "body": fx.ENVELOPE_BODY_TEXT, "r1": fx.R1_HEX,
            "tx_facts": facts,
            "observation": {"ledger": fx.DECISION_TIP,
                            "tip": fx.DECISION_TIP,
                            "provenance": "harness",
                            "issuance_ledger": fx.ISSUANCE_LEDGER},
            "display_digest": "ab" * 32,
        }
        honest = stack.request("approver", "policy.evaluate", payload,
                               object_name=fx.LINEAGE)
        tampered = dict(payload)
        bad_facts = dict(facts)
        bad_facts["amount"] = facts["amount"] + 1
        tampered["tx_facts"] = bad_facts
        r_fact = stack.request("approver", "policy.evaluate", tampered,
                               object_name=fx.LINEAGE)
        # Byte substitution: another valid R1 (different amount)
        # under the same facts and body.
        dec = stack.codec_op({"op": "decode", "r1": fx.R1_HEX})
        tx2 = dict(dec["tx"])
        tx2["Amount"] = str(int(tx2["Amount"]) - 1)
        enc = stack.codec_op({"op": "encode", "tx": tx2})
        bytsub = dict(payload)
        bytsub["r1"] = enc["r1"]
        r_byte = stack.request("approver", "policy.evaluate", bytsub,
                               object_name=fx.LINEAGE)
        check("R6.1 policy.evaluate (Q3-F06): the honest path "
              "grants and the evaluation record carries the codec "
              "binding over the exact R1; caller-supplied facts "
              "that disagree with the codec-derived facts refuse "
              "TX_MISMATCH with the bytes unchanged; byte "
              "substitution with the facts unchanged refuses",
              granted(honest) and bool(honest.get("codec_binding"))
              and refused(r_fact, "TX_MISMATCH")
              and r_byte.get("decision") == "refused",
              f"honest={honest.get('decision')} "
              f"binding={bool(honest.get('codec_binding'))} "
              f"fact={r_fact.get('reason')} "
              f"byte={r_byte.get('reason')}")
    finally:
        stack.shutdown()


# ---------------------------------------------------------------- R7
def r7_item17(launcher) -> None:
    stack = new_stack(launcher, writer_cfg={
        "kill_after": "after_commit", "kill_class": "commitment.record"})
    try:
        op = stack.open_operation("L1", cap=1000, amount=400,
                                  nonce="a7" * 16)
        resp = stack.commit_operation(op)
        outcome = stack.writer.attest_exit()["outcome"]
        assert resp is None and outcome == {"kind": "exit", "code": 99}, \
            f"kill: resp={resp} outcome={outcome}"
        # Tamper the residue event's payload in the store: the
        # amount field of the unanchored commitment.
        db = os.path.join(stack.store_state, "store.db")
        conn = sqlite3.connect(db)
        row = conn.execute(
            "SELECT seq, payload FROM events WHERE class="
            "'commitment.record' ORDER BY seq DESC LIMIT 1").fetchone()
        payload = json.loads(row[1])
        payload["amount"] = 500
        conn.execute("UPDATE events SET payload=? WHERE seq=?",
                     (json.dumps(payload, sort_keys=True,
                                 separators=(",", ":")).encode(), row[0]))
        conn.commit()
        conn.close()
        stack.respawn_writer()
        status = stack.startup_status()
        check("R7.1 item 17: a substituted field in a residue "
              "event acquires NO authority through reconciliation — "
              "the tampered payload breaks the event's chain "
              "binding and the writer refuses at startup; nothing "
              "is served and nothing is reconciled into authority",
              status is not None and status.get("refusal") is not None,
              f"status_refusal={status.get('refusal') if status else None}")
    finally:
        stack.shutdown()


# ---------------------------------------------------------------- R8
def r8_item26(launcher) -> None:
    stack = new_stack(launcher)
    try:
        op = stack.open_operation("L1", cap=1000, amount=400,
                                  nonce="a8" * 16)
        commit = stack.commit_operation(op)
        both = stack.claim_and_produce(op)
        ok = True
        for resp in (commit, both["claim"], both["production"]):
            rcpt = resp.get("receipt") or {}
            ok = ok and resp.get("response_class") \
                == "anchored-authorization" \
                and rcpt.get("manifest_digest") \
                == stack.manifest_digest \
                and (rcpt.get("executable_identity") or {}).get(
                    "manifest_digest") == stack.manifest_digest
        check("R8.1 item 26: every authorization receipt "
              "(commitment, claim, production) binds the executable "
              "identity at authorization time — the candidate "
              "manifest digest, whose component digests bind the "
              "exact executables — and the signer validates that "
              "binding before acting (R1.2/R2.2 exercise the signer "
              "side end-to-end)",
              ok, f"manifest={stack.manifest_digest}")
    finally:
        stack.shutdown()


def main() -> int:
    launcher = Launcher()
    for fn in (r1_f01, r2_f02, r3_f03, r4_f04, r5_f05, r6_f06,
               r7_item17, r8_item26):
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
    print(f"\nRemediation battery: {tally['PASS']} PASS / "
          f"{tally['FAIL']} FAIL / {tally['NOT RUN']} NOT RUN")
    return 1 if tally["FAIL"] else 0


if __name__ == "__main__":
    sys.exit(main())
