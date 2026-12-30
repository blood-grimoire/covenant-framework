#!/usr/bin/env python3
"""Milestone 2B battery — operator-side harness (TEST ONLY).

Runs the 2B acceptance battery for real against the authority
writer, the SQLite store, and the anchor/floor keepers, exercised on
inert action tokens inside scratch stacks. Every stack is built by
realprofile.authority.harness on scratch state surfaces under the
laboratory identities; nothing touches the real bootstrap surfaces,
no approval is fabricated, and no genesis is created outside the
scratch directories.

Checks map to the D2-T groups of the Stage 2 design record. Cases
that belong to later milestones are recorded NOT RUN with the
milestone named, never simulated.

Run as root from the repository root:
    python3 -m realprofile.tests.run_battery_2b
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import time
import traceback

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from realprofile.authority import events as evt
from realprofile.authority import requests as reqm
from realprofile.authority.harness import HARNESS_TIP, Stack
from realprofile.authority.writer import (
    INERT_CONFIG_DIGEST, RELEASE_RECORD_DIGEST,
    expected_commitment_digest,
)
from realprofile.boundary import identities
from realprofile.boundary.launcher import Launcher
from realprofile.trustroots import ed25519, framing, records
from realprofile.trustroots.manifest import COVREV1_ENTRY_DIGEST

RESULTS: list[dict] = []


def check(name: str, ok: bool, detail: str = "") -> bool:
    RESULTS.append({"check": name, "result": "PASS" if ok else "FAIL",
                    "detail": detail})
    print(f"[{'PASS' if ok else 'FAIL'}] {name} — {detail}")
    return ok


def not_run(name: str, reason: str) -> None:
    RESULTS.append({"check": name, "result": "NOT RUN", "detail": reason})
    print(f"[NOT RUN] {name} — {reason}")


def section(fn, launcher) -> None:
    try:
        fn(launcher)
    except Exception:
        RESULTS.append({"check": fn.__name__, "result": "FAIL",
                        "detail": "section raised:\n"
                                  + traceback.format_exc()[-1500:]})
        print(f"[FAIL] {fn.__name__} raised:\n{traceback.format_exc()}")


def granted(resp) -> bool:
    return bool(resp) and resp.get("decision") == "granted" \
        and resp.get("anchored") is True


def refused(resp, reason: str) -> bool:
    return bool(resp) and resp.get("decision") == "refused" \
        and resp.get("reason") == reason


def new_stack(launcher, **kw) -> Stack:
    root = tempfile.mkdtemp(prefix="cov2b-battery-")
    # Round 2 (Q3-R01): stacks carry the harness authoritative tip
    # by default — the corrected commitment contract checks
    # approval expiry against it, and the harness approval chain
    # evaluates under it. A battery-supplied writer_cfg (kill
    # points) keeps its own values; the tip is only defaulted.
    cfg = dict(kw.get("writer_cfg") or {})
    cfg.setdefault("harness_tip", HARNESS_TIP)
    kw["writer_cfg"] = cfg
    return Stack(launcher, root, **kw)


def keeper_record(stack: Stack, anchor_seq: int) -> dict:
    resp = stack.anchor.request(
        {"op": "records", "from_seq": anchor_seq, "to_seq": anchor_seq})
    return resp["records"][0]


# ---------------------------------------------------------------- W0
def w0_bringup(launcher) -> Stack:
    stack = new_stack(launcher)
    st = stack.startup_status()
    check("W0 writer startup status ok, serving, generation 1",
          st is not None and st["ok"] and st["mode"] == "serving"
          and st["generation"] == 1,
          f"mode={st and st['mode']} gen={st and st['generation']}")
    pe = st["pragma_evidence"]
    check("W0 pinned PRAGMA configuration verified by readback",
          pe["journal_mode"] == "wal" and pe["synchronous"] == 2
          and pe["foreign_keys"] == 1 and pe["locking_mode"] == "exclusive"
          and pe["busy_timeout"] == 0 and pe["wal_autocheckpoint"] == 1000
          and pe["sqlite_version"] == "3.45.1",
          json.dumps(pe, sort_keys=True))
    build = st["store_build"]
    check("W0 SQLite build identity recorded (library digest + "
          "compile options)",
          build["sqlite_version"] == "3.45.1"
          and len(build["library_sha256"]) == 64
          and len(build["compile_options_digest"]) == 64,
          f"lib sha256 {build['library_sha256'][:16]}..., "
          f"{len(build['compile_options'])} compile options")
    gen = st["genesis"]
    check("W0 genesis binds manifest, COVREV1 entry, release record, "
          "registry, inert config",
          gen["manifest_digest"] == stack.manifest_digest
          and gen["covrev1_entry_digest"] == COVREV1_ENTRY_DIGEST
          and gen["stage2_release_record_digest"] == RELEASE_RECORD_DIGEST
          and len(gen["registry_digest"]) == 64
          and gen["inert_config_digest"] == INERT_CONFIG_DIGEST,
          f"manifest {stack.manifest_digest[:16]}...")
    ks = stack.keeper_status()
    check("W0 generation grant stands at the keeper for this writer "
          "instance",
          ks["grant"]["generation"] == 1
          and ks["grant"]["writer_instance"] == stack.writer.instance
          and ks["covered"] >= 2,
          f"grant={ks['grant']} covered={ks['covered']}")
    fp = stack.floor_position()
    check("W0 floor covers the keeper head (grant + genesis anchored)",
          fp["anchor_seq"] == ks["covered"],
          f"floor anchor_seq={fp['anchor_seq']} covered={ks['covered']}")
    return stack


# ---------------------------------------------------------------- W1
def w1_fencing(launcher, stack: Stack) -> None:
    # T01: a second writer on the same state surface refuses.
    rd, wr = os.pipe()
    comp2 = launcher.spawn(
        "writer",
        extra_env={"COV_CFG_MANIFEST_DIGEST": stack.manifest_digest,
                   "COV_CFG_RUN_ID": stack.run_id},
        extra_pipes={"anchor": (rd, wr)},
        state_root_override=stack.store_state,
    )
    status2 = None
    path2 = os.path.join(stack.store_state,
                         f"startup-status-{comp2.instance}.json")
    deadline = time.time() + 10
    while time.time() < deadline:
        if os.path.exists(path2):
            with open(path2) as fh:
                status2 = json.load(fh)
            break
        time.sleep(0.05)
    outcome = comp2.attest_exit()
    check("W1 T01 second writer refuses on the writer lock, exit 71",
          status2 is not None and not status2["ok"]
          and "writer lock" in (status2["refusal"] or "")
          and outcome["outcome"] == {"kind": "exit", "code": 71},
          f"refusal={status2 and status2['refusal']} outcome={outcome['outcome']}")
    # Keeper-level fencing: the standing generation cannot be
    # re-granted to a different instance.
    resp = stack.anchor.request({
        "op": "grant", "generation": stack.generation,
        "writer_instance": "a-different-instance",
        "manifest_digest": stack.manifest_digest})
    check("W1 T01 keeper refuses to re-grant the standing generation "
          "to another instance",
          not resp.get("ok") and "different" in resp.get("error", ""),
          f"error={resp.get('error')}")
    # A request bound to a non-current generation refuses in the order.
    resp = stack.request("operator", "mandate.grant",
                         {"lineage": "L9", "cap": 5}, object_name="L9",
                         generation=stack.generation + 5)
    check("W1 request bound to a non-current generation refuses "
          "GENERATION_MISMATCH",
          refused(resp, "GENERATION_MISMATCH"), f"resp={resp}")


# ---------------------------------------------------------------- W2
def w2_lifecycle(launcher, stack: Stack) -> None:
    op = stack.open_operation("L1", cap=1000, amount=400, nonce="aa" * 16)
    commit = stack.commit_operation(op)
    check("W2 inert lifecycle: reserve -> commitment granted + anchored",
          granted(commit), f"resp={commit}")
    receipt = commit.get("receipt", {})
    op_row = stack.read("operation", op)["record"]
    check("W2 receipt binds manifest, operation, commitment, position",
          receipt.get("manifest_digest") == stack.manifest_digest
          and receipt.get("operation_id") == op
          and receipt.get("commitment_digest")
          == op_row["commitment_digest"]
          and receipt.get("transition") == "commitment.record",
          f"receipt={receipt}")
    rec = keeper_record(stack, receipt["anchor_seq"])
    check("W2 receipt anchor commitment verifies under the anchor key",
          rec["anchor_digest"] == receipt["anchor_digest"]
          and rec["chain_digest"] == receipt["chain_digest"]
          and records.verify_head_record(
              bytes.fromhex(stack.anchor_pub), rec),
          f"anchor_seq={receipt['anchor_seq']}")
    both = stack.claim_and_produce(op)
    check("W2 gate.claim + gate.production granted; production receipt "
          "binds the inert config identity",
          granted(both["claim"]) and granted(both["production"])
          and both["production"]["receipt"]["config_identity"]
          == INERT_CONFIG_DIGEST,
          f"production={both['production']}")
    inst = stack.actors["claimant-a"]["instance"]
    steps = [
        ("production.claim", "claimant-a",
         {"operation": op, "instance": inst}),
        ("gate.release", "claimant-a",
         {"operation": op, "output": "token-1"}),
        ("delivery.attempt", "claimant-a", {"operation": op}),
        ("delivery.confirm", "claimant-a", {"operation": op}),
        ("settlement.record", "operator", {"operation": op}),
    ]
    ok = True
    for cls, actor, payload in steps:
        resp = stack.op_request(actor, cls, payload, op)
        ok = ok and granted(resp)
    row = stack.read("operation", op)["record"]
    check("W2 production.claim -> release -> attempt -> confirm -> "
          "settle all granted; operation final state coherent",
          ok and row["production_state"] == "consumed"
          and row["delivery_state"] == "confirmed"
          and row["settled"] == 400,
          f"row settled={row['settled']} delivery={row['delivery_state']}")
    # DR2-F03 reads: coherent view + covering anchored head.
    ev_read = stack.read("event", both["claim"]["event_seq"])
    check("W2 read returns the record with its covering anchored head, "
          "signature verifiable by the consumer",
          ev_read["record"]["chain_digest"]
          == both["claim"]["chain_digest"]
          and ev_read["anchor_record"]["chain_digest"]
          == ev_read["record"]["chain_digest"]
          and records.verify_head_record(
              bytes.fromhex(stack.anchor_pub), ev_read["anchor_record"]),
          f"position={ev_read['position']}")
    # Export: independent recomputation of the whole order.
    export = stack.read("export", None)["record"]
    prev = b"\x00" * 32
    chain_ok = True
    by_seq = {}
    for framed_hex in export["events"]:
        parsed = evt.parse_event(bytes.fromhex(framed_hex))
        if parsed["prev_chain"] != prev:
            chain_ok = False
        prev = parsed["chain_digest"]
        by_seq[parsed["seq"]] = parsed["chain_digest"].hex()
    anchor_ok = True
    last_digest = None
    for rec in export["anchor_records"]:
        if not records.verify_head_record(
                bytes.fromhex(stack.anchor_pub), rec):
            anchor_ok = False
        if last_digest is not None \
                and rec["prev_anchor_digest"] != last_digest:
            anchor_ok = False
        last_digest = rec["anchor_digest"]
        if rec["event_seq"] >= 1 \
                and by_seq.get(rec["event_seq"]) != rec["chain_digest"]:
            anchor_ok = False
    status = stack.status()
    check("W2 export recomputes: COVEVT1 chain linkage + keeper "
          "records match every event and verify",
          chain_ok and anchor_ok
          and prev.hex() == status["head_chain"],
          f"events={len(export['events'])} "
          f"anchor_records={len(export['anchor_records'])}")


# ---------------------------------------------------------------- W3
def w3_replay(launcher, stack: Stack) -> None:
    def state_digest():
        return stack.read("mandate", "L1")["record"]["state_digest"]

    env_s = stack.build("operator", "mandate.suspend", {"lineage": "L1"},
                        object_name="L1",
                        expected_predecessor=bytes.fromhex(state_digest()))
    resp = stack.writer.request(env_s)
    check("W3 mandate.suspend granted with predecessor binding",
          granted(resp), f"resp={resp}")
    suspended_digest = state_digest()
    env_l = stack.build("operator", "mandate.lift", {"lineage": "L1"},
                        object_name="L1",
                        expected_predecessor=bytes.fromhex(suspended_digest))
    lift = stack.writer.request(env_l)
    lift_seq = lift["event_seq"]
    check("W3 mandate.lift granted", granted(lift), f"resp={lift}")
    env_stop = stack.build("operator", "mandate.stop", {"lineage": "L1"},
                           object_name="L1",
                           expected_predecessor=bytes.fromhex(state_digest()))
    stop = stack.writer.request(env_stop)
    check("W3 mandate.stop granted", granted(stop), f"resp={stop}")
    head_before = stack.status()["head_seq"]
    replay = stack.writer.request(env_l)
    head_after = stack.status()["head_seq"]
    state = stack.read("mandate", "L1")["record"]["state"]
    check("W3 COVREQ1 replayed lift after stop returns the recorded "
          "disposition, appends no event, stop stands",
          replay.get("replayed") is True
          and replay["event_seq"] == lift_seq
          and replay["decision"] == "granted"
          and head_before == head_after and state == "stopped",
          f"replay event_seq={replay.get('event_seq')} head "
          f"{head_before}->{head_after} state={state}")
    identity = reqm.parse_request(
        bytes.fromhex(env_l["covreq1"]))["request_identity"]
    conflict = stack.build(
        "operator", "mandate.lift", {"lineage": "L1", "note": "altered"},
        object_name="L1", request_identity=identity,
        expected_predecessor=bytes.fromhex(state_digest()))
    resp = stack.writer.request(conflict)
    check("W3 conflicting reuse of a recorded replay key refuses, "
          "no event appended",
          resp.get("ok") is False and "conflicting" in resp.get("error", "")
          and stack.status()["head_seq"] == head_after,
          f"resp={resp}")
    stale = stack.build("operator", "mandate.lift", {"lineage": "L1"},
                        object_name="L1",
                        expected_predecessor=bytes.fromhex(
                            suspended_digest))
    resp = stack.writer.request(stale)
    check("W3 new identity with a non-current expected predecessor "
          "refuses STALE",
          refused(resp, "STALE"), f"resp={resp}")


# ---------------------------------------------------------------- W4
def w4_cap(launcher) -> None:
    stack = new_stack(launcher, limits={"outstanding": 2})
    try:
        stack.request("operator", "mandate.grant",
                      {"lineage": "L1", "cap": 1000}, object_name="L1")
        ops = {}
        for tag, nonce, amount in (("op1", "01" * 16, 600),
                                   ("op2", "02" * 16, 600)):
            stack.request("boundary", "nonce.register",
                          {"lineage": "L1", "nonce": nonce},
                          object_name="L1")
            ops[tag] = stack.operation_id("L1", nonce)
            resp = stack.op_request("boundary", "accounting.reserve",
                                    {"operation": ops[tag],
                                     "amount": amount}, ops[tag])
            if tag == "op2":
                check("W4 T06 reservation beyond the mandate cap "
                      "refuses CAP_EXCEEDED on true totals",
                      refused(resp, "CAP_EXCEEDED"), f"resp={resp}")
                resp = stack.op_request(
                    "boundary", "accounting.reserve",
                    {"operation": ops[tag], "amount": 400}, ops[tag])
                check("W4 T06 reservation within the cap granted",
                      granted(resp), f"resp={resp}")
        check("W4 commitments for op1 + op2 granted",
              granted(stack.commit_operation(ops["op1"]))
              and granted(stack.commit_operation(ops["op2"])), "")
        # Remediation (Q3-F05): the two commitments did NOT release
        # exposure back under the cap. Cumulative exposure is
        # reserved + committed + settled = 1000 = the cap, so any
        # further reservation refuses CAP_EXCEEDED. (The pre-
        # remediation form of this check expected a grant here; it
        # encoded exactly the incomplete equation Astra cited.)
        stack.request("boundary", "nonce.register",
                      {"lineage": "L1", "nonce": "03" * 16},
                      object_name="L1")
        ops["op3"] = stack.operation_id("L1", "03" * 16)
        resp = stack.op_request("boundary", "accounting.reserve",
                                {"operation": ops["op3"], "amount": 100},
                                ops["op3"])
        check("W4 op3 reservation after the commitments refuses "
              "CAP_EXCEEDED on the cumulative equation (Q3-F05)",
              refused(resp, "CAP_EXCEEDED"), f"resp={resp}")
    finally:
        stack.shutdown()
    # The outstanding-ceiling coverage, on a within-cap lifecycle:
    # three commitments of 300 under a 1000 cap (cumulative 900).
    stack = new_stack(launcher, limits={"outstanding": 2})
    try:
        stack.request("operator", "mandate.grant",
                      {"lineage": "L1", "cap": 1000}, object_name="L1")
        ops = {}
        for tag, nonce in (("op1", "11" * 16), ("op2", "12" * 16),
                           ("op3", "13" * 16)):
            stack.request("boundary", "nonce.register",
                          {"lineage": "L1", "nonce": nonce},
                          object_name="L1")
            ops[tag] = stack.operation_id("L1", nonce)
            resp = stack.op_request(
                "boundary", "accounting.reserve",
                {"operation": ops[tag], "amount": 300}, ops[tag])
            assert granted(resp), f"reserve {tag}: {resp}"
        assert granted(stack.commit_operation(ops["op1"]))
        assert granted(stack.commit_operation(ops["op2"]))
        resp = stack.commit_operation(ops["op3"])
        check("W4 T06 third commitment refuses OUTSTANDING_LIMIT at "
              "the configured ceiling of 2",
              refused(resp, "OUTSTANDING_LIMIT"), f"resp={resp}")
        stack.claim_and_produce(ops["op1"])
        inst = stack.actors["claimant-a"]["instance"]
        for cls, actor, payload in (
                ("production.claim", "claimant-a",
                 {"operation": ops["op1"], "instance": inst}),
                ("gate.release", "claimant-a",
                 {"operation": ops["op1"], "output": "token-1"}),
                ("delivery.attempt", "claimant-a",
                 {"operation": ops["op1"]}),
                ("delivery.confirm", "claimant-a",
                 {"operation": ops["op1"]}),
                ("settlement.record", "operator",
                 {"operation": ops["op1"]})):
            stack.op_request(actor, cls, payload, ops["op1"])
        resp = stack.commit_operation(ops["op3"])
        check("W4 after one settlement the outstanding ceiling admits "
              "the third commitment",
              granted(resp), f"resp={resp}")
    finally:
        stack.shutdown()


# ---------------------------------------------------------------- W5
def w5_consumption(launcher) -> None:
    stack = new_stack(launcher)
    try:
        op = stack.open_operation("L1", cap=1000, amount=400,
                                  nonce="bb" * 16)
        stack.commit_operation(op)
        stack.claim_and_produce(op)
        resp = stack.op_request(
            "claimant-b", "production.claim",
            {"operation": op,
             "instance": stack.actors["claimant-b"]["instance"]}, op)
        check("W5 T07 production.claim by a non-holder refuses",
              refused(resp, "WRONG_CLASS"), f"resp={resp}")
        env_win = stack.build(
            "claimant-a", "production.claim",
            {"operation": op,
             "instance": stack.actors["claimant-a"]["instance"]},
            object_digest=bytes.fromhex(op))
        win = stack.writer.request(env_win)
        check("W5 T07 the standing claimant consumes the production "
              "permission (one winner)",
              granted(win) and "receipt" in win, f"resp={win}")
        resp = stack.op_request(
            "claimant-a", "production.claim",
            {"operation": op,
             "instance": stack.actors["claimant-a"]["instance"]}, op)
        check("W5 T07 a second consumption under a new identity "
              "refuses CONSUMPTION_EXISTS",
              refused(resp, "CONSUMPTION_EXISTS"), f"resp={resp}")
        head_before = stack.status()["head_seq"]
        replay = stack.writer.request(env_win)
        check("W5 T08 the winner's replayed consumption returns the "
              "historical disposition only, no new event",
              replay.get("replayed") is True
              and replay["decision"] == "granted"
              and stack.status()["head_seq"] == head_before,
              f"replay={replay}")
        inst = stack.actors["claimant-a"]["instance"]
        stack.op_request("claimant-a", "gate.release",
                         {"operation": op, "output": "token-1"}, op)
        first = stack.op_request("claimant-a", "delivery.attempt",
                                 {"operation": op}, op)
        second = stack.op_request("claimant-a", "delivery.attempt",
                                  {"operation": op}, op)
        check("W5 T08 delivery.attempt granted once; a second attempt "
              "refuses ATTEMPT_EXISTS",
              granted(first) and refused(second, "ATTEMPT_EXISTS"),
              f"first={first} second={second}")
        unc = stack.op_request("claimant-a", "delivery.uncertain",
                               {"operation": op}, op)
        third = stack.op_request("claimant-a", "delivery.attempt",
                                 {"operation": op}, op)
        row = stack.read("operation", op)["record"]
        check("W5 T08 attempt without confirmation stands Attempted "
              "-> Uncertain; no second attempt is possible",
              granted(unc) and refused(third, "ATTEMPT_EXISTS")
              and row["delivery_state"] == "uncertain",
              f"row delivery={row['delivery_state']}")
        resp = stack.op_request("operator", "settlement.record",
                                {"operation": op}, op)
        check("W5 settlement records against the uncertain delivery",
              granted(resp), f"resp={resp}")
    finally:
        stack.shutdown()


# ---------------------------------------------------------------- W6
def _drive_to(stack: Stack, op: str, stage: str) -> None:
    stack.commit_operation(op)
    if stage == "committed":
        return
    stack.claim_and_produce(op)
    if stage == "produced":
        return
    inst = stack.actors["claimant-a"]["instance"]
    stack.op_request("claimant-a", "production.claim",
                     {"operation": op, "instance": inst}, op)
    if stage == "consumed":
        return
    stack.op_request("claimant-a", "gate.release",
                     {"operation": op, "output": "token-1"}, op)


def w6_stop_boundary(launcher) -> None:
    # A: stop after production consumption, before the release gate.
    stack = new_stack(launcher)
    try:
        op = stack.open_operation("L1", cap=1000, amount=400,
                                  nonce="cc" * 16)
        _drive_to(stack, op, "consumed")
        stop = stack.request("emergency", "authority.stop",
                             {"scope": "global"})
        rel = stack.op_request("claimant-a", "gate.release",
                               {"operation": op, "output": "token-1"}, op)
        new = stack.request("operator", "mandate.grant",
                            {"lineage": "L2", "cap": 5}, object_name="L2")
        att = stack.op_request("claimant-a", "delivery.attempt",
                               {"operation": op}, op)
        check("W6 T08 stop granted; stop before the release gate "
              "defeats gate.release and new authorizations; no "
              "attempt without a release",
              granted(stop) and refused(rel, "AUTHORITY_STOPPED")
              and refused(new, "AUTHORITY_STOPPED")
              and refused(att, "TRANSITION_DEFEATED"),
              f"stop={stop} release={rel} attempt={att}")
    finally:
        stack.shutdown()
    # B: stop after the release gate — the standing permission stands.
    stack = new_stack(launcher)
    try:
        op = stack.open_operation("L1", cap=1000, amount=400,
                                  nonce="dd" * 16)
        _drive_to(stack, op, "released")
        stop = stack.request("emergency", "authority.stop",
                             {"scope": "global"})
        att = stack.op_request("claimant-a", "delivery.attempt",
                               {"operation": op}, op)
        conf = stack.op_request("claimant-a", "delivery.confirm",
                                {"operation": op}, op)
        settle = stack.op_request("operator", "settlement.record",
                                  {"operation": op}, op)
        check("W6 T08 stop after the release gate does NOT defeat "
              "delivery.attempt: the claim evaluated the standing "
              "authorization at its own anchored position",
              granted(stop) and granted(att) and granted(conf)
              and granted(settle),
              f"attempt={att} settle={settle}")
    finally:
        stack.shutdown()
    # C: stop after gate.production — production.claim (consumption)
    # stands, gate.release (a new authorization) is defeated.
    stack = new_stack(launcher)
    try:
        op = stack.open_operation("L1", cap=1000, amount=400,
                                  nonce="ee" * 16)
        _drive_to(stack, op, "produced")
        stop = stack.request("emergency", "authority.stop",
                             {"scope": "global"})
        inst = stack.actors["claimant-a"]["instance"]
        claim = stack.op_request("claimant-a", "production.claim",
                                 {"operation": op, "instance": inst}, op)
        rel = stack.op_request("claimant-a", "gate.release",
                               {"operation": op, "output": "token-1"}, op)
        check("W6 T08 stop after gate.production does not defeat "
              "production.claim but defeats gate.release",
              granted(stop) and granted(claim)
              and refused(rel, "AUTHORITY_STOPPED"),
              f"claim={claim} release={rel}")
    finally:
        stack.shutdown()


# ---------------------------------------------------------------- W7
def _commit_env(stack: Stack, op: str) -> dict:
    # Q3-R01: the approval chain is bound before the commitment
    # envelope is built — the envelope names the bound envelope
    # digest, as the corrected commitment contract requires.
    if op not in stack._bound_ops:
        stack.bind_approval(op)
    read = stack.read("mandate", "L1")
    amount = stack.read("operation", op)["record"]["reserved"]
    digest = expected_commitment_digest(
        op, amount, read["record"]["state_digest"])
    return stack.build(
        "boundary", "commitment.record",
        {"operation": op, "amount": amount, "commitment_digest": digest,
         "envelope_digest": stack._bound_envelopes[op]},
        object_digest=bytes.fromhex(op))


def w7_kills(launcher) -> None:
    # T02: kill after commit, before the anchor acknowledgment.
    stack = new_stack(launcher, writer_cfg={
        "kill_after": "after_commit", "kill_class": "commitment.record"})
    try:
        op = stack.open_operation("L1", cap=1000, amount=400,
                                  nonce="f1" * 16)
        env = _commit_env(stack, op)
        resp = stack.writer.request(env)
        outcome = stack.writer.attest_exit()["outcome"]
        check("W7 T02 writer killed after commit on commitment.record "
              "(exit 99, no response published)",
              resp is None and outcome == {"kind": "exit", "code": 99},
              f"resp={resp} outcome={outcome}")
        status = stack.respawn_writer()
        check("W7 T02 restart finds the unanchored extension and "
              "suspends (DR2-F05)",
              status is not None and status["ok"]
              and status["mode"] == "suspended",
              f"status mode={status and status['mode']}")
        head_before = stack.status()["head_seq"]
        read_ok = stack.read("head", None)
        blocked = stack.request("operator", "mandate.grant",
                                {"lineage": "L2", "cap": 5},
                                object_name="L2")
        check("W7 T02 while suspended: reads are served, new "
              "authority is NOT recorded or evaluated",
              read_ok.get("ok") is True
              and blocked.get("suspended") is True
              and stack.status()["head_seq"] == head_before,
              f"blocked={blocked}")
        head_chain = stack.status()["head_chain"]
        rec = stack.writer.request(stack.build(
            "recovery", "writer.recovery", {"action": "reconcile"},
            expected_predecessor=bytes.fromhex(head_chain)))
        row = stack.read("operation", op)["record"]
        reconciled = rec.get("reconciled") or []
        check("W7 T02 writer.recovery reconciles the residue in "
              "order: commitment revalidated, anchored, suspension "
              "lifts",
              len(reconciled) == 1
              and reconciled[0]["outcome"] == "revalidated"
              and rec.get("mode") == "serving",
              f"rec={rec}")
        check("W7 T02 reconciled commitment stands in derived state",
              bool(row["commitment_digest"])
              and row["approval_state"] == "consumed",
              f"row={row['approval_state']}")
        head_before = stack.status()["head_seq"]
        replay = stack.writer.request(env)
        check("W7 T02 replay of the killed commitment returns the "
              "recorded disposition ONLY (remediation Q3-F02: no "
              "receipt is returned or reconstructed); no duplicate "
              "event, no duplicate authority",
              replay.get("replayed") is True
              and replay.get("anchored") is True
              and replay.get("disposition_only") is True
              and "receipt" not in replay
              and stack.status()["head_seq"] == head_before,
              f"replay={replay}")
    finally:
        stack.shutdown()
    # T03: kill after the anchor acknowledgment, before the response.
    stack = new_stack(launcher, writer_cfg={
        "kill_after": "after_anchor", "kill_class": "gate.production"})
    try:
        op = stack.open_operation("L1", cap=1000, amount=400,
                                  nonce="f2" * 16)
        stack.commit_operation(op)
        claim = stack.op_request(
            "claimant-a", "gate.claim",
            {"operation": op,
             "commitment": stack.read("operation", op)
             ["record"]["commitment_digest"],
             "instance": stack.actors["claimant-a"]["instance"]}, op)
        env = stack.build(
            "claimant-a", "gate.production",
            {"operation": op,
             "commitment": stack.read("operation", op)
             ["record"]["commitment_digest"],
             "config": INERT_CONFIG_DIGEST},
            object_digest=bytes.fromhex(op))
        resp = stack.writer.request(env)
        outcome = stack.writer.attest_exit()["outcome"]
        check("W7 T03 writer killed after the floor-respecting "
              "anchor acknowledgment on gate.production (exit 99)",
              resp is None and outcome == {"kind": "exit", "code": 99},
              f"resp={resp} outcome={outcome}")
        status = stack.respawn_writer()
        head_before = stack.status()["head_seq"]
        replay = stack.writer.request(env)
        row = stack.read("operation", op)["record"]
        check("W7 T03 restart is serving (the anchoring was durable); "
              "replay returns the disposition ONLY (remediation "
              "Q3-F02: no receipt), no duplicate event",
              status is not None and status["mode"] == "serving"
              and replay.get("replayed") is True
              and replay.get("anchored") is True
              and replay.get("disposition_only") is True
              and "receipt" not in replay
              and stack.status()["head_seq"] == head_before
              and row["production_state"] == "authorized",
              f"replay={replay} row={row['production_state']}")
    finally:
        stack.shutdown()


# ---------------------------------------------------------------- W8
def _copy_store(stack: Stack, dest: str) -> None:
    os.makedirs(dest, exist_ok=True)
    for name in ("store.db", "store.db-wal"):
        path = os.path.join(stack.store_state, name)
        if os.path.exists(path):
            shutil.copyfile(path, os.path.join(dest, name))


def _restore_store(stack: Stack, src: str) -> None:
    for name in os.listdir(stack.store_state):
        if name.startswith("store.db"):
            os.unlink(os.path.join(stack.store_state, name))
    for name in os.listdir(src):
        shutil.copyfile(os.path.join(src, name),
                        os.path.join(stack.store_state, name))
        os.chown(os.path.join(stack.store_state, name),
                 identities.uid_of("writer"), identities.gid_of("writer"))


def w8_rollback(launcher) -> None:
    # T04: the store rolled back below an anchored stop.
    stack = new_stack(launcher)
    backup = tempfile.mkdtemp(prefix="cov2b-snap-")
    try:
        stack.request("operator", "mandate.grant",
                      {"lineage": "L1", "cap": 1000}, object_name="L1")
        _copy_store(stack, backup)
        stop = stack.request("emergency", "authority.stop",
                             {"scope": "global"})
        note = stack.read("export", None)["record"]
        check("W8 T04 setup: stop anchored; consumer export notes "
              "the stopped head",
              granted(stop) and len(note["events"]) == 3,
              f"events={len(note['events'])}")
        stack.shutdown()
        _restore_store(stack, backup)
        status = stack.respawn_writer()
        check("W8 T04 store rolled back below the anchored stop: "
              "startup refuses — the anchor is ahead of the store; "
              "agreeing stale notes cannot establish a recovery "
              "position",
              status is not None and not status["ok"]
              and "anchor is ahead" in (status["refusal"] or ""),
              f"refusal={status and status['refusal']}")
    finally:
        stack.shutdown()
    # T05: the keeper log rolled back with the floor intact.
    stack = new_stack(launcher)
    try:
        stack.request("operator", "mandate.grant",
                      {"lineage": "L1", "cap": 1000}, object_name="L1")
        stack.request("boundary", "nonce.register",
                      {"lineage": "L1", "nonce": "a1" * 16},
                      object_name="L1")
        stack.shutdown()
        log_path = os.path.join(stack.anchor_state, "anchor.log")
        bodies, _tail = framing.read_log(log_path)
        with open(log_path, "wb") as fh:
            for body in bodies[:-1]:
                fh.write(framing.encode_frame(body))
        os.chown(log_path, identities.uid_of("anchor"),
                 identities.gid_of("anchor"))
        os.chmod(log_path, 0o600)
        status = stack.respawn_writer()
        check("W8 T05 keeper log rolled back under an intact floor: "
              "the keeper refuses and the writer refuses with it",
              status is not None and not status["ok"]
              and "keeper refused" in (status["refusal"] or ""),
              f"refusal={status and status['refusal']}")
    finally:
        stack.shutdown()
    # T05b: an in-store class substitution breaks the chain.
    stack = new_stack(launcher)
    try:
        stack.request("operator", "mandate.grant",
                      {"lineage": "L1", "cap": 1000}, object_name="L1")
        stack.shutdown()
        db = os.path.join(stack.store_state, "store.db")
        conn = sqlite3.connect(db)
        conn.execute("UPDATE events SET class='authority.stop' "
                     "WHERE seq=1")
        conn.commit()
        conn.close()
        status = stack.respawn_writer()
        check("W8 T05 in-store class substitution fails chain "
              "validation at startup: refusal, nothing authorized "
              "from a substituted history",
              status is not None and not status["ok"]
              and "chain invalid" in (status["refusal"] or ""),
              f"refusal={status and status['refusal']}")
    finally:
        stack.shutdown()


# ---------------------------------------------------------------- W9
def w9_atomicity_classes(launcher) -> None:
    stack = new_stack(launcher)
    try:
        resp = stack.request("boundary", "accounting.commit",
                             {"operation": "00" * 32})
        check("W9 T10 the withdrawn class accounting.commit refuses "
              "CLASS_WITHDRAWN in the order",
              refused(resp, "CLASS_WITHDRAWN"), f"resp={resp}")
        resp = stack.request("emergency", "mandate.grant",
                             {"lineage": "L1", "cap": 5},
                             object_name="L1")
        check("W9 emergency actor submitting mandate.grant refuses "
              "WRONG_CLASS on its face",
              refused(resp, "WRONG_CLASS"), f"resp={resp}")
        op1 = stack.open_operation("L1", cap=1000, amount=100,
                                   nonce="a9" * 16)
        cancel = stack.op_request("approver", "approval.cancel",
                                  {"operation": op1}, op1)
        commit = stack.commit_operation(op1)
        check("W9 T10 cancel before commitment: the order decides — "
              "cancel stands, commitment refuses APPROVAL_VOIDED",
              granted(cancel) and refused(commit, "APPROVAL_VOIDED"),
              f"cancel={cancel} commit={commit}")
        op2 = stack.open_operation("L1", cap=1000, amount=100,
                                   nonce="a8" * 16)
        commit = stack.commit_operation(op2)
        cancel = stack.op_request("approver", "approval.cancel",
                                  {"operation": op2}, op2)
        check("W9 T10 commitment before cancel: commitment stands "
              "atomically, cancel refuses APPROVAL_CONSUMED",
              granted(commit) and refused(cancel, "APPROVAL_CONSUMED"),
              f"commit={commit} cancel={cancel}")
    finally:
        stack.shutdown()
    # T10 interruption: kill before commit — nothing durable lands.
    stack = new_stack(launcher, writer_cfg={
        "kill_after": "before_commit", "kill_class": "commitment.record"})
    try:
        op = stack.open_operation("L1", cap=1000, amount=400,
                                  nonce="a7" * 16)
        env = _commit_env(stack, op)
        # Round 2 (Q3-R01): _commit_env binds the approval chain
        # first (its events land, anchored); the head is read AFTER
        # the envelope is built — the killed commitment itself must
        # land nothing beyond this point.
        head_before = stack.status()["head_seq"]
        resp = stack.writer.request(env)
        outcome = stack.writer.attest_exit()["outcome"]
        # The respawn restores the profile's authoritative tip (the
        # corrected commitment contract checks expiry against it);
        # the kill configuration is spent.
        status = stack.respawn_writer(harness_tip=HARNESS_TIP)
        row = stack.read("operation", op)["record"]
        check("W9 T10 kill before commit: commitment + consumption "
              "+ accounting land together or not at all — here, not "
              "at all; the reservation still stands",
              resp is None and outcome == {"kind": "exit", "code": 99}
              and status["mode"] == "serving"
              and stack.status()["head_seq"] == head_before
              and row["approval_state"] == "standing"
              and row["commitment_digest"] is None,
              f"head {head_before} row={row['approval_state']}")
        replay = stack.writer.request(env)
        fresh = _commit_env(stack, op)
        resp = stack.writer.request(fresh)
        check("W9 T10 the killed request identity was never "
              "recorded: the old envelope refuses "
              "GENERATION_MISMATCH against the new writer "
              "generation (no disposition exists for it), and a "
              "fresh commitment under the current generation is "
              "granted",
              refused(replay, "GENERATION_MISMATCH") and granted(resp),
              f"replay={replay} fresh={resp}")
    finally:
        stack.shutdown()


# ---------------------------------------------------------------- W10
def w10_limits(launcher) -> None:
    stack = new_stack(launcher, limits={"total_bytes": 900000,
                                        "reserve_bytes": 200000})
    try:
        refusal = None
        count = 0
        for i in range(3000):
            resp = stack.request("operator", "mandate.grant",
                                 {"lineage": f"S{i}", "cap": 1},
                                 object_name=f"S{i}")
            count = i + 1
            if refused(resp, "STORAGE_ORDINARY_EXHAUSTED"):
                refusal = resp
                break
            if not granted(resp):
                break
        stop = stack.request("emergency", "authority.stop",
                             {"scope": "global"})
        meter = stack.status()["meter"]
        check("W10 T18 ordinary grants refuse "
              "STORAGE_ORDINARY_EXHAUSTED before the protected "
              "reserve; the refusal itself is recorded",
              refusal is not None and refusal.get("recorded") is True,
              f"grants before refusal={count}")
        check("W10 T18 the emergency stop still records from the "
              "protected reserve",
              granted(stop) and meter["total_bytes"] <= 900000 + 8192,
              f"meter={meter['total_bytes']} stop={stop.get('decision')}")
    finally:
        stack.shutdown()
    stack = new_stack(launcher, limits={"total_bytes": 4096,
                                        "reserve_bytes": 1024})
    try:
        resp = stack.request("operator", "mandate.grant",
                             {"lineage": "L1", "cap": 5}, object_name="L1")
        stop = stack.request("emergency", "authority.stop",
                             {"scope": "global"})
        report_path = os.path.join(stack.store_state,
                                   "incompleteness.json")
        outcome = stack.writer.attest_exit()["outcome"]
        check("W10 T18 beyond the reserve the stop cannot record: "
              "the writer fails closed with an evidence-"
              "incompleteness report and exits 72",
              refused(resp, "STORAGE_ORDINARY_EXHAUSTED")
              and stop.get("fatal") == "evidence-incompleteness"
              and os.path.exists(report_path)
              and outcome == {"kind": "exit", "code": 72},
              f"stop={stop} outcome={outcome}")
    finally:
        stack.shutdown()
    stack = new_stack(launcher, limits={"queue_ordinary": 2,
                                        "queue_stop": 2})
    try:
        hold_path = os.path.join(stack.store_state, "hold")
        with open(hold_path, "w") as fh:
            fh.write("hold\n")
        env_a = stack.build("operator", "mandate.grant",
                            {"lineage": "Q1", "cap": 5}, object_name="Q1")
        env_b = stack.build("operator", "mandate.grant",
                            {"lineage": "Q2", "cap": 5}, object_name="Q2")
        env_c = stack.build("operator", "mandate.grant",
                            {"lineage": "Q3", "cap": 5}, object_name="Q3")
        env_s = stack.build("emergency", "authority.stop",
                            {"scope": "global"})
        ra = stack.writer.request(env_a)
        rb = stack.writer.request(env_b)
        rc = stack.writer.request(env_c)
        rs = stack.writer.request(env_s)
        check("W10 T18 bounded queues: ordinary lane fills at 2 and "
              "refuses QUEUE_FULL; the stop lane stays protected",
              ra.get("queued") and rb.get("queued")
              and rc.get("intake_refusal") == "QUEUE_FULL"
              and rs.get("queued") and rs.get("lane") == "stop",
              f"a={ra} b={rb} c={rc} s={rs}")
        os.unlink(hold_path)
        stack.writer.request({"op": "release_hold"})
        results = stack.writer.request({"op": "drain_results"})["results"]
        check("W10 T18 on release the stop lane processes FIRST: "
              "the queued stop lands before the queued grants, "
              "which then refuse AUTHORITY_STOPPED",
              len(results) == 3
              and results[0]["decision"] == "granted"
              and results[0]["event_seq"] < results[1]["event_seq"]
              and refused(results[1], "AUTHORITY_STOPPED")
              and refused(results[2], "AUTHORITY_STOPPED"),
              f"results={[(r.get('decision'), r.get('event_seq')) for r in results]}")
    finally:
        stack.shutdown()


# ---------------------------------------------------------------- W11
def w11_reads(launcher) -> None:
    stack = new_stack(launcher)
    try:
        op = stack.open_operation("L1", cap=1000, amount=400,
                                  nonce="b1" * 16)
        bad = stack.read("event", 1, sign_with="claimant-a")
        check("W11 DR2-F03 a read with a bad signature refuses",
              bad.get("ok") is False
              and "unauthenticated" in bad.get("error", ""),
              f"resp={bad}")
        good = stack.read("event", 1)
        check("W11 DR2-F03 an authenticated read returns the record "
              "and its covering keeper head; the consumer verifies "
              "the keeper signature itself",
              good["record"]["class"] == "mandate.grant"
              and good["anchor_record"]["chain_digest"]
              == good["record"]["chain_digest"]
              and records.verify_head_record(
                  bytes.fromhex(stack.anchor_pub),
                  good["anchor_record"]),
              f"position={good['position']}")
        export = stack.read("export", None)["record"]
        linked = all(
            export["anchor_records"][i]["prev_anchor_digest"]
            == export["anchor_records"][i - 1]["anchor_digest"]
            for i in range(1, len(export["anchor_records"])))
        check("W11 consumer continuity: the exported keeper records "
              "form one verifiable prefix chain",
              linked and len(export["anchor_records"]) >= 3,
              f"records={len(export['anchor_records'])}")
    finally:
        stack.shutdown()


# ---------------------------------------------------------------- W12
def _attestation(stack: Stack, op: str, claim_actor: str,
                 claim_instance: str, signer: str = "operator") -> dict:
    # Remediation (Q3-F03): the real-profile authority path accepts
    # ONLY the launcher-attested process form. This historical
    # harness helper now builds that mandatory form; the earlier
    # process-fact-free form survives only as the remediation
    # battery's negative case.
    body = {
        "operation": op,
        "claimant_actor": claim_actor,
        "claimant_instance": claim_instance,
        "attested_by": signer,
        "statement": "the claimant instance is excluded by the "
                     "launcher-attested process record for this run",
        "process": {
            "pid": 4242,
            "start_ticks": 12345,
            "boot_id": "lab-boot-1",
            "instance": "claimant-process-1",
            "pipes_closed": True,
            "reaped": True,
            "channels_inactive": True,
            "output_contained": True,
            "outcome": {"kind": "exit", "code": 0},
        },
    }
    digest = hashlib.sha256(b"COVEXCL1" + evt.canonical(body)).digest()
    att = dict(body)
    att["signature"] = ed25519.sign(
        stack.actors[signer]["seed"], digest).hex()
    return att


def w12_recovery_claim(launcher) -> None:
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
        resp = stack.op_request("recovery", "recovery.claim",
                                dict(base), op)
        check("W12 recovery.claim without the fencing attestation "
              "refuses FENCING_NOT_ESTABLISHED",
              refused(resp, "FENCING_NOT_ESTABLISHED"), f"resp={resp}")
        bad = dict(base)
        bad["attestation"] = _attestation(
            stack, op, row["claim_actor"], row["claim_instance"],
            signer="boundary")
        resp = stack.op_request("recovery", "recovery.claim", bad, op)
        check("W12 an attestation from a non-operator signer "
              "refuses FENCING_NOT_ESTABLISHED",
              refused(resp, "FENCING_NOT_ESTABLISHED"), f"resp={resp}")
        good = dict(base)
        good["attestation"] = _attestation(
            stack, op, row["claim_actor"], row["claim_instance"])
        resp = stack.op_request("recovery", "recovery.claim", good, op)
        check("W12 recovery.claim with the three fencing facts "
              "granted: claim preserved under the original claim, "
              "successor installed, generation bound",
              granted(resp), f"resp={resp}")
        op2 = stack.open_operation("L1", cap=1000, amount=100,
                                   nonce="c2" * 16)
        stack.commit_operation(op2)
        resp = stack.op_request(
            "claimant-a", "gate.claim",
            {"operation": op2,
             "commitment": stack.read("operation", op2)
             ["record"]["commitment_digest"],
             "instance": stack.actors["claimant-a"]["instance"]}, op2)
        check("W12 the fenced claimant instance refuses "
              "INSTANCE_RETIRED through the only channel that exists",
              refused(resp, "INSTANCE_RETIRED"), f"resp={resp}")
        inst_b = stack.actors["claimant-b"]["instance"]
        claim = stack.op_request("claimant-b", "production.claim",
                                 {"operation": op, "instance": inst_b}, op)
        rel = stack.op_request("claimant-b", "gate.release",
                               {"operation": op, "output": "token-1"}, op)
        att = stack.op_request("claimant-b", "delivery.attempt",
                               {"operation": op}, op)
        check("W12 the successor's production.claim proceeds under "
              "the original claim; release + attempt follow",
              granted(claim) and granted(rel) and granted(att),
              f"claim={claim.get('decision')} attempt={att.get('decision')}")
        again = dict(base)
        again["attestation"] = _attestation(
            stack, op, row["claim_actor"], row["claim_instance"])
        resp = stack.op_request("recovery", "recovery.claim", again, op)
        check("W12 a durable delivery attempt fences any further "
              "recovery: ATTEMPT_EXISTS",
              refused(resp, "ATTEMPT_EXISTS"), f"resp={resp}")
        stack.respawn_writer()
        stale = dict(base)
        stale["new_generation"] = 1
        stale["attestation"] = _attestation(
            stack, op, row["claim_actor"], row["claim_instance"])
        resp = stack.op_request("recovery", "recovery.claim", stale, op)
        check("W12 recovery.claim is generation-bound: after a "
              "writer restart the old generation refuses "
              "GENERATION_MISMATCH",
              refused(resp, "GENERATION_MISMATCH")
              and stack.generation == 2,
              f"resp={resp} gen={stack.generation}")
    finally:
        stack.shutdown()


# ---------------------------------------------------------------- W13
def w13_deferred() -> None:
    not_run("W13 T11 full COVCFG1 configuration-identity form",
            "DEFERRED to milestone 2E by name: 2B exercises the "
            "inert form (config substitution refuses CONFIG_MISMATCH "
            "at gate.production, W2/W7); COVCFG1 binds the real "
            "approval tool's configuration, which does not exist "
            "until 2D/2E")
    not_run("W13 T12/T13 boundary interruption forms that need a "
            "real signer process",
            "DEFERRED to 2E by name: the process-kill class is "
            "exercised at every durable boundary of the writer "
            "(W7/W9); signer-process interruption has no subject "
            "until the signer exists")
    not_run("W13 T15 approval-tool cases",
            "DEFERRED to milestone 2D by name (no codec/approval "
            "tool in 2B)")
    not_run("W13 T16 reconciliation decision cases",
            "DEFERRED to milestone 2F by name")
    not_run("W13 T17 codec equivalence cases",
            "DEFERRED to milestone 2D by name (no codec in 2B)")
    not_run("W13 credential/issuance lifecycle classes "
            "(credential.*, issuance.*)",
            "DEFERRED to milestone 2C by name: the classes are in "
            "the closed registry, refuse CLASS_DEFERRED in 2B, and "
            "no credential exists in this milestone")
    not_run("W13 section 16.4 live testnet demonstration + "
            "live-endpoint freshness qualification",
            "NOT RUN: outside the Stage 2 confined offline profile; "
            "carried from the Phase 1 / v0.4 qualification "
            "obligations")


# ---------------------------------------------------------------- main
def main() -> int:
    started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    launcher = Launcher()
    holder: dict[str, Stack] = {}

    def w0(launcher):
        holder["stack"] = w0_bringup(launcher)

    def w1(launcher):
        w1_fencing(launcher, holder["stack"])

    def w2(launcher):
        w2_lifecycle(launcher, holder["stack"])

    def w3(launcher):
        w3_replay(launcher, holder["stack"])
        holder["stack"].shutdown()

    for fn in (w0, w1, w2, w3, w4_cap, w5_consumption,
               w6_stop_boundary, w7_kills, w8_rollback,
               w9_atomicity_classes, w10_limits, w11_reads,
               w12_recovery_claim):
        section(fn, launcher)
    w13_deferred()
    tally = {"PASS": 0, "FAIL": 0, "NOT RUN": 0}
    for r in RESULTS:
        tally[r["result"]] += 1
    print("\n=== 2B battery tally ===")
    for k, v in tally.items():
        print(f"{k}: {v}")
    out = {
        "battery": "covenant-stage2-milestone-2b",
        "started": started,
        "finished": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "environment": {
            "os": os.uname().sysname + " " + os.uname().release,
            "machine": os.uname().machine,
            "python": sys.version.split()[0],
            "runner": "root shell (operator side)",
        },
        "tally": tally,
        "results": RESULTS,
    }
    out_path = os.path.join(
        identities.state_dir("operator"), "bootstrap",
        "battery-2b-results.json")
    try:
        with open(out_path, "w") as fh:
            json.dump(out, fh, indent=2)
        print(f"results written to {out_path}")
    except OSError as exc:
        print(f"could not write results file: {exc}")
    return 1 if tally["FAIL"] else 0


if __name__ == "__main__":
    sys.exit(main())
