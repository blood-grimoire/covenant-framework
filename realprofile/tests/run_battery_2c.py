#!/usr/bin/env python3
"""Milestone 2C battery — operator-side harness (TEST ONLY).

Runs the 2C acceptance battery for real against the authority
writer, the credential/issuance classes, and the laboratory
custody component, exercised in scratch stacks under the
laboratory identities. Credential keypairs are LABORATORY TEST
credentials only, generated inside the boundary under the custody
identity; key material never appears in this battery's output —
the custody artifact scan compares bytes in-process and reports
counts only.

Checks map to the D2-T groups of the Stage 2 design record (the
credential/issuance cases deferred by name in 2B, and the D2-T09 /
D2-T10 family). Cases that belong to later milestones are
recorded NOT RUN with the milestone named, never simulated.

Run as root from the repository root:
    python3 -m realprofile.tests.run_battery_2c
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import traceback

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from realprofile.authority import credentials as credm
from realprofile.authority import events as evt
from realprofile.authority import requests as reqm
from realprofile.authority.harness import Stack
from realprofile.boundary import identities
from realprofile.boundary.launcher import Launcher
from realprofile.custody.custody import fixture_seed
from realprofile.trustroots import ed25519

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
    root = tempfile.mkdtemp(prefix="cov2c-battery-")
    return Stack(launcher, root, **kw)


def head_seq(stack: Stack) -> int:
    return stack.read("head", None)["record"]["head_seq"]


def cred_read(stack: Stack, ref: str) -> dict:
    return stack.read("credential", ref)["record"]


def intent_read(stack: Stack, ref: str, env: str) -> dict:
    return stack.read("issuance", f"{ref}|{env}")["record"]


_counter = [0]


def uniq(prefix: str) -> str:
    _counter[0] += 1
    return f"{prefix}-{_counter[0]}"


def enroll(stack: Stack, label: str, ref: str, approver: str,
           cred_class: str = "custody-test", actor: str = "enrollment"):
    """The happy-path enrollment act, driven through custody:
    generate inside the boundary, build the COVCRED1 block, sign
    the proof of possession, submit. Returns (response, payload,
    public_key_hex)."""
    gen = stack.custody_op({"op": "generate", "label": label,
                            "class": cred_class})
    pub = gen["public_key"]
    block = credm.build_block(approver, ref, pub)
    digest = credm.block_digest(block)
    seq = head_seq(stack) + 1
    sig = stack.custody_op({"op": "sign_enroll", "label": label,
                            "credential_ref": ref,
                            "credential_digest": digest,
                            "enrollment_ledger": seq})
    payload = {"approver": approver, "credential_ref": ref,
               "block": block, "credential_digest": digest,
               "cred_class": cred_class, "enrollment_ledger": seq,
               "possession": sig["signature"]}
    resp = stack.request(actor, "credential.enroll", payload,
                         object_name=ref)
    return resp, payload, pub


def preserve(stack: Stack, label: str, ref: str, env: str,
             issuance_ledger: int, actor: str = "approver"):
    """Sign the laboratory issuance payload in custody and preserve
    the intent. Returns (response, custody signing result)."""
    sig = stack.custody_op({"op": "sign_issuance", "label": label,
                            "credential_ref": ref,
                            "envelope_digest": env,
                            "issuance_ledger": issuance_ledger})
    payload = {"credential_ref": ref, "envelope_digest": env,
               "issuance_ledger": issuance_ledger,
               "payload_hash": sig["payload_hash"],
               "signature": sig["signature"]}
    resp = stack.request(actor, "issuance.preserve", payload,
                         object_name=credm.intent_object_name(ref, env))
    return resp, sig


def complete(stack: Stack, ref: str, env: str, sig: dict,
             payload_bytes: bytes | None = None,
             signature: str | None = None, actor: str = "approver"):
    row = intent_read(stack, ref, env)
    payload = {
        "credential_ref": ref, "envelope_digest": env,
        "payload": (bytes.fromhex(sig["payload"])
                    if payload_bytes is None else payload_bytes).hex(),
        "signature": sig["signature"] if signature is None else signature,
    }
    return stack.request(
        actor, "issuance.complete", payload,
        object_name=credm.intent_object_name(ref, env),
        expected_predecessor=bytes.fromhex(row["state_digest"]))


def env_digest(tag: str) -> str:
    return hashlib.sha256(f"envelope:{tag}".encode()).hexdigest()


# ---------------------------------------------------------------- C0
def c0_bringup_custody(launcher) -> None:
    stack = new_stack(launcher)
    try:
        st = stack.startup_status()
        check("C0 writer startup ok, serving (2C build)",
              st is not None and st["ok"] and st["mode"] == "serving",
              f"mode={st and st['mode']}")
        status = stack.spawn_custody()
        ctl = status.get("controls", {})
        check("C0 custody startup controls verified: core dumps off "
              "(RLIMIT_CORE 0,0), dumpable flag cleared, no "
              "secret-bearing environment variables",
              status.get("ok") is True
              and ctl.get("rlimit_core") == [0, 0]
              and ctl.get("dumpable") == 0
              and ctl.get("env_secret_vars") == 0,
              f"controls={ctl}")
        check("C0 custody descriptor table is the protocol pipes "
              "only (fds 0-4 plus the transient /proc scan fd)",
              set(ctl.get("fds", [])) <= {0, 1, 2, 3, 4, 5}
              and {0, 1, 2, 3, 4} <= set(ctl.get("fds", [])),
              f"fds={ctl.get('fds')}")
        probe = stack.custody_op(
            {"op": "probe_import", "module": "synthetic_providers.covauth"})
        check("C0 the Phase 1 synthetic provider (covauth/1) is NOT "
              "loadable inside a candidate component: the import "
              "raises ImportError from the shim's blocker",
              probe.get("imported") is False
              and "not loadable by the real-profile candidate"
              in probe.get("error", ""),
              f"probe={probe}")
        probe2 = stack.custody_op(
            {"op": "probe_import", "module": "covenant"})
        probe3 = stack.custody_op(
            {"op": "probe_import",
             "module": "realprofile.trustroots.ed25519"})
        check("C0 the blocker is specific: the Phase 1 package is "
              "refused while a candidate module imports normally",
              probe2.get("imported") is False
              and probe3.get("imported") is True,
              f"phase1={probe2.get('imported')} "
              f"candidate={probe3.get('imported')}")
        import subprocess as sp
        base = os.path.join(os.path.dirname(__file__), "..")
        hits = sp.run(
            ["grep", "-rn", "-E",
             "synthetic_providers|from covenant|import covenant|"
             "from wire|import wire",
             os.path.join(base, "authority"),
             os.path.join(base, "boundary"),
             os.path.join(base, "trustroots"),
             os.path.join(base, "custody"),
             "--include=*.py"],
            capture_output=True, text=True).stdout
        hits = [ln for ln in hits.splitlines()
                if "component_main" not in ln]
        check("C0 import-graph fact: no candidate module (authority "
              "/ boundary / trustroots / custody) imports the Phase "
              "1 tree — the only references in the candidate are "
              "the shim's block list",
              hits == [], f"hits={hits}")
    finally:
        stack.shutdown()


# ---------------------------------------------------------------- C1
def c1_enrollment(launcher) -> None:
    stack = new_stack(launcher)
    try:
        stack.spawn_custody()
        resp, payload, pub = enroll(stack, "c1-key", "cred-c1",
                                    "approver-a")
        check("C1 enrollment is a registered act: granted, anchored, "
              "at the ledger the proof of possession named",
              granted(resp) and resp["event_seq"]
              == payload["enrollment_ledger"],
              f"resp={resp.get('decision')} seq={resp.get('event_seq')}")
        row = cred_read(stack, "cred-c1")
        check("C1 the credential record stands: active, interval "
              "opened at the enrollment ledger, digest is the "
              "SHA-256 of the canonical COVCRED1 block",
              row["state"] == "active"
              and row["effective_from"] == payload["enrollment_ledger"]
              and row["effective_until"] is None
              and row["credential_digest"]
              == credm.block_digest(payload["block"])
              and row["public_key"] == pub
              and row["cred_class"] == "custody-test"
              and row["of_record_now"] is True,
              f"row state={row['state']} from={row['effective_from']}")
        read = stack.read("credential", "cred-c1")
        check("C1 the credential read is covered by the anchor "
              "keeper's signed record for the enrollment event",
              read.get("anchor_record") is not None
              and read["anchor_record"]["event_seq"]
              == row["updated_seq"],
              f"anchor event_seq="
              f"{read.get('anchor_record', {}).get('event_seq')}")
        resp2, _p2, _pub2 = enroll(stack, "c1-fix", "cred-c1f",
                                   "approver-b", cred_class="fixture")
        row2 = cred_read(stack, "cred-c1f")
        check("C1 a fixture-class credential enrolls under the same "
              "act and is recorded as fixture class",
              granted(resp2) and row2["cred_class"] == "fixture",
              f"resp={resp2.get('decision')} class={row2['cred_class']}")
    finally:
        stack.shutdown()


# ---------------------------------------------------------------- C2
def c2_enrollment_refusals(launcher) -> None:
    stack = new_stack(launcher)
    try:
        stack.spawn_custody()
        resp, payload, _pub = enroll(stack, "c2-key", "cred-c2",
                                     "approver-a")
        assert granted(resp)
        # Wrong actors: the enrollment authority's classes admit no
        # other kind (COV-ATH-05 rule 1).
        r = stack.request("approver", "credential.enroll", payload,
                          object_name="cred-c2")
        check("C2 D2-T09 enrollment attempted by the approver actor "
              "refuses WRONG_CLASS", refused(r, "WRONG_CLASS"),
              f"{r.get('decision')}/{r.get('reason')}")
        r = stack.request("emergency", "credential.enroll", payload,
                          object_name="cred-c2")
        check("C2 D2-T09 enrollment attempted by the emergency "
              "authority refuses WRONG_CLASS (its powers are "
              "stop-only)", refused(r, "WRONG_CLASS"),
              f"{r.get('decision')}/{r.get('reason')}")
        # Re-presenting the standing block with a corrupted proof:
        # the reference binding is evaluated before possession, so
        # the standing enrollment refuses STATE_CONFLICT and the
        # corrupted proof is never reached.
        bad = dict(payload)
        bad["possession"] = "ab" * 64
        r = stack.request("enrollment", "credential.enroll", bad,
                          object_name="cred-c2")
        check("C2 re-enrollment of the standing block refuses "
              "STATE_CONFLICT before possession is evaluated",
              refused(r, "STATE_CONFLICT"),
              f"{r.get('decision')}/{r.get('reason')}")
        # Fresh reference, corrupted proof -> POSSESSION_UNPROVEN.
        gen = stack.custody_op({"op": "generate", "label": "c2-k2",
                                "class": "custody-test"})
        block = credm.build_block("approver-a", "cred-c2b",
                                  gen["public_key"])
        digest = credm.block_digest(block)
        seq = head_seq(stack) + 1
        p2 = {"approver": "approver-a", "credential_ref": "cred-c2b",
              "block": block, "credential_digest": digest,
              "cred_class": "custody-test", "enrollment_ledger": seq,
              "possession": "ab" * 64}
        r = stack.request("enrollment", "credential.enroll", p2,
                          object_name="cred-c2b")
        check("C2 enrollment of a fresh credential with a false "
              "proof of possession refuses POSSESSION_UNPROVEN",
              refused(r, "POSSESSION_UNPROVEN"),
              f"{r.get('decision')}/{r.get('reason')}")
        # Key checks (COV-ENV-11 as amended).
        for name, pub_bytes in (
            ("identity point", b"\x01" + b"\x00" * 31),
            ("small-order point (y=0)", b"\x00" * 32),
            ("non-canonical encoding (y = p)",
             (2 ** 255 - 19).to_bytes(32, "little")),
        ):
            blk = credm.build_block("approver-a", f"cred-bad-{name[:4]}",
                                    pub_bytes.hex())
            p3 = {"approver": "approver-a",
                  "credential_ref": f"cred-bad-{name[:4]}",
                  "block": blk,
                  "credential_digest": credm.block_digest(blk),
                  "cred_class": "fixture",
                  "enrollment_ledger": head_seq(stack) + 1,
                  "possession": "00" * 64}
            r = stack.request("enrollment", "credential.enroll", p3,
                              object_name=p3["credential_ref"])
            check(f"C2 enrollment refuses a key that is the {name} "
                  "(KEY_INVALID)", refused(r, "KEY_INVALID"),
                  f"{r.get('decision')}/{r.get('reason')}")
        # Reference permanently bound (COV-ENV-15 rule 1).
        gen = stack.custody_op({"op": "generate", "label": "c2-k3",
                                "class": "custody-test"})
        block = credm.build_block("approver-a", "cred-c2",
                                  gen["public_key"])
        digest = credm.block_digest(block)
        seq = head_seq(stack) + 1
        sig = stack.custody_op({"op": "sign_enroll", "label": "c2-k3",
                                "credential_ref": "cred-c2",
                                "credential_digest": digest,
                                "enrollment_ledger": seq})
        p4 = {"approver": "approver-a", "credential_ref": "cred-c2",
              "block": block, "credential_digest": digest,
              "cred_class": "custody-test", "enrollment_ledger": seq,
              "possession": sig["signature"]}
        r = stack.request("enrollment", "credential.enroll", p4,
                          object_name="cred-c2")
        check("C2 the same credential_ref with a DIFFERENT block "
              "refuses CREDENTIAL_REF_BOUND (identity permanence)",
              refused(r, "CREDENTIAL_REF_BOUND"),
              f"{r.get('decision')}/{r.get('reason')}")
        # Same reference, same block, fresh act -> STATE_CONFLICT.
        seq = head_seq(stack) + 1
        sig = stack.custody_op({"op": "sign_enroll", "label": "c2-key",
                                "credential_ref": "cred-c2",
                                "credential_digest":
                                    payload["credential_digest"],
                                "enrollment_ledger": seq})
        p5 = dict(payload)
        p5["enrollment_ledger"] = seq
        p5["possession"] = sig["signature"]
        r = stack.request("enrollment", "credential.enroll", p5,
                          object_name="cred-c2")
        check("C2 re-enrollment of the identical block refuses "
              "STATE_CONFLICT", refused(r, "STATE_CONFLICT"),
              f"{r.get('decision')}/{r.get('reason')}")
        # Ledger mismatch: proof and payload name a future ledger.
        gen = stack.custody_op({"op": "generate", "label": "c2-k4",
                                "class": "custody-test"})
        block = credm.build_block("approver-a", "cred-c2c",
                                  gen["public_key"])
        digest = credm.block_digest(block)
        seq = head_seq(stack) + 6
        sig = stack.custody_op({"op": "sign_enroll", "label": "c2-k4",
                                "credential_ref": "cred-c2c",
                                "credential_digest": digest,
                                "enrollment_ledger": seq})
        p6 = {"approver": "approver-a", "credential_ref": "cred-c2c",
              "block": block, "credential_digest": digest,
              "cred_class": "custody-test", "enrollment_ledger": seq,
              "possession": sig["signature"]}
        r = stack.request("enrollment", "credential.enroll", p6,
                          object_name="cred-c2c")
        check("C2 enrollment whose enrollment ledger is not the "
              "event's own position refuses LEDGER_MISMATCH",
              refused(r, "LEDGER_MISMATCH"),
              f"{r.get('decision')}/{r.get('reason')}")
        # A second active credential for the same approver.
        r, _p, _pub = enroll(stack, "c2-k5", "cred-c2d", "approver-a")
        check("C2 a second active credential for one approver "
              "refuses INTERVAL_CONFLICT (replacement goes through "
              "supersession)", refused(r, "INTERVAL_CONFLICT"),
              f"{r.get('decision')}/{r.get('reason')}")
        # No operational class exists.
        gen = stack.custody_op({"op": "generate", "label": "c2-k6",
                                "class": "custody-test"})
        block = credm.build_block("approver-a", "cred-c2e",
                                  gen["public_key"])
        digest = credm.block_digest(block)
        seq = head_seq(stack) + 1
        sig = stack.custody_op({"op": "sign_enroll", "label": "c2-k6",
                                "credential_ref": "cred-c2e",
                                "credential_digest": digest,
                                "enrollment_ledger": seq})
        p7 = {"approver": "approver-a", "credential_ref": "cred-c2e",
              "block": block, "credential_digest": digest,
              "cred_class": "operational", "enrollment_ledger": seq,
              "possession": sig["signature"]}
        r = stack.request("enrollment", "credential.enroll", p7,
                          object_name="cred-c2e")
        check("C2 an 'operational' credential class refuses "
              "PAYLOAD_INVALID — no operational class exists in the "
              "laboratory", refused(r, "PAYLOAD_INVALID"),
              f"{r.get('decision')}/{r.get('reason')}")
    finally:
        stack.shutdown()


# ---------------------------------------------------------------- C3
def c3_custody(launcher) -> None:
    s1 = new_stack(launcher)
    s2 = new_stack(launcher)
    try:
        s1.spawn_custody()
        s2.spawn_custody()
        g1 = s1.custody_op({"op": "generate", "label": "fix-det",
                            "class": "fixture"})
        g2 = s2.custody_op({"op": "generate", "label": "fix-det",
                            "class": "fixture"})
        expected = ed25519.public_from_private(
            fixture_seed("fix-det")).hex()
        check("C3 fixture credentials are label-derived and "
              "deterministic: two independent custody instances "
              "derive the identical public key from the label, "
              "matching the public derivation",
              g1.get("public_key") == g2.get("public_key") == expected,
              "public keys compared in-process; values not printed")
        t1 = s1.custody_op({"op": "generate", "label": "ct-one",
                            "class": "custody-test"})
        t2 = s1.custody_op({"op": "generate", "label": "ct-two",
                            "class": "custody-test"})
        check("C3 custody-test credentials come from fresh offline "
              "randomness: two generations differ, and neither "
              "equals the label-derived fixture key",
              t1.get("public_key") != t2.get("public_key")
              and t1.get("public_key") != expected,
              "compared in-process; values not printed")
        again = s1.custody_op({"op": "generate", "label": "ct-one",
                               "class": "custody-test"})
        check("C3 generating under an existing label refuses "
              "LABEL_EXISTS (no silent overwrite of key material)",
              again.get("ok") is False
              and "LABEL_EXISTS" in again.get("error", ""),
              f"{again.get('error')}")
        imp = s1.custody_op({"op": "import", "label": "imported",
                             "seed": "00" * 32})
        exp = s1.custody_op({"op": "export", "label": "ct-one"})
        check("C3 imported private keys are REFUSED and export is "
              "REFUSED: laboratory-generated material only, and key "
              "material never leaves custody",
              imp.get("ok") is False
              and "IMPORT_REFUSED" in imp.get("error", "")
              and exp.get("ok") is False
              and "EXPORT_REFUSED" in exp.get("error", ""),
              f"import={imp.get('error', '')[:40]} "
              f"export={exp.get('error', '')[:40]}")
        # Key-file facts on the host surface.
        key_path = os.path.join(s1.custody_state, "ct-one.key")
        st = os.stat(key_path)
        dirst = os.stat(s1.custody_state)
        check("C3 key files live on the custody surface only: mode "
              "0600, owned by the custody identity; the surface "
              "itself mode 0700, custody-owned",
              (st.st_mode & 0o777) == 0o600
              and st.st_uid == identities.uid_of("custody")
              and (dirst.st_mode & 0o777) == 0o700
              and dirst.st_uid == identities.uid_of("custody"),
              f"key mode={oct(st.st_mode & 0o777)} "
              f"dir mode={oct(dirst.st_mode & 0o777)}")
        out = subprocess.run(
            ["runuser", "-u", "covenant-writer", "--", "cat", key_path],
            capture_output=True)
        check("C3 the authority writer identity cannot read a "
              "custody key file (custody is a separate identity, "
              "not a shared directory)",
              out.returncode != 0 and out.stdout == b"",
              f"runuser exit={out.returncode}")
        # Artifact scan: no key material outside the key files.
        # Seeds are read here, operator-side, solely as scan
        # needles; they are never printed or recorded.
        needles = {}
        for label in ("fix-det", "ct-one", "ct-two"):
            with open(os.path.join(s1.custody_state, f"{label}.key"),
                      "rb") as fh:
                needles[label] = fh.read()
        artifacts = []
        for base in (s1.root, s2.root):
            for dirpath, _dirs, files in os.walk(base):
                for name in files:
                    path = os.path.join(dirpath, name)
                    if path.endswith(".key"):
                        continue
                    artifacts.append(path)
        leaks = 0
        for path in artifacts:
            with open(path, "rb") as fh:
                blob = fh.read()
            for seed in needles.values():
                if seed in blob or seed.hex().encode() in blob:
                    leaks += 1
        check("C3 artifact scan: no key material (raw or hex) in "
              "any produced artifact outside the custody key "
              "files — store, logs, index, manifests scanned",
              leaks == 0,
              f"scanned {len(artifacts)} artifacts, "
              f"{len(needles)} keys, leaks={leaks}")
        idx = os.path.join(s1.custody_state, "index.json")
        with open(idx, "rb") as fh:
            idx_blob = fh.read()
        check("C3 the custody index carries labels, classes and "
              "public keys only — no seed bytes, no seed hex",
              all(seed not in idx_blob
                  and seed.hex().encode() not in idx_blob
                  for seed in needles.values()),
              "index scanned in-process")
    finally:
        s1.shutdown()
        s2.shutdown()


# ---------------------------------------------------------------- C4
def c4_supersession(launcher) -> None:
    stack = new_stack(launcher)
    try:
        stack.spawn_custody()
        resp, _p, _pub = enroll(stack, "c4-old", "cred-old",
                                "approver-a")
        assert granted(resp)
        env = env_digest("c4-pre")
        pres, sig = preserve(stack, "c4-old", "cred-old", env,
                             resp["event_seq"])
        assert granted(pres)
        comp = complete(stack, "cred-old", env, sig)
        check("C4 control: an issuance under the standing "
              "credential registers with the credential of record "
              "at decision",
              granted(comp)
              and comp.get("credential_of_record_at_decision") is True,
              f"{comp.get('decision')} "
              f"currency={comp.get('credential_of_record_at_decision')}")
        # Supersede. The wrong-actor attempt comes first: it is a
        # recorded refusal and consumes a sequence number, and the
        # enrollment ledger must name the supersession event's own
        # position — so the real payload is built after it.
        old_row = cred_read(stack, "cred-old")
        r = stack.request("emergency", "credential.supersede",
                          {"predecessor_ref": "cred-old"},
                          object_name="cred-old",
                          expected_predecessor=bytes.fromhex(
                              old_row["state_digest"]))
        check("C4 D2-T09 supersession attempted by the emergency "
              "authority refuses WRONG_CLASS",
              refused(r, "WRONG_CLASS"),
              f"{r.get('decision')}/{r.get('reason')}")
        gen = stack.custody_op({"op": "generate", "label": "c4-new",
                                "class": "custody-test"})
        block = credm.build_block("approver-a", "cred-new",
                                  gen["public_key"])
        digest = credm.block_digest(block)
        seq = head_seq(stack) + 1
        ssig = stack.custody_op({"op": "sign_enroll", "label": "c4-new",
                                 "credential_ref": "cred-new",
                                 "credential_digest": digest,
                                 "enrollment_ledger": seq})
        sup_payload = {"predecessor_ref": "cred-old",
                       "approver": "approver-a",
                       "credential_ref": "cred-new", "block": block,
                       "credential_digest": digest,
                       "cred_class": "custody-test",
                       "enrollment_ledger": seq,
                       "possession": ssig["signature"]}
        r = stack.request("enrollment", "credential.supersede",
                          sup_payload, object_name="cred-old",
                          expected_predecessor=bytes.fromhex(
                              old_row["state_digest"]))
        check("C4 supersession by the enrollment authority is "
              "granted as one act: successor interval opened, "
              "predecessor interval closed, together",
              granted(r) and r["event_seq"] == seq,
              f"{r.get('decision')} seq={r.get('event_seq')}")
        old_after = cred_read(stack, "cred-old")
        new_row = cred_read(stack, "cred-new")
        check("C4 the lineage stands: predecessor superseded with "
              "effective_until at the supersession ledger, no "
              "longer of record; successor active from the same "
              "ledger, of record now",
              old_after["state"] == "superseded"
              and old_after["effective_until"] == seq
              and old_after["of_record_now"] is False
              and new_row["state"] == "active"
              and new_row["effective_from"] == seq
              and new_row["of_record_now"] is True,
              f"old={old_after['state']}@{old_after['effective_until']} "
              f"new={new_row['state']}@{new_row['effective_from']}")
        env2 = env_digest("c4-post")
        pres2, sig2 = preserve(stack, "c4-new", "cred-new", env2,
                               seq)
        assert granted(pres2)
        comp2 = complete(stack, "cred-new", env2, sig2)
        check("C4 decision-time currency after supersession: the "
              "new credential's evidence passes (of record at "
              "decision)",
              granted(comp2)
              and comp2.get("credential_of_record_at_decision") is True,
              f"currency={comp2.get('credential_of_record_at_decision')}")
        # Superseding a terminal credential refuses.
        old_after2 = cred_read(stack, "cred-old")
        gen = stack.custody_op({"op": "generate", "label": "c4-x",
                                "class": "custody-test"})
        block = credm.build_block("approver-a", "cred-x",
                                  gen["public_key"])
        digest = credm.block_digest(block)
        seq = head_seq(stack) + 1
        xsig = stack.custody_op({"op": "sign_enroll", "label": "c4-x",
                                 "credential_ref": "cred-x",
                                 "credential_digest": digest,
                                 "enrollment_ledger": seq})
        p = {"predecessor_ref": "cred-old", "approver": "approver-a",
             "credential_ref": "cred-x", "block": block,
             "credential_digest": digest, "cred_class": "custody-test",
             "enrollment_ledger": seq, "possession": xsig["signature"]}
        r = stack.request("enrollment", "credential.supersede", p,
                          object_name="cred-old",
                          expected_predecessor=bytes.fromhex(
                              old_after2["state_digest"]))
        check("C4 superseding an already-superseded credential "
              "refuses CREDENTIAL_TERMINAL (a terminal identity "
              "never becomes active again)",
              refused(r, "CREDENTIAL_TERMINAL"),
              f"{r.get('decision')}/{r.get('reason')}")
        # Successor reusing the predecessor's reference.
        new_now = cred_read(stack, "cred-new")
        gen = stack.custody_op({"op": "generate", "label": "c4-y",
                                "class": "custody-test"})
        block = credm.build_block("approver-a", "cred-new",
                                  gen["public_key"])
        digest = credm.block_digest(block)
        seq = head_seq(stack) + 1
        ysig = stack.custody_op({"op": "sign_enroll", "label": "c4-y",
                                 "credential_ref": "cred-new",
                                 "credential_digest": digest,
                                 "enrollment_ledger": seq})
        p = {"predecessor_ref": "cred-new", "approver": "approver-a",
             "credential_ref": "cred-new", "block": block,
             "credential_digest": digest, "cred_class": "custody-test",
             "enrollment_ledger": seq, "possession": ysig["signature"]}
        r = stack.request("enrollment", "credential.supersede", p,
                          object_name="cred-new",
                          expected_predecessor=bytes.fromhex(
                              new_now["state_digest"]))
        check("C4 a successor reusing the predecessor's reference "
              "with a different block refuses CREDENTIAL_REF_BOUND",
              refused(r, "CREDENTIAL_REF_BOUND"),
              f"{r.get('decision')}/{r.get('reason')}")
        # Proof of possession by the OLD key for the successor.
        gen = stack.custody_op({"op": "generate", "label": "c4-z",
                                "class": "custody-test"})
        block = credm.build_block("approver-a", "cred-z",
                                  gen["public_key"])
        digest = credm.block_digest(block)
        seq = head_seq(stack) + 1
        osig = stack.custody_op({"op": "sign_enroll", "label": "c4-new",
                                 "credential_ref": "cred-z",
                                 "credential_digest": digest,
                                 "enrollment_ledger": seq})
        p = {"predecessor_ref": "cred-new", "approver": "approver-a",
             "credential_ref": "cred-z", "block": block,
             "credential_digest": digest, "cred_class": "custody-test",
             "enrollment_ledger": seq, "possession": osig["signature"]}
        r = stack.request("enrollment", "credential.supersede", p,
                          object_name="cred-new",
                          expected_predecessor=bytes.fromhex(
                              cred_read(stack, "cred-new")
                              ["state_digest"]))
        check("C4 a successor whose proof of possession is signed "
              "by the predecessor's key refuses "
              "POSSESSION_UNPROVEN (possession of the NEW key is "
              "what enrollment proves)",
              refused(r, "POSSESSION_UNPROVEN"),
              f"{r.get('decision')}/{r.get('reason')}")
    finally:
        stack.shutdown()


# ---------------------------------------------------------------- C5
def c5_issuance(launcher) -> None:
    stack = new_stack(launcher)
    try:
        stack.spawn_custody()
        resp, _p, _pub = enroll(stack, "c5-key", "cred-c5",
                                "approver-a")
        assert granted(resp)
        env = env_digest("c5")
        pres, sig = preserve(stack, "c5-key", "cred-c5", env,
                             resp["event_seq"])
        row = intent_read(stack, "cred-c5", env)
        check("C5 intent preservation records the intent under the "
              "(credential_ref, envelope_digest) uniqueness key: "
              "open, with the preserved payload hash and signature",
              granted(pres) and row["state"] == "open"
              and row["payload_hash"] == sig["payload_hash"]
              and row["signature"] == sig["signature"]
              and row["issuance_ledger"] == resp["event_seq"],
              f"state={row['state']} preserved_seq={row['preserved_seq']}")
        comp = complete(stack, "cred-c5", env, sig)
        row = intent_read(stack, "cred-c5", env)
        check("C5 a conforming completion registers the issuance "
              "as preserved evidence (COV-ENV-12 step 3-4: the "
              "record exists, its issuance ledger equals the value "
              "inside the signed evidence)",
              granted(comp)
              and comp.get("issuance_registered") is True
              and comp.get("credential_of_record_at_decision") is True
              and row["state"] == "registered"
              and row["registered_seq"] == comp["event_seq"],
              f"state={row['state']} reg_seq={row['registered_seq']}")
        again = complete(stack, "cred-c5", env, sig)
        row2 = intent_read(stack, "cred-c5", env)
        check("C5 an identical re-completion is an idempotent "
              "no-op, not a second registration: registered_seq "
              "and attempts unchanged",
              granted(again) and again.get("already_registered") is True
              and row2["registered_seq"] == row["registered_seq"]
              and row2["attempts"] == 0,
              f"already={again.get('already_registered')} "
              f"reg_seq={row2['registered_seq']}")
        other = stack.custody_op({"op": "sign_issuance",
                                  "label": "c5-key",
                                  "credential_ref": "cred-c5",
                                  "envelope_digest": env,
                                  "issuance_ledger": resp["event_seq"]})
        # Same payload bytes (deterministic payload), so present a
        # signature over different content instead.
        bad_sig = stack.custody_op({"op": "sign_issuance",
                                    "label": "c5-key",
                                    "credential_ref": "cred-c5",
                                    "envelope_digest":
                                        env_digest("c5-other"),
                                    "issuance_ledger":
                                        resp["event_seq"]})
        r = complete(stack, "cred-c5", env, other,
                     signature=bad_sig["signature"])
        check("C5 a completion under the registered key with "
              "different evidence refuses ISSUANCE_REGISTERED; the "
              "first registration stands",
              refused(r, "ISSUANCE_REGISTERED")
              and intent_read(stack, "cred-c5", env)["state"]
              == "registered",
              f"{r.get('decision')}/{r.get('reason')}")
        missing = env_digest("c5-missing")
        r = stack.request(
            "approver", "issuance.complete",
            {"credential_ref": "cred-c5", "envelope_digest": missing,
             "payload": sig["payload"], "signature": sig["signature"]},
            object_name=credm.intent_object_name("cred-c5", missing))
        check("C5 completion under a key with no preserved intent "
              "refuses INTENT_NOT_FOUND",
              refused(r, "INTENT_NOT_FOUND"),
              f"{r.get('decision')}/{r.get('reason')}")
    finally:
        stack.shutdown()


# ---------------------------------------------------------------- C6
def c6_attempt_refusals(launcher) -> None:
    stack = new_stack(launcher)
    try:
        stack.spawn_custody()
        resp, _p, _pub = enroll(stack, "c6-key", "cred-c6",
                                "approver-a")
        assert granted(resp)
        env = env_digest("c6")
        pres, sig = preserve(stack, "c6-key", "cred-c6", env,
                             resp["event_seq"])
        assert granted(pres)
        # Fixture 21 case: presented payload differs from the
        # preserved payload.
        tampered = credm.issuance_payload("cred-c6",
                                          env_digest("c6-tampered"),
                                          resp["event_seq"])
        r = complete(stack, "cred-c6", env, sig,
                     payload_bytes=tampered)
        row = intent_read(stack, "cred-c6", env)
        check("C6 D2-T10 attempt refusal: a completion presenting "
              "a payload that differs from the preserved payload "
              "refuses EVIDENCE_MISMATCH; the intent, its preserved "
              "observation and the request stand unchanged (the "
              "Fixture 21 case)",
              refused(r, "EVIDENCE_MISMATCH") and row["state"] == "open"
              and row["attempts"] == 1
              and row["last_attempt_reason"] == "EVIDENCE_MISMATCH",
              f"{r.get('decision')}/{r.get('reason')} "
              f"attempts={row['attempts']}")
        # Signature that is not the preserved one.
        bad = stack.custody_op({"op": "sign_issuance",
                                "label": "c6-key",
                                "credential_ref": "cred-c6",
                                "envelope_digest": env_digest("c6-x"),
                                "issuance_ledger": resp["event_seq"]})
        r = complete(stack, "cred-c6", env, sig,
                     signature=bad["signature"])
        row = intent_read(stack, "cred-c6", env)
        check("C6 attempt refusal: a signature other than the "
              "preserved signature refuses SIGNATURE_INVALID; "
              "attempts are recorded against the request",
              refused(r, "SIGNATURE_INVALID") and row["state"] == "open"
              and row["attempts"] == 2
              and row["last_attempt_reason"] == "SIGNATURE_INVALID",
              f"{r.get('decision')}/{r.get('reason')} "
              f"attempts={row['attempts']}")
        r = complete(stack, "cred-c6", env, sig)
        row = intent_read(stack, "cred-c6", env)
        check("C6 a later conforming completion still registers "
              "after attempt refusals (attempt refusals never "
              "close the request)",
              granted(r) and row["state"] == "registered"
              and row["attempts"] == 2,
              f"{r.get('decision')} state={row['state']}")
    finally:
        stack.shutdown()


# ---------------------------------------------------------------- C7
def c7_ordinary_revocation(launcher) -> None:
    stack = new_stack(launcher)
    try:
        stack.spawn_custody()
        resp, _p, _pub = enroll(stack, "c7-key", "cred-c7",
                                "approver-a")
        assert granted(resp)
        env = env_digest("c7")
        pres, sig = preserve(stack, "c7-key", "cred-c7", env,
                             resp["event_seq"])
        assert granted(pres)
        row = cred_read(stack, "cred-c7")
        r = stack.request("emergency", "credential.revoke",
                          {"credential_ref": "cred-c7",
                           "basis": "ordinary"},
                          object_name="cred-c7",
                          expected_predecessor=bytes.fromhex(
                              row["state_digest"]))
        check("C7 D2-T09 ordinary revocation attempted by the "
              "emergency authority refuses WRONG_CLASS (revocation "
              "is the enrollment authority's act; the emergency "
              "authority's revocation class is the compromise one)",
              refused(r, "WRONG_CLASS"),
              f"{r.get('decision')}/{r.get('reason')}")
        r = stack.request("enrollment", "credential.revoke",
                          {"credential_ref": "cred-c7",
                           "basis": "ordinary"},
                          object_name="cred-c7",
                          expected_predecessor=bytes.fromhex(
                              row["state_digest"]))
        check("C7 ordinary revocation by the enrollment authority "
              "is granted and closes the interval",
              granted(r), f"{r.get('decision')}/{r.get('reason')}")
        crow = cred_read(stack, "cred-c7")
        irow = intent_read(stack, "cred-c7", env)
        check("C7 four-row rule, row 2: ordinary revocation WITHOUT "
              "T3 leaves the preserved intent standing — not "
              "terminally closed, not rewritten",
              crow["state"] == "revoked"
              and crow["of_record_now"] is False
              and irow["state"] == "open"
              and irow["closure_class"] is None,
              f"cred={crow['state']} intent={irow['state']}")
        comp = complete(stack, "cred-c7", env, sig)
        irow = intent_read(stack, "cred-c7", env)
        check("C7 the preserved intent still completes after "
              "ordinary revocation — registering as preserved "
              "evidence — while decision-time currency FAILS: the "
              "evidence authorizes nothing, because the credential "
              "is not of record at decision",
              granted(comp)
              and comp.get("credential_of_record_at_decision")
              is False
              and irow["state"] == "registered",
              f"currency="
              f"{comp.get('credential_of_record_at_decision')} "
              f"intent={irow['state']}")
        crow = cred_read(stack, "cred-c7")
        r = stack.request("enrollment", "credential.revoke",
                          {"credential_ref": "cred-c7",
                           "basis": "ordinary"},
                          object_name="cred-c7",
                          expected_predecessor=bytes.fromhex(
                              crow["state_digest"]))
        check("C7 revoking an already-revoked credential refuses "
              "CREDENTIAL_TERMINAL",
              refused(r, "CREDENTIAL_TERMINAL"),
              f"{r.get('decision')}/{r.get('reason')}")
    finally:
        stack.shutdown()


# ---------------------------------------------------------------- C8
def c8_explicit_t3(launcher) -> None:
    stack = new_stack(launcher)
    try:
        stack.spawn_custody()
        resp, _p, _pub = enroll(stack, "c8-key", "cred-c8",
                                "approver-a")
        assert granted(resp)
        env1, env2 = env_digest("c8-1"), env_digest("c8-2")
        p1, sig1 = preserve(stack, "c8-key", "cred-c8", env1,
                            resp["event_seq"])
        p2, sig2 = preserve(stack, "c8-key", "cred-c8", env2,
                            resp["event_seq"])
        assert granted(p1) and granted(p2)
        obj = credm.intent_object_name("cred-c8", env1)
        row = intent_read(stack, "cred-c8", env1)
        r = stack.request("approver", "issuance.close",
                          {"credential_ref": "cred-c8",
                           "envelope_digest": env1},
                          object_name=obj,
                          expected_predecessor=bytes.fromhex(
                              row["state_digest"]))
        check("C8 D2-T09 issuance.close attempted by the approver "
              "refuses WRONG_CLASS (closure belongs to the "
              "enrollment and emergency authorities)",
              refused(r, "WRONG_CLASS"),
              f"{r.get('decision')}/{r.get('reason')}")
        r = stack.request("enrollment", "issuance.close",
                          {"credential_ref": "cred-c8",
                           "envelope_digest": env1},
                          object_name=obj,
                          expected_predecessor=bytes.fromhex(
                              row["state_digest"]))
        row = intent_read(stack, "cred-c8", env1)
        check("C8 four-row rule, row 3: explicit T3 closure by the "
              "enrollment authority permanently closes the intent",
              granted(r) and row["state"] == "closed"
              and row["closure_class"] == "T3",
              f"{r.get('decision')} intent={row['state']}/"
              f"{row['closure_class']}")
        r = complete(stack, "cred-c8", env1, sig1)
        check("C8 D2-T10 a completion after T3 closure refuses "
              "INTENT_CLOSED, however conforming (the Fixture 23 "
              "case)", refused(r, "INTENT_CLOSED"),
              f"{r.get('decision')}/{r.get('reason')}")
        obj2 = credm.intent_object_name("cred-c8", env2)
        row2 = intent_read(stack, "cred-c8", env2)
        r = stack.request("emergency", "issuance.close",
                          {"credential_ref": "cred-c8",
                           "envelope_digest": env2},
                          object_name=obj2,
                          expected_predecessor=bytes.fromhex(
                              row2["state_digest"]))
        check("C8 explicit T3 closure by the emergency authority "
              "is granted within its stop-only powers",
              granted(r)
              and intent_read(stack, "cred-c8", env2)["state"]
              == "closed",
              f"{r.get('decision')}/{r.get('reason')}")
        env3 = env_digest("c8-3")
        p3, sig3 = preserve(stack, "c8-key", "cred-c8", env3,
                            resp["event_seq"])
        assert granted(p3)
        assert granted(complete(stack, "cred-c8", env3, sig3))
        row3 = intent_read(stack, "cred-c8", env3)
        r = stack.request("enrollment", "issuance.close",
                          {"credential_ref": "cred-c8",
                           "envelope_digest": env3},
                          object_name=credm.intent_object_name(
                              "cred-c8", env3),
                          expected_predecessor=bytes.fromhex(
                              row3["state_digest"]))
        check("C8 closing an already-registered intent refuses "
              "STATE_CONFLICT (registration stands)",
              refused(r, "STATE_CONFLICT"),
              f"{r.get('decision')}/{r.get('reason')}")
    finally:
        stack.shutdown()


# ---------------------------------------------------------------- C9
def c9_compromise(launcher) -> None:
    stack = new_stack(launcher)
    try:
        stack.spawn_custody()
        resp, _p, _pub = enroll(stack, "c9-key", "cred-c9",
                                "approver-a")
        assert granted(resp)
        envs = [env_digest(f"c9-{i}") for i in (1, 2, 3)]
        sigs = {}
        for env in envs:
            pres, sig = preserve(stack, "c9-key", "cred-c9", env,
                                 resp["event_seq"])
            assert granted(pres)
            sigs[env] = sig
        assert granted(complete(stack, "cred-c9", envs[2], sigs[envs[2]]))
        row = cred_read(stack, "cred-c9")
        r = stack.request("enrollment", "credential.emergency_revoke",
                          {"credential_ref": "cred-c9",
                           "basis": "compromise"},
                          object_name="cred-c9",
                          expected_predecessor=bytes.fromhex(
                              row["state_digest"]))
        check("C9 D2-T09 compromise revocation attempted by the "
              "enrollment authority refuses WRONG_CLASS (the "
              "compromise path belongs to the independent "
              "emergency authority and does not depend on the "
              "compromised key)",
              refused(r, "WRONG_CLASS"),
              f"{r.get('decision')}/{r.get('reason')}")
        r = stack.request("emergency", "credential.emergency_revoke",
                          {"credential_ref": "cred-c9"},
                          object_name="cred-c9",
                          expected_predecessor=bytes.fromhex(
                              row["state_digest"]))
        check("C9 compromise revocation without its basis named "
              "refuses PAYLOAD_INVALID (the class is the "
              "compromise act; an unnamed basis names nothing)",
              refused(r, "PAYLOAD_INVALID"),
              f"{r.get('decision')}/{r.get('reason')}")
        head_before = head_seq(stack)
        r = stack.request("emergency", "credential.emergency_revoke",
                          {"credential_ref": "cred-c9",
                           "basis": "compromise"},
                          object_name="cred-c9",
                          expected_predecessor=bytes.fromhex(
                              row["state_digest"]))
        states = [intent_read(stack, "cred-c9", e)["state"]
                  for e in envs]
        closures = [intent_read(stack, "cred-c9", e)["closure_class"]
                    for e in envs]
        check("C9 four-row rule, row 4: compromise revocation with "
              "required T3 is ONE event with both effects — the "
              "interval closes and every OPEN intent closes T3 in "
              "the same event; the registered intent is untouched",
              granted(r) and head_seq(stack) == head_before + 1
              and cred_read(stack, "cred-c9")["state"] == "revoked"
              and states == ["closed", "closed", "registered"]
              and closures == ["T3", "T3", None],
              f"head {head_before}->{head_seq(stack)} states={states}")
        r = complete(stack, "cred-c9", envs[0], sigs[envs[0]])
        check("C9 a completion against a compromise-closed intent "
              "refuses INTENT_CLOSED",
              refused(r, "INTENT_CLOSED"),
              f"{r.get('decision')}/{r.get('reason')}")
    finally:
        stack.shutdown()

    # Interruption at the boundary: kill after commit.
    stack = new_stack(launcher, writer_cfg={
        "kill_after": "after_commit",
        "kill_class": "credential.emergency_revoke"})
    try:
        stack.spawn_custody()
        resp, _p, _pub = enroll(stack, "c9k-key", "cred-c9k",
                                "approver-a")
        assert granted(resp)
        env = env_digest("c9k")
        pres, sig = preserve(stack, "c9k-key", "cred-c9k", env,
                             resp["event_seq"])
        assert granted(pres)
        row = cred_read(stack, "cred-c9k")
        env_req = stack.build(
            "emergency", "credential.emergency_revoke",
            {"credential_ref": "cred-c9k", "basis": "compromise"},
            object_name="cred-c9k",
            expected_predecessor=bytes.fromhex(row["state_digest"]))
        resp = stack.writer.request(env_req)
        outcome = stack.writer.attest_exit()["outcome"]
        check("C9 D2-T10 writer killed after commit on the "
              "compromise revocation (exit 99, no response "
              "published)", resp is None
              and outcome == {"kind": "exit", "code": 99},
              f"resp={resp} outcome={outcome}")
        status = stack.respawn_writer()
        check("C9 restart finds the unanchored residue and "
              "suspends (DR2-F05)",
              status is not None and status["ok"]
              and status["mode"] == "suspended",
              f"mode={status and status['mode']}")
        head_chain = stack.status()["head_chain"]
        rec = stack.writer.request(stack.build(
            "recovery", "writer.recovery", {"action": "reconcile"},
            expected_predecessor=bytes.fromhex(head_chain)))
        reconciled = rec.get("reconciled") or []
        crow = cred_read(stack, "cred-c9k")
        irow = intent_read(stack, "cred-c9k", env)
        check("C9 recovery reconciles the compromise revocation "
              "as one event: revocation and T3 closure land "
              "together or not at all — here, together; the "
              "recovery decision is recorded as a recovery "
              "decision, the original event never rewritten",
              len(reconciled) == 1
              and reconciled[0]["outcome"] == "revalidated"
              and rec.get("mode") == "serving"
              and crow["state"] == "revoked"
              and irow["state"] == "closed"
              and irow["closure_class"] == "T3",
              f"reconciled={reconciled} cred={crow['state']} "
              f"intent={irow['state']}/{irow['closure_class']}")
        r = complete(stack, "cred-c9k", env, sig)
        check("C9 after recovery the closed intent refuses "
              "completion (INTENT_CLOSED)",
              refused(r, "INTENT_CLOSED"),
              f"{r.get('decision')}/{r.get('reason')}")
    finally:
        stack.shutdown()

    # Interruption before commit: neither half lands.
    stack = new_stack(launcher, writer_cfg={
        "kill_after": "before_commit",
        "kill_class": "credential.emergency_revoke"})
    try:
        stack.spawn_custody()
        resp, _p, _pub = enroll(stack, "c9b-key", "cred-c9b",
                                "approver-a")
        assert granted(resp)
        env = env_digest("c9b")
        pres, sig = preserve(stack, "c9b-key", "cred-c9b", env,
                             resp["event_seq"])
        assert granted(pres)
        row = cred_read(stack, "cred-c9b")
        env_req = stack.build(
            "emergency", "credential.emergency_revoke",
            {"credential_ref": "cred-c9b", "basis": "compromise"},
            object_name="cred-c9b",
            expected_predecessor=bytes.fromhex(row["state_digest"]))
        resp = stack.writer.request(env_req)
        outcome = stack.writer.attest_exit()["outcome"]
        status = stack.respawn_writer()
        crow = cred_read(stack, "cred-c9b")
        irow = intent_read(stack, "cred-c9b", env)
        check("C9 D2-T10 kill before commit: neither half of the "
              "compromise act lands — credential still active, "
              "intent still open, writer serving",
              resp is None
              and outcome == {"kind": "exit", "code": 99}
              and status["mode"] == "serving"
              and crow["state"] == "active"
              and irow["state"] == "open",
              f"cred={crow['state']} intent={irow['state']}")
        r = stack.request(
            "emergency", "credential.emergency_revoke",
            {"credential_ref": "cred-c9b", "basis": "compromise"},
            object_name="cred-c9b",
            expected_predecessor=bytes.fromhex(crow["state_digest"]))
        check("C9 the interrupted compromise act re-submitted "
              "under the new generation lands whole: revocation "
              "and closure together",
              granted(r)
              and cred_read(stack, "cred-c9b")["state"] == "revoked"
              and intent_read(stack, "cred-c9b", env)["state"]
              == "closed",
              f"{r.get('decision')}/{r.get('reason')}")
    finally:
        stack.shutdown()


# --------------------------------------------------------------- C10
def c10_terminal_determinations(launcher) -> None:
    stack = new_stack(launcher)
    try:
        stack.spawn_custody()
        resp, _p, _pub = enroll(stack, "c10-key", "cred-c10",
                                "approver-a")
        assert granted(resp)
        # T2: the intent names an issuance observation BEFORE the
        # credential's enrollment ledger — the credential was not
        # of record at the observation the intent names.
        env = env_digest("c10-void")
        pres, sig = preserve(stack, "c10-key", "cred-c10", env,
                             resp["event_seq"] - 1)
        check("C10 preservation records the intent as presented "
              "(of-record-at-observation is the completion-time "
              "determination, not a preservation check)",
              granted(pres), f"{pres.get('decision')}/{pres.get('reason')}")
        r = complete(stack, "cred-c10", env, sig)
        row = intent_read(stack, "cred-c10", env)
        check("C10 T2 void intent: completion refuses terminally "
              "INTENT_VOID and the intent closes under class T2 — "
              "the writer's own recorded determination",
              refused(r, "INTENT_VOID") and row["state"] == "closed"
              and row["closure_class"] == "T2",
              f"{r.get('decision')}/{r.get('reason')} "
              f"intent={row['state']}/{row['closure_class']}")
        r = complete(stack, "cred-c10", env, sig)
        check("C10 a completion after the T2 closure refuses "
              "INTENT_CLOSED", refused(r, "INTENT_CLOSED"),
              f"{r.get('decision')}/{r.get('reason')}")
        # T1, the determination function itself, exercised
        # in-process against fabricated records: a derived intent
        # record that disagrees with the record as preserved.
        intent = {"credential_ref": "cred-x", "envelope_digest": "e" * 64,
                  "issuance_ledger": 5, "payload_hash": "a" * 64,
                  "signature": "b" * 128}
        preserved = dict(intent)
        tampered = dict(intent, payload_hash="f" * 64)
        kind, reason = credm.assess_completion(
            tampered, {"effective_from": 1, "effective_until": None,
                       "public_key": "00" * 32},
            preserved, b"x", b"y" * 64)
        check("C10 T1 determination (unit, in-process): a preserved "
              "record that disagrees with the record as preserved "
              "assesses terminal INTENT_INTEGRITY",
              (kind, reason) == ("terminal", "INTENT_INTEGRITY"),
              f"{kind}/{reason}")
        kind, reason = credm.assess_completion(
            intent, {"effective_from": 1, "effective_until": None,
                     "public_key": "00" * 32},
            preserved, b"x", b"y" * 64)
        check("C10 control: the same intent with an agreeing "
              "preserved record does NOT assess T1 (it proceeds to "
              "the evidence checks)",
              reason != "INTENT_INTEGRITY", f"{kind}/{reason}")
    finally:
        stack.shutdown()

    # T1 at rest: a derived record that disagrees with the record
    # as preserved is caught before any completion can be
    # evaluated — the writer refuses to start on a store whose
    # derived state does not replay-validate.
    stack = new_stack(launcher)
    try:
        stack.spawn_custody()
        resp, _p, _pub = enroll(stack, "c10t-key", "cred-c10t",
                                "approver-a")
        assert granted(resp)
        env = env_digest("c10t")
        pres, sig = preserve(stack, "c10t-key", "cred-c10t", env,
                             resp["event_seq"])
        assert granted(pres)
        stack.writer and stack.shutdown()
        db = os.path.join(stack.store_state, "store.db")
        conn = sqlite3.connect(db)
        conn.execute(
            "UPDATE issuance_intents SET payload_hash=? "
            "WHERE credential_ref='cred-c10t'",
            ("f" * 64,))
        conn.commit()
        conn.close()
        status = stack.respawn_writer()
        check("C10 T1 at rest: a tampered derived intent record "
              "makes the writer REFUSE TO START — derived state "
              "does not replay-validate against the event order; "
              "no completion can be evaluated against a record "
              "that disagrees with the record as preserved",
              status is not None and status["ok"] is False
              and "replay-validate" in (status.get("refusal") or ""),
              f"ok={status and status['ok']} "
              f"refusal={status and status.get('refusal')}")
        status = stack.respawn_writer()
        row = intent_read(stack, "cred-c10t", env)
        r = complete(stack, "cred-c10t", env, sig)
        check("C10 after the rebuild heals the derived state from "
              "the anchored event order, the writer serves and "
              "the completion evaluates against the record AS "
              "PRESERVED (the tampered value is gone) and "
              "registers",
              status is not None and status["mode"] == "serving"
              and row["payload_hash"] == sig["payload_hash"]
              and granted(r),
              f"mode={status and status['mode']} "
              f"complete={r.get('decision')}")
    finally:
        stack.shutdown()


# --------------------------------------------------------------- C11
def c11_replay_uniqueness(launcher) -> None:
    stack = new_stack(launcher)
    try:
        stack.spawn_custody()
        resp, _p, _pub = enroll(stack, "c11-key", "cred-c11",
                                "approver-a")
        assert granted(resp)
        env = env_digest("c11")
        sig = stack.custody_op({"op": "sign_issuance",
                                "label": "c11-key",
                                "credential_ref": "cred-c11",
                                "envelope_digest": env,
                                "issuance_ledger": resp["event_seq"]})
        payload = {"credential_ref": "cred-c11",
                   "envelope_digest": env,
                   "issuance_ledger": resp["event_seq"],
                   "payload_hash": sig["payload_hash"],
                   "signature": sig["signature"]}
        obj = credm.intent_object_name("cred-c11", env)
        envelope = stack.build("approver", "issuance.preserve",
                               payload, object_name=obj)
        first = stack.writer.request(envelope)
        head_after_first = head_seq(stack)
        replay = stack.writer.request(envelope)
        check("C11 issuance intent replay is disposition-only "
              "(COVREQ1): the identical envelope returns the "
              "recorded disposition; the head does not move; no "
              "second intent is preserved",
              granted(first) and replay.get("replayed") is True
              and head_seq(stack) == head_after_first,
              f"replayed={replay.get('replayed')} "
              f"head={head_seq(stack)}")
        other = dict(payload)
        other["payload_hash"] = hashlib.sha256(b"other").hexdigest()
        r = stack.request("approver", "issuance.preserve", other,
                          object_name=obj)
        check("C11 a second preservation under the existing key "
              "whose intent content differs in any field refuses "
              "INTENT_EXISTS at preservation",
              refused(r, "INTENT_EXISTS"),
              f"{r.get('decision')}/{r.get('reason')}")
        same = stack.request("approver", "issuance.preserve",
                             payload, object_name=obj)
        row = intent_read(stack, "cred-c11", env)
        check("C11 a fresh envelope preserving identical content "
              "under the existing key is granted as a no-op: the "
              "one intent stands, preserved once",
              granted(same) and same.get("already_preserved") is True
              and row["preserved_seq"] == first["event_seq"],
              f"already={same.get('already_preserved')}")
        # Conflicting reuse of a recorded request identity.
        conflict = stack.build(
            "approver", "issuance.preserve", other, object_name=obj,
            request_identity=bytes.fromhex(_identity_of(envelope)))
        r = stack.writer.request(conflict)
        check("C11 conflicting reuse of a recorded request "
              "identity is refused at intake; nothing is recorded",
              r.get("ok") is False
              and "conflicting reuse" in (r.get("error") or "")
              and head_seq(stack) == same["event_seq"],
              f"ok={r.get('ok')} error={r.get('error')}")
    finally:
        stack.shutdown()


def _identity_of(envelope: dict) -> str:
    """The request identity inside a built COVREQ1 envelope."""
    req = reqm.parse_request(bytes.fromhex(envelope["covreq1"]))
    return req["request_identity"].hex()


# --------------------------------------------------------------- C12
def c12_stop_interplay(launcher) -> None:
    stack = new_stack(launcher)
    try:
        stack.spawn_custody()
        resp, _p, _pub = enroll(stack, "c12-key", "cred-c12",
                                "approver-a")
        assert granted(resp)
        env = env_digest("c12")
        pres, sig = preserve(stack, "c12-key", "cred-c12", env,
                             resp["event_seq"])
        assert granted(pres)
        r = stack.request("emergency", "authority.stop",
                          {"scope": "global"})
        assert granted(r)
        r, _p2, _pub2 = enroll(stack, "c12-k2", "cred-c12b",
                               "approver-b")
        check("C12 under the global stop, ordinary enrollment "
              "refuses AUTHORITY_STOPPED",
              refused(r, "AUTHORITY_STOPPED"),
              f"{r.get('decision')}/{r.get('reason')}")
        row = intent_read(stack, "cred-c12", env)
        r = stack.request(
            "emergency", "issuance.close",
            {"credential_ref": "cred-c12", "envelope_digest": env},
            object_name=credm.intent_object_name("cred-c12", env),
            expected_predecessor=bytes.fromhex(row["state_digest"]))
        check("C12 under the global stop, the stop-class T3 "
              "closure still evaluates and grants (the emergency "
              "lane is never blocked by the stop it serves)",
              granted(r), f"{r.get('decision')}/{r.get('reason')}")
        crow = cred_read(stack, "cred-c12")
        r = stack.request(
            "emergency", "credential.emergency_revoke",
            {"credential_ref": "cred-c12", "basis": "compromise"},
            object_name="cred-c12",
            expected_predecessor=bytes.fromhex(crow["state_digest"]))
        check("C12 under the global stop, compromise revocation "
              "(a stop class) still grants",
              granted(r)
              and cred_read(stack, "cred-c12")["state"] == "revoked",
              f"{r.get('decision')}/{r.get('reason')}")
    finally:
        stack.shutdown()


# --------------------------------------------------------------- C13
def c13_restart_persistence(launcher) -> None:
    stack = new_stack(launcher)
    try:
        stack.spawn_custody()
        resp, _p, _pub = enroll(stack, "c13-key", "cred-c13",
                                "approver-a")
        assert granted(resp)
        env = env_digest("c13")
        pres, sig = preserve(stack, "c13-key", "cred-c13", env,
                             resp["event_seq"])
        assert granted(pres)
        status = stack.respawn_writer()
        crow = cred_read(stack, "cred-c13")
        irow = intent_read(stack, "cred-c13", env)
        check("C13 across a full stack restart the credential "
              "record and the preserved intent stand exactly as "
              "recorded (durable issuance record, COV-ENV-12)",
              status is not None and status["mode"] == "serving"
              and crow["state"] == "active"
              and crow["effective_from"] == resp["event_seq"]
              and irow["state"] == "open"
              and irow["payload_hash"] == sig["payload_hash"],
              f"cred={crow['state']} intent={irow['state']}")
        r = complete(stack, "cred-c13", env, sig)
        check("C13 the preserved intent completes after the "
              "restart and registers",
              granted(r)
              and intent_read(stack, "cred-c13", env)["state"]
              == "registered",
              f"{r.get('decision')}/{r.get('reason')}")
    finally:
        stack.shutdown()


# --------------------------------------------------------------- C14
def c14_deferred() -> None:
    not_run("C14 D2-T14 synthetic-provider load refusal against "
            "the signer",
            "DEFERRED to milestone 2E by name: the signer does not "
            "exist until 2E. 2C keeps the import-graph fact true "
            "and enforces it in the component shim (C0); the "
            "signer-side refusal test is 2E's")
    not_run("C14 COV-ENV-16 strict signature acceptance layer",
            "DEFERRED to milestone 2D by name: 2C verifies proofs "
            "of possession and issuance signatures through the "
            "OpenSSL EVP path inherited from 2A/2B (the 2B record "
            "section 5 item 10 divergence, unchanged); the "
            "registration-time key checks of COV-ENV-11 as amended "
            "ARE implemented in 2C (C2)")
    not_run("C14 COV-ENV-10 full envelope signing payload",
            "the laboratory issuance payload binds the COV-ENV-12 "
            "triple (credential reference, envelope digest, "
            "issuance ledger) under the COVISS1 tag; the full "
            "envelope form belongs to 2D/2E, where envelopes exist")
    not_run("C14 section 16.4 live testnet demonstration + "
            "live-endpoint freshness qualification",
            "NOT RUN: outside the Stage 2 confined offline profile")


SECTIONS = (c0_bringup_custody, c1_enrollment, c2_enrollment_refusals,
            c3_custody, c4_supersession, c5_issuance,
            c6_attempt_refusals, c7_ordinary_revocation,
            c8_explicit_t3, c9_compromise, c10_terminal_determinations,
            c11_replay_uniqueness, c12_stop_interplay,
            c13_restart_persistence)


def main() -> int:
    started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    launcher = Launcher()
    for fn in SECTIONS:
        section(fn, launcher)
    c14_deferred()
    tally = {"PASS": 0, "FAIL": 0, "NOT RUN": 0}
    for r in RESULTS:
        tally[r["result"]] += 1
    print("\n=== 2C battery tally ===")
    for k, v in tally.items():
        print(f"{k}: {v}")
    out = {
        "battery": "covenant-stage2-milestone-2c",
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
        "battery-2c-results.json")
    try:
        with open(out_path, "w") as fh:
            json.dump(out, fh, indent=2)
        print(f"results written to {out_path}")
    except OSError as exc:
        print(f"could not write results file: {exc}")
    return 1 if tally["FAIL"] else 0


if __name__ == "__main__":
    sys.exit(main())
