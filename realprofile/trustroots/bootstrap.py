"""Bootstrap driver (correction record section 1, DR2-F01).

Executes the six-step acyclic bootstrap sequence:

  1. Create the authorized laboratory anchor identity (inside the
     anchor keeper's custody surface; grants NO transaction-signing
     authority — the anchor key signs head records only).
  2. Establish the anchor's public identity and an independent run
     identifier (a standalone record; references no manifest, store,
     or genesis record).
  3. Construct the candidate manifest using those identities (no
     genesis digest is, or can be, an input).
  4. Mike's manifest approval — a separate recorded act by Mike.
     THIS DRIVER DOES NOT PERFORM IT. In `prepare` mode the sequence
     stops here and reports AWAITING APPROVAL.
  5. Construct the genesis records binding the approved manifest.
  6. Establish the authenticated initial continuity record,
     out-of-band, before the candidate first runs.

`harness_complete` mode runs the whole sequence in a SCRATCH state
tree (throwaway identities' state directories under a temporary root)
for the acyclicity construction test. Its step-4 record is a
HARNESS-SIMULATED approval, labeled as such in its bytes: it is not
Mike's approval, it binds only the scratch run, and it authorizes
nothing outside the test.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
import uuid

from realprofile.boundary import identities
from realprofile.boundary.launcher import Launcher
from realprofile.trustroots import framing, manifest, records


def _write_json(path: str, obj: dict) -> None:
    payload = (json.dumps(obj, sort_keys=True, indent=2) + "\n").encode()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        written = os.write(fd, payload)
        if written != len(payload):
            raise RuntimeError(f"short write: {path}")
        os.fsync(fd)
    finally:
        os.close(fd)
    framing.fsync_dir(os.path.dirname(path))


def _fsync_json(path: str, obj: dict) -> None:
    _write_json(path, obj)


class StepLog:
    """Records, per step, the digests produced and consumed, so the
    acyclicity property is checkable: every digest a step consumes was
    produced by an earlier step or is a declared external input."""

    def __init__(self, external: dict[str, str]):
        self.external = dict(external)
        self.produced: dict[str, int] = {}
        self.entries: list[dict] = []

    def step(self, n: int, name: str, consumed: dict[str, str],
             produced: dict[str, str]) -> None:
        for label, digest in consumed.items():
            if digest in self.produced:
                if self.produced[digest] >= n:
                    raise AssertionError(
                        f"step {n} consumes {label} produced at step "
                        f"{self.produced[digest]}: cycle"
                    )
            elif digest not in self.external.values():
                raise AssertionError(
                    f"step {n} consumes undeclared digest {label}"
                )
        for digest in produced.values():
            self.produced[digest] = n
        self.entries.append(
            {"step": n, "name": name, "consumed": consumed,
             "produced": produced}
        )


def _spawn_pair(launcher: Launcher, anchor_state: str, floor_state: str,
                anchor_pub: str | None):
    """Spawn floor keeper + anchor keeper joined by launcher pipes.

    If anchor_pub is None the anchor key may not exist yet; the floor
    keeper is then spawned after the keeper has created it (two-phase
    handled by the caller). Returns (floor_comp, anchor_comp).
    """
    k2f_r, k2f_w = os.pipe()
    f2k_r, f2k_w = os.pipe()
    floor = launcher.spawn(
        "floor-keeper",
        extra_env={"COV_CFG_ANCHOR_PUB": anchor_pub},
        extra_pipes={"peer": (k2f_r, f2k_w)},
        state_root_override=floor_state,
    )
    anchor = launcher.spawn(
        "anchor-keeper",
        extra_pipes={"floor": (f2k_r, k2f_w)},
        state_root_override=anchor_state,
    )
    for fd in (k2f_r, k2f_w, f2k_r, f2k_w):
        try:
            os.close(fd)
        except OSError:
            pass
    return floor, anchor


def _keeper_identity(launcher: Launcher, anchor_state: str) -> dict:
    comp = launcher.spawn("anchor-keeper", state_root_override=anchor_state)
    try:
        status = comp.request({"op": "identity"}, timeout=30)
        return status
    finally:
        try:
            comp.request({"op": "shutdown"}, timeout=10)
        except Exception:
            pass
        comp.attest_exit()


def prepare() -> dict:
    """Steps 1-3 against the REAL laboratory surfaces; stops at the
    approval step. Returns the step report."""
    launcher = Launcher()
    anchor_state = os.path.join(identities.state_dir("anchor"), "anchor")
    operator_root = identities.state_dir("operator")
    bootstrap_dir = os.path.join(operator_root, "bootstrap")
    manifests_dir = os.path.join(operator_root, "manifests")

    external = {
        "covrev1_entry_digest": manifest.COVREV1_ENTRY_DIGEST,
        "stage2_release_record_sha256": manifest._release_record_digest(),
    }
    log = StepLog({k: v for k, v in external.items() if v})

    # Step 1+2a: anchor identity (created inside keeper custody).
    status = _keeper_identity(launcher, anchor_state)
    if not status or not status.get("ok"):
        raise RuntimeError(f"anchor keeper identity failed: {status}")
    pub_hex = status["public_key"]

    identity_path = os.path.join(bootstrap_dir, "anchor-identity.json")
    if os.path.exists(identity_path):
        with open(identity_path) as fh:
            identity_record = json.load(fh)
        if identity_record["anchor_public_identity"]["public_key"] != pub_hex:
            raise RuntimeError(
                "existing anchor identity record disagrees with the "
                "keeper's key; refusing to re-base the run identity"
            )
        run_id = identity_record["run_id"]
        step2_produced = {}
    else:
        run_id = uuid.uuid4().hex
        identity_record = {
            "record": "anchor identity (bootstrap step 2)",
            "anchor_public_identity": {
                "public_key": pub_hex,
                "key_id": status["key_id"],
            },
            "run_id": run_id,
            "established_at": time.strftime(
                "%Y-%m-%dT%H:%M:%SZ", time.gmtime()
            ),
            "note": "Standalone identity record. References no "
                    "manifest, store, or genesis record. The anchor "
                    "key signs head records only; this identity grants "
                    "no transaction-signing authority.",
        }
        _write_json(identity_path, identity_record)
        step2_produced = {"run_id_digest": hashlib.sha256(run_id.encode()).hexdigest()}
    log.step(1, "create laboratory anchor identity",
             {}, {"anchor_public_key": pub_hex})
    log.step(2, "establish anchor public identity + run identifier",
             {"anchor_public_key": pub_hex}, step2_produced)

    # Step 3: manifest from those identities only.
    man = manifest.generate(run_id, pub_hex)
    man_path = os.path.join(manifests_dir, f"manifest-{run_id}.json")
    digest = manifest.write_manifest(man, man_path)
    log.step(3, "construct candidate manifest",
             {"anchor_public_key": pub_hex},
             {"manifest_digest": digest})

    # Step 4: STOP. Mike's approval is a separate recorded act.
    status_record = {
        "run_id": run_id,
        "stage": "AWAITING APPROVAL (bootstrap step 4)",
        "manifest": man_path,
        "manifest_digest": digest,
        "anchor_public_identity": identity_record["anchor_public_identity"],
        "note": "Steps 5-6 (genesis records, initial continuity "
                "record) are NOT performed until Mike's recorded "
                "manifest approval exists. This status was written by "
                "the bootstrap driver; it is not an approval.",
        "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    _write_json(os.path.join(bootstrap_dir, "bootstrap-status.json"),
                status_record)
    return {"steps": log.entries, "status": status_record}


def harness_complete(scratch_root: str) -> dict:
    """The full six steps in a scratch tree, for the acyclicity
    construction test. The step-4 record is HARNESS-SIMULATED."""
    from realprofile.boundary import identities as _ids

    anchor_state = os.path.join(scratch_root, "anchor")
    floor_state = os.path.join(scratch_root, "floor")
    operator_dir = os.path.join(scratch_root, "operator")
    for path, role in ((anchor_state, "anchor"), (floor_state, "operator")):
        os.makedirs(path, mode=0o700, exist_ok=True)
        os.chown(path, _ids.uid_of(role), _ids.gid_of(role))
        os.chmod(path, 0o700)
    os.makedirs(operator_dir, exist_ok=True)

    launcher = Launcher()
    external = {
        "covrev1_entry_digest": manifest.COVREV1_ENTRY_DIGEST,
        "stage2_release_record_sha256": manifest._release_record_digest(),
    }
    log = StepLog({k: v for k, v in external.items() if v})

    # Step 1: scratch anchor identity.
    status = _keeper_identity(launcher, anchor_state)
    pub_hex = status["public_key"]
    log.step(1, "create laboratory anchor identity (scratch)",
             {}, {"anchor_public_key": pub_hex})

    # Step 2: run identifier + identity record (scratch).
    run_id = uuid.uuid4().hex
    identity_record = {
        "record": "anchor identity (bootstrap step 2, harness)",
        "anchor_public_identity": {
            "public_key": pub_hex, "key_id": status["key_id"],
        },
        "run_id": run_id,
    }
    _write_json(os.path.join(operator_dir, "anchor-identity.json"),
                identity_record)
    run_digest = hashlib.sha256(run_id.encode()).hexdigest()
    log.step(2, "establish anchor public identity + run identifier",
             {"anchor_public_key": pub_hex}, {"run_id_digest": run_digest})

    # Step 3: manifest.
    man = manifest.generate(run_id, pub_hex)
    man_path = os.path.join(operator_dir, f"manifest-{run_id}.json")
    digest = manifest.write_manifest(man, man_path)
    log.step(3, "construct candidate manifest",
             {"anchor_public_key": pub_hex}, {"manifest_digest": digest})

    # Step 4: HARNESS-SIMULATED approval (NOT Mike's).
    approval = {
        "record": "manifest approval (bootstrap step 4)",
        "approver": "HARNESS-SIMULATED",
        "warning": "This is a simulated approval generated inside "
                   "the 2A acyclicity test. It is NOT Mike's approval, "
                   "binds only this scratch run, and authorizes "
                   "nothing outside the test.",
        "manifest_digest": digest,
        "run_id": run_id,
        "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    _write_json(os.path.join(operator_dir, "approval.json"), approval)
    approval_digest = hashlib.sha256(records.canonical(approval)).hexdigest()
    log.step(4, "manifest approval (HARNESS-SIMULATED)",
             {"manifest_digest": digest},
             {"approval_digest": approval_digest})

    # Step 5: genesis records binding the approved manifest.
    floor, anchor = _spawn_pair(launcher, anchor_state, floor_state, pub_hex)
    try:
        genesis_event = {
            "event_seq": 0,
            "kind": "genesis",
            "manifest_digest": digest,
            "covrev1_entry_digest": manifest.COVREV1_ENTRY_DIGEST,
            "anchor_public_identity": pub_hex,
            "run_id": run_id,
            "stage2_release_record_sha256": external[
                "stage2_release_record_sha256"
            ],
        }
        chain_digest = hashlib.sha256(
            b"COVGENESIS1" + records.canonical(genesis_event)
        ).hexdigest()
        resp = anchor.request(
            {"op": "append", "event_seq": 0, "chain_digest": chain_digest},
            timeout=30,
        )
        if not resp or not resp.get("ok"):
            raise RuntimeError(f"genesis append failed: {resp}")
        genesis_head = resp["record"]
    finally:
        for comp in (anchor, floor):
            try:
                comp.request({"op": "shutdown"}, timeout=10)
            except Exception:
                pass
            comp.attest_exit()
    log.step(5, "construct genesis records",
             {"manifest_digest": digest,
              "covrev1_entry_digest": manifest.COVREV1_ENTRY_DIGEST},
             {"genesis_chain_digest": chain_digest,
              "genesis_head_digest": genesis_head["anchor_digest"]})

    # Step 6: initial continuity record, out-of-band.
    continuity = {
        "record": "initial continuity record (bootstrap step 6, "
                  "COV-EVD-11 shape)",
        "run_id": run_id,
        "anchor_seq": genesis_head["anchor_seq"],
        "anchor_digest": genesis_head["anchor_digest"],
        "basis": "the anchor genesis head of step 5, established "
                 "out-of-band by the operator before the candidate "
                 "first runs",
    }
    _write_json(os.path.join(operator_dir, "continuity.json"), continuity)
    log.step(6, "establish initial continuity record",
             {"genesis_head_digest": genesis_head["anchor_digest"]},
             {})

    # Acyclicity cross-checks beyond the step log: the manifest was
    # complete before any genesis artifact existed, so its bytes
    # cannot contain the genesis digests.
    with open(man_path, "rb") as fh:
        man_bytes = fh.read()
    assert chain_digest.encode() not in man_bytes
    assert genesis_head["anchor_digest"].encode() not in man_bytes
    assert genesis_event["manifest_digest"] == digest
    return {
        "steps": log.entries,
        "run_id": run_id,
        "manifest_digest": digest,
        "genesis_chain_digest": chain_digest,
        "genesis_head": genesis_head,
        "continuity": continuity,
    }
