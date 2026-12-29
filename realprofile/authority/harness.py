"""Operator-side harness for the milestone 2B authority stack.

TEST SUPPORT ONLY. Builds a scratch stack — floor keeper, anchor
keeper, authority writer — under the laboratory identities, with
scratch actor keys and a harness manifest, exactly as milestone 2A
exercised the bootstrap in scratch. Nothing here touches the real
bootstrap surfaces: no approval is fabricated, no genesis is created
outside the scratch state directories this module makes, and the
record says so.

Milestone 2C adds the enrollment actor kind and the laboratory
custody component (spawn_custody / custody_op) on its own scratch
surface under the custody identity.

The actors are Ed25519 keypairs generated per stack; their seeds
never leave this process. The registry file the writer loads is
written into the writer's scratch state directory by this harness,
standing in for the operator act that establishes a run's registry.
"""

from __future__ import annotations

import hashlib
import json
import os

from realprofile.authority import events as evt
from realprofile.authority import requests as reqm
from realprofile.authority.writer import INERT_CONFIG_DIGEST
from realprofile.boundary import identities
from realprofile.boundary.launcher import Launcher
from realprofile.trustroots import ed25519, manifest as manifest_mod

ACTOR_KINDS = {
    "operator": "operator",
    "emergency": "emergency",
    "enrollment": "enrollment",
    "boundary": "boundary",
    "approver": "approver",
    "claimant-a": "claimant",
    "claimant-b": "claimant",
    "recovery": "recovery",
    "verifier": "verifier",
}


def make_actors() -> dict[str, dict]:
    actors = {}
    for name, kind in ACTOR_KINDS.items():
        seed, pub = ed25519.generate_keypair()
        actors[name] = {
            "seed": seed, "pub": pub, "kind": kind,
            "identity_digest": hashlib.sha256(pub).digest(),
            "instance": f"{name}-1",
        }
    return actors


def registry_bytes(actors: dict[str, dict]) -> bytes:
    body = {"actors": {
        name: {
            "kind": a["kind"],
            "public_key": a["pub"].hex(),
            "identity_digest": a["identity_digest"].hex(),
        }
        for name, a in actors.items()
    }}
    return json.dumps(body, sort_keys=True).encode()


def _scratch_dir(root: str, name: str, identity: str) -> str:
    path = os.path.join(root, name)
    os.makedirs(path, mode=0o700, exist_ok=True)
    os.chown(path, identities.uid_of(identity), identities.gid_of(identity))
    os.chmod(path, 0o700)
    return path


class Stack:
    """One scratch authority stack: floor + anchor + writer."""

    def __init__(self, launcher: Launcher, root: str, *,
                 limits: dict | None = None,
                 writer_cfg: dict | None = None):
        self.launcher = launcher
        self.root = root
        self.limits = limits or {}
        self.writer_cfg = writer_cfg or {}
        self.actors = make_actors()
        self.run_id = "2b-harness-" + os.urandom(4).hex()
        self.anchor_state = _scratch_dir(root, "anchor", "anchor")
        self.floor_state = _scratch_dir(root, "floor", "operator")
        self.store_state = _scratch_dir(root, "store", "writer")
        self.custody_state = _scratch_dir(root, "custody", "custody")
        self.codec_state = _scratch_dir(root, "codec", "codec")
        self.tool_state = _scratch_dir(root, "approval", "approver")
        self.floor = None
        self.anchor = None
        self.writer = None
        self.custody = None
        self.codec = None
        self.tool = None
        self.generation = 0
        self.manifest_digest = ""
        self.anchor_pub = ""
        self._bring_up()

    # -- bring-up -------------------------------------------------------
    def _keeper_identity(self) -> str:
        comp = self.launcher.spawn(
            "anchor-keeper", state_root_override=self.anchor_state)
        try:
            status = comp.request({"op": "identity"})
            return status["public_key"]
        finally:
            _shutdown(comp)

    def _bring_up(self) -> None:
        self.anchor_pub = self._keeper_identity()
        man = manifest_mod.generate(self.run_id, self.anchor_pub)
        self.manifest_digest = manifest_mod.manifest_digest(man)
        with open(os.path.join(self.root, "harness-manifest.json"),
                  "w") as fh:
            json.dump(man, fh, indent=1, sort_keys=True)
        registry_path = os.path.join(self.store_state, "actors.json")
        with open(registry_path, "wb") as fh:
            fh.write(registry_bytes(self.actors))
        os.chown(registry_path, identities.uid_of("writer"),
                 identities.gid_of("writer"))
        os.chmod(registry_path, 0o600)
        self._spawn_components()

    def _spawn_components(self) -> None:
        k2f_r, k2f_w = os.pipe()
        f2k_r, f2k_w = os.pipe()
        w2k_r, w2k_w = os.pipe()
        k2w_r, k2w_w = os.pipe()
        self.floor = self.launcher.spawn(
            "floor-keeper",
            extra_env={"COV_CFG_ANCHOR_PUB": self.anchor_pub},
            extra_pipes={"peer": (k2f_r, f2k_w)},
            state_root_override=self.floor_state,
        )
        self.anchor = self.launcher.spawn(
            "anchor-keeper",
            extra_env={"COV_CFG_MANIFEST_DIGEST": self.manifest_digest},
            extra_pipes={"floor": (f2k_r, k2f_w),
                         "peer": (w2k_r, k2w_w)},
            state_root_override=self.anchor_state,
        )
        env = {
            "COV_CFG_MANIFEST_DIGEST": self.manifest_digest,
            "COV_CFG_RUN_ID": self.run_id,
        }
        for key, value in self.limits.items():
            env[f"COV_CFG_LIMIT_{key.upper()}"] = str(value)
        for key, value in self.writer_cfg.items():
            env[f"COV_CFG_{key.upper()}"] = str(value)
        self.writer = self.launcher.spawn(
            "writer",
            extra_env=env,
            extra_pipes={"anchor": (k2w_r, w2k_w)},
            state_root_override=self.store_state,
        )
        # NOTE: the launcher closes the parent's copies of every
        # extra-pipe fd inside spawn(); the harness must NOT close
        # the raw numbers again — later spawns reuse freed numbers
        # for their own channels, and closing a reused number kills
        # a live component channel.
        status = self.wait_startup_status()
        if status and status.get("generation"):
            self.generation = status["generation"]

    def wait_startup_status(self, timeout: float = 15.0) -> dict | None:
        import time

        deadline = time.time() + timeout
        while time.time() < deadline:
            status = self.startup_status()
            if status is not None:
                return status
            time.sleep(0.05)
        return None

    # -- lifecycle --------------------------------------------------------
    def startup_status(self) -> dict | None:
        path = os.path.join(
            self.store_state,
            f"startup-status-{self.writer.instance}.json")
        if not os.path.exists(path):
            return None
        with open(path) as fh:
            return json.load(fh)

    def respawn_writer(self, **writer_cfg) -> dict | None:
        """Restart the whole stack on the same state surfaces (the
        keeper's writer channel is bound at spawn, so a writer
        restart is a stack restart; all state is on disk). Returns
        the new writer's startup status."""
        self.writer_cfg = writer_cfg
        for comp in (self.writer, self.anchor, self.floor):
            if comp is not None:
                _shutdown(comp)
        self._spawn_components()
        return self.startup_status()

    def shutdown(self) -> None:
        for comp in (self.writer, self.anchor, self.floor):
            if comp is not None:
                _shutdown(comp)
        self.writer = self.anchor = self.floor = None
        self.stop_custody()
        self.stop_codec()
        self.stop_tool()

    # -- custody (milestone 2C) ------------------------------------------
    def spawn_custody(self) -> dict:
        """Start the laboratory custody component on this stack's
        scratch custody surface and return its status."""
        if self.custody is not None:
            return self.custody.request({"op": "status"})
        self.custody = self.launcher.spawn(
            "custody", state_root_override=self.custody_state)
        return self.custody.request({"op": "status"})

    def stop_custody(self) -> None:
        if self.custody is not None:
            _shutdown(self.custody)
            self.custody = None

    def custody_op(self, msg: dict) -> dict:
        if self.custody is None:
            self.spawn_custody()
        return self.custody.request(msg)

    # -- codec + approval tool (milestone 2D) ----------------------------
    def spawn_codec(self) -> dict:
        if self.codec is not None:
            return self.codec.request({"op": "status"})
        self.codec = self.launcher.spawn(
            "codec", state_root_override=self.codec_state)
        return self.codec.request({"op": "status"})

    def stop_codec(self) -> None:
        if self.codec is not None:
            _shutdown(self.codec)
            self.codec = None

    def codec_op(self, msg: dict) -> dict:
        if self.codec is None:
            self.spawn_codec()
        return self.codec.request(msg)

    def spawn_tool(self) -> dict:
        if self.tool is not None:
            return self.tool.request({"op": "status"})
        self.tool = self.launcher.spawn(
            "approval-tool", state_root_override=self.tool_state)
        return self.tool.request({"op": "status"})

    def stop_tool(self) -> None:
        if self.tool is not None:
            _shutdown(self.tool)
            self.tool = None

    def tool_op(self, msg: dict) -> dict:
        if self.tool is None:
            self.spawn_tool()
        return self.tool.request(msg)

    # -- requests ---------------------------------------------------------
    def build(self, actor_name: str, cls: str, payload_obj, *,
              instance: str | None = None,
              generation: int | None = None,
              object_digest: bytes | None = None,
              object_name: str | None = None,
              expected_predecessor: bytes = reqm.ZERO32,
              expiry_seq: int = 0,
              request_identity: bytes | None = None) -> dict:
        actor = self.actors[actor_name]
        if object_digest is None:
            object_digest = (reqm.object_digest_for(object_name)
                             if object_name else reqm.ZERO32)
        framed = reqm.frame_request(
            cls, evt.canonical(payload_obj), actor["identity_digest"],
            instance or actor["instance"],
            self.generation if generation is None else generation,
            bytes.fromhex(self.manifest_digest), self.run_id,
            request_identity or os.urandom(16), object_digest,
            expected_predecessor, expiry_seq,
        )
        digest = reqm.request_digest(framed)
        return {
            "op": "request",
            "covreq1": framed.hex(),
            "signature": ed25519.sign(actor["seed"], digest).hex(),
            "request_digest": digest.hex(),
        }

    def request(self, actor_name: str, cls: str, payload_obj,
                **kwargs) -> dict:
        return self.writer.request(
            self.build(actor_name, cls, payload_obj, **kwargs))

    def op_request(self, actor_name: str, cls: str, payload_obj,
                   operation_id: str, **kwargs) -> dict:
        """A request bound to an operation identity."""
        return self.request(
            actor_name, cls, payload_obj,
            object_digest=bytes.fromhex(operation_id), **kwargs)

    def read(self, kind: str, key, actor_name: str = "verifier",
             sign_with: str | None = None) -> dict:
        signer = self.actors[sign_with or actor_name]
        body = {"actor": actor_name, "kind": kind, "key": key,
                "run_id": self.run_id}
        digest = hashlib.sha256(b"COVREAD1" + evt.canonical(body)).digest()
        return self.writer.request({
            "op": "read", "actor": actor_name, "kind": kind, "key": key,
            "signature": ed25519.sign(signer["seed"], digest).hex(),
        })

    def status(self) -> dict:
        return self.writer.request({"op": "status"})

    def keeper_status(self) -> dict:
        return self.anchor.request({"op": "status"})

    def floor_position(self) -> dict:
        return self.floor.request({"op": "position"})

    # -- scenario helpers ---------------------------------------------------
    def operation_id(self, lineage: str, nonce_hex: str) -> str:
        return hashlib.sha256(
            b"COVOP1" + lineage.encode() + bytes.fromhex(nonce_hex)
        ).hexdigest()

    def open_operation(self, lineage: str = "L1", cap: int = 1000,
                       amount: int = 400, nonce: str = "aa" * 16) -> str:
        """Drive one operation to a standing reservation; returns
        the operation id. Assumes the mandate does not exist yet."""
        self.request("operator", "mandate.grant",
                     {"lineage": lineage, "cap": cap},
                     object_name=lineage)
        self.request("boundary", "nonce.register",
                     {"lineage": lineage, "nonce": nonce},
                     object_name=lineage)
        op = self.operation_id(lineage, nonce)
        self.op_request("boundary", "accounting.reserve",
                        {"operation": op, "amount": amount}, op)
        return op

    def commit_operation(self, op: str, lineage: str = "L1") -> dict:
        """Reserve (already standing) -> commitment.record, with the
        commitment digest computed from the mandate's live state."""
        read = self.read("mandate", lineage)
        state_digest = read["record"]["state_digest"]
        amount = self.read("operation", op)["record"]["reserved"]
        from realprofile.authority.writer import (
            expected_commitment_digest)
        digest = expected_commitment_digest(op, amount, state_digest)
        return self.op_request(
            "boundary", "commitment.record",
            {"operation": op, "amount": amount,
             "commitment_digest": digest}, op)

    def claim_and_produce(self, op: str, claimant: str = "claimant-a",
                          config: str = INERT_CONFIG_DIGEST) -> dict:
        """commitment -> gate.claim -> gate.production."""
        op_row = self.read("operation", op)["record"]
        out = self.op_request(
            claimant, "gate.claim",
            {"operation": op, "commitment": op_row["commitment_digest"],
             "instance": self.actors[claimant]["instance"]}, op)
        out2 = self.op_request(
            claimant, "gate.production",
            {"operation": op, "commitment": op_row["commitment_digest"],
             "config": config}, op)
        return {"claim": out, "production": out2}


def _shutdown(comp) -> dict:
    try:
        comp.request({"op": "shutdown"}, timeout=10)
    except Exception:
        pass
    outcome = comp.attest_exit()
    # Close the channel file objects: an operator process that
    # spawns many components (the battery) otherwise leaks two
    # descriptors per component, and a swollen descriptor table
    # breaks the launcher's child descriptor assignment.
    for fh in (comp._req_w, comp._resp_r):
        try:
            fh.close()
        except Exception:
            pass
    return outcome
