"""Laboratory credential custody component (milestone 2C).

Runs under the covenant-custody identity inside the launcher
boundary and holds the laboratory credential keys — the only
component that ever touches credential key material. Custody is
D2-04 as ruled (addendum section 4.5): file mode 0600 alone is not
custody. The control list, each item verified at startup and
reported by the status operation:

- dedicated OS identity; state surface owned by that identity
  alone, mode 0700 (launcher pre-flight, as for every role);
- key files mode 0600 under the custody identity; the authority
  writer cannot read them (different identity, no group access);
- core dumps disabled (RLIMIT_CORE = 0, set by the component shim
  for custody roles) and verified here at startup;
- the process dumpable flag cleared (PR_SET_DUMPABLE = 0, done by
  the launcher pre-exec) and verified here at startup;
- no temporary files carry key material: keys are handled in
  memory only; a key file is written once, directly, O_EXCL, at
  generation; the index carries labels, classes and public keys
  only — never key bytes;
- the process starts with a closed descriptor table except its
  protocol pipes (status reports the live descriptor list);
- the environment is sanitized by the launcher's allowlist and
  the shim asserts no secret-bearing variable is inherited
  (status reports the count it observes: zero);
- responses and logs carry digests and identities only, never
  key bytes; a seed is loaded from its key file for one
  operation and the reference dropped when the operation ends.

Two credential classes exist (addendum section 4.5): `fixture`
(label-derived, deterministic, publicly reproducible — the seed
is SHA-256 over the COVCUSTODY-FIXTURE1 tag and the label) and
`custody-test` (fresh OS randomness, generated inside this
boundary). Imported private keys are refused: there is no import
operation that accepts material, and no export operation at all.
Operational credentials are prohibited — no class exists for
them, here or in the writer.

Stated limit (addendum section 4.5): no reliable secret-memory
erasure is claimed from ordinary Python code. This is laboratory
custody, not operational custody.
"""

from __future__ import annotations

import ctypes
import hashlib
import json
import os
import resource

from realprofile.authority import credentials as credm
from realprofile.trustroots import ed25519
from realprofile.trustroots.channel import Channel
from realprofile.trustroots.framing import fsync_dir

PR_GET_DUMPABLE = 3
FIXTURE_TAG = b"COVCUSTODY-FIXTURE1\x00"
ENV_MARKERS = ("KEY", "SECRET", "SEED", "TOKEN", "PASSWORD", "WALLET")

_libc = ctypes.CDLL(None, use_errno=True)


def fixture_seed(label: str) -> bytes:
    """The fixture class's public derivation: anyone can reproduce
    a fixture credential from its label, which is exactly why
    fixture credentials are test material and never operational."""
    return hashlib.sha256(FIXTURE_TAG + label.encode()).digest()


class Custody:
    def __init__(self, ctx):
        self.ctx = ctx
        self.state = os.environ["COV_STATE"]
        self.index_path = os.path.join(self.state, "index.json")
        self.refusal: str | None = None
        self.index: dict[str, dict] = {}
        soft, hard = resource.getrlimit(resource.RLIMIT_CORE)
        if (soft, hard) != (0, 0):
            self.refusal = (
                f"core dumps not disabled (RLIMIT_CORE={soft},{hard})")
        if _libc.prctl(PR_GET_DUMPABLE, 0, 0, 0, 0) != 0:
            self.refusal = "process dumpable flag is not cleared"
        if os.path.exists(self.index_path):
            try:
                with open(self.index_path, "rb") as f:
                    self.index = json.loads(f.read().decode())
            except Exception as exc:
                self.refusal = f"custody index unreadable: {exc}"

    # -- storage ------------------------------------------------------
    def _key_path(self, label: str) -> str:
        return os.path.join(self.state, f"{label}.key")

    def _save_index(self) -> None:
        data = json.dumps(self.index, sort_keys=True).encode()
        fd = os.open(self.index_path,
                     os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)
        fsync_dir(self.state)

    def _load_seed(self, label: str) -> bytes:
        with open(self._key_path(label), "rb") as f:
            seed = f.read()
        if len(seed) != 32:
            raise ValueError("key file is not a 32-byte seed")
        return seed

    # -- operations -----------------------------------------------------
    def _status(self) -> dict:
        soft, hard = resource.getrlimit(resource.RLIMIT_CORE)
        fds = sorted(int(x) for x in os.listdir("/proc/self/fd"))
        env_hits = [k for k in os.environ
                    if any(m in k.upper() for m in ENV_MARKERS)
                    and not k.startswith("COV_")]
        out = {
            "ok": self.refusal is None,
            "role": "custody",
            "controls": {
                "rlimit_core": [soft, hard],
                "dumpable": _libc.prctl(PR_GET_DUMPABLE, 0, 0, 0, 0),
                "fds": fds,
                "env_secret_vars": len(env_hits),
            },
            "keys": [
                {"label": label, "class": entry["class"],
                 "public_key": entry["public_key"]}
                for label, entry in sorted(self.index.items())
            ],
        }
        if self.refusal is not None:
            out["error"] = f"custody refused: {self.refusal}"
        return out

    def _generate(self, msg: dict) -> dict:
        label = msg.get("label", "")
        cred_class = msg.get("class", "")
        if not credm.valid_identifier(label):
            return {"ok": False, "error": "label is not an identifier"}
        if cred_class not in credm.CRED_CLASSES:
            return {"ok": False,
                    "error": f"no such credential class: {cred_class!r} "
                             "(fixture and custody-test only; no "
                             "operational class exists)"}
        if label in self.index:
            return {"ok": False, "error": "LABEL_EXISTS"}
        if cred_class == "fixture":
            seed = fixture_seed(label)
            pub = ed25519.public_from_private(seed)
        else:
            seed, pub = ed25519.generate_keypair()
        try:
            fd = os.open(self._key_path(label),
                         os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            return {"ok": False, "error": "LABEL_EXISTS"}
        try:
            os.write(fd, seed)
            os.fsync(fd)
        finally:
            os.close(fd)
        fsync_dir(self.state)
        del seed
        self.index[label] = {"class": cred_class,
                             "public_key": pub.hex()}
        self._save_index()
        return {"ok": True, "label": label, "class": cred_class,
                "public_key": pub.hex()}

    def _sign(self, msg: dict, payload: bytes) -> dict:
        label = msg.get("label", "")
        entry = self.index.get(label)
        if entry is None:
            return {"ok": False, "error": "UNKNOWN_LABEL"}
        seed = self._load_seed(label)
        try:
            if ed25519.public_from_private(seed).hex() \
                    != entry["public_key"]:
                return {"ok": False,
                        "error": "key file does not match the index"}
            sig = ed25519.sign(seed, payload)
        finally:
            del seed
        return {"ok": True, "label": label, "signature": sig.hex(),
                "payload": payload.hex(),
                "payload_hash": hashlib.sha256(payload).hexdigest()}

    def _handle(self, msg: dict) -> dict | None:
        op = msg.get("op")
        if op == "shutdown":
            out = self._status()
            out["op"] = "bye"
            return out
        if op == "status":
            return self._status()
        if self.refusal is not None:
            return {"ok": False,
                    "error": f"custody refused: {self.refusal}"}
        if op == "generate":
            return self._generate(msg)
        if op == "sign_enroll":
            payload = credm.enrollment_payload(
                msg.get("credential_ref", ""),
                msg.get("credential_digest", ""),
                msg.get("enrollment_ledger"))
            return self._sign(msg, payload)
        if op == "sign_issuance":
            payload = credm.issuance_payload(
                msg.get("credential_ref", ""),
                msg.get("envelope_digest", ""),
                msg.get("issuance_ledger"))
            return self._sign(msg, payload)
        if op == "sign_covsig":
            # Milestone 2D: the full COV-ENV-10 signing payload
            # (COVSIG1-SIGN), constructed here from the adopted
            # construction so the bytes custody signs are the
            # bytes the strict layer later reconstructs.
            from realprofile.core import envelope as env_mod
            payload = env_mod.build_payload(
                msg.get("credential_ref", ""),
                msg.get("envelope_digest", ""),
                msg.get("issuance_ledger"))
            return self._sign(msg, payload)
        if op in ("import", "import_key"):
            return {"ok": False,
                    "error": "IMPORT_REFUSED: custody generates "
                             "laboratory credentials inside the "
                             "boundary; imported material has no "
                             "class and no path"}
        if op in ("export", "export_key"):
            return {"ok": False,
                    "error": "EXPORT_REFUSED: key material never "
                             "leaves custody"}
        if op == "probe_import":
            import importlib
            module = msg.get("module", "")
            try:
                importlib.import_module(module)
                return {"ok": True, "module": module, "imported": True}
            except Exception as exc:
                return {"ok": True, "module": module, "imported": False,
                        "error": f"{type(exc).__name__}: {exc}"}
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
    return Custody(ctx).serve()
