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

Milestone 2E adds the signing-key surface the offline signer
uses, under the same discipline:

- `generate` with `derivation="plain"` (fixture class only):
  the seed is SHA-256 over the label alone — the derivation the
  filed specification fixtures use for their credential seeds
  (e.g. the closure Fixture 1 credential), so a filed fixture
  credential is reproducible inside custody from its label.
- `generate_signing` (fixture class only): a transaction
  signing key under the XRPL family-seed derivation the filed
  fixtures use — entropy = the first 16 bytes of SHA-256 over
  the label; the Ed25519 seed is SHA-512Half of the entropy;
  the index records the raw public key and its network
  encoding (0xED-prefixed). Deterministic and publicly
  reproducible from the label, like every fixture key.
- `sign_tx`: sign caller-presented signing payload bytes (the
  Annex TXN-A R3 form) under a signing key. This operation is
  accepted ONLY on the peer channel the launcher wires from
  the signer component: transaction signing is the signer's
  act, and no other channel may request it. Custody itself
  verifies nothing about the payload — verification is the
  signer's duty, performed before the request is made; what
  custody enforces is custody: which keys exist, which
  channel may use them, and that material never leaves.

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


def fixture_seed_plain(label: str) -> bytes:
    """The filed-fixture credential derivation (milestone 2E):
    the seed is SHA-256 over the label alone — the construction
    the adopted fixtures state for their credential keypairs
    (e.g. approver-1-cred-2 in the closure fixtures)."""
    return hashlib.sha256(label.encode()).digest()


def signing_seed(label: str) -> bytes:
    """The filed-fixture signing-key derivation (milestone 2E):
    the XRPL family-seed construction the adopted fixtures state
    for their signing keypairs — entropy is the first 16 bytes
    of SHA-256 over the label, and the Ed25519 seed is the
    SHA-512Half of the entropy. Returns the 32-byte seed."""
    entropy = hashlib.sha256(label.encode()).digest()[:16]
    return hashlib.sha512(entropy).digest()[:32]


def xrpl_public_key(raw_pub: bytes) -> str:
    """The network encoding of an Ed25519 public key: the 0xED
    prefix byte + the raw key, uppercase hex (the form R1's
    SigningPubKey and COVCFG1's authorized_public_key carry)."""
    return (b"\xed" + raw_pub).hex().upper()


class Custody:
    def __init__(self, ctx):
        self.ctx = ctx
        self.state = os.environ["COV_STATE"]
        self.index_path = os.path.join(self.state, "index.json")
        self.refusal: str | None = None
        self.index: dict[str, dict] = {}
        # Milestone 2E evidence counters (digest-only): how many
        # transaction signings this component has performed, and
        # the payload hash of the most recent one. A continuation
        # that re-uses a retained output performs no new signing,
        # and the counter is the evidence.
        self.sign_tx_count = 0
        self.sign_tx_last: dict | None = None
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
                 "public_key": entry["public_key"],
                 **({"derivation": entry["derivation"]}
                    if "derivation" in entry else {}),
                 **({"derivation_label": entry["derivation_label"]}
                    if "derivation_label" in entry else {}),
                 **({"xrpl_public_key": entry["xrpl_public_key"]}
                    if "xrpl_public_key" in entry else {})}
                for label, entry in sorted(self.index.items())
            ],
            "sign_tx_count": self.sign_tx_count,
            "sign_tx_last": self.sign_tx_last,
        }
        if self.refusal is not None:
            out["error"] = f"custody refused: {self.refusal}"
        return out

    def _write_key(self, label: str, seed: bytes) -> str | None:
        """Write one key file exactly once (O_EXCL, mode 0600,
        fsynced). Returns an error string, or None on success."""
        try:
            fd = os.open(self._key_path(label),
                         os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            return "LABEL_EXISTS"
        try:
            os.write(fd, seed)
            os.fsync(fd)
        finally:
            os.close(fd)
        fsync_dir(self.state)
        return None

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
        derivation = msg.get("derivation") or "tagged"
        # The derivation string is distinct from the custody
        # label: the label is an identifier (and the key file's
        # name), while the filed fixtures' derivation strings are
        # full labeled sentences. `derivation_label` carries the
        # exact string the derivation consumes; it is public
        # fixture text and is recorded in the index.
        derivation_label = msg.get("derivation_label") or label
        entry: dict = {"class": cred_class}
        if cred_class == "fixture":
            if derivation == "tagged":
                seed = fixture_seed(label)
            elif derivation == "plain":
                # Milestone 2E: the filed-fixture credential
                # derivation (seed = SHA-256 of the string alone).
                seed = fixture_seed_plain(derivation_label)
                entry["derivation"] = "plain-sha256-label"
                entry["derivation_label"] = derivation_label
            else:
                return {"ok": False,
                        "error": f"no such derivation: {derivation!r}"}
            pub = ed25519.public_from_private(seed)
        else:
            if derivation != "tagged":
                return {"ok": False,
                        "error": "a derivation names a fixture "
                                 "construction; custody-test keys "
                                 "are fresh randomness"}
            seed, pub = ed25519.generate_keypair()
        err = self._write_key(label, seed)
        del seed
        if err:
            return {"ok": False, "error": err}
        entry["public_key"] = pub.hex()
        self.index[label] = entry
        self._save_index()
        return {"ok": True, "label": label, "class": cred_class,
                "public_key": pub.hex()}

    def _generate_signing(self, msg: dict) -> dict:
        """Milestone 2E: a transaction signing key under the
        filed-fixture XRPL family-seed derivation. Fixture class
        only — a signing key is never fresh randomness in this
        laboratory, because its whole purpose is to reproduce a
        filed fixture's configuration inside custody."""
        label = msg.get("label", "")
        if not credm.valid_identifier(label):
            return {"ok": False, "error": "label is not an identifier"}
        if msg.get("class", "fixture") != "fixture":
            return {"ok": False,
                    "error": "signing keys are fixture class only "
                             "in this laboratory"}
        if label in self.index:
            return {"ok": False, "error": "LABEL_EXISTS"}
        derivation_label = msg.get("derivation_label") or label
        seed = signing_seed(derivation_label)
        pub = ed25519.public_from_private(seed)
        err = self._write_key(label, seed)
        del seed
        if err:
            return {"ok": False, "error": err}
        self.index[label] = {
            "class": "fixture",
            "derivation": "xrpl-family-seed",
            "derivation_label": derivation_label,
            "purpose": "transaction-signing",
            "public_key": pub.hex(),
            "xrpl_public_key": xrpl_public_key(pub),
        }
        self._save_index()
        return {"ok": True, "label": label, "class": "fixture",
                "public_key": pub.hex(),
                "xrpl_public_key": xrpl_public_key(pub)}

    def _sign_tx(self, msg: dict, via_peer: bool) -> dict:
        """Milestone 2E: sign transaction signing-payload bytes
        (Annex TXN-A R3) under a signing key. Accepted only on
        the signer component's peer channel — the channel IS the
        authorization for this operation (see module docstring).
        The signature is returned in its network encoding
        (uppercase hex); the payload itself is the caller's."""
        if not via_peer:
            return {"ok": False,
                    "error": "SIGN_TX_CHANNEL: transaction signing "
                             "is accepted only from the signer "
                             "component's channel"}
        label = msg.get("label", "")
        entry = self.index.get(label)
        if entry is None:
            return {"ok": False, "error": "UNKNOWN_LABEL"}
        if entry.get("purpose") != "transaction-signing":
            return {"ok": False,
                    "error": "NOT_A_SIGNING_KEY: the named key is "
                             "not a transaction signing key"}
        try:
            payload = bytes.fromhex(msg.get("payload", ""))
        except ValueError:
            return {"ok": False, "error": "payload is not hex"}
        if not payload:
            return {"ok": False, "error": "payload is empty"}
        out = self._sign({"label": label}, payload)
        if not out.get("ok"):
            return out
        self.sign_tx_count += 1
        self.sign_tx_last = {"label": label,
                             "payload_hash": out["payload_hash"]}
        return {"ok": True, "label": label,
                "signature": out["signature"].upper(),
                "payload_hash": out["payload_hash"]}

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

    def _handle(self, msg: dict, via_peer: bool = False) -> dict | None:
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
        if op == "generate_signing":
            return self._generate_signing(msg)
        if op == "sign_tx":
            return self._sign_tx(msg, via_peer)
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
        import select as _select

        req = Channel(self.ctx.req.fileno())
        resp = Channel(self.ctx.resp.fileno())
        # (channel_in, channel_out, via_peer): the launcher channel
        # is the operator/harness channel; the optional "peer"
        # channel is the signer component's, wired by the launcher
        # (milestone 2E). sign_tx is accepted on the peer only.
        channels = {req.fd: (req, resp, False)}
        if "peer" in self.ctx.extra:
            rd, wr = self.ctx.extra["peer"]
            pin = Channel(rd.fileno())
            pout = Channel(wr.fileno())
            channels[pin.fd] = (pin, pout, True)
        while True:
            ready, _, _ = _select.select(list(channels), [], [])
            for fd in ready:
                chan_in, chan_out, via_peer = channels[fd]
                msg = chan_in.read_msg()
                if msg is None:
                    if fd == req.fd:
                        return 0
                    channels.pop(fd, None)
                    continue
                out = self._handle(msg, via_peer=via_peer)
                if out is not None:
                    chan_out.write_msg(out)
                if msg.get("op") == "shutdown":
                    return 0


def run(ctx) -> int:
    return Custody(ctx).serve()
