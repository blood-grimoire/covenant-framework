"""The codec component (milestone 2D; a DR-04 role).

Runs under the dedicated codec identity inside the confined
profile and serves the Layer-2 boundary's adopted operations
over its request channel: transaction encode/decode, the Annex
TXN-A representation chain, the address-codec identity
functions, artifact construction verification, and the runtime
module audit. It holds no keys, no state, and no authority: it
is a pure function service over the vendored codec-only artifact.

Codec refusals (malformed encodings, non-canonical forms,
unknown fields, wrong types) propagate as refusals — the
component never repairs, defaults, or reinterprets an input.
"""

from __future__ import annotations

import hashlib

from realprofile.trustroots.channel import Channel
from realprofile.txlayer import boundary, representations


def _h(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class CodecComponent:
    def status(self, ctx) -> dict:
        audit = boundary.loaded_module_audit()
        return {
            "role": "codec",
            "milestone": "2D",
            "artifact": boundary.artifact_identity(),
            "xrpl_modules_loaded": audit["xrpl_module_count"],
            "forbidden_loaded": audit["forbidden_loaded"],
        }

    def handle(self, ctx, msg: dict) -> dict:
        op = msg.get("op")
        try:
            if op == "status":
                return self.status(ctx)
            if op == "verify_artifact":
                return boundary.verify_artifact()
            if op == "encode":
                out = boundary.encode_tx(msg["tx"])
                return {"r1": out.hex(), "r1_sha256": _h(out)}
            if op == "decode":
                tx = boundary.decode_tx(bytes.fromhex(msg["r1"]))
                return {"tx": tx}
            if op == "validate_r1":
                tx = representations.validate_r1(
                    bytes.fromhex(msg["r1"]))
                return {"tx": tx, "facts": representations.tx_facts(tx)}
            if op == "represent":
                r1 = bytes.fromhex(msg["r1"])
                tx = representations.validate_r1(r1)
                out = {"r2": representations.r2_of(r1),
                       "r3": representations.r3_of(r1).hex(),
                       "facts": representations.tx_facts(tx)}
                if msg.get("txn_signature"):
                    r4 = representations.r4_of(
                        tx, msg["txn_signature"])
                    out["r4"] = r4.hex()
                    out["r5"] = representations.r5_of(r4)
                    out["strip_equals_r1"] = \
                        representations.strip_signature(r4) == r1
                return out
            if op == "xaddress":
                return {"xaddress": boundary.classic_to_xaddress(
                    msg["classic"], msg.get("tag"),
                    bool(msg.get("test_network")))}
            if op == "classic":
                classic, tag, test = boundary.xaddress_to_classic(
                    msg["xaddress"])
                return {"classic": classic, "tag": tag,
                        "test_network": test}
            if op == "audit":
                return boundary.loaded_module_audit()
            return {"error": f"unknown op: {op!r}"}
        except Exception as exc:
            # Codec and validation refusals surface as refusals
            # with their reason text; nothing is smoothed over.
            return {"refused": f"{type(exc).__name__}: {exc}"}


def run(ctx) -> int:
    comp = CodecComponent()
    req = Channel(ctx.req.fileno())
    resp = Channel(ctx.resp.fileno())
    # Remediation (Q3-F06): an optional "peer" channel wired from
    # the authority writer at spawn. The writer derives transaction
    # facts from exact R1 bytes through this component — the codec
    # stays isolated (its own identity, no keys, no state, no
    # authority) and the writer imports no codec code. Both
    # channels serve the same pure-function operations.
    channels = {req.fd: (req, resp, True)}
    if "peer" in ctx.extra:
        rd, wr = ctx.extra["peer"]
        pin = Channel(rd.fileno())
        pout = Channel(wr.fileno())
        channels[pin.fd] = (pin, pout, False)
    import select as _select

    while True:
        ready, _, _ = _select.select(list(channels), [], [])
        for fd in ready:
            chan_in, chan_out, is_main = channels[fd]
            msg = chan_in.read_msg()
            if msg is None:
                if is_main:
                    return 0
                channels.pop(fd, None)
                continue
            if msg.get("op") == "shutdown":
                if is_main:
                    return 0
                channels.pop(fd, None)
                continue
            chan_out.write_msg(comp.handle(ctx, msg))
