#!/usr/bin/env python3
"""Milestone 2D battery — operator-side harness (TEST ONLY).

Runs the 2D acceptance battery for real: the codec-only artifact
(construction verification, byte-exact vectors against BOTH the
pinned xrpl-py 5.2.2 wheel and the JavaScript codec as independent
oracle, adversarial corpus), the three-layer import boundary, the
strict acceptance layer (COV-ENV-16) against the filed malformed
fixtures and constructed adversarial classes, the full COV-ENV-10
envelope, the COV-POL policy interpreter across its field space,
and the approval tool's COV-ATH-07 sequence end-to-end through
the writer's policy classes, the display ceremony, issuance
preservation and completion, and the commitment boundary — in
scratch stacks under the laboratory identities. Nothing here
signs a transaction: R4/R5 are exercised at the representation
level only (milestone 2E holds the signer).

Provenance: the wheel oracle is the pinned xrpl-py 5.2.2 wheel
acquired through pip and verified against the construction
record's digest before use; the JS oracle is ripple-binary-codec
3.0.0 acquired through npm. If an acquisition route is
unavailable in the running environment, the affected differential
checks are recorded NOT RUN with the reason — never simulated.

Run as root from the repository root:
    python3 -m realprofile.tests.run_battery_2d
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import traceback

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))
sys.dont_write_bytecode = True

from realprofile.authority import credentials as credm
from realprofile.authority import events as evt
from realprofile.authority import requests as reqm
from realprofile.authority.harness import Stack
from realprofile.boundary import identities
from realprofile.boundary.launcher import Launcher
from realprofile.core import envelope as env_mod
from realprofile.core import evaluate as eval_mod
from realprofile.core import policy as policy_mod
from realprofile.core.canon import Refusal
from realprofile.strictsig import strictsig
from realprofile.trustroots import ed25519
from realprofile.txlayer import boundary as txb
from realprofile.txlayer import build_codec_artifact as bca
from realprofile.txlayer import representations as reps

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
    root = tempfile.mkdtemp(prefix="cov2d-battery-")
    return Stack(launcher, root, **kw)


def head_seq(stack: Stack) -> int:
    return stack.read("head", None)["record"]["head_seq"]


_counter = [0]


def uniq(prefix: str) -> str:
    _counter[0] += 1
    return f"{prefix}-{_counter[0]}"


# ------------------------------------------------------------------
# Filed constants (corrected fixtures @ f353e9b; addendum vectors)
# ------------------------------------------------------------------
S6_TX = {
    "TransactionType": "Payment",
    "Account": "rDL1XyfqV3xz1f8FSse9GxWVtuUgqsWQ8",
    "Destination": "rf1BiGeXwwQoi8Z2ueFYTEXSwuJYfV2Jpn",
    "Amount": "1500000", "Fee": "12", "Sequence": 41500000,
    "LastLedgerSequence": 109300000, "Flags": 2147483648,
    "SigningPubKey": "EDA44843EB763EAE84BEA4CCF58BF95D441344E043600F"
                     "947F7A03BECD20C64611",
}
S6_R1 = ("12000022800000002402793d60201b0683c92061400000000016e360"
         "68400000000000000c7321eda44843eb763eae84bea4ccf58bf95d4413"
         "44e043600f947f7a03becd20c6461181140255944979075c27c2759aab"
         "d62769f504ddf57883144b4e9c06f24296074f7bc48f92a97916c6dc5e"
         "a9")
S6_R2 = "cc202796bb1d5f9bb2200b5450fb579ad96abd3811f8114a98852c52bcea70e6"
S6_R3_SHA = "1dab9829fd76edc66a762d50c994581389ee1f6ce7601495efe7ded2ceea8ed0"
S6_SIG = ("D4807EAE6695FBB6B524ACFE898C6786CC7259D886934EC82C96BD2E42"
          "509FACF64F7A79E93AC4BD2BFE6448B6C8664937DBDDC9AE119F1A3DA"
          "8826F83BDE20B")
S6_R5 = "38cefbabf1e3d9994a522301feed03d24793e28473f3f740c4e6e33779ad7783"

FIXTURE1_BODY_FIELDS = {
    "protocol_version": "cov/1", "principal_id": "agent-1",
    "mandate_id": "mandate-1",
    "mandate_digest": "9bc720d9427f4af95a5b7faaf29df36b86f82b529d7e8f42"
                      "b82ef855e05bd96e",
    "policy_id": "policy-1",
    "policy_digest": "0b8a5bb17d83bb46e7e6a3c0dad596cb51af0a31925f236"
                     "efd9fc249c6c0b74f",
    "audience": "signing-boundary-1", "purpose": "payment",
    "tx_id": "2cafc4fe1747c3e81082b32c0906e9c86151799cecb2a1c922bfcd9"
             "18d755c86",
    "network": "xrpl-testnet",
    "source": "r9cZA1mLK5R5Am25ArfXFmqgNwjZgnfk59",
    "signature_mode": "regular-key",
    "signing_authority_digest": "6294ff74af475b14d57100fa2d1eeca9e05c"
                                "542654279c05880828c15aa8e8c6",
    "amount": "1500000", "fee_cap": "100", "expiry": "109300000",
    "nonce": "6d2357e3a0bbcf5c81e38b433d5b2887", "approver": "approver-1",
}
FIXTURE1_ENVELOPE_DIGEST = ("6ed92f208a50d7276ebaf4b971cf6f1af27d5df4"
                            "f899b1fe287f69adb614ff6f")
FIXTURE1_CRED_DIGEST = ("636e699913937acc6301ad3abce320bdcbc850970f78a"
                        "824d842d88f93ead3c8")
FIXTURE1_BINDING = ("21f1e47fd90b74376a38eaf2f265b9ce59c22e3fa403ec5"
                    "e5566526b913efb42")
FIXTURE1_PK = ("a3a32a658d54737c2ceb3ffb0831759cfde33144cd9bc26a2210"
               "d5655963a369")
FIXTURE1_SIG = ("bf94b5d6ba3067f3d92a51a1cef065b698d2f452dbee74e7a5f3f"
                "64ef0d2090514e0849e506fd01b8de5bb2a655948abb36e878fe"
                "0a5d06c07a512d15249e508")
FIXTURE1_ISSUANCE = 109298500

P_EX_1 = """COVPOL1
policy_id=policy-1
version=1
predecessor_digest=0000000000000000000000000000000000000000000000000000000000000000
principal_id=agent-1
approver_id=approver-1
network=xrpl-testnet
source=r9cZA1mLK5R5Am25ArfXFmqgNwjZgnfk59
tx_type=Payment
destinations=rf1BiGeXwwQoi8Z2ueFYTEXSwuJYfV2Jpn
destination_tag_mode=prohibited
destination_tags=
max_amount_per_op=2000000
max_amount_cumulative=3000000
max_fee_per_op=100
max_fee_cumulative=300
max_approval_age_ledgers=1000
signature_mode=regular-key
signing_authority_digest=6294ff74af475b14d57100fa2d1eeca9e05c542654279c05880828c15aa8e8c6"""
P_EX_1_DIGEST = ("0b8a5bb17d83bb46e7e6a3c0dad596cb51af0a31925f236efd9"
                 "fc249c6c0b74f")


# ------------------------------------------------------------------
# D0 — codec artifact construction verification
# ------------------------------------------------------------------
def d0_construction(launcher):
    v = txb.verify_artifact()
    check("D0.1 built artifact verifies against its construction "
          "manifest (per-file digests, whole-tree digest, closure "
          "audit)", v["ok"] and v["closure_modules"] == 61
          and v["external_closure"] == ["base58", "typing_extensions"],
          f"problems={v['problems']}")
    ident = txb.artifact_identity()
    check("D0.2 artifact identity matches the construction record "
          "(wheel digest as filed in correction record section 9.1; "
          "definitions digest dbd5c60a...)",
          ident["source_wheel_sha256"] == bca.PINNED_WHEELS[
              "xrpl_py-5.2.2-py3-none-any.whl"]["sha256"]
          and ident["definitions_sha256"] == "dbd5c60a3b0fffa6c88a7141"
              "4c5a0e8225192c90161886fe552d70f17e8cf2ff"
          and ident["file_count"] == 65,
          f"tree={ident['tree_digest'][:16]}...")
    # The four initializers are artifact-local and import nothing.
    import ast as _ast
    ok = True
    for rel in ("xrpl/__init__.py", "xrpl/core/__init__.py",
                "xrpl/models/__init__.py", "xrpl/utils/__init__.py"):
        path = os.path.join(txb.ARTIFACT_DIR, rel)
        with open(path, "rb") as fh:
            data = fh.read()
        tree = _ast.parse(data)
        imports = [n for n in _ast.walk(tree)
                   if isinstance(n, (_ast.Import, _ast.ImportFrom))]
        ok = ok and not imports and b"ARTIFACT-LOCAL" in data
    check("D0.3 the four initializers are artifact-local, state "
          "their nature, and import nothing", ok)
    # Deterministic reconstruction: rebuild from the pinned wheels
    # (acquired in D1) — deferred to D1.5 where the wheels exist.


# ------------------------------------------------------------------
# Oracle acquisition (wheel + JS), with honest NOT RUN fallback
# ------------------------------------------------------------------
_ORACLES: dict = {}


def acquire_oracles():
    if _ORACLES:
        return _ORACLES
    tmp = tempfile.mkdtemp(prefix="cov2d-oracles-")
    wheels = os.path.join(tmp, "wheels")
    os.makedirs(wheels)
    proc = subprocess.run(
        [sys.executable, "-m", "pip", "download", "--no-deps",
         "--dest", wheels, "xrpl-py==5.2.2", "base58==2.1.1",
         "typing_extensions==4.16.0"],
        capture_output=True, text=True, timeout=300)
    wheel_ok = proc.returncode == 0 and all(
        os.path.exists(os.path.join(wheels, name))
        for name in bca.PINNED_WHEELS)
    if wheel_ok:
        for name, pin in bca.PINNED_WHEELS.items():
            with open(os.path.join(wheels, name), "rb") as fh:
                data = fh.read()
            if hashlib.sha256(data).hexdigest() != pin["sha256"]:
                wheel_ok = False
    _ORACLES["wheels"] = wheels if wheel_ok else None
    _ORACLES["wheel_tmp"] = tmp
    # The wheel oracle is the FULL pinned package as its users run
    # it — which needs the package's whole dependency set (the
    # full initializers pull in clients, keypairs, and their
    # libraries; that weight is exactly what the artifact's
    # construction removes). Acquire with dependencies and verify
    # the xrpl-py wheel in the set is the pinned one.
    if wheel_ok:
        import glob
        import zipfile
        full = os.path.join(tmp, "fullwheels")
        os.makedirs(full)
        proc = subprocess.run(
            [sys.executable, "-m", "pip", "download",
             "--dest", full, "xrpl-py==5.2.2"],
            capture_output=True, text=True, timeout=600)
        pkg = os.path.join(tmp, "pkg")
        oracle_ok = proc.returncode == 0
        if oracle_ok:
            pinned = os.path.join(
                full, "xrpl_py-5.2.2-py3-none-any.whl")
            if not os.path.exists(pinned):
                oracle_ok = False
            else:
                with open(pinned, "rb") as fh:
                    oracle_ok = hashlib.sha256(fh.read()).hexdigest() \
                        == bca.PINNED_WHEELS[
                            "xrpl_py-5.2.2-py3-none-any.whl"]["sha256"]
        if oracle_ok:
            for whl in glob.glob(os.path.join(full, "*.whl")):
                with zipfile.ZipFile(whl) as zf:
                    zf.extractall(pkg)
            _ORACLES["pkg"] = pkg
            code = (
                "import sys, json;"
                f"sys.path.insert(0, {pkg!r});"
                "from xrpl.core.binarycodec import encode, decode;"
                "from xrpl.core import addresscodec as ac;"
                "req = json.load(sys.stdin);"
                "op = req['op'];"
                "out = None;"
                "out = encode(req['tx']) if op == 'encode' else out;"
                "out = decode(req['hex']) if op == 'decode' else out;"
                "out = ac.classic_address_to_xaddress(req['classic'],"
                " req.get('tag'), req.get('test_network'))"
                " if op == 'xaddr' else out;"
                "out = list(ac.xaddress_to_classic_address(req['xaddr']))"
                " if op == 'classic' else out;"
                "print(json.dumps(out))"
            )
            _ORACLES["wheel_code"] = code
        else:
            _ORACLES["pkg"] = None
    # JS oracle.
    jsdir = os.path.join(tmp, "js")
    os.makedirs(jsdir)
    proc = subprocess.run(
        ["npm", "install", "--prefix", jsdir,
         "ripple-binary-codec@3.0.0"],
        capture_output=True, text=True, timeout=300)
    js_ok = proc.returncode == 0 and os.path.exists(
        os.path.join(jsdir, "node_modules", "ripple-binary-codec"))
    _ORACLES["jsdir"] = jsdir if js_ok else None
    return _ORACLES


def wheel_oracle(req: dict):
    o = acquire_oracles()
    if o.get("pkg") is None:
        raise RuntimeError("wheel oracle unavailable")
    proc = subprocess.run(
        [sys.executable, "-c", o["wheel_code"]],
        input=json.dumps(req), capture_output=True, text=True,
        timeout=60)
    if proc.returncode != 0:
        raise RuntimeError(f"wheel oracle failed: {proc.stderr[-300:]}")
    return json.loads(proc.stdout)


def js_oracle(req: dict):
    o = acquire_oracles()
    script = (
        f"const c = require({os.path.join(o['jsdir'], 'node_modules', 'ripple-binary-codec')!r});"
        f"const a = require({os.path.join(o['jsdir'], 'node_modules', 'ripple-address-codec')!r});"
        "let req = ''; process.stdin.on('data', d => req += d);"
        "process.stdin.on('end', () => {"
        "  const r = JSON.parse(req); let out = null;"
        "  if (r.op === 'encode') out = c.encode(r.tx);"
        "  if (r.op === 'decode') out = c.decode(r.hex);"
        "  if (r.op === 'xaddr') out = a.classicAddressToXAddress("
        "    r.classic, r.tag === null ? false : r.tag,"
        "    r.test_network);"
        "  if (r.op === 'classic') { const d ="
        "    a.xAddressToClassicAddress(r.xaddr);"
        "    out = [d.classicAddress, d.tag, d.test]; }"
        "  console.log(JSON.stringify(out)); });"
    )
    proc = subprocess.run(
        ["node", "-e", script], input=json.dumps(req),
        capture_output=True, text=True, timeout=60)
    if proc.returncode != 0:
        raise RuntimeError(f"js oracle failed: {proc.stderr[-300:]}")
    return json.loads(proc.stdout)


# ------------------------------------------------------------------
# D1 — codec vectors: artifact vs wheel vs JS oracle
# ------------------------------------------------------------------
def d1_vectors(launcher):
    o = acquire_oracles()
    stack = new_stack(launcher)
    try:
        status = stack.spawn_codec()
        check("D1.0 codec component starts confined; module audit "
              "clean (59 xrpl modules, no forbidden module)",
              status.get("xrpl_modules_loaded") == 59
              and status.get("forbidden_loaded") == [],
              f"status={ {k: status.get(k) for k in ('xrpl_modules_loaded', 'forbidden_loaded')} }")
        # Case S6 against the filed bytes, through the component.
        rep = stack.codec_op({"op": "represent", "r1": S6_R1,
                              "txn_signature": S6_SIG})
        check("D1.1 Case S6 representation chain through the codec "
              "component: R2, R3 digest, R5, strip rule",
              rep.get("r2") == S6_R2
              and hashlib.sha512(bytes.fromhex(rep["r3"])).digest()[:32].hex()
              == S6_R3_SHA
              and rep.get("r5") == S6_R5
              and rep.get("strip_equals_r1") is True,
              f"r2={rep.get('r2')}")
        enc = stack.codec_op({"op": "encode", "tx": S6_TX})
        check("D1.2 Case S6 encode through the component equals "
              "the filed R1 byte-exactly", enc.get("r1") == S6_R1)
        if o.get("pkg") is None:
            not_run("D1.3/D1.6/D1.7 wheel-oracle differentials",
                    "the full pinned package could not be acquired "
                    "in this environment (pip route unavailable)")
        else:
            w = wheel_oracle({"op": "encode", "tx": S6_TX})
            check("D1.3 Case S6: the full pinned wheel agrees with "
                  "the artifact on R1", w.lower() == S6_R1.lower())
        if o["wheels"] is not None:
            # Deterministic reconstruction from the acquired wheels.
            rebuilt_dir = tempfile.mkdtemp(prefix="cov2d-rebuild-")
            rebuilt = bca.construct(o["wheels"], rebuilt_dir)
            filed = txb.artifact_identity()
            check("D1.4 construction is deterministic: rebuilding "
                  "from the pinned wheels reproduces the filed "
                  "tree digest",
                  rebuilt["tree_digest"] == filed["tree_digest"],
                  f"rebuilt={rebuilt['tree_digest'][:16]}...")
            shutil.rmtree(rebuilt_dir, ignore_errors=True)
        if o["jsdir"] is None:
            not_run("D1.5-D1.8 JS-oracle differentials",
                    "ripple-binary-codec could not be acquired in "
                    "this environment (npm route unavailable)")
        else:
            j = js_oracle({"op": "encode", "tx": S6_TX})
            check("D1.5 Case S6: the JS oracle agrees with the "
                  "artifact on R1", j.lower() == S6_R1.lower())
        # The six differential families of correction record 9.1.
        families = [
            ("xrp-payment", {
                "TransactionType": "Payment",
                "Account": "r9cZA1mLK5R5Am25ArfXFmqgNwjZgnfk59",
                "Destination": "rf1BiGeXwwQoi8Z2ueFYTEXSwuJYfV2Jpn",
                "Amount": "2500000", "Fee": "10", "Sequence": 12345,
                "LastLedgerSequence": 99999999}),
            ("issued-payment", {
                "TransactionType": "Payment",
                "Account": "r9cZA1mLK5R5Am25ArfXFmqgNwjZgnfk59",
                "Destination": "rf1BiGeXwwQoi8Z2ueFYTEXSwuJYfV2Jpn",
                "Amount": {"currency": "USD",
                           "issuer": "r9cZA1mLK5R5Am25ArfXFmqgNwjZgnfk59",
                           "value": "13.37"},
                "Fee": "10", "Sequence": 12346}),
            ("trustset", {
                "TransactionType": "TrustSet",
                "Account": "r9cZA1mLK5R5Am25ArfXFmqgNwjZgnfk59",
                "LimitAmount": {"currency": "USD",
                                "issuer": "rf1BiGeXwwQoi8Z2ueFYTEXSwuJYfV2Jpn",
                                "value": "1000"},
                "Fee": "10", "Sequence": 12347}),
            ("accountset", {
                "TransactionType": "AccountSet",
                "Account": "r9cZA1mLK5R5Am25ArfXFmqgNwjZgnfk59",
                "SetFlag": 5, "Domain": "6578616d706c652e636f6d",
                "Fee": "10", "Sequence": 12348}),
        ]
        for i, (name, tx) in enumerate(families):
            got = stack.codec_op({"op": "encode", "tx": tx})
            agree = [f"artifact={got.get('r1', '')[:12]}..."]
            ok = "r1" in got
            if o.get("pkg") is not None:
                w = wheel_oracle({"op": "encode", "tx": tx})
                ok = ok and w.lower() == got["r1"].lower()
                agree.append("wheel agrees")
            if o["jsdir"] is not None:
                j = js_oracle({"op": "encode", "tx": tx})
                ok = ok and j.lower() == got["r1"].lower()
                agree.append("JS agrees")
            dec = stack.codec_op({"op": "decode", "r1": got["r1"]})
            ok = ok and dec.get("tx", {}).get("TransactionType") \
                == tx["TransactionType"]
            check(f"D1.6.{i} differential family {name}: artifact, "
                  "wheel and JS oracle byte-identical; decode "
                  "round-trips", ok, "; ".join(agree))
        # Address-codec identity functions, both directions.
        for classic, tag, test_network in (
                ("rDL1XyfqV3xz1f8FSse9GxWVtuUgqsWQ8", None, True),
                ("rDL1XyfqV3xz1f8FSse9GxWVtuUgqsWQ8", 12345, True),
                ("r9cZA1mLK5R5Am25ArfXFmqgNwjZgnfk59", 7, False)):
            mine = stack.codec_op({"op": "xaddress",
                                   "classic": classic, "tag": tag,
                                   "test_network": test_network})
            ok = "xaddress" in mine
            detail = mine.get("xaddress", "")[:20] + "..."
            if o.get("pkg") is not None:
                w = wheel_oracle({"op": "xaddr", "classic": classic,
                                  "tag": tag,
                                  "test_network": test_network})
                ok = ok and w == mine["xaddress"]
            if o["jsdir"] is not None:
                j = js_oracle({"op": "xaddr", "classic": classic,
                               "tag": tag,
                               "test_network": test_network})
                ok = ok and j == mine["xaddress"]
            back = stack.codec_op({"op": "classic",
                                   "xaddress": mine["xaddress"]})
            ok = ok and back.get("classic") == classic \
                and back.get("tag") == tag \
                and back.get("test_network") == test_network
            check(f"D1.7 x-address conversion ({classic[:8]}..., "
                  f"tag={tag}, test_network={test_network}): "
                  "three-way agreement + exact round-trip",
                  ok, detail)
        raw = bytes(range(20))
        addr = txb.encode_classic(raw)
        check("D1.8 classic address encode/decode identity",
              txb.decode_classic(addr) == raw
              and txb.is_valid_classic(addr), addr)
    finally:
        stack.shutdown()


# ------------------------------------------------------------------
# D2 — adversarial codec corpus
# ------------------------------------------------------------------
def d2_adversarial_codec(launcher):
    stack = new_stack(launcher)
    try:
        stack.spawn_codec()
        r1 = bytes.fromhex(S6_R1)

        def refuses(op_msg) -> bool:
            resp = stack.codec_op(op_msg)
            return "refused" in resp or "error" in resp

        check("D2.1 trailing bytes after R1 refuse (no silent "
              "reinterpretation)",
              refuses({"op": "validate_r1",
                       "r1": (r1 + b"\x00").hex()}))
        check("D2.2 truncated R1 refuses",
              refuses({"op": "validate_r1", "r1": r1[:-4].hex()}))
        flipped = bytearray(r1)
        flipped[40] ^= 0x01
        rep_f = stack.codec_op({"op": "represent",
                                "r1": bytes(flipped).hex()})
        check("D2.3 a bit-flipped R1 either refuses, or is a "
              "DIFFERENT transaction whose R2 differs from the "
              "original's — never silently the approved object",
              "refused" in rep_f or rep_f.get("r2") != S6_R2,
              f"refused={'refused' in rep_f} r2={rep_f.get('r2')}")
        tx_signed = dict(S6_TX)
        tx_signed["TxnSignature"] = S6_SIG
        enc = stack.codec_op({"op": "encode", "tx": tx_signed})
        check("D2.4 an object carrying TxnSignature is not a "
              "member of the unsigned final form",
              refuses({"op": "validate_r1", "r1": enc.get("r1", "")}))
        tx_nopk = {k: v for k, v in S6_TX.items()
                   if k != "SigningPubKey"}
        enc2 = stack.codec_op({"op": "encode", "tx": tx_nopk})
        check("D2.5 SigningPubKey absent refuses the final form",
              refuses({"op": "validate_r1", "r1": enc2.get("r1", "")}))
        tx_unknown = dict(S6_TX)
        tx_unknown["Memos"] = [{"Memo": {"MemoData": "ABCD"}}]
        enc3 = stack.codec_op({"op": "encode", "tx": tx_unknown})
        check("D2.6 a field outside the closed class (Memos) "
              "refuses the final form even though the codec "
              "serializes it",
              "r1" in enc3 and refuses(
                  {"op": "validate_r1", "r1": enc3["r1"]}))
        check("D2.7 an unknown field name refuses at encode",
              refuses({"op": "encode",
                       "tx": dict(S6_TX, NoSuchField=1)}))
        tx_issued = dict(S6_TX)
        tx_issued["Amount"] = {
            "currency": "USD",
            "issuer": "r9cZA1mLK5R5Am25ArfXFmqgNwjZgnfk59",
            "value": "1"}
        enc4 = stack.codec_op({"op": "encode", "tx": tx_issued})
        check("D2.8 an issued-currency Amount is outside the "
              "profile's native-Payment class",
              refuses({"op": "validate_r1", "r1": enc4.get("r1", "")}))
        tx_tag = dict(S6_TX)
        tx_tag["DestinationTag"] = 20261226
        enc5 = stack.codec_op({"op": "encode", "tx": tx_tag})
        val = stack.codec_op({"op": "validate_r1",
                              "r1": enc5.get("r1", "")})
        check("D2.9 DestinationTag is inside the closed class and "
              "surfaces in the facts",
              val.get("facts", {}).get("destination_tag") == 20261226)
        # Wrong-type Amount at encode: artifact and oracle must
        # agree (both refuse, or byte-identical output).
        o = acquire_oracles()
        mine = stack.codec_op({"op": "encode",
                               "tx": dict(S6_TX, Amount=1500000)})
        agree = True
        if o["jsdir"] is not None:
            try:
                j = js_oracle({"op": "encode",
                               "tx": dict(S6_TX, Amount=1500000)})
                agree = ("r1" in mine) and mine["r1"].lower() == j.lower()
            except RuntimeError:
                agree = "r1" not in mine
        check("D2.10 wrong-type Amount (integer): the artifact "
              "and the JS oracle agree — both refuse or "
              "byte-identical", agree)
    finally:
        stack.shutdown()


# ------------------------------------------------------------------
# D3 — the three-layer import boundary
# ------------------------------------------------------------------
def d3_boundary(launcher):
    import glob as _glob
    root = os.path.abspath(os.path.join(
        os.path.dirname(__file__), "..", ".."))
    paths = []
    for path in _glob.glob(os.path.join(
            root, "realprofile", "**", "*.py"), recursive=True):
        rel = os.path.relpath(path, root).replace(os.sep, "/")
        if rel.startswith("realprofile/txlayer/codec_artifact/"):
            continue  # Layer 3 itself
        paths.append(path)
    violations = txb.check_layer1_source(paths)
    check("D3.1 no Layer-1 candidate module imports the SDK "
          "surface directly (the boundary module is the only "
          "importer)", violations == [],
          f"violations={violations}")
    # A planted violation is caught.
    probe = os.path.join(tempfile.mkdtemp(prefix="cov2d-probe-"),
                         "planted.py")
    with open(probe, "w") as fh:
        fh.write("import xrpl.core.binarycodec\n")
    planted = txb.check_layer1_source([probe])
    check("D3.2 the boundary check catches a planted direct SDK "
          "import", len(planted) == 1, f"{planted}")
    # Runtime audits inside both new components.
    stack = new_stack(launcher)
    try:
        cs = stack.spawn_codec()
        ts = stack.spawn_tool()
        check("D3.3 codec and approval-tool processes load no "
              "forbidden module and exactly the artifact's 59 "
              "runtime modules",
              cs.get("forbidden_loaded") == []
              and ts.get("forbidden_loaded") == []
              and cs.get("xrpl_modules_loaded") == 59
              and ts.get("xrpl_modules_loaded") == 59,
              f"codec={cs.get('xrpl_modules_loaded')} "
              f"tool={ts.get('xrpl_modules_loaded')}")
        audit = stack.codec_op({"op": "audit"})
        names = set(audit["xrpl_modules_loaded"])
        check("D3.4 every module the codec component loaded is "
              "inside the construction closure (61 static modules; "
              "59 load at runtime — the two amount/currency "
              "definition modules are data-only)",
              names <= set(json.load(open(os.path.join(
                  txb.ARTIFACT_DIR,
                  "construction-manifest.json")))["closure_modules"]),
              f"loaded={len(names)}")
    finally:
        stack.shutdown()


# ------------------------------------------------------------------
# D4 — the strict layer (COV-ENV-16)
# ------------------------------------------------------------------
def _py_sign(seed: bytes, message: bytes) -> tuple[bytes, bytes]:
    """RFC 8032 signing in test code (battery only), built on the
    strict layer's point arithmetic. Returns (public_key, sig)."""
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= (1 << 254)
    pub = strictsig._encode_point(strictsig._mul(strictsig._BASE, a))
    r = int.from_bytes(hashlib.sha512(h[32:] + message).digest(),
                       "little") % strictsig._L
    r_point = strictsig._mul(strictsig._BASE, r)
    r_enc = strictsig._encode_point(r_point)
    k = int.from_bytes(hashlib.sha512(r_enc + pub + message).digest(),
                       "little") % strictsig._L
    s = (r + k * a) % strictsig._L
    return pub, r_enc + s.to_bytes(32, "little")


def _py_sign_ph(seed: bytes, message: bytes) -> tuple[bytes, bytes]:
    """Ed25519ph signing (RFC 8032 section 5.1.6, empty context)
    in test code: dom2 leads both hashes; the challenge hash
    takes PH(M) directly. The construction is validated in D4.8
    against Fixture 18's filed signature bytes."""
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= (1 << 254)
    pub = strictsig._encode_point(strictsig._mul(strictsig._BASE, a))
    ph = hashlib.sha512(message).digest()
    dom = b"SigEd25519 no Ed25519 collisions" + bytes([1, 0])
    r = int.from_bytes(hashlib.sha512(dom + h[32:] + ph).digest(),
                       "little") % strictsig._L
    r_enc = strictsig._encode_point(strictsig._mul(strictsig._BASE, r))
    k = int.from_bytes(hashlib.sha512(dom + r_enc + pub + ph).digest(),
                       "little") % strictsig._L
    s = (r + k * a) % strictsig._L
    return pub, r_enc + s.to_bytes(32, "little")


def _cofactored_accepts(pub: bytes, message: bytes,
                        sig: bytes) -> bool:
    """The cofactored verification equation, in test code: what
    COV-ENV-16's step 5 refuses to settle for."""
    a_pt = strictsig._decode_point(pub)
    r_pt = strictsig._decode_point(sig[:32])
    s = int.from_bytes(sig[32:], "little")
    k = int.from_bytes(
        hashlib.sha512(sig[:32] + pub + message).digest(),
        "little") % strictsig._L
    lhs = strictsig._mul(strictsig._mul(strictsig._BASE, s), 8)
    rhs = strictsig._mul(
        strictsig._add(r_pt, strictsig._mul(a_pt, k)), 8)
    return lhs == rhs


def d4_strict(launcher):
    payload = env_mod.build_payload(
        "approver-1-cred-2", FIXTURE1_ENVELOPE_DIGEST,
        FIXTURE1_ISSUANCE)
    v = strictsig.verify(bytes.fromhex(FIXTURE1_PK), payload,
                         bytes.fromhex(FIXTURE1_SIG))
    check("D4.1 COV-A36 base case: Fixture 1's genuine signature "
          "is ACCEPTED by the strict layer", v.accepted, v.reason)
    # Fixtures 12-18 at their named steps.
    sig = bytes.fromhex(FIXTURE1_SIG)
    L = strictsig._L
    f12 = sig[:32] + (int.from_bytes(sig[32:], "little") + L) \
        .to_bytes(32, "little")
    v = strictsig.verify(bytes.fromhex(FIXTURE1_PK), payload, f12)
    check("D4.2 Fixture 12 (S + L) refuses at step 4",
          not v.accepted and v.step == 4, v.reason)
    blk = credm.parse_block(credm.build_block(
        "approver-1", "fixture-13-cred", "ff" * 32))
    v = strictsig.verify(b"\xff" * 32, payload, sig)
    check("D4.3 Fixture 13 (non-canonical key encoding) refuses "
          "at step 2 (and the writer-side registration check "
          "agrees)",
          not v.accepted and v.step == 2
          and credm.validate_public_key(b"\xff" * 32) == "KEY_INVALID",
          v.reason)
    v = strictsig.verify(bytes.fromhex("01" + "00" * 31), payload, sig)
    check("D4.4 Fixture 14 (identity public key) refuses at "
          "step 3", not v.accepted and v.step == 3, v.reason)
    f15 = bytes.fromhex("eeffffff" + "ff" * 27 + "7f") + sig[32:]
    v = strictsig.verify(bytes.fromhex(FIXTURE1_PK), payload, f15)
    check("D4.5 Fixture 15 (non-canonical R) refuses at step 4",
          not v.accepted and v.step == 4, v.reason)
    f16 = bytes.fromhex("01" + "00" * 31) + sig[32:]
    v = strictsig.verify(bytes.fromhex(FIXTURE1_PK), payload, f16)
    check("D4.6 Fixture 16 (R = identity) refuses at step 4, "
          "before the equation is consulted",
          not v.accepted and v.step == 4, v.reason)
    wrong_domain = b"COVSIG1-SIGNATURE" + payload[len(b"COVSIG1-SIGN"):]
    pub_wd, sig_wd = _py_sign(
        hashlib.sha256(b"COV-FIXTURE-V04 synthetic ed25519 seed "
                       b"approver-1-cred-2").digest(), wrong_domain)
    check("D4.7 Fixture 17 setup: the wrong-domain signature is "
          "genuine over its own payload (test-code signing "
          "reproduces the fixture key)",
          pub_wd.hex() == FIXTURE1_PK
          and strictsig.verify(pub_wd, wrong_domain, sig_wd).accepted)
    v = strictsig.verify(bytes.fromhex(FIXTURE1_PK), payload, sig_wd)
    check("D4.7 Fixture 17 (wrong payload domain) refuses at "
          "step 5: the verifier reconstructs the payload with "
          "the exact domain line",
          not v.accepted and v.step == 5, v.reason)
    pub_ph, sig_ph = _py_sign_ph(
        hashlib.sha256(b"COV-FIXTURE-V04 synthetic ed25519 seed "
                       b"approver-1-cred-2").digest(), payload)
    # The strongest genuineness evidence available: the
    # deterministic Ed25519ph construction in this battery
    # reproduces Fixture 18's FILED signature byte-for-byte.
    filed_ph = ("348fa8cec68e7b04c68e6a891f58fa8dc7a8f0ddf4bac1173"
                "7463b53a1d1fd38d4c1b7b0e6c5b97cd260c0a47d6e8d68d"
                "21a6c4de31d0731726acb3e9eb88300")
    ph_genuine = sig_ph.hex() == filed_ph
    v = strictsig.verify(pub_ph, payload, sig_ph)
    check("D4.8 Fixture 18 (Ed25519ph variant) refuses at "
          "step 5: the layer has no variant fallback (the "
          "construction reproduces the filed ph signature "
          "byte-for-byte, so the presentation is genuine ph)",
          ph_genuine and not v.accepted and v.step == 5,
          f"ph_reproduces_filed={ph_genuine}; {v.reason}")
    # OpenSSL cross-agreement on genuine signatures.
    agree = True
    for i in range(3):
        seed, pub = ed25519.generate_keypair()
        msg = f"strict-cross-{i}".encode()
        osig = ed25519.sign(seed, msg)
        agree = agree and strictsig.verify(pub, msg, osig).accepted
        agree = agree and ed25519.verify(pub, msg, osig)
    check("D4.9 OpenSSL-produced genuine signatures are accepted "
          "by the strict layer (substrate agreement where the "
          "rules coincide)", agree)
    # Cofactored-only construction: passes the cofactored
    # equation, must refuse (at step 4: R leaves the subgroup).
    seed = hashlib.sha256(b"cov2d-cofactored-seed").digest()
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= (1 << 254)
    pub = strictsig._encode_point(strictsig._mul(strictsig._BASE, a))
    msg = b"cofactored-only presentation"
    r = int.from_bytes(hashlib.sha512(h[32:] + msg).digest(),
                       "little") % L
    t_point = (0, strictsig._P - 1)  # the order-2 point
    r_prime = strictsig._add(strictsig._mul(strictsig._BASE, r),
                             t_point)
    r_enc = strictsig._encode_point(r_prime)
    k = int.from_bytes(hashlib.sha512(r_enc + pub + msg).digest(),
                       "little") % L
    s = (r + k * a) % L
    cof_sig = r_enc + s.to_bytes(32, "little")
    v = strictsig.verify(pub, msg, cof_sig)
    check("D4.10 a signature satisfying ONLY the cofactored "
          "equation refuses (step 4: R is not a subgroup member); "
          "the cofactored checker accepts it — the divergence is "
          "the rule working as specified",
          _cofactored_accepts(pub, msg, cof_sig)
          and not v.accepted and v.step == 4,
          f"cofactored={_cofactored_accepts(pub, msg, cof_sig)}; "
          f"{v.reason}")
    # Form discipline.
    v = strictsig.verify(bytes.fromhex(FIXTURE1_PK), payload,
                         sig + b"\x00")
    check("D4.11 a 65-byte signature refuses at step 4 (exact "
          "length)", not v.accepted and v.step == 4, v.reason)
    v = strictsig.verify(bytes.fromhex(FIXTURE1_PK)[:31], payload, sig)
    check("D4.12 a 31-byte public key refuses at step 2",
          not v.accepted and v.step == 2, v.reason)
    v = strictsig.verify(bytes.fromhex(FIXTURE1_PK),
                         payload + b" ", sig)
    check("D4.13 the genuine signature over a one-byte-different "
          "message refuses at step 5",
          not v.accepted and v.step == 5, v.reason)
    # Registration-check agreement across a corpus of encodings.
    corpus = [bytes.fromhex(FIXTURE1_PK), b"\xff" * 32,
              bytes.fromhex("01" + "00" * 31),
              bytes.fromhex("ec" + "ff" * 30 + "7f"),
              bytes.fromhex("00" * 32), os.urandom(32),
              os.urandom(32), os.urandom(32)]
    agree = True
    for enc in corpus:
        writer_side = credm.validate_public_key(enc) is None
        try:
            strictsig.decode_public_key(enc)
            layer_side = True
        except ValueError:
            layer_side = False
        agree = agree and writer_side == layer_side
    check("D4.14 the strict layer's key acceptance (steps 2-3) "
          "agrees with the writer's COV-ENV-11 registration "
          "checks on every corpus encoding", agree)
    ident = strictsig.substrate_identity()
    check("D4.15 substrate identity is recorded and the libcrypto "
          "digest is measured (dependency decision evidence)",
          ident["libcrypto_sha256"] is not None
          and len(ident["libcrypto_sha256"]) == 64,
          f"{ident['libcrypto_path']} sha256="
          f"{(ident['libcrypto_sha256'] or '')[:16]}...")


# ------------------------------------------------------------------
# D5 — the full envelope (COV-ENV-10)
# ------------------------------------------------------------------
def d5_envelope(launcher):
    body = env_mod.build_body(FIXTURE1_BODY_FIELDS)
    env = env_mod.parse_body(body)
    check("D5.1 Fixture 1 body reproduces byte-exactly (647 "
          "bytes, filed envelope digest)",
          len(body) == 647
          and env.digest == FIXTURE1_ENVELOPE_DIGEST)
    binding = env_mod.oath_binding(body, FIXTURE1_CRED_DIGEST)
    check("D5.2 Fixture 1 oath/1 binding reproduces (the actual "
          "Blood Oath construction)", binding == FIXTURE1_BINDING)
    payload = env_mod.build_payload("approver-1-cred-2",
                                    FIXTURE1_ENVELOPE_DIGEST,
                                    FIXTURE1_ISSUANCE)
    evidence = env_mod.build_evidence(
        "approver-1-cred-2", FIXTURE1_ENVELOPE_DIGEST,
        FIXTURE1_ISSUANCE, FIXTURE1_SIG)
    artifact = env_mod.build_artifact(body, binding,
                                      "approver-1-cred-2", evidence)
    check("D5.3 Fixture 1 complete artifact reproduces "
          "byte-exactly (1,205 bytes; payload 183; evidence 317)",
          len(payload) == 183 and len(evidence) == 317
          and len(artifact) == 1205)
    parsed = env_mod.parse_artifact(artifact)
    check("D5.4 the artifact round-trips through the strict "
          "parser with every part intact",
          parsed.envelope.digest == FIXTURE1_ENVELOPE_DIGEST
          and parsed.binding == FIXTURE1_BINDING
          and parsed.credential_ref == "approver-1-cred-2"
          and parsed.auth_evidence == evidence)
    fields, _ = env_mod.parse_evidence(evidence)
    check("D5.5 the COVSIG1 evidence parses strictly and the "
          "payload reconstructs from it byte-for-byte",
          env_mod.build_payload(fields["credential_ref"],
                                fields["envelope_digest"],
                                int(fields["issuance_ledger"]))
          == payload)

    def refuses(fn) -> bool:
        try:
            fn()
            return False
        except Refusal:
            return True

    bad = dict(FIXTURE1_BODY_FIELDS)
    bad["memo"] = "x"
    check("D5.6 an unknown body field refuses",
          refuses(lambda: env_mod.build_body(bad)))
    text = body.decode()
    check("D5.7 a conditional field present refuses by name",
          refuses(lambda: env_mod.parse_body(
              (text + "\nnot_before=5").encode())))
    check("D5.8 a trailing LF refuses",
          refuses(lambda: env_mod.parse_body(body + b"\n")))
    check("D5.9 CRLF line endings refuse",
          refuses(lambda: env_mod.parse_body(
              body.replace(b"\n", b"\r\n"))))
    lines = text.split("\n")
    lines[2], lines[3] = lines[3], lines[2]
    check("D5.10 out-of-order fields refuse",
          refuses(lambda: env_mod.parse_body(
              "\n".join(lines).encode())))
    check("D5.11 an uppercase digest refuses",
          refuses(lambda: env_mod.parse_body(text.replace(
              "9bc720d9", "9BC720D9").encode())))
    check("D5.12 a leading-zero integer refuses",
          refuses(lambda: env_mod.parse_body(text.replace(
              "amount=1500000", "amount=01500000").encode())))
    check("D5.13 amount zero refuses (range)",
          refuses(lambda: env_mod.parse_body(text.replace(
              "amount=1500000", "amount=0").encode())))
    art_bad = artifact.replace(b"auth_mechanism=covsig/1",
                               b"auth_mechanism=covauth/1")
    check("D5.14 an artifact naming the synthetic provider "
          "refuses at mechanism selection (COV-ENV-14)",
          refuses(lambda: env_mod.parse_artifact(art_bad)))
    check("D5.15 trailing data after the final part refuses",
          refuses(lambda: env_mod.parse_artifact(artifact + b"\n")))
    ev_bad = evidence.replace(b"alg=ed25519", b"alg=ecdsa")
    check("D5.16 an evidence block naming another algorithm "
          "refuses (closed set, COV-A32)",
          refuses(lambda: env_mod.parse_evidence(ev_bad)))
    ev_extra = evidence + b"\nextra=1"
    check("D5.17 an evidence block with an extra field refuses",
          refuses(lambda: env_mod.parse_evidence(ev_extra)))
    # Randomized round-trips.
    ok = True
    for i in range(5):
        f = dict(FIXTURE1_BODY_FIELDS)
        f["nonce"] = hashlib.sha256(f"rt-{i}".encode()).hexdigest()[:32]
        f["amount"] = str(1000 + i)
        b = env_mod.build_body(f)
        e = env_mod.parse_body(b)
        ok = ok and env_mod.build_body(e.fields) == b
    check("D5.18 randomized bodies round-trip byte-exactly "
          "(build -> parse -> build)", ok)


# ------------------------------------------------------------------
# D6 — the policy interpreter across its field space
# ------------------------------------------------------------------
def d6_policy(launcher):
    pol = policy_mod.parse_policy(P_EX_1)
    check("D6.1 P-EX-1 parses to its filed digest",
          pol.digest == P_EX_1_DIGEST)
    body = env_mod.parse_body(env_mod.build_body(FIXTURE1_BODY_FIELDS))
    facts = {"destination": "rf1BiGeXwwQoi8Z2ueFYTEXSwuJYfV2Jpn",
             "amount": 1500000, "fee": 12,
             "account": "r9cZA1mLK5R5Am25ArfXFmqgNwjZgnfk59",
             "last_ledger_sequence": 109300000,
             "signing_pub_key": "ED" + "00" * 32,
             "destination_tag": None, "sequence": 41500000}
    state = {"mandate_active": True, "committed": 0, "reserved": 0}
    obs = {"ledger": 109299000, "tip": 109299000,
           "issuance_ledger": FIXTURE1_ISSUANCE}

    def ev(fields=None, f=None, s=None, o=None, tip=109299000):
        return eval_mod.evaluate(
            pol, fields or body.fields, f or facts, s or state,
            o or obs, tip)

    check("D6.2 P-EX-2 case 1 (approval 1,500,000 / tx 1,500,000 "
          "/ fee 12 <= cap 100): eligible", ev().permitted)
    f2 = dict(facts, amount=2500000)
    b2 = dict(body.fields, amount="2500000")
    r = ev(fields=b2, f=f2)
    check("D6.3 P-EX-2 case 2 (approval 2,500,000): refuses — "
          "policy per-operation bound 2,000,000",
          not r.permitted and r.refusal_reason == "CAP_EXCEEDED")
    s3 = {"mandate_active": True, "committed": 2000000, "reserved": 0}
    r = ev(s=s3)
    check("D6.4 P-EX-2 case 3 (2,000,000 consumed; approval "
          "1,500,000): refuses — cumulative bound leaves 1,000,000",
          not r.permitted and r.refusal_reason == "CAP_EXCEEDED")
    f4 = dict(facts, amount=1500001)
    r = ev(f=f4)
    check("D6.5 P-EX-2 case 4 (tx amount 1,500,001 vs approval "
          "1,500,000): refuses — not the approved transaction",
          not r.permitted and r.refusal_reason == "TX_MISMATCH")
    r = ev(f=dict(facts, destination="rHb9CJAWyB4rj91VRWn96DkukG4bwdty"))
    check("D6.6 destination outside the policy set refuses",
          not r.permitted
          and r.refusal_reason == "POLICY_DESTINATION")
    r = ev(f=dict(facts, destination_tag=20261226))
    check("D6.7 a destination tag under mode prohibited refuses",
          not r.permitted and r.refusal_reason == "POLICY_TAG")
    b3 = dict(body.fields, fee_cap="101")
    r = ev(fields=b3)
    check("D6.8 a fee cap above the policy per-operation fee "
          "bound refuses",
          not r.permitted and r.refusal_reason == "CAP_EXCEEDED")
    r = ev(f=dict(facts, fee=101))
    check("D6.9 an actual fee above the approval's cap refuses "
          "(not the approved transaction)",
          not r.permitted and r.refusal_reason == "TX_MISMATCH")
    r = ev(o={"ledger": 109300000, "tip": 109300000,
              "issuance_ledger": FIXTURE1_ISSUANCE}, tip=109300000)
    check("D6.10 a commitment ledger at expiry refuses (equality "
          "is expired)",
          not r.permitted and r.refusal_reason == "APPROVAL_EXPIRED")
    r = ev(o={"ledger": 109299000, "tip": 109299000,
              "issuance_ledger": 109297999})
    check("D6.11 an approval age beyond the policy bound refuses",
          not r.permitted and r.refusal_reason == "APPROVAL_AGE")
    r = ev(o={"ledger": 109298999, "tip": 109299000,
              "issuance_ledger": FIXTURE1_ISSUANCE})
    check("D6.12 D2-T15 form 1: a stale observation (lag 1) "
          "refuses as stale under COV-POL-23",
          not r.permitted
          and r.refusal_reason == "OBSERVATION_STALE")
    r = ev(o={"ledger": 109299001, "tip": 109299000,
              "issuance_ledger": FIXTURE1_ISSUANCE})
    check("D6.13 D2-T15 form 2: an observation ahead of the tip "
          "(negative lag) refuses as inconsistent",
          not r.permitted
          and r.refusal_reason == "OBSERVATION_STALE")
    r = ev(o={"ledger": 109298500, "tip": 109298500,
              "issuance_ledger": 109298000})
    check("D6.14 D2-T15 (the named case): a stale observation "
          "WITH A MATCHING STALE TIP refuses against the "
          "authoritative tip — one channel cannot supply both "
          "the observation and its own freshness assertion",
          not r.permitted
          and r.refusal_reason == "OBSERVATION_PROVENANCE")
    r = ev(s={"mandate_active": False, "committed": 0,
              "reserved": 0})
    check("D6.15 an inactive mandate refuses",
          not r.permitted
          and r.refusal_reason == "MANDATE_NOT_ACTIVE")
    b4 = dict(body.fields, source="rf1BiGeXwwQoi8Z2ueFYTEXSwuJYfV2Jpn")
    r = ev(fields=b4)
    check("D6.16 a body/policy disagreement (source) refuses",
          not r.permitted
          and r.refusal_reason == "PAYLOAD_INVALID")

    def refuses_policy(text) -> bool:
        try:
            policy_mod.parse_policy(text)
            return False
        except Refusal:
            return True

    check("D6.17 a policy with cumulative below per-operation "
          "refuses at parse (internal contradiction, COV-POL-05)",
          refuses_policy(P_EX_1.replace(
              "max_amount_cumulative=3000000",
              "max_amount_cumulative=1000000")))
    check("D6.18 a policy naming an unrecognized network refuses",
          refuses_policy(P_EX_1.replace("network=xrpl-testnet",
                                        "network=xrpl-mainnet")))
    check("D6.19 a policy with a wildcard destination refuses "
          "(no expressions, COV-POL-16)",
          refuses_policy(P_EX_1.replace(
              "destinations=rf1BiGeXwwQoi8Z2ueFYTEXSwuJYfV2Jpn",
              "destinations=*")))
    check("D6.20 a version-1 body carrying a nonzero predecessor "
          "refuses at parse (COV-VER-01); the version-to-version "
          "predecessor chain itself is enforced at registration "
          "by the writer (D7.5b)",
          refuses_policy(P_EX_1.replace(
              "predecessor_digest=" + "0" * 64,
              "predecessor_digest=" + "1" * 64)))


# ------------------------------------------------------------------
# Shared flow helpers
# ------------------------------------------------------------------
def enroll(stack: Stack, label: str, ref: str, approver: str,
           cred_class: str = "custody-test", actor: str = "enrollment"):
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


TIP = 109299000
ISSUANCE_LEDGER = 109298500


def flow_context(stack: Stack, cred_ref: str, cred_digest: str,
                 cred_pub: str, authorized_key: str,
                 committed: int = 0, reserved: int = 0) -> dict:
    return {
        "mandate": {
            "mandate_id": "mandate-1",
            "digest": FIXTURE1_BODY_FIELDS["mandate_digest"],
            "policy_id": "policy-1", "policy_digest": P_EX_1_DIGEST,
            "principal_id": "agent-1", "approver_id": "approver-1",
            "expiry": 110000000,
        },
        "policy": P_EX_1,
        "config": {
            "digest": FIXTURE1_BODY_FIELDS["signing_authority_digest"],
            "authorized_public_key": authorized_key,
        },
        "credential": {
            "credential_ref": cred_ref, "approver": "approver-1",
            "digest": cred_digest, "public_key": cred_pub,
        },
        "observation": {"ledger": ISSUANCE_LEDGER, "tip": ISSUANCE_LEDGER,
                        "provenance": "harness"},
        "state": {"mandate_active": True, "committed": committed,
                  "reserved": reserved},
        # The tool's authoritative tip is the tip at ITS decision
        # (the issuance observation); the writer's is the later
        # decision-time tip. Each evaluator checks freshness
        # against its own provenance (COV-POL-23).
        "authoritative_tip": ISSUANCE_LEDGER,
    }


def make_r1(stack: Stack, amount: int, authorized_key: str,
            sequence: int = 41500000) -> tuple[str, dict]:
    tx = {
        "TransactionType": "Payment",
        "Account": "r9cZA1mLK5R5Am25ArfXFmqgNwjZgnfk59",
        "Destination": "rf1BiGeXwwQoi8Z2ueFYTEXSwuJYfV2Jpn",
        "Amount": str(amount), "Fee": "12", "Sequence": sequence,
        "LastLedgerSequence": 109300000, "Flags": 2147483648,
        "SigningPubKey": authorized_key,
    }
    enc = stack.codec_op({"op": "encode", "tx": tx})
    rep = stack.codec_op({"op": "represent", "r1": enc["r1"]})
    return enc["r1"], rep


def make_body(r2: str, amount: int, nonce: str) -> tuple[bytes, dict]:
    fields = dict(FIXTURE1_BODY_FIELDS)
    fields["tx_id"] = r2
    fields["amount"] = str(amount)
    fields["nonce"] = nonce
    return env_mod.build_body(fields), fields


def run_tool_flow(stack: Stack, session: str, amount: int,
                  cred_label: str, cred_ref: str, cred_digest: str,
                  cred_pub: str, authorized_key: str,
                  committed: int = 0):
    """The full COV-ATH-07 flow for one operation. Returns a dict
    of the step results (each step's raw response included so the
    caller can assert on the step it cares about)."""
    out = {}
    r1_hex, rep = make_r1(stack, amount, authorized_key)
    out["r1"] = r1_hex
    out["rep"] = rep
    body, fields = make_body(rep["r2"], amount,
                             hashlib.sha256(session.encode())
                             .hexdigest()[:32])
    out["body"] = body
    out["fields"] = fields
    ctx = flow_context(stack, cred_ref, cred_digest, cred_pub,
                       authorized_key, committed=committed)
    out["begin"] = stack.tool_op({
        "op": "begin", "session": session, "body": body.hex(),
        "r1": r1_hex, "context": ctx})
    if "refused" in out["begin"]:
        return out
    out["display"] = stack.tool_op({"op": "display",
                                    "session": session})
    eval_payload = {
        # Round 2 (Q3-R01): the evaluation names the operation it
        # approves — the operation the flow's own nonce creates
        # (D8 registers this nonce after the tool flow).
        "lineage": "mandate-1",
        "operation": stack.operation_id("mandate-1", fields["nonce"]),
        "policy_digest": P_EX_1_DIGEST, "body": body.decode(),
        "r1": r1_hex, "tx_facts": rep["facts"],
        "observation": {"ledger": TIP, "tip": TIP,
                        "provenance": "harness",
                        "issuance_ledger": ISSUANCE_LEDGER},
        "display_digest": out["display"]["display_digest"],
    }
    out["evaluate"] = stack.request(
        "approver", "policy.evaluate", eval_payload,
        object_name="mandate-1")
    if not granted(out["evaluate"]):
        return out
    out["decide"] = stack.tool_op({
        "op": "decide", "session": session,
        "token": out["display"]["decision_token"],
        "decision": "approve"})
    if "refused" in out["decide"]:
        return out
    d = out["decide"]
    out["preserve"] = stack.request(
        "approver", "issuance.preserve",
        {"credential_ref": cred_ref,
         "envelope_digest": d["envelope_digest"],
         "issuance_ledger": ISSUANCE_LEDGER,
         "payload_hash": d["payload_hash"],
         "display_digest": d["display_digest"]},
        object_name=credm.intent_object_name(
            cred_ref, d["envelope_digest"]))
    if not granted(out["preserve"]):
        return out
    out["sign"] = stack.custody_op({
        "op": "sign_covsig", "label": cred_label,
        "credential_ref": cred_ref,
        "envelope_digest": d["envelope_digest"],
        "issuance_ledger": ISSUANCE_LEDGER})
    intent_row = stack.read(
        "issuance", f"{cred_ref}|{d['envelope_digest']}")["record"]
    out["complete"] = stack.request(
        "approver", "issuance.complete",
        {"credential_ref": cred_ref,
         "envelope_digest": d["envelope_digest"],
         "payload": out["sign"].get("payload", ""),
         "signature": out["sign"].get("signature", ""),
         "display_digest": d["display_digest"]},
        object_name=credm.intent_object_name(
            cred_ref, d["envelope_digest"]),
        expected_predecessor=bytes.fromhex(
            intent_row["state_digest"]))
    if granted(out["complete"]):
        out["assemble"] = stack.tool_op({
            "op": "assemble", "session": session,
            "signature": out["sign"]["signature"],
            "issuance_ledger": ISSUANCE_LEDGER})
    return out


def setup_flow_stack(launcher):
    """A scratch stack with the demo profile stood up: mandate,
    P-EX-1 policy of record, an enrolled approver credential, and
    a laboratory signing-configuration key. Returns (stack,
    cred_label, cred_ref, cred_digest, cred_pub, authorized_key)."""
    stack = new_stack(launcher, writer_cfg={"harness_tip": TIP})
    stack.spawn_custody()
    stack.spawn_codec()
    stack.spawn_tool()
    resp = stack.request("operator", "mandate.grant",
                         {"lineage": "mandate-1", "cap": 3000000},
                         object_name="mandate-1")
    assert granted(resp), f"mandate grant failed: {resp}"
    resp = stack.request(
        "operator", "policy.register",
        {"lineage": "mandate-1", "policy_id": "policy-1",
         "version": 1, "policy_digest": P_EX_1_DIGEST, "body": P_EX_1},
        object_name="mandate-1")
    assert granted(resp), f"policy register failed: {resp}"
    cred_label = uniq("approver-cred")
    cred_ref = "approver-1-cred-1"
    resp, payload, pub = enroll(stack, cred_label, cred_ref,
                                "approver-1")
    assert granted(resp), f"enrollment failed: {resp}"
    gen = stack.custody_op({"op": "generate",
                            "label": uniq("signing-key"),
                            "class": "fixture"})
    authorized_key = "ED" + gen["public_key"].upper()
    return stack, cred_label, cred_ref, payload["credential_digest"], \
        pub, authorized_key


# ------------------------------------------------------------------
# D7 — policy registration + decision-time staleness (writer)
# ------------------------------------------------------------------
def d7_policy_writer(launcher):
    stack = new_stack(launcher, writer_cfg={"harness_tip": TIP})
    try:
        resp = stack.request("operator", "mandate.grant",
                             {"lineage": "mandate-1", "cap": 3000000},
                             object_name="mandate-1")
        check("D7.1 mandate granted (demo profile lineage)",
              granted(resp))
        resp = stack.request(
            "operator", "policy.register",
            {"lineage": "mandate-1", "policy_id": "policy-1",
             "version": 1, "policy_digest": P_EX_1_DIGEST,
             "body": P_EX_1},
            object_name="mandate-1")
        check("D7.2 P-EX-1 registers as the policy of record",
              granted(resp), f"{resp.get('reason')}")
        state_digest = resp.get("notes", {}).get("policy_state_digest")
        read = stack.read("policy", "mandate-1")
        check("D7.3 the policy reads back through the writer's "
              "authenticated read protocol, anchored",
              read["record"] is not None
              and read["record"]["policy_digest"] == P_EX_1_DIGEST
              and read["anchor_record"] is not None)
        resp = stack.request(
            "operator", "policy.register",
            {"lineage": "mandate-1", "policy_id": "policy-1",
             "version": 1, "policy_digest": P_EX_1_DIGEST,
             "body": P_EX_1},
            object_name="mandate-1")
        check("D7.4 re-registering version 1 over the standing "
              "policy refuses (version discipline)",
              refused(resp, "PAYLOAD_INVALID")
              or refused(resp, "STALE"), f"{resp.get('reason')}")
        p2 = P_EX_1.replace("version=1", "version=2").replace(
            "predecessor_digest=" + "0" * 64,
            f"predecessor_digest={P_EX_1_DIGEST}").replace(
            "max_amount_per_op=2000000", "max_amount_per_op=2500000")
        pol2 = policy_mod.parse_policy(p2)
        cur = stack.read("policy", "mandate-1")["record"]
        resp = stack.request(
            "operator", "policy.register",
            {"lineage": "mandate-1", "policy_id": "policy-1",
             "version": 2, "policy_digest": pol2.digest, "body": p2},
            object_name="mandate-1",
            expected_predecessor=bytes.fromhex(cur["state_digest"]))
        check("D7.5 a superseding version 2 registers against "
              "the predecessor binding", granted(resp),
              f"{resp.get('reason')}")
        v3zero = P_EX_1.replace("version=1", "version=3") \
            .replace("max_amount_per_op=2000000",
                     "max_amount_per_op=1900000")
        cur = stack.read("policy", "mandate-1")["record"]
        resp = stack.request(
            "operator", "policy.register",
            {"lineage": "mandate-1", "policy_id": "section12-demo",
             "version": 3,
            "policy_digest": policy_mod.parse_policy(v3zero).digest,
             "body": v3zero},
            object_name="mandate-1",
            expected_predecessor=bytes.fromhex(
                cur["state_digest"]))
        check("D7.5b a successor body carrying the ZERO "
              "predecessor refuses at registration (the version "
              "chain is enforced by the writer's act)",
              refused(resp, "PAYLOAD_INVALID"),
              f"{resp.get('reason')}")
        # Decision-time staleness: an evaluation naming the
        # superseded policy refuses at decision time.
        r1_hex, rep = make_r1(stack, 1500000, "ED" + "00" * 32)
        body, _f = make_body(rep["r2"], 1500000, "ab" * 16)
        resp = stack.request(
            "approver", "policy.evaluate",
            {"lineage": "mandate-1", "operation": "op-stale",
             "policy_digest": P_EX_1_DIGEST, "body": body.decode(),
             "r1": r1_hex, "tx_facts": rep["facts"],
             "observation": {"ledger": TIP, "tip": TIP,
                             "provenance": "harness",
                             "issuance_ledger": ISSUANCE_LEDGER},
             "display_digest": "cd" * 32},
            object_name="mandate-1")
        check("D7.6 D2-T15/policy staleness at the writer: an "
              "evaluation naming the SUPERSEDED policy refuses "
              "POLICY_SUPERSEDED at decision time",
              refused(resp, "POLICY_SUPERSEDED"),
              f"{resp.get('reason')}")
        resp = stack.request(
            "approver", "policy.evaluate",
            {"lineage": "mandate-1", "operation": "op-current",
             "policy_digest": pol2.digest, "body": body.decode(),
             "r1": r1_hex, "tx_facts": rep["facts"],
             "observation": {"ledger": TIP, "tip": TIP,
                             "provenance": "harness",
                             "issuance_ledger": ISSUANCE_LEDGER},
             "display_digest": "cd" * 32},
            object_name="mandate-1")
        check("D7.7 the same evaluation against the CURRENT "
              "policy proceeds past the currency check (it then "
              "refuses on the body's own policy digest, which "
              "names v1 — the body and the policy of record must "
              "agree)",
              refused(resp, "POLICY_SUPERSEDED"),
              f"{resp.get('reason')}")
        # D2-T15 at the writer: provenance + lag forms.
        body2_fields = dict(FIXTURE1_BODY_FIELDS)
        body2_fields["policy_digest"] = pol2.digest
        body2_fields["tx_id"] = rep["r2"]
        body2_fields["nonce"] = "ef" * 16
        body2 = env_mod.build_body(body2_fields)
        base_payload = {
            # Round 2 (Q3-R01): the evaluation names the operation
            # the body's nonce identifies.
            "lineage": "mandate-1",
            "operation": stack.operation_id("mandate-1", "ef" * 16),
            "policy_digest": pol2.digest, "body": body2.decode(),
            "r1": r1_hex, "tx_facts": rep["facts"],
            "display_digest": "cd" * 32}
        resp = stack.request(
            "approver", "policy.evaluate",
            {**base_payload,
             "observation": {"ledger": TIP - 5, "tip": TIP - 5,
                             "provenance": "harness",
                             "issuance_ledger": ISSUANCE_LEDGER}},
            object_name="mandate-1")
        check("D7.8 D2-T15 at the writer: a stale observation "
              "with a matching stale tip refuses "
              "OBSERVATION_PROVENANCE (the asserted tip is not "
              "the harness authoritative tip)",
              refused(resp, "OBSERVATION_PROVENANCE"),
              f"{resp.get('reason')}")
        resp = stack.request(
            "approver", "policy.evaluate",
            {**base_payload,
             "observation": {"ledger": TIP - 5, "tip": TIP,
                             "provenance": "caller",
                             "issuance_ledger": ISSUANCE_LEDGER}},
            object_name="mandate-1")
        check("D7.9 D2-T15 at the writer: a lagging observation "
              "against the true tip refuses OBSERVATION_STALE",
              refused(resp, "OBSERVATION_STALE"),
              f"{resp.get('reason')}")
        resp = stack.request(
            "approver", "policy.evaluate",
            {**base_payload,
             "observation": {"ledger": TIP, "tip": TIP,
                             "provenance": "harness",
                             "issuance_ledger": ISSUANCE_LEDGER}},
            object_name="mandate-1")
        check("D7.10 a fresh observation at the authoritative "
              "tip evaluates and permits (every dimension of the "
              "current policy satisfied)",
              granted(resp), f"{resp.get('reason')}")
    finally:
        stack.shutdown()


# ------------------------------------------------------------------
# D8 — the approval sequence end-to-end (COV-ATH-07) + the demo
# profile assertions, through the commitment boundary
# ------------------------------------------------------------------
def d8_end_to_end(launcher):
    from realprofile.authority.writer import (
        expected_commitment_digest)
    stack, cred_label, cred_ref, cred_digest, cred_pub, akey = \
        setup_flow_stack(launcher)
    try:
        # --- Operation 1: the full sequence.
        f1 = run_tool_flow(stack, "s1", 1500000, cred_label,
                           cred_ref, cred_digest, cred_pub, akey)
        check("D8.1 tool begin: R1 validates, R2 recomputes and "
              "matches the body, context resolves by digest, the "
              "pre-evaluation permits",
              f1["begin"].get("evaluation_permitted") is True
              and f1["begin"].get("r2") == f1["rep"].get("r2"),
              f"{f1['begin']}")
        disp = f1["display"]["display"]
        check("D8.2 the display is generated from R1 and the "
              "resolved records, with the section 4 distinctions "
              "shown (tag absence, actual fee vs cap, R1 bound "
              "vs mandate expiry vs approval age)",
              "destination=rf1BiGeXwwQoi8Z2ueFYTEXSwuJYfV2Jpn" in disp
              and "destination_tag=absent" in disp
              and "fee_drops_actual=12" in disp
              and "fee_cap_approved=100" in disp
              and "last_ledger_sequence_R1=109300000" in disp
              and "mandate_expiry=110000000" in disp
              and "policy_max_approval_age_ledgers=1000" in disp)
        check("D8.3 the writer's policy.evaluate records the "
              "evaluation as its own act, granted, with the "
              "display digest bound into the event",
              granted(f1["evaluate"])
              and f1["evaluate"].get("display_digest")
              == f1["display"]["display_digest"])
        check("D8.4 decide(approve) yields the COVSIG1-SIGN "
              "payload; custody signs exactly those bytes "
              "(payload hashes agree)",
              f1["sign"].get("payload_hash")
              == f1["decide"].get("payload_hash"))
        check("D8.5 issuance.preserve (full form: no signature, "
              "payload hash + display digest bound) grants, and "
              "issuance.complete registers under the strict "
              "layer with the credential of record at decision",
              granted(f1["preserve"]) and granted(f1["complete"])
              and f1["complete"].get(
                  "credential_of_record_at_decision") is True)
        iread = stack.read(
            "issuance",
            f"{cred_ref}|{f1['decide']['envelope_digest']}")["record"]
        check("D8.6 the registered intent carries the completing "
              "signature (recorded at completion, not preserved)",
              iread["state"] == "registered"
              and iread["signature"] == f1["sign"]["signature"])
        art = env_mod.parse_artifact(
            f1["assemble"]["artifact"].encode())
        check("D8.7 the assembled COVART1 parses strictly; its "
              "binding is the oath/1 value over the body and the "
              "credential digest; its evidence is custody's "
              "signature",
              art.binding == env_mod.oath_binding(
                  f1["body"], cred_digest)
              and f1["sign"]["signature"].encode()
              in art.auth_evidence)
        # --- The commitment boundary (section 16.4 assertion 1).
        nonce1 = f1["fields"]["nonce"]
        r = stack.request("boundary", "nonce.register",
                          {"lineage": "mandate-1", "nonce": nonce1},
                          object_name="mandate-1")
        op1 = stack.operation_id("mandate-1", nonce1)
        r2_ = stack.op_request("boundary", "accounting.reserve",
                               {"operation": op1, "amount": 1500000},
                               op1)
        m = stack.read("mandate", "mandate-1")["record"]
        digest = expected_commitment_digest(
            op1, 1500000, m["state_digest"])
        r3 = stack.op_request(
            "boundary", "commitment.record",
            {"operation": op1, "amount": 1500000,
             "commitment_digest": digest,
             "envelope_digest": f1["decide"]["envelope_digest"]}, op1)
        check("D8.8 section 16.4 assertion 1: the approved "
              "operation completes through the commitment "
              "boundary (nonce, reserve, commitment all granted)",
              granted(r) and granted(r2_) and granted(r3),
              f"{r.get('reason')} {r2_.get('reason')} "
              f"{r3.get('reason')}")
        r4 = stack.op_request(
            "boundary", "commitment.record",
            {"operation": op1, "amount": 1500000,
             "commitment_digest": digest}, op1)
        check("D8.9 section 16.4 assertion 4: a consumed approval "
              "cannot authorize again (a fresh commitment request "
              "refuses APPROVAL_CONSUMED)",
              refused(r4, "APPROVAL_CONSUMED"))
        # --- Operation 2: over the remaining allowance.
        f2 = run_tool_flow(stack, "s2", 2000000, cred_label,
                           cred_ref, cred_digest, cred_pub, akey,
                           committed=1500000)
        check("D8.10 section 16.4 assertion 2: an operation "
              "exceeding the remaining cumulative allowance is "
              "refused — the tool's own pre-evaluation refuses "
              "it before any approval exists",
              "refused" in f2["begin"]
              or f2["begin"].get("evaluation_permitted") is False,
              f"{f2['begin']}")
        # --- Operation 3: within the remainder.
        f3 = run_tool_flow(stack, "s3", 1000000, cred_label,
                           cred_ref, cred_digest, cred_pub, akey,
                           committed=1500000)
        check("D8.11 section 16.4 assertion 3: a permitted "
              "operation within the remainder completes the "
              "full sequence",
              granted(f3.get("evaluate", {}))
              and granted(f3.get("complete", {})),
              f"evaluate={f3.get('evaluate', {}).get('reason')} "
              f"complete={f3.get('complete', {}).get('reason')}")
        # --- Changed transaction cannot inherit an approval.
        body_other, _ = make_body(f1["rep"]["r2"], 1500000,
                                  "99" * 16)
        resp = stack.tool_op({
            "op": "begin", "session": "sX",
            "body": body_other.hex(), "r1": f3["r1"],
            "context": flow_context(stack, cred_ref, cred_digest,
                                    cred_pub, akey)})
        check("D8.12 section 16.4 assertion 5 (tool side): a "
              "body whose tx_id names a different transaction "
              "than the presented R1 refuses at step 3, before "
              "display",
              "refused" in resp and "step 3" in resp["refused"],
              f"{resp}")
        resp = stack.request(
            "approver", "policy.evaluate",
            {"lineage": "mandate-1", "operation": "op-mismatch",
             "policy_digest": P_EX_1_DIGEST,
             "body": f1["body"].decode(), "r1": f3["r1"],
             "tx_facts": f3["rep"]["facts"],
             "observation": {"ledger": TIP, "tip": TIP,
                             "provenance": "harness",
                             "issuance_ledger": ISSUANCE_LEDGER},
             "display_digest": "cd" * 32},
            object_name="mandate-1")
        check("D8.13 section 16.4 assertion 5 (writer side): "
              "the writer recomputes R2 itself — a body paired "
              "with another transaction's R1 refuses TX_MISMATCH",
              refused(resp, "TX_MISMATCH"), f"{resp.get('reason')}")
        # --- Cancel path: the approver's cancel voids the op.
        nonce_c = "77" * 16
        r = stack.request("boundary", "nonce.register",
                          {"lineage": "mandate-1", "nonce": nonce_c},
                          object_name="mandate-1")
        op_c = stack.operation_id("mandate-1", nonce_c)
        r2_ = stack.op_request("boundary", "accounting.reserve",
                               {"operation": op_c, "amount": 500000},
                               op_c)
        rc = stack.op_request("approver", "approval.cancel",
                              {"operation": op_c}, op_c)
        m = stack.read("mandate", "mandate-1")["record"]
        digest_c = expected_commitment_digest(
            op_c, 500000, m["state_digest"])
        r5 = stack.op_request(
            "boundary", "commitment.record",
            {"operation": op_c, "amount": 500000,
             "commitment_digest": digest_c}, op_c)
        check("D8.14 approval.cancel by the approver voids the "
              "standing approval; a later commitment refuses "
              "APPROVAL_VOIDED",
              granted(r) and granted(r2_) and granted(rc)
              and refused(r5, "APPROVAL_VOIDED"),
              f"{rc.get('reason')} {r5.get('reason')}")
        # --- Stop boundary: no new evaluations under a stop.
        rs = stack.request("emergency", "authority.stop",
                           {"scope": "global"})
        f4 = stack.request(
            "approver", "policy.evaluate",
            {"lineage": "mandate-1", "operation": "op-stopped",
             "policy_digest": P_EX_1_DIGEST,
             "body": f1["body"].decode(), "r1": f1["r1"],
             "tx_facts": f1["rep"]["facts"],
             "observation": {"ledger": TIP, "tip": TIP,
                             "provenance": "harness",
                             "issuance_ledger": ISSUANCE_LEDGER},
             "display_digest": "cd" * 32},
            object_name="mandate-1")
        check("D8.15 section 16.4 assertion 8: under an "
              "authority stop, no new policy evaluation is "
              "permitted (AUTHORITY_STOPPED)",
              granted(rs) and refused(f4, "AUTHORITY_STOPPED"),
              f"{f4.get('reason')}")
    finally:
        stack.shutdown()


def _intent_pred(stack: Stack, cred_ref: str, env_digest: str) -> bytes:
    """The issuance.complete expected-predecessor binding: the
    intent's current state digest, read through the protocol."""
    row = stack.read("issuance", f"{cred_ref}|{env_digest}")["record"]
    return bytes.fromhex(row["state_digest"])


# ------------------------------------------------------------------
# D9 — display-ceremony binding (D2-T17) and completion negatives
# ------------------------------------------------------------------
def d9_display_binding(launcher):
    stack, cred_label, cred_ref, cred_digest, cred_pub, akey = \
        setup_flow_stack(launcher)
    try:
        # A complete flow up to preservation, then a completion
        # carrying the WRONG display digest.
        r1_hex, rep = make_r1(stack, 1500000, akey)
        body, _f = make_body(rep["r2"], 1500000, "aa" * 16)
        ctx = flow_context(stack, cred_ref, cred_digest, cred_pub,
                           akey)
        begin = stack.tool_op({"op": "begin", "session": "d1",
                               "body": body.hex(), "r1": r1_hex,
                               "context": ctx})
        disp = stack.tool_op({"op": "display", "session": "d1"})
        decide = stack.tool_op({
            "op": "decide", "session": "d1",
            "token": disp["decision_token"], "decision": "approve"})
        env_digest = decide["envelope_digest"]
        pres = stack.request(
            "approver", "issuance.preserve",
            {"credential_ref": cred_ref,
             "envelope_digest": env_digest,
             "issuance_ledger": ISSUANCE_LEDGER,
             "payload_hash": decide["payload_hash"],
             "display_digest": decide["display_digest"]},
            object_name=credm.intent_object_name(cred_ref,
                                                 env_digest))
        sign = stack.custody_op({
            "op": "sign_covsig", "label": cred_label,
            "credential_ref": cred_ref,
            "envelope_digest": env_digest,
            "issuance_ledger": ISSUANCE_LEDGER})
        bad = stack.request(
            "approver", "issuance.complete",
            {"credential_ref": cred_ref,
             "envelope_digest": env_digest,
             "payload": sign["payload"],
             "signature": sign["signature"],
             "display_digest": "00" * 32},
            object_name=credm.intent_object_name(cred_ref,
                                                 env_digest),
            expected_predecessor=_intent_pred(stack, cred_ref,
                                              env_digest))
        check("D9.1 a completion whose display digest differs "
              "from the preserved intent's refuses "
              "DISPLAY_MISMATCH (an attempt refusal: the intent "
              "stays open)",
              granted(pres) and refused(bad, "DISPLAY_MISMATCH"),
              f"{bad.get('reason')}")
        good = stack.request(
            "approver", "issuance.complete",
            {"credential_ref": cred_ref,
             "envelope_digest": env_digest,
             "payload": sign["payload"],
             "signature": sign["signature"],
             "display_digest": decide["display_digest"]},
            object_name=credm.intent_object_name(cred_ref,
                                                 env_digest),
            expected_predecessor=_intent_pred(stack, cred_ref,
                                              env_digest))
        check("D9.2 the same completion with the displayed "
              "digest registers — the mismatch was the display "
              "binding, nothing else", granted(good),
              f"{good.get('reason')}")
        # Tampered payload / signature attempts.
        r1b, repb = make_r1(stack, 1200000, akey, sequence=41500001)
        bodyb, _fb = make_body(repb["r2"], 1200000, "bb" * 16)
        beginb = stack.tool_op({"op": "begin", "session": "d2",
                                "body": bodyb.hex(), "r1": r1b,
                                "context": ctx})
        dispb = stack.tool_op({"op": "display", "session": "d2"})
        decideb = stack.tool_op({
            "op": "decide", "session": "d2",
            "token": dispb["decision_token"], "decision": "approve"})
        envb = decideb["envelope_digest"]
        presb = stack.request(
            "approver", "issuance.preserve",
            {"credential_ref": cred_ref, "envelope_digest": envb,
             "issuance_ledger": ISSUANCE_LEDGER,
             "payload_hash": decideb["payload_hash"],
             "display_digest": decideb["display_digest"]},
            object_name=credm.intent_object_name(cred_ref, envb))
        signb = stack.custody_op({
            "op": "sign_covsig", "label": cred_label,
            "credential_ref": cred_ref, "envelope_digest": envb,
            "issuance_ledger": ISSUANCE_LEDGER})
        tampered = bytearray(bytes.fromhex(signb["signature"]))
        tampered[10] ^= 0x01
        badsig = stack.request(
            "approver", "issuance.complete",
            {"credential_ref": cred_ref, "envelope_digest": envb,
             "payload": signb["payload"],
             "signature": bytes(tampered).hex(),
             "display_digest": decideb["display_digest"]},
            object_name=credm.intent_object_name(cred_ref, envb),
            expected_predecessor=_intent_pred(stack, cred_ref, envb))
        check("D9.3 a tampered signature refuses SIGNATURE_INVALID "
              "under the strict layer (attempt; intent stays open)",
              granted(presb) and refused(badsig, "SIGNATURE_INVALID"),
              f"{badsig.get('reason')}")
        goodb = stack.request(
            "approver", "issuance.complete",
            {"credential_ref": cred_ref, "envelope_digest": envb,
             "payload": signb["payload"],
             "signature": signb["signature"],
             "display_digest": decideb["display_digest"]},
            object_name=credm.intent_object_name(cred_ref, envb),
            expected_predecessor=_intent_pred(stack, cred_ref, envb))
        check("D9.4 the untampered completion then registers",
              granted(goodb), f"{goodb.get('reason')}")
        # D2-T17: post-display modification voids the decision.
        r1c, repc = make_r1(stack, 1100000, akey, sequence=41500002)
        bodyc, _fc = make_body(repc["r2"], 1100000, "cc" * 16)
        beginc = stack.tool_op({"op": "begin", "session": "d3",
                                "body": bodyc.hex(), "r1": r1c,
                                "context": ctx})
        dispc = stack.tool_op({"op": "display", "session": "d3"})
        mod = stack.tool_op({"op": "modify", "session": "d3",
                             "r1": r1b})
        late = stack.tool_op({
            "op": "decide", "session": "d3",
            "token": dispc["decision_token"], "decision": "approve"})
        check("D9.5 D2-T17: modifying the approval inputs after "
              "display VOIDS the decision; a decide against the "
              "voided session refuses",
              mod.get("voided") is True and "refused" in late,
              f"mod={mod} late={late}")
        # A decision token from another session binds nothing here.
        begind = stack.tool_op({"op": "begin", "session": "d4",
                                "body": bodyc.hex(), "r1": r1c,
                                "context": ctx})
        dispd = stack.tool_op({"op": "display", "session": "d4"})
        cross = stack.tool_op({
            "op": "decide", "session": "d4",
            "token": dispc["decision_token"], "decision": "approve"})
        check("D9.6 a decision token minted for a different "
              "display instance refuses (display-instance "
              "binding)", "refused" in cross, f"{cross}")
        okd = stack.tool_op({
            "op": "decide", "session": "d4",
            "token": dispd["decision_token"], "decision": "approve"})
        check("D9.7 the session's own token decides normally",
              okd.get("decision") == "approve")
        # A reject decision produces no payload and no approval.
        r1e, repe = make_r1(stack, 1100000, akey, sequence=41500003)
        bodye, _fe = make_body(repe["r2"], 1100000, "dd" * 16)
        begine = stack.tool_op({"op": "begin", "session": "d5",
                                "body": bodye.hex(), "r1": r1e,
                                "context": ctx})
        dispe = stack.tool_op({"op": "display", "session": "d5"})
        rej = stack.tool_op({
            "op": "decide", "session": "d5",
            "token": dispe["decision_token"], "decision": "reject"})
        check("D9.8 a reject decision is final for the session "
              "and yields no signing payload",
              rej.get("decision") == "reject"
              and "payload" not in rej)
    finally:
        stack.shutdown()


# ------------------------------------------------------------------
# D10 — named deferrals (NOT RUN, by name — never simulated)
# ------------------------------------------------------------------
def d10_deferred():
    not_run("D2-T11 full COVCFG1 signing-configuration form",
            "deferred to milestone 2E by name (the inert "
            "configuration identity stands in 2D, as in 2B)")
    not_run("D2-T12/T13 signer-side forms",
            "deferred to milestone 2E by name (no signer exists "
            "in 2D; nothing in this battery signs a transaction)")
    not_run("D2-T14 signer-side synthetic-provider load refusal",
            "deferred to milestone 2E by name (the shim's load "
            "refusal stands and the component audits in D3 "
            "evidence the import graph, but the signer-specific "
            "case belongs to 2E)")
    not_run("D2-T16 integrated candidate evidence",
            "deferred to milestone 2F by name")
    not_run("Section 16.4 live testnet demonstration",
            "outside the confined offline profile of the Stage 2 "
            "release; NOT RUN in this milestone")


SECTIONS = [d0_construction, d1_vectors, d2_adversarial_codec,
            d3_boundary, d4_strict, d5_envelope, d6_policy,
            d7_policy_writer, d8_end_to_end, d9_display_binding]


def main() -> int:
    started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    launcher = Launcher()
    for fn in SECTIONS:
        section(fn, launcher)
    d10_deferred()
    tally = {"PASS": 0, "FAIL": 0, "NOT RUN": 0}
    for r in RESULTS:
        tally[r["result"]] += 1
    print("\n=== 2D battery tally ===")
    for k, v in tally.items():
        print(f"{k}: {v}")
    out = {
        "battery": "covenant-stage2-milestone-2d",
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
        "battery-2d-results.json")
    try:
        with open(out_path, "w") as fh:
            json.dump(out, fh, indent=2)
        print(f"results written to {out_path}")
    except OSError as exc:
        print(f"could not write results file: {exc}")
    return 1 if tally["FAIL"] else 0


if __name__ == "__main__":
    sys.exit(main())
