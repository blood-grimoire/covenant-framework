"""Layer 2 of the three-layer codec boundary (addendum DR-04
section 4.1(a), as corrected): the ONLY Covenant module that
imports the codec artifact.

Layer 3 is the vendored codec-only artifact under
codec_artifact/ — upstream xrpl-py 5.2.2 codec modules copied
byte-identically, four artifact-local minimal initializers, and
the two closure dependencies, constructed and verified per the
construction record (build_codec_artifact.py +
codec_artifact/construction-manifest.json). Layer 1 (all other
Covenant code) imports THIS module and nothing beneath it: a
Layer-1 module importing the SDK surface (`xrpl`, `base58`,
`typing_extensions`) directly is a boundary violation, checked
by check_layer1_source() and exercised in the battery.

The operations exposed are exactly the ones the specification
adopts BY REFERENCE under COV-TXN-01 (encode, decode, and the
address-codec identity functions); nothing else of the artifact's
surface is re-exported. In particular nothing here constructs,
signs, or submits a transaction: the artifact contains no such
code, and this module adds none.
"""

from __future__ import annotations

import ast
import hashlib
import json
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
ARTIFACT_DIR = os.path.join(_HERE, "codec_artifact")
_VENDOR_DIR = os.path.join(ARTIFACT_DIR, "vendor")
_MANIFEST_PATH = os.path.join(ARTIFACT_DIR, "construction-manifest.json")

# Modules the artifact must never load (addendum section 4.1(a)
# exclusion list, as corrected: the exclusion applies to the
# codec artifact's dependency closure, evidenced on the built
# artifact — not as a claim about any full package).
FORBIDDEN_MODULES = {
    "httpx", "websockets", "socket", "aiohttp", "requests",
    "urllib3", "Crypto", "cryptography", "ecpy", "deprecated",
    "pydantic", "xrpl.clients", "xrpl.wallet", "xrpl.transaction",
    "xrpl.ledger", "xrpl.account", "xrpl.models.transactions",
    "xrpl.core.keypairs",
}

_loaded = False
_binarycodec = None
_addresscodec = None


def _load():
    global _loaded, _binarycodec, _addresscodec
    if _loaded:
        return
    # The artifact tree is digest-bound: the interpreter must not
    # write bytecode caches into it.
    sys.dont_write_bytecode = True
    for path in (ARTIFACT_DIR, _VENDOR_DIR):
        if path not in sys.path:
            sys.path.insert(0, path)
    from xrpl.core import addresscodec as _ac
    from xrpl.core import binarycodec as _bc
    _binarycodec = _bc
    _addresscodec = _ac
    _loaded = True


def artifact_identity() -> dict:
    """The construction identity of the vendored artifact, read
    from its construction manifest (not recomputed)."""
    with open(_MANIFEST_PATH) as fh:
        m = json.load(fh)
    return {
        "tree_digest": m["tree_digest"],
        "source_wheel_sha256": m["source_wheel"]["sha256"],
        "definitions_sha256": m["definitions"]["sha256"],
        "file_count": m["file_count"],
        "closure_module_count": m["closure_module_count"],
    }


def verify_artifact() -> dict:
    """Construction verification of the BUILT artifact: every
    file in the tree matches the construction manifest's per-file
    digest, the whole-tree digest recomputes, and the static
    import closure of the built tree (same computation as the
    construction tool, over the artifact as it stands) contains
    no network or dynamic-import capability: the external closure
    is exactly the two recorded dependencies, and no module in
    the tree imports a forbidden module or a dynamic loader."""
    with open(_MANIFEST_PATH) as fh:
        m = json.load(fh)
    problems = []
    seen = set()
    for entry in m["files"]:
        path = os.path.join(ARTIFACT_DIR, entry["path"])
        seen.add(entry["path"])
        try:
            with open(path, "rb") as fh:
                data = fh.read()
        except OSError:
            problems.append(f"missing file: {entry['path']}")
            continue
        if hashlib.sha256(data).hexdigest() != entry["sha256"]:
            problems.append(f"digest mismatch: {entry['path']}")
        if len(data) != entry["bytes"]:
            problems.append(f"size mismatch: {entry['path']}")
    for root, _dirs, names in os.walk(ARTIFACT_DIR):
        for name in names:
            rel = os.path.relpath(os.path.join(root, name),
                                  ARTIFACT_DIR).replace(os.sep, "/")
            if "__pycache__" in rel.split("/"):
                continue  # interpreter bytecode cache, not source
            if rel != "construction-manifest.json" and rel not in seen:
                problems.append(f"unmanifested file in tree: {rel}")
    lines = "".join(f"{f['path']}\x00{f['sha256']}\n"
                    for f in sorted(m["files"],
                                    key=lambda f: f["path"]))
    if hashlib.sha256(lines.encode()).hexdigest() != m["tree_digest"]:
        problems.append("whole-tree digest does not recompute")
    # Static closure audit of the built tree.
    from realprofile.txlayer import build_codec_artifact as bca
    modules, external = bca.compute_closure(ARTIFACT_DIR)
    if modules != m["closure_modules"]:
        problems.append("built-tree closure differs from the "
                        "construction manifest's module set")
    if external != ["base58", "typing_extensions"]:
        problems.append(f"built-tree external closure is {external}")
    dynamic = []
    for mod in modules:
        path = bca._module_path(ARTIFACT_DIR, mod)
        with open(path, "rb") as fh:
            tree = ast.parse(fh.read(), filename=path)
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(
                    node.func, ast.Name) and node.func.id in (
                    "__import__", "eval", "exec"):
                dynamic.append(f"{mod}: dynamic {node.func.id}")
            if isinstance(node, ast.Attribute) and node.attr in (
                    "import_module",):
                dynamic.append(f"{mod}: importlib.import_module")
    problems.extend(dynamic)
    return {
        "ok": not problems,
        "problems": problems,
        "closure_modules": len(modules),
        "external_closure": external,
        "tree_digest": m["tree_digest"],
    }


def loaded_module_audit() -> dict:
    """Runtime evidence: the modules actually loaded in THIS
    process from the artifact, and any forbidden module loaded
    anywhere in the process."""
    _load()
    xrpl_mods = sorted(m for m in sys.modules
                       if m == "xrpl" or m.startswith("xrpl."))
    forbidden = sorted(m for m in sys.modules
                       if m in FORBIDDEN_MODULES
                       or m.split(".")[0] in
                       {"httpx", "websockets", "socket", "aiohttp",
                        "requests", "urllib3", "Crypto",
                        "cryptography", "ecpy", "deprecated",
                        "pydantic"})
    return {"xrpl_modules_loaded": xrpl_mods,
            "xrpl_module_count": len(xrpl_mods),
            "forbidden_loaded": forbidden}


# --- The adopted operations (COV-TXN-01, by reference) -------------
def encode_tx(tx: dict) -> bytes:
    """Canonical binary serialization of a transaction object."""
    _load()
    return bytes.fromhex(_binarycodec.encode(tx))


def decode_tx(data: bytes) -> dict:
    """Decode canonical binary serialization to the transaction
    object. Refuses (raises) on malformed input; the codec's own
    refusal propagates — it is never smoothed over."""
    _load()
    return _binarycodec.decode(data.hex().upper())


def encode_for_signing(tx: dict) -> bytes:
    """The signing-form serialization (the codec's own signing
    prefix form), exposed for representation-level checks only."""
    _load()
    return bytes.fromhex(_binarycodec.encode_for_signing(tx))


def classic_to_xaddress(classic: str, tag, test_network: bool) -> str:
    """Classic -> X-address. The codec's third parameter is
    is_test_network (True = test network); it is named as such
    here — an earlier draft of this wrapper mislabeled it
    `mainnet`, inverting the meaning, and the battery's
    three-way differential caught it before any reliance."""
    _load()
    return _addresscodec.classic_address_to_xaddress(
        classic, tag, test_network)


def xaddress_to_classic(xaddress: str):
    """X-address -> (classic, tag, is_test_network)."""
    _load()
    return _addresscodec.xaddress_to_classic_address(xaddress)


def encode_classic(account_id: bytes) -> str:
    _load()
    return _addresscodec.encode_classic_address(account_id)


def decode_classic(address: str) -> bytes:
    _load()
    return _addresscodec.decode_classic_address(address)


def is_valid_classic(address: str) -> bool:
    _load()
    return _addresscodec.is_valid_classic_address(address)


# --- Layer-1 boundary check -----------------------------------------
_SDK_ROOTS = {"xrpl", "base58", "typing_extensions"}
_BOUNDARY_MODULE = os.path.abspath(__file__)


def check_layer1_source(paths) -> list[str]:
    """Static boundary check: no module in `paths` may import the
    SDK surface directly. Only this boundary module (and the
    construction tooling under txlayer/, which never runs inside
    a governed component) may name the SDK roots."""
    violations = []
    for path in paths:
        if os.path.abspath(path) == _BOUNDARY_MODULE:
            continue
        with open(path, "rb") as fh:
            tree = ast.parse(fh.read(), filename=path)
        for node in ast.walk(tree):
            names = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module]
            for name in names:
                if name.split(".")[0] in _SDK_ROOTS:
                    violations.append(
                        f"{path}: direct SDK import {name}")
    return violations
