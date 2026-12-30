"""Executable identity measurement (Q3-R03 / DR4-F03).

Register item 26, as reopened by Requalification Review No. 2: a
manifest digest carried in a receipt is identity AGREEMENT, not
executable MEASUREMENT. This module is the measurement: it recomputes
the per-component tree digests and the whole-tree digest over the
tree the calling component is ACTUALLY EXECUTING FROM — the root is
derived from this module's own file location, so inside the launcher
boundary it measures the read-only /release copy the launcher made,
and in a direct run it measures the source tree. The digest rule is
exactly the candidate manifest tool's rule (SHA-256 over
(path || file-digest) in path order, __pycache__ skipped), and the
round-2 battery asserts this module's output agrees with
candidate_manifest.component_digests() over the same tree.

The expectation a component measures against arrives through its
configuration channel (the operator-side act, computed from the
approved candidate manifest's component inventory). A component that
is given an expectation refuses to serve on mismatch at startup, and
the writer re-measures at authorization time before any receipt
class is granted. A component given no expectation still measures
and publishes the measurement (in its status / receipt identity);
the comparison is the operator's act, the measurement is the
component's.

Stated boundary: the "no extra files" property of the executed tree
rests on the launcher's copy discipline (its recorded behavior —
a fresh copy of the source tree, modes normalized, remounted
read-only). Measurement hashes every file the manifest inventories
in the executed tree; it does not, by itself, prove the absence of
additional unlisted files in that tree.
"""

from __future__ import annotations

import hashlib
import os

# Component name -> directory under realprofile/. Mirrors
# candidate_manifest.COMPONENTS exactly (the battery asserts the two
# inventories agree digest-for-digest over the same tree).
COMPONENTS = {
    "boundary": "boundary",
    "trustroots": "trustroots",
    "authority": "authority",
    "custody": "custody",
    "approval": "approval",
    "signer": "signer",
    "txlayer": "txlayer",
    "core": "core",
    "strictsig": "strictsig",
    "tests": "tests",
}


def executed_root() -> str:
    """The tree root this code is executing from: the directory
    holding realprofile/, derived from this module's own path."""
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.dirname(os.path.dirname(here))


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _tree_digest(base: str, root: str) -> str:
    entries = []
    for dirpath, dirnames, filenames in os.walk(base):
        dirnames[:] = sorted(d for d in dirnames if d != "__pycache__")
        for name in sorted(filenames):
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, root)
            entries.append((rel, _sha256_file(full)))
    tree = hashlib.sha256()
    for rel, digest in entries:
        tree.update(rel.encode())
        tree.update(bytes.fromhex(digest))
    return tree.hexdigest()


def measure(root: str | None = None) -> dict:
    """Measure the executed tree. Returns {"components": {name:
    tree_digest}, "whole_tree_digest": str} — the same values the
    candidate manifest records for the same tree."""
    root = root or executed_root()
    base = os.path.join(root, "realprofile")
    components = {
        name: _tree_digest(os.path.join(base, sub), root)
        for name, sub in COMPONENTS.items()
    }
    return {
        "components": components,
        "whole_tree_digest": _tree_digest(base, root),
    }


def agrees(measured: dict, expected: dict) -> bool:
    """True when a measurement matches an expectation of the form
    {"components": {name: digest}, "whole_tree_digest": digest}
    (either key may be absent from the expectation, in which case
    that level is not compared)."""
    exp_components = expected.get("components") or {}
    for name, digest in exp_components.items():
        if measured["components"].get(name) != digest:
            return False
    exp_whole = expected.get("whole_tree_digest")
    if exp_whole is not None \
            and measured["whole_tree_digest"] != exp_whole:
        return False
    return True
