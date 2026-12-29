"""Candidate manifest generator (addendum section 4.7 / D2-08).

Operator-side tool. Generates the manifest FROM THE BUILT TREE (the
source tree the launcher copies into the component boundary; the copy
is byte-identical and mode-normalized, and the manifest hashes the
source). The manifest binds the anchor PUBLIC identity and the run
identifier — and nothing else about the anchor: no genesis record
exists when a manifest is constructed, and none is an input to it
(correction record section 1, step 3).

Coverage (D2-08): interpreter and executables; imported modules and
locked dependencies; native libraries; cryptographic and codec
artifact identities; definitions revision; writer and persistence
configuration; anchor identity; credential and signing configuration
references; execution environment and isolation configuration;
governing specification mapping; recovery identity.

A manifest is an inventory, not an authorization: it takes effect
only under Mike's separate recorded approval (bootstrap step 4). The
2A generator marks its output as a harness manifest awaiting that
approval. The manifest digest is the SHA-256 of the canonical
manifest without the digest field.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import sys
import time

from realprofile.boundary import seccomp_profile
from realprofile.trustroots import ed25519, records

REPO_ROOT = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "..")
)

# External governing inputs (correction record section 1): the frozen
# COVREV1 entry digest of covspec-0.4.1, and the digest of Mike's
# Stage 2 release record in the Grimoire book.
COVREV1_ENTRY_DIGEST = (
    "a1acec7a2195bc83eb5c748527e5dd2830c7cecbec061f694f541c97e5d40f2e"
)
RELEASE_RECORD_BOOK_PATH = (
    "strategy/COVENANT-STAGE2-RELEASE-RECORD-2026-12-28.md"
)


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _release_record_digest() -> str | None:
    book = os.path.expanduser("~/workspace/grimoire-public/grimoire")
    candidate = os.path.join(book, RELEASE_RECORD_BOOK_PATH)
    if os.path.exists(candidate):
        return _sha256_file(candidate)
    # The book clone's checkout may lag origin/main (its standing
    # mechanics keep the checkout pinned); read the record from
    # origin/main, which is the filed state.
    try:
        import subprocess

        out = subprocess.run(
            ["git", "-C", book, "show", f"origin/main:{RELEASE_RECORD_BOOK_PATH}"],
            check=True, capture_output=True,
        ).stdout
        return hashlib.sha256(out).hexdigest()
    except Exception:
        return None


def _module_inventory() -> tuple[list[dict], str]:
    modules = []
    base = os.path.join(REPO_ROOT, "realprofile")
    for dirpath, dirnames, filenames in os.walk(base):
        dirnames[:] = sorted(d for d in dirnames if d != "__pycache__")
        for name in sorted(filenames):
            if not name.endswith(".py"):
                continue
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, REPO_ROOT)
            modules.append({"path": rel, "sha256": _sha256_file(full)})
    tree = hashlib.sha256()
    for entry in modules:
        tree.update(entry["path"].encode())
        tree.update(bytes.fromhex(entry["sha256"]))
    return modules, tree.hexdigest()


def _native_library(path: str) -> dict:
    return {"path": path, "sha256": _sha256_file(path)}


def generate(run_id: str, anchor_pub_hex: str) -> dict:
    modules, tree_digest = _module_inventory()
    pub = bytes.fromhex(anchor_pub_hex)
    manifest = {
        "schema": "COVMANIFEST-2A",
        "kind": "HARNESS MANIFEST — milestone 2A construction inventory. "
                "Not an approved candidate manifest: bootstrap step 4 "
                "(Mike's recorded approval) has not been performed.",
        "generated_by": {
            "tool": "realprofile.trustroots.manifest",
            "tool_sha256": _sha256_file(os.path.abspath(__file__)),
            "generator_identity": "operator",
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        },
        "run": {
            "run_id": run_id,
            "anchor_public_identity": {
                "public_key": anchor_pub_hex,
                "key_id": ed25519.key_id(pub),
            },
        },
        "interpreter": {
            "executable": "/usr/bin/python3",
            "version": platform.python_version(),
            "implementation": platform.python_implementation(),
            "executable_sha256": _sha256_file("/usr/bin/python3"),
        },
        "modules": modules,
        "modules_tree_digest": tree_digest,
        "native_libraries": [
            _native_library(ed25519.libcrypto_path()),
            _native_library("/usr/lib/x86_64-linux-gnu/libseccomp.so.2"),
        ],
        "crypto_artifacts": {
            "ed25519_provider": "OpenSSL 3 libcrypto EVP (ctypes)",
            "libcrypto": _native_library(ed25519.libcrypto_path()),
            "codec": None,
            "codec_note": "No transaction codec artifact exists in "
                          "milestone 2A; the codec is milestone 2D.",
        },
        "definitions_revision": {
            "specification": "covspec-0.4.1",
            "covrev1_entry_digest": COVREV1_ENTRY_DIGEST,
        },
        "persistence_configuration": {
            "status": "Instantiated in milestone 2B under the "
                      "confined offline profile: the authority "
                      "writer (realprofile.authority.writer) holds "
                      "this store under the pinned configuration, "
                      "exercised on inert action tokens only. In "
                      "milestone 2A this entry was a design "
                      "reference only.",
            "engine": "SQLite 3.45.1 (addendum DR-02 selection)",
            "durability": {
                "journal_mode": "WAL",
                "synchronous": "FULL",
                "foreign_keys": "ON",
                "locking_mode": "EXCLUSIVE (writer connection)",
                "busy_timeout": 0,
                "wal_autocheckpoint": 1000,
            },
        },
        "anchor_identity": {
            "public_key": anchor_pub_hex,
            "key_id": ed25519.key_id(pub),
            "run_id": run_id,
        },
        "signing_configuration_references": [],
        "signing_configuration_note": "No transaction-signing "
            "configuration exists in 2A. The anchor key signs head "
            "records only and is not referenced as a signing "
            "configuration.",
        "execution_environment": {
            "os": platform.platform(),
            "kernel": os.uname().release,
            "machine": os.uname().machine,
            "seccomp_profile_digest": seccomp_profile.profile_digest(),
            "launcher": "realprofile.boundary.launcher",
            "isolation": {
                "namespaces": ["mount", "network"],
                "root": "pivot_root onto tmpfs newroot; /usr read-only; "
                        "release tree copied to tmpfs and remounted "
                        "read-only; state directory the only writable "
                        "surface",
                "ipc": "anonymous pipes only, established by the launcher",
                "environment": "allowlist-built; nothing inherited",
                "syscall_filter": "seccomp-bpf, default ERRNO(EPERM), "
                                  "two-stage, per correction record "
                                  "section 10",
            },
        },
        "governing_specification": {
            "revision": "covspec-0.4.1",
            "covrev1_entry_digest": COVREV1_ENTRY_DIGEST,
            "stage2_release_record_sha256": _release_record_digest(),
        },
        "recovery_identity": {"operator_user": "covenant-operator"},
    }
    return manifest


def manifest_digest(manifest: dict) -> str:
    return hashlib.sha256(records.canonical(manifest)).hexdigest()


def write_manifest(manifest: dict, out_path: str) -> str:
    """Write the manifest canonically, fsynced; return its digest."""
    digest = manifest_digest(manifest)
    payload = records.canonical({**manifest, "manifest_digest": digest})
    fd = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        written = os.write(fd, payload)
        if written != len(payload):
            raise RuntimeError("short write writing manifest")
        os.fsync(fd)
    finally:
        os.close(fd)
    from realprofile.trustroots import framing

    framing.fsync_dir(os.path.dirname(out_path))
    return digest
