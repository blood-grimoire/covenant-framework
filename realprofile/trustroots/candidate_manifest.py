"""Candidate manifest production + verification (milestone 2F).

Addendum section 4.7 / D2-08: the manifest is GENERATED from the
actual candidate release tree by a manifest tool whose own identity
is recorded in the manifest's provenance. This module is that tool
for the integrated Stage 2 candidate. It extends the 2A harness
manifest generator (realprofile.trustroots.manifest) to the full
candidate coverage:

  - per-component tree digests with a complete per-file inventory
    (boundary/launcher, trust roots/keepers, authority writer,
    custody, approval tool, signer, transaction layer incl. the
    codec-only artifact, core, strict layer, and the evidence
    tooling under tests/, labeled as such);
  - pinned dependency identities: the interpreter, SQLite (version
    pin + library digest), OpenSSL/libcrypto (the 2D-recorded
    substrate pin), libseccomp, and the pinned xrpl-py wheel behind
    the codec artifact (with the codec construction manifest's own
    digest and tree digest);
  - the configuration identity (the filed COVCFG1 block digest),
    the policy identity (the filed P-EX-3 policy digest), and
    signing-configuration references (credential reference +
    credential block digest — references only; NO secret material
    appears in any manifest, per COV-EXE-01);
  - the writer persistence configuration (DR-02 pinned set + the
    store schema digest);
  - the governing specification set: the frozen COVREV1 entry
    digest of covspec-0.4.1 plus per-artifact digests of the five
    adopted specification artifacts, the companion closure
    fixtures, and the Stage 2 design set (design-review package,
    addendum, correction record, closure package, release record),
    read from the Grimoire book at origin/main;
  - the execution environment and isolation configuration (seccomp
    profile digest, launcher identity, namespace shape);
  - the anchor identity and run identifier of the established
    laboratory bootstrap (steps 1-2), consumed as inputs — a
    manifest binds identities established before it; no genesis
    record is, or can be, an input (correction record section 1).

DETERMINISM: unlike the 2A harness manifest, the candidate manifest
carries NO timestamp and NO per-generation randomness. The same
committed tree + the same run binding produce the same manifest
digest, so an independent qualifier can regenerate it and compare.
Generation provenance (who generated it, when, from what commit)
lives in the milestone record, not in the manifest bytes.

A generated manifest is an inventory, not its own authorization:
it takes effect only under Mike's separate recorded approval
(bootstrap step 4). This tool does not seek, record, or simulate
that approval on any real surface.

Verification (the qualifier's path, and the D2-T16 startup gate):
verify_manifest() recomputes every bound value from the live tree
and the book and reports each field's agreement; verify_tree()
recomputes the component tree digests over a given tree root and
refuses on any mismatch — the operator-side startup verification
of section 4.7: a tree substituted after manifest verification
does not execute under this manifest.

CLI:
  python3 -m realprofile.trustroots.candidate_manifest generate \
      --run-id <id> --anchor-pub <hex> [--out <path>]
  python3 -m realprofile.trustroots.candidate_manifest verify \
      --manifest <path>
  python3 -m realprofile.trustroots.candidate_manifest verify-tree \
      --manifest <path> [--root <tree root>]
"""

from __future__ import annotations

import argparse
import ctypes
import ctypes.util
import hashlib
import json
import os
import platform
import sqlite3
import subprocess
import sys

from realprofile.boundary import seccomp_profile
from realprofile.trustroots import ed25519, manifest as manifest_mod
from realprofile.trustroots import records

REPO_ROOT = manifest_mod.REPO_ROOT
BOOK_ROOT = os.path.expanduser("~/workspace/grimoire-public/grimoire")

TOOL_VERSION = "candidate-manifest-2f.1"

# Component name -> directory under realprofile/. "tests" is the
# evidence tooling (the batteries); it is inventoried and labeled,
# and is not candidate runtime code.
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

# Governing artifacts in the Grimoire book (paths under strategy/).
SPEC_ARTIFACTS = [
    "COVENANT-FRAMEWORK-SPEC-v0.3.md",
    "COVENANT-FRAMEWORK-SPEC-v0.4-DRAFT.md",
    "COVENANT-FRAMEWORK-SPEC-v0.4-CORRECTED-DRAFT.md",
    "COVENANT-FRAMEWORK-SPEC-v0.4-INTEGRATION-DRAFT.md",
    "COVENANT-FRAMEWORK-SPEC-v0.4-CLOSURE-DRAFT.md",
    "COVENANT-APPROVAL-FIXTURES-v0.4-CLOSURE-DRAFT.md",
]
DESIGN_ARTIFACTS = [
    "COVENANT-STAGE2-DESIGN-REVIEW-PACKAGE-DRAFT-2026-12-28.md",
    "COVENANT-STAGE2-DESIGN-ADDENDUM-DRAFT-2026-12-28.md",
    "COVENANT-STAGE2-DESIGN-CORRECTION-RECORD-DRAFT-2026-12-28.md",
    "COVENANT-STAGE2-CLOSURE-PACKAGE-DRAFT-2026-12-28.md",
    "COVENANT-STAGE2-RELEASE-RECORD-2026-12-28.md",
]


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _tree_inventory(base: str, root: str) -> tuple[list[dict], str]:
    """Inventory every file under `base` (skipping __pycache__),
    paths recorded relative to the tree root `root` (the directory
    holding realprofile/). The tree digest is the 2A rule:
    SHA-256 over (path || file-digest) in path order."""
    entries: list[dict] = []
    for dirpath, dirnames, filenames in os.walk(base):
        dirnames[:] = sorted(d for d in dirnames if d != "__pycache__")
        for name in sorted(filenames):
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, root)
            entries.append({"path": rel, "sha256": _sha256_file(full)})
    tree = hashlib.sha256()
    for entry in entries:
        tree.update(entry["path"].encode())
        tree.update(bytes.fromhex(entry["sha256"]))
    return entries, tree.hexdigest()


def component_digests(root: str = REPO_ROOT) -> dict:
    """Per-component inventories + digests over the tree at `root`
    (root holds realprofile/). Also the whole-tree digest."""
    base = os.path.join(root, "realprofile")
    components: dict[str, dict] = {}
    for name, sub in COMPONENTS.items():
        entries, digest = _tree_inventory(
            os.path.join(base, sub), root)
        components[name] = {
            "directory": f"realprofile/{sub}",
            "file_count": len(entries),
            "tree_digest": digest,
            "files": entries,
            "evidence_tooling": name == "tests",
        }
    root_files = [
        {"path": f"realprofile/{name}",
         "sha256": _sha256_file(os.path.join(base, name))}
        for name in sorted(os.listdir(base))
        if os.path.isfile(os.path.join(base, name))
    ]
    whole_entries, whole_digest = _tree_inventory(base, root)
    return {
        "components": components,
        "package_root_files": root_files,
        "whole_tree_file_count": len(whole_entries),
        "whole_tree_digest": whole_digest,
    }


def _book_artifact(name: str) -> dict:
    """Digest a governing artifact from the book at origin/main
    (the clone's checkout is pinned behind origin/main by the
    book's standing mechanics; origin/main is the filed state)."""
    rel = f"strategy/{name}"
    out = subprocess.run(
        ["git", "-C", BOOK_ROOT, "show", f"origin/main:{rel}"],
        check=True, capture_output=True,
    ).stdout
    return {"path": rel, "bytes": len(out), "sha256": _sha256_bytes(out)}


def _library_identity(path: str) -> dict:
    resolved = os.path.realpath(path)
    return {"path": path, "resolved": resolved,
            "sha256": _sha256_file(resolved)}


def _openssl_version(libcrypto_path: str) -> str:
    lib = ctypes.CDLL(libcrypto_path)
    lib.OpenSSL_version.restype = ctypes.c_char_p
    return lib.OpenSSL_version(0).decode()


def _dependency_identities() -> dict:
    from realprofile.authority import store as store_mod
    from realprofile.txlayer import build_codec_artifact as codec_build

    libcrypto_path = ed25519.libcrypto_path()
    sqlite_lib = ctypes.util.find_library("sqlite3")
    sqlite_path = os.path.join("/usr/lib/x86_64-linux-gnu", sqlite_lib) \
        if sqlite_lib else None
    construction_path = os.path.join(
        REPO_ROOT, "realprofile", "txlayer", "codec_artifact",
        "construction-manifest.json")
    with open(construction_path, "rb") as fh:
        construction_bytes = fh.read()
    construction = json.loads(construction_bytes)
    wheels = []
    for name, pin in sorted(codec_build.PINNED_WHEELS.items()):
        wheels.append({"name": name, "sha256": pin["sha256"],
                       "bytes": pin["bytes"]})
    return {
        "interpreter": {
            "executable": "/usr/bin/python3",
            "version": platform.python_version(),
            "implementation": platform.python_implementation(),
            "executable_sha256": _sha256_file("/usr/bin/python3"),
        },
        "sqlite": {
            "version_pin": store_mod.SQLITE_VERSION_PIN,
            "version_reported": sqlite3.sqlite_version,
            "library": _library_identity(sqlite_path)
            if sqlite_path else None,
            "store_schema_digest": store_mod.schema_digest(),
        },
        "openssl": {
            "version": _openssl_version(libcrypto_path),
            "libcrypto": _library_identity(libcrypto_path),
            "provider": "OpenSSL libcrypto EVP via ctypes "
                        "(milestone 2D substrate pin)",
        },
        "libseccomp": _library_identity(
            "/usr/lib/x86_64-linux-gnu/libseccomp.so.2"),
        "xrpl_py_wheels": wheels,
        "codec_construction": {
            "construction_manifest_path":
                "realprofile/txlayer/codec_artifact/"
                "construction-manifest.json",
            "construction_manifest_sha256": _sha256_bytes(
                construction_bytes),
            "artifact_tree_digest": construction["tree_digest"],
            "definitions_sha256":
                construction["definitions"]["sha256"],
            "closure_module_count":
                construction["closure_module_count"],
            "file_count": construction["file_count"],
        },
    }


def _governing_set() -> dict:
    return {
        "specification_revision": "covspec-0.4.1",
        "covrev1_entry_digest": manifest_mod.COVREV1_ENTRY_DIGEST,
        "specification_artifacts": [
            _book_artifact(n) for n in SPEC_ARTIFACTS],
        "stage2_design_artifacts": [
            _book_artifact(n) for n in DESIGN_ARTIFACTS],
    }


def generate(run_id: str, anchor_pub_hex: str) -> dict:
    """Generate the candidate manifest binding the tree at
    REPO_ROOT to the established run identity (bootstrap steps
    1-2 outputs). Deterministic in (tree, run_id, anchor_pub)."""
    from realprofile.signer import fixtures as fx

    pub = bytes.fromhex(anchor_pub_hex)
    trees = component_digests()
    deps = _dependency_identities()
    manifest = {
        "schema": "COVMANIFEST-CANDIDATE-2F",
        "kind": "CANDIDATE MANIFEST — milestone 2F integrated "
                "candidate inventory (addendum section 4.7 / "
                "D2-08). An inventory, not an authorization: "
                "bootstrap step 4 (Mike's recorded approval of "
                "this manifest) has NOT been performed, and this "
                "manifest authorizes nothing.",
        "generated_by": {
            "tool": "realprofile.trustroots.candidate_manifest",
            "tool_version": TOOL_VERSION,
            "tool_sha256": _sha256_file(os.path.abspath(__file__)),
            "generator_identity": "operator",
        },
        "run": {
            "run_id": run_id,
            "anchor_public_identity": {
                "public_key": anchor_pub_hex,
                "key_id": ed25519.key_id(pub),
            },
        },
        "components": trees["components"],
        "package_root_files": trees["package_root_files"],
        "whole_tree": {
            "file_count": trees["whole_tree_file_count"],
            "tree_digest": trees["whole_tree_digest"],
        },
        "dependencies": deps,
        "persistence_configuration": {
            "engine": "SQLite (version pin in dependencies.sqlite)",
            "durability": {
                "journal_mode": "WAL",
                "synchronous": "FULL",
                "foreign_keys": "ON",
                "locking_mode": "EXCLUSIVE (writer connection)",
                "busy_timeout": 0,
                "wal_autocheckpoint": 1000,
            },
            "schema_digest": deps["sqlite"]["store_schema_digest"],
        },
        "configuration_identity": {
            "covcfg1_digest": fx.COVCFG1_DIGEST,
            "covcfg1_block_sha256": _sha256_bytes(
                fx.COVCFG1_TEXT.encode()),
            "signing_identity_ref":
                "signing-boundary-1.regular-key",
            "network_profile": "xrpl-testnet",
            "auth_profile": "real-1",
        },
        "policy_identity": {
            "policy_id": "policy-2",
            "policy_digest": fx.P_EX_3_DIGEST,
            "policy_block_sha256": _sha256_bytes(
                fx.P_EX_3_TEXT.encode()),
        },
        "signing_configuration_references": {
            "credential_ref": fx.CREDENTIAL_REF,
            "credential_block_digest": fx.COVCRED1_DIGEST,
            "authorized_public_key": fx.AUTHORIZED_PUBLIC_KEY,
            "note": "References only. No secret material appears "
                    "in this manifest (COV-EXE-01). The named "
                    "credential is a filed synthetic fixture, "
                    "reproducible from its labeled derivation "
                    "string; it is laboratory test material.",
        },
        "execution_environment": {
            "os": platform.platform(),
            "kernel": os.uname().release,
            "machine": os.uname().machine,
            "seccomp_profile_digest":
                seccomp_profile.profile_digest(),
            "launcher": "realprofile.boundary.launcher",
            "launcher_sha256": _sha256_file(os.path.join(
                REPO_ROOT, "realprofile", "boundary", "launcher.py")),
            "isolation": {
                "namespaces": ["mount", "network"],
                "root": "pivot_root onto tmpfs newroot; /usr "
                        "read-only; release tree copied to tmpfs "
                        "and remounted read-only; state directory "
                        "the only writable surface",
                "ipc": "anonymous pipes only, established by "
                       "the launcher",
                "environment": "allowlist-built; nothing "
                               "inherited",
                "syscall_filter": "seccomp-bpf, default "
                                  "ERRNO(EPERM), two-stage",
            },
        },
        "governing_specification": _governing_set(),
        "recovery_identity": {"operator_user": "covenant-operator"},
        "anchor_identity": {
            "public_key": anchor_pub_hex,
            "key_id": ed25519.key_id(pub),
            "run_id": run_id,
        },
    }
    return manifest


def manifest_digest(manifest: dict) -> str:
    return hashlib.sha256(records.canonical(manifest)).hexdigest()


def write_manifest(manifest: dict, out_path: str) -> str:
    """Write the manifest canonically; return its digest."""
    digest = manifest_digest(manifest)
    payload = records.canonical({**manifest, "manifest_digest": digest})
    fd = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
    try:
        written = os.write(fd, payload)
        if written != len(payload):
            raise RuntimeError("short write writing manifest")
        os.fsync(fd)
    finally:
        os.close(fd)
    from realprofile.trustroots import framing

    framing.fsync_dir(os.path.dirname(os.path.abspath(out_path)))
    return digest


def load_manifest(path: str) -> tuple[dict, str]:
    with open(path, "rb") as fh:
        doc = json.loads(fh.read())
    digest = doc.pop("manifest_digest")
    return doc, digest


def verify_tree(manifest: dict, root: str = REPO_ROOT) -> list[str]:
    """Recompute the component tree digests over the tree at
    `root` and return the list of mismatches (empty = the tree is
    the manifest's tree). This is the section 4.7 startup gate:
    a tree substituted after manifest verification mismatches
    here and must not execute under the manifest."""
    current = component_digests(root)
    problems: list[str] = []
    for name, bound in manifest["components"].items():
        got = current["components"][name]
        if got["tree_digest"] != bound["tree_digest"]:
            problems.append(
                f"component {name}: tree digest {got['tree_digest']} "
                f"!= manifest {bound['tree_digest']}")
            bound_files = {e["path"]: e["sha256"]
                           for e in bound["files"]}
            got_files = {e["path"]: e["sha256"]
                         for e in got["files"]}
            for path in sorted(set(bound_files) | set(got_files)):
                if bound_files.get(path) != got_files.get(path):
                    problems.append(
                        f"  file {path}: manifest "
                        f"{bound_files.get(path)} != tree "
                        f"{got_files.get(path)}")
    if current["whole_tree_digest"] != manifest["whole_tree"]["tree_digest"]:
        problems.append("whole-tree digest mismatch")
    if current["package_root_files"] != manifest["package_root_files"]:
        problems.append("package root files mismatch")
    return problems


def verify_manifest(path: str) -> tuple[bool, str, list[str]]:
    """Qualifier-style verification of a filed candidate manifest:
    recompute every bound value from the live tree, the live
    environment, and the book at origin/main, and compare. Returns
    (ok, digest, report lines). Nothing is repaired; a mismatch is
    reported as found."""
    doc, filed_digest = load_manifest(path)
    lines: list[str] = []
    ok = True

    def expect(label: str, bound, got) -> None:
        nonlocal ok
        good = bound == got
        ok = ok and good
        lines.append(f"{'OK ' if good else 'MISMATCH'} {label}")

    recomputed_digest = manifest_digest(doc)
    expect("manifest digest recomputes from the filed bytes",
           filed_digest, recomputed_digest)

    fresh = generate(doc["run"]["run_id"],
                     doc["run"]["anchor_public_identity"]["public_key"])
    expect("whole manifest regenerates identically from the "
           "committed tree + run binding", doc, fresh)
    problems = verify_tree(doc)
    expect("component tree digests recompute (verify_tree)",
           [], problems)
    for line in problems:
        lines.append(f"  {line}")
    return ok, filed_digest, lines


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="candidate_manifest")
    sub = parser.add_subparsers(dest="cmd", required=True)
    gen = sub.add_parser("generate")
    gen.add_argument("--run-id", required=True)
    gen.add_argument("--anchor-pub", required=True)
    gen.add_argument("--out")
    ver = sub.add_parser("verify")
    ver.add_argument("--manifest", required=True)
    vt = sub.add_parser("verify-tree")
    vt.add_argument("--manifest", required=True)
    vt.add_argument("--root", default=REPO_ROOT)
    args = parser.parse_args(argv)

    if args.cmd == "generate":
        man = generate(args.run_id, args.anchor_pub)
        if args.out:
            digest = write_manifest(man, args.out)
            print(f"manifest written: {args.out}")
        else:
            digest = manifest_digest(man)
        print(f"manifest_digest: {digest}")
        return 0
    if args.cmd == "verify":
        ok, digest, lines = verify_manifest(args.manifest)
        for line in lines:
            print(line)
        print(f"manifest_digest: {digest}")
        print("VERIFY:", "OK" if ok else "FAILED")
        return 0 if ok else 1
    if args.cmd == "verify-tree":
        doc, digest = load_manifest(args.manifest)
        problems = verify_tree(doc, args.root)
        for line in problems:
            print(line)
        print(f"manifest_digest: {digest}")
        print("TREE VERIFY:", "OK" if not problems else "REFUSED")
        return 0 if not problems else 1
    return 2


if __name__ == "__main__":
    sys.exit(main())
