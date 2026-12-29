#!/usr/bin/env python3
"""Construction tool for the codec-only artifact (milestone 2D).

OPERATOR-SIDE BUILD TOOL — runs in the acquisition environment,
never inside a governed component. It constructs the codec-only
artifact exactly per correction record section 9.2 (DR4-F01,
option 1, adopted on evidence):

1. Obtain the pinned wheels by digest and verify each digest
   before extraction. The wheels are the only sources.
2. Compute the AST-level import closure of the two codec entry
   points (xrpl.core.binarycodec, xrpl.core.addresscodec),
   following every import including deferred function-level
   imports and the parent-package initializer chain, with the
   four eager initializers treated as leaves (their imports are
   not followed: those initializers are replaced, step 4).
3. Copy the closure's files byte-identically from the wheel —
   every closure module except the four initializers — plus
   definitions.json and the wheel's LICENSE. No codec module is
   edited, patched, copied by hand, or reimplemented: the file
   set is selected, never authored.
4. Write the four package initializers as artifact-local files:
   minimal initializers whose entire content states that the
   artifact is codec-only and imports nothing. They are the
   construction's only authored content and are enumerated in
   the manifest as artifact-local, not upstream.
5. Carry base58 (2.1.1) and typing_extensions (4.16.0) — the
   closure's only third-party imports, versions inside the
   pinned package's declared ranges — as separately pinned,
   separately digested manifest entries.
6. Emit the construction manifest: the wheel digests, the
   per-file digests of every copied file, the four initializers'
   digests, the definitions.json digest (the definitions
   revision, in digest form), the dependency entries, and the
   whole-tree digest. Construction is deterministic — a fixed
   file set, fixed contents, no embedded timestamps — so
   re-running this tool on the pinned wheels yields a
   byte-identical tree.

Usage (operator shell, repository root):
    python3 -m realprofile.txlayer.build_codec_artifact \
        --wheels DIR --out DIR [--check]

--check rebuilds into a temporary directory and compares the
whole-tree digest and every per-file digest against the
manifest of the artifact at --out, without modifying it.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
import shutil
import sys
import tempfile
import zipfile

# Pinned sources. The xrpl-py digest is correction record section
# 9.1's, measured on the artifact the design assessment examined.
# The base58 / typing_extensions digests were measured at
# acquisition time in milestone 2D (PyPI, via pip download) and
# are pinned here so any later acquisition is verified against
# them before use.
PINNED_WHEELS = {
    "xrpl_py-5.2.2-py3-none-any.whl": {
        "sha256": "6f280e48d11a56b0789b95c5c5b1296232d6f2a1e6b6e0838af"
                  "bfd5e6a53968b",
        "bytes": 353060,
    },
    "base58-2.1.1-py3-none-any.whl": {
        "sha256": "11a36f4d3ce51dfc1043f3218591ac4eb1ceb172919cebe"
                  "05b52a5bcc8d245c2",
        "bytes": 5621,
    },
    "typing_extensions-4.16.0-py3-none-any.whl": {
        "sha256": "481caa481374e813c1b176ada14e97f1f67a4539ce9cfeb"
                  "3f350d78d6370c2e8",
        "bytes": 45571,
    },
}

ENTRY_POINTS = ["xrpl.core.binarycodec", "xrpl.core.addresscodec"]

# The four eager initializers (correction record section 9.1):
# the points where the full package pulls in its clients, wallet,
# transaction and ledger subpackages. In the artifact they are
# replaced by artifact-local minimal files (section 9.2 step 3).
REPLACED_INITIALIZERS = {
    "xrpl": "xrpl/__init__.py",
    "xrpl.core": "xrpl/core/__init__.py",
    "xrpl.models": "xrpl/models/__init__.py",
    "xrpl.utils": "xrpl/utils/__init__.py",
}

INITIALIZER_TEXT = '''"""Codec-only artifact initializer - ARTIFACT-LOCAL, NOT UPSTREAM.

This file is authored content of the Covenant codec-only artifact
construction (correction record section 9.2, step 3). The upstream
initializer at this position in the pinned xrpl-py 5.2.2 wheel
imports the full SDK surface - network clients, wallet,
transaction and ledger subpackages - and is replaced in this
artifact by this minimal file. It imports nothing and defines
nothing. The artifact is codec-only: no network client, wallet,
keypair, or transaction subpackage exists in this tree.
"""
'''

DEFINITIONS_REL = "xrpl/core/binarycodec/definitions/definitions.json"


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _verify_wheel(path: str, pin: dict) -> bytes:
    with open(path, "rb") as fh:
        data = fh.read()
    if len(data) != pin["bytes"]:
        raise SystemExit(
            f"{os.path.basename(path)}: {len(data)} bytes, "
            f"pinned {pin['bytes']} - refusing")
    digest = _sha256(data)
    if digest != pin["sha256"]:
        raise SystemExit(
            f"{os.path.basename(path)}: sha256 {digest}, "
            f"pinned {pin['sha256']} - refusing")
    return data


def _module_path(root: str, mod: str) -> str | None:
    parts = mod.split(".")
    candidate = os.path.join(root, *parts) + ".py"
    if os.path.exists(candidate):
        return candidate
    candidate = os.path.join(root, *parts, "__init__.py")
    if os.path.exists(candidate):
        return candidate
    return None


def _imports_of(root: str, mod: str) -> set[str]:
    if mod in REPLACED_INITIALIZERS:
        return set()
    path = _module_path(root, mod)
    if path is None:
        return set()
    with open(path, "rb") as fh:
        tree = ast.parse(fh.read(), filename=path)
    out: set[str] = set()
    is_init = path.endswith("__init__.py")
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                out.add(alias.name)
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                pkg = mod if is_init else mod.rpartition(".")[0]
                base = pkg.split(".")
                if node.level > 1:
                    base = base[: -(node.level - 1)]
                prefix = ".".join(base)
                if node.module:
                    out.add(prefix + "." + node.module)
                    for alias in node.names:
                        out.add(prefix + "." + node.module + "." + alias.name)
                else:
                    for alias in node.names:
                        out.add(prefix + "." + alias.name)
            else:
                out.add(node.module)
                for alias in node.names:
                    out.add(node.module + "." + alias.name)
    return out


def compute_closure(root: str) -> tuple[list[str], list[str]]:
    """The static dependency closure of the entry points.
    Returns (module names, external third-party top-level names)."""
    seen: set[str] = set()
    external: set[str] = set()
    stack = list(ENTRY_POINTS)
    for entry in ENTRY_POINTS:
        parts = entry.split(".")
        for i in range(1, len(parts)):
            stack.append(".".join(parts[:i]))
    while stack:
        mod = stack.pop()
        if mod in seen or _module_path(root, mod) is None:
            continue
        seen.add(mod)
        for imp in _imports_of(root, mod):
            top = imp.split(".")[0]
            if top == "xrpl":
                parts = imp.split(".")
                for i in range(len(parts), 0, -1):
                    cand = ".".join(parts[:i])
                    if _module_path(root, cand):
                        if cand not in seen:
                            stack.append(cand)
                        break
                for i in range(1, len(parts)):
                    stack.append(".".join(parts[:i]))
            elif top not in sys.stdlib_module_names:
                external.add(top)
    return sorted(seen), sorted(external)


def construct(wheels_dir: str, out_dir: str) -> dict:
    wheel_bytes = {}
    for name, pin in PINNED_WHEELS.items():
        wheel_bytes[name] = _verify_wheel(
            os.path.join(wheels_dir, name), pin)

    tmp = tempfile.mkdtemp(prefix="covcodec-build-")
    try:
        src = os.path.join(tmp, "xrpl-wheel")
        with zipfile.ZipFile(os.path.join(
                wheels_dir, "xrpl_py-5.2.2-py3-none-any.whl")) as zf:
            zf.extractall(src)

        modules, external = compute_closure(src)
        if external != ["base58", "typing_extensions"]:
            raise SystemExit(
                f"external closure is {external}, expected exactly "
                "['base58', 'typing_extensions'] - refusing")

        files: list[dict] = []

        def emit(rel: str, data: bytes, origin: str) -> None:
            dest = os.path.join(out_dir, rel)
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            with open(dest, "wb") as fh:
                fh.write(data)
            files.append({
                "path": rel, "sha256": _sha256(data),
                "bytes": len(data), "origin": origin,
            })

        # Step 2: the verbatim copies (every closure module except
        # the four replaced initializers), byte-identical.
        for mod in modules:
            rel = os.path.relpath(_module_path(src, mod), src)
            if mod in REPLACED_INITIALIZERS:
                continue
            with open(os.path.join(src, rel), "rb") as fh:
                emit(rel.replace(os.sep, "/"), fh.read(),
                     "upstream-verbatim")
        # definitions.json (a closure data file) and the LICENSE.
        with open(os.path.join(src, DEFINITIONS_REL), "rb") as fh:
            emit(DEFINITIONS_REL, fh.read(), "upstream-verbatim")
        with open(os.path.join(src, "LICENSE"), "rb") as fh:
            emit("LICENSE", fh.read(), "upstream-verbatim")
        # Step 3: the four artifact-local initializers.
        for mod, rel in sorted(REPLACED_INITIALIZERS.items()):
            emit(rel, INITIALIZER_TEXT.encode(),
                 "artifact-local-initializer")
        # Step 4: the two dependency entries, from their own
        # pinned wheels, under vendor/.
        dep_files = {
            "base58-2.1.1-py3-none-any.whl": [
                ("base58/__init__.py", "vendor/base58/__init__.py"),
            ],
            "typing_extensions-4.16.0-py3-none-any.whl": [
                ("typing_extensions.py", "vendor/typing_extensions.py"),
            ],
        }
        dependencies = []
        for wheel_name, members in dep_files.items():
            with zipfile.ZipFile(
                    os.path.join(wheels_dir, wheel_name)) as zf:
                names = set(zf.namelist())
                for member, rel in members:
                    if member not in names:
                        raise SystemExit(
                            f"{wheel_name}: member {member} missing")
                    data = zf.read(member)
                    emit(rel, data, f"dependency:{wheel_name}")
            dependencies.append({
                "wheel": wheel_name,
                "sha256": PINNED_WHEELS[wheel_name]["sha256"],
                "bytes": PINNED_WHEELS[wheel_name]["bytes"],
                "files": [rel for _, rel in members],
            })

        files.sort(key=lambda f: f["path"])
        tree_lines = "".join(
            f"{f['path']}\x00{f['sha256']}\n" for f in files)
        definitions = next(
            f for f in files if f["path"] == DEFINITIONS_REL)
        manifest = {
            "artifact": "covenant-codec-only-artifact",
            "construction": "correction record section 9.2 (DR4-F01 "
                            "option 1)",
            "source_wheel": {
                "name": "xrpl_py-5.2.2-py3-none-any.whl",
                "sha256": PINNED_WHEELS[
                    "xrpl_py-5.2.2-py3-none-any.whl"]["sha256"],
                "bytes": PINNED_WHEELS[
                    "xrpl_py-5.2.2-py3-none-any.whl"]["bytes"],
            },
            "closure_modules": modules,
            "closure_module_count": len(modules),
            "external_closure": external,
            "definitions": {
                "path": DEFINITIONS_REL,
                "sha256": definitions["sha256"],
                "bytes": definitions["bytes"],
            },
            "replaced_initializers": sorted(
                REPLACED_INITIALIZERS.values()),
            "dependencies": dependencies,
            "files": files,
            "file_count": len(files),
            "total_bytes": sum(f["bytes"] for f in files),
            "tree_digest": _sha256(tree_lines.encode()),
        }
        with open(os.path.join(out_dir, "construction-manifest.json"),
                  "w") as fh:
            json.dump(manifest, fh, indent=1, sort_keys=True)
            fh.write("\n")
        return manifest
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--wheels", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--check", action="store_true",
                    help="rebuild to a temp dir and compare digests "
                         "with the artifact at --out")
    args = ap.parse_args()
    if args.check:
        with open(os.path.join(
                args.out, "construction-manifest.json")) as fh:
            filed = json.load(fh)
        tmp = tempfile.mkdtemp(prefix="covcodec-check-")
        try:
            rebuilt = construct(args.wheels, tmp)
        finally:
            pass
        ok = rebuilt["tree_digest"] == filed["tree_digest"] \
            and rebuilt["files"] == filed["files"]
        print(f"tree_digest filed={filed['tree_digest']}")
        print(f"tree_digest rebuilt={rebuilt['tree_digest']}")
        print("CHECK:", "IDENTICAL" if ok else "MISMATCH")
        shutil.rmtree(tmp, ignore_errors=True)
        return 0 if ok else 1
    if os.path.exists(args.out):
        raise SystemExit(f"{args.out} already exists - refusing to "
                         "overwrite an artifact tree")
    os.makedirs(args.out)
    manifest = construct(args.wheels, args.out)
    print(f"constructed: {manifest['file_count']} files, "
          f"{manifest['total_bytes']} bytes")
    print(f"closure modules: {manifest['closure_module_count']}")
    print(f"tree_digest: {manifest['tree_digest']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
