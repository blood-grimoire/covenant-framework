#!/usr/bin/env python3
"""Operator-side provisioning for the Covenant Stage 2 laboratory.

Idempotent. Creates the dedicated OS identities of identities.py and their
state directories (mode 0700, owned by the identity alone). Run as root by
the operator. Creates no key material and no candidate state content.

Usage: python3 -m realprofile.boundary.provision_lab [--check]

STATE-ROOT REQUIREMENT (remediation round, 2026-12-29 — recorded
after the loss of the original Stage 2 genesis state): any future
candidate bootstrap/genesis state MUST be provisioned under the
persistent home volume (~/ or a path on it), never under /var/lib
or any other ephemeral root-overlay path. The original Stage 2
laboratory tree lived under /var/lib/covenant-lab on a VM whose
root overlay did not persist; the anchor log, floor log and
continuity record originals were lost with it, and only the filed
genesis record (book d59f170) survives as evidence. A state root
that does not persist makes the as-found genesis examination
(Q3-D) impossible for the next qualification environment. When
this provisioning is next run for a candidate, LAB_ROOT in
identities.py must first be moved onto the persistent home volume
and the move recorded; do not provision a new candidate's state
under an ephemeral path.
"""

from __future__ import annotations

import os
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from realprofile.boundary import identities


def ensure_user(user: str) -> None:
    try:
        import pwd

        pwd.getpwnam(user)
        return
    except KeyError:
        pass
    subprocess.run(
        [
            "useradd",
            "--system",
            "--no-create-home",
            "--shell",
            "/usr/sbin/nologin",
            user,
        ],
        check=True,
    )


def provision(check_only: bool = False) -> list[str]:
    actions: list[str] = []
    if not check_only:
        os.makedirs(identities.LAB_ROOT, mode=0o755, exist_ok=True)
    for role, (user, _purpose) in identities.IDENTITIES.items():
        if not check_only:
            ensure_user(user)
        uid = identities.uid_of(role)
        gid = identities.gid_of(role)
        root = identities.state_dir(role)
        if not check_only:
            os.makedirs(root, mode=0o700, exist_ok=True)
            os.chown(root, uid, gid)
            os.chmod(root, 0o700)
            for sub in identities.STATE_SUBDIRS[role]:
                path = os.path.join(root, sub)
                os.makedirs(path, mode=0o700, exist_ok=True)
                os.chown(path, uid, gid)
                os.chmod(path, 0o700)
        actions.append(f"{user} uid={uid} root={root}")
    return actions


if __name__ == "__main__":
    for line in provision(check_only="--check" in sys.argv):
        print(line)
