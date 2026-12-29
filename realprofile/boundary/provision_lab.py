#!/usr/bin/env python3
"""Operator-side provisioning for the Covenant Stage 2 laboratory.

Idempotent. Creates the dedicated OS identities of identities.py and their
state directories (mode 0700, owned by the identity alone). Run as root by
the operator. Creates no key material and no candidate state content.

Usage: python3 -m realprofile.boundary.provision_lab [--check]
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
