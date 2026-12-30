"""Laboratory identity map for the Covenant Stage 2 real-profile candidate.

Milestone 2A artifact. Defines the dedicated OS identities of the accepted
design (addendum DR-04 sections 4.5-4.6, as corrected) and the laboratory
state layout. This module is data plus small helpers; it creates nothing.
Provisioning lives in provision_lab.py (an operator-side tool).

Design rule carried here: no identity shares another identity's writable
surface. Each state directory is owned by exactly one identity, mode 0700.
The floor log lives under the OPERATOR identity (closure package section
1.1), outside every governed component's writable surface and outside the
keeper's ordinary history store.
"""

from __future__ import annotations

import os

# STATE-ROOT REQUIREMENT (remediation round, 2026-12-29): a future
# candidate's bootstrap/genesis state MUST live under the
# persistent home volume (~/ or a path on it), never /var/lib or
# any ephemeral root-overlay path — the original Stage 2 genesis
# state under this path was lost when the VM's root overlay did
# not persist (see provision_lab.py).
#
# MOVE RECORDED (2026-12-29): LAB_ROOT moved from
# /var/lib/covenant-lab (the historical candidate's root, retained
# in git history at e89b6bc/a53cd43) to /home/hatch/covenant-lab
# for the remediation candidate's fresh bootstrap, under Mike's
# ruling of 2026-12-29 14:11 PT (fresh bootstrap steps 1-3, new
# run + anchor identity on the persistent root). /home/hatch is
# the persistent btrfs volume; /home/hatch itself carries
# others-execute (traverse-only, no listing) so the role
# identities can reach their mode-0700 state directories beneath
# it. The move is recorded in the Grimoire book at
# strategy/COVENANT-REMEDIATION1-BOOTSTRAP-STEPS123-RECORD-2026-12-29.md.
#
# MOVE RECORDED (2026-12-29, fresh-run candidate): LAB_ROOT moved
# from /home/hatch/covenant-lab to /home/hatch/covenant-lab-r3.
# The REMEDIATION-3 candidate (6f1a920, manifest b6e7f7e0) was
# approved by Mike ("gl on 3", 2026-12-29 19:37 PT) but its
# bootstrap has no per-candidate state area: executing it against
# the standing root would have appended a second genesis to the
# standing chain and replaced the standing continuity record
# (determination filed in the Grimoire book at f93f40e). Mike
# ruled the fresh-run shape (2026-12-29 19:54 PT): new root, new
# run, new anchor identity, new candidate manifest. The standing
# root /home/hatch/covenant-lab and its 6280960 genesis (chain
# 6a0b3e78) are NOT touched by this candidate; that as-found
# position remains Astra's open Q3-D matter.
LAB_ROOT = "/home/hatch/covenant-lab-r3"

# role name -> (unix user, purpose)
IDENTITIES = {
    "operator": (
        "covenant-operator",
        "Laboratory operator identity. Holds the bootstrap record, the "
        "manifest surface, the floor log (via the floor keeper), and the "
        "launcher's attestation/refusal records.",
    ),
    "launcher": (
        "covenant-launcher",
        "Identity reserved for the launcher artifact. In this laboratory "
        "the launcher process itself runs from the operator's root shell "
        "because process creation with setuid to the role identities "
        "requires privilege; the identity exists in the map and no "
        "component runs under it in 2A. Recorded as a limitation in the "
        "2A record.",
    ),
    "writer": (
        "covenant-writer",
        "Authority writer identity (milestone 2B). State directory exists; "
        "no 2A component runs under it.",
    ),
    "anchor": (
        "covenant-anchor",
        "Anchor keeper identity. Holds the anchor head log and the anchor "
        "key (mode 0600) and nothing else.",
    ),
    "custody": (
        "covenant-custody",
        "Custody identity. From milestone 2C the laboratory credential "
        "custody component runs under it, holding laboratory credential "
        "keys only; signer key material remains milestone 2E.",
    ),
    "signer": (
        "covenant-signer",
        "Offline signer identity (milestone 2E). In 2A the adversarial "
        "probe runs under this identity as an ordinary governed component.",
    ),
    "verifier": (
        "covenant-verifier",
        "Independent verifier identity. State directory exists; no 2A "
        "component runs under it.",
    ),
    # Milestone 2D additions: the codec component and the approval
    # tool each run under their own dedicated identity (the DR-04
    # rule generalizes: a component's surface is its own identity,
    # never another component's).
    "codec": (
        "covenant-codec",
        "Codec component identity (milestone 2D): serves the "
        "codec-only artifact behind the three-layer boundary. Holds "
        "no keys and no authority state.",
    ),
    "approver": (
        "covenant-approver",
        "Approval tool identity (milestone 2D): runs the COV-ATH-07 "
        "approval sequence and the display ceremony. Holds no keys; "
        "custody signs, the writer records.",
    ),
}

# The floor keeper runs under the operator identity (closure package 1.1).
ROLE_IDENTITY = {
    "anchor-keeper": "anchor",
    "floor-keeper": "operator",
    "writer": "writer",
    "custody": "custody",
    "codec": "codec",
    "approval-tool": "approver",
    "signer": "signer",
    "probe": "signer",
    "echo": "verifier",  # harness test role only; not a candidate component
}

STATE_SUBDIRS = {
    "operator": ["bootstrap", "manifests", "floor", "launcher"],
    "launcher": [],
    "writer": ["store"],
    "anchor": ["anchor"],
    "custody": ["custody"],
    "signer": ["signer"],
    "verifier": ["verifier"],
    "codec": ["codec"],
    "approver": ["approval"],
}


def state_dir(role_identity: str) -> str:
    """Absolute host path of an identity's state root."""
    user = IDENTITIES[role_identity][0]
    return os.path.join(LAB_ROOT, user)


def uid_of(role_identity: str) -> int:
    import pwd

    return pwd.getpwnam(IDENTITIES[role_identity][0]).pw_uid


def gid_of(role_identity: str) -> int:
    import grp

    user = IDENTITIES[role_identity][0]
    return grp.getgrnam(user).gr_gid
