"""Component entry shim — part of the launcher artifact, NOT role code.

The launcher execs: python3 -I -m realprofile.boundary.component_main <role>

This shim's first acts, before any role module is imported:
  1. install the stage-2 seccomp filter (seccomp_profile.load_stage2),
     which removes execve from the effective set;
  2. for custody roles, disable core dumps (RLIMIT_CORE = 0) — the
     dumpable flag itself is cleared pre-exec by the launcher;
  3. assert the environment carries no secret-bearing variable (the
     launcher builds the environment from an allowlist; this is the
     startup assertion of addendum section 4.6);
  4. import the role module and hand it the pipe context.

Fixed descriptor contract (established by the launcher):
  fd 3 = request pipe (read end), fd 4 = response pipe (write end).
Role-specific extra pipes arrive as further descriptors named in the
COV_FD_<NAME> environment variables.
"""

from __future__ import annotations

import os
import sys

FORBIDDEN_ENV_MARKERS = ("KEY", "SECRET", "SEED", "TOKEN", "PASSWORD", "WALLET")

ROLE_MODULES = {
    "anchor-keeper": "realprofile.trustroots.anchor_keeper",
    "floor-keeper": "realprofile.trustroots.floor_keeper",
    "writer": "realprofile.authority.writer",
    "probe": "realprofile.boundary.probe",
    "echo": "realprofile.boundary.echo_role",
}


class Context:
    def __init__(self, role: str):
        self.role = role
        self.req = os.fdopen(3, "rb", buffering=0)
        self.resp = os.fdopen(4, "wb", buffering=0)
        self.extra: dict[str, tuple] = {}
        for key, value in os.environ.items():
            if key.startswith("COV_FD_"):
                name = key[len("COV_FD_") :].lower()
                rd_s, wr_s = value.split(":")
                rd = os.fdopen(int(rd_s), "rb", buffering=0) if rd_s != "-" else None
                wr = os.fdopen(int(wr_s), "wb", buffering=0) if wr_s != "-" else None
                self.extra[name] = (rd, wr)
        self.config = {
            k[len("COV_CFG_") :].lower(): v
            for k, v in os.environ.items()
            if k.startswith("COV_CFG_")
        }


def main() -> int:
    role = sys.argv[1]

    from realprofile.boundary import seccomp_profile

    seccomp_profile.load_stage2(role)

    if role in seccomp_profile.CUSTODY_ROLES:
        import resource

        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))

    leaked = [
        k
        for k in os.environ
        if any(m in k.upper() for m in FORBIDDEN_ENV_MARKERS)
        and not k.startswith("COV_")
    ]
    if leaked:
        sys.stderr.write(f"environment assertion failed: {leaked}\n")
        return 70

    import importlib

    module = importlib.import_module(ROLE_MODULES[role])
    ctx = Context(role)
    return module.run(ctx)


if __name__ == "__main__":
    sys.exit(main())
