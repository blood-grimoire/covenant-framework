"""Component entry shim — part of the launcher artifact, NOT role code.

The launcher execs: python3 -I -m realprofile.boundary.component_main <role>

This shim's first acts, before any role module is imported:
  1. install the stage-2 seccomp filter (seccomp_profile.load_stage2),
     which removes execve from the effective set;
  2. for custody roles, disable core dumps (RLIMIT_CORE = 0) and
     clear the dumpable flag (PR_SET_DUMPABLE = 0). The launcher
     also clears dumpable pre-exec, but on this kernel execve
     restores the flag to 1 across the exec (verified empirically
     in milestone 2C), so the effective clear is this shim's,
     post-exec, before any role code runs;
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
    "custody": "realprofile.custody.custody",
    "codec": "realprofile.txlayer.codec_component",
    "approval-tool": "realprofile.approval.tool_component",
    "signer": "realprofile.signer.signer",
    "probe": "realprofile.boundary.probe",
    "echo": "realprofile.boundary.echo_role",
}

# The Phase 1 synthetic provider must remain unloadable by the
# real-profile candidate (design D2-04 / D2-T14 family). The
# candidate's import graph excludes the Phase 1 tree — no candidate
# module imports it — and this shim additionally refuses the load
# itself: any import of the Phase 1 package, the synthetic
# providers, or the Phase 1 wire module from inside a candidate
# component raises ImportError. (The D2-T14 load-refusal test
# against the signer is milestone 2E's; the fact is kept true
# here, from milestone 2C.)
_SYNTHETIC_BLOCKED = {"synthetic_providers", "covenant", "wire"}


class _SyntheticBlocker:
    """A meta-path finder that refuses the Phase 1 tree."""

    def find_spec(self, fullname, path=None, target=None):
        if fullname.split(".")[0] in _SYNTHETIC_BLOCKED:
            raise ImportError(
                f"{fullname} is not loadable by the real-profile "
                "candidate")
        return None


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
        import ctypes
        import resource

        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        # PR_SET_DUMPABLE = 4. The launcher's pre-exec clear does
        # not survive execve on this kernel; this post-exec clear
        # is the effective one (see the module docstring).
        ctypes.CDLL(None, use_errno=True).prctl(4, 0, 0, 0, 0)

    leaked = [
        k
        for k in os.environ
        if any(m in k.upper() for m in FORBIDDEN_ENV_MARKERS)
        and not k.startswith("COV_")
    ]
    if leaked:
        sys.stderr.write(f"environment assertion failed: {leaked}\n")
        return 70

    sys.meta_path.insert(0, _SyntheticBlocker())

    import importlib

    module = importlib.import_module(ROLE_MODULES[role])
    ctx = Context(role)
    return module.run(ctx)


if __name__ == "__main__":
    sys.exit(main())
