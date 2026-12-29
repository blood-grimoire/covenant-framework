"""seccomp-bpf profiles for governed components (correction record
section 10: launcher-applied syscall filtering, default-deny, per-role
allowlists, outside the component's application logic).

Two stages, both installed by launcher-supplied code:

- Stage 1 is installed by the launcher's forked child BEFORE exec, so the
  filter already binds the process image the component starts from. It
  must still permit the single execve that starts the component and the
  interpreter's startup syscalls.
- Stage 2 is installed by the launcher-supplied component shim
  (component_main.py) as its first act, before any role code is
  imported. It removes execve (and process creation, already absent)
  from the effective set. Filters stack: the effective policy is the
  intersection, and neither stage can widen the other.

Default action for both stages: ERRNO(EPERM) -- the attempt is refused
and the component survives to report it, which is what the adversarial
probe battery needs. The expressly denied set of correction record
section 10 (socket family creation, connect/bind/listen/accept, clone /
fork / execve after start, ptrace, mount, unshare, setns) is denied by
ABSENCE from the allowlist, not by special-casing.
"""

from __future__ import annotations

import ctypes
import os

_libseccomp = ctypes.CDLL("libseccomp.so.2")
_libseccomp.seccomp_init.restype = ctypes.c_void_p
_libseccomp.seccomp_rule_add.restype = ctypes.c_int
_libseccomp.seccomp_load.restype = ctypes.c_int
_libseccomp.seccomp_release.restype = None

SCMP_ACT_ALLOW = 0x7FFF0000
SCMP_ACT_ERRNO_EPERM = 0x00050000 | 1  # SCMP_ACT_ERRNO(EPERM)

# x86-64 syscall numbers.
SYSCALLS = {
    "read": 0, "write": 1, "open": 2, "close": 3, "stat": 4, "fstat": 5,
    "lseek": 8, "mmap": 9, "mprotect": 10, "munmap": 11, "brk": 12,
    "rt_sigaction": 13, "rt_sigprocmask": 14, "rt_sigreturn": 15,
    "ioctl": 16, "pread64": 17, "pwrite64": 18, "access": 21, "pipe": 22,
    "select": 23,
    "sched_yield": 24, "dup": 32, "dup2": 33, "pause": 34, "nanosleep": 35,
    "getpid": 39, "alarm": 37, "getuid": 102, "getgid": 104, "getegid": 108,
    "gettid": 186, "sysinfo": 99, "uname": 63, "umask": 95,
    "getcwd": 79, "readlink": 85, "ftruncate": 77, "getdents64": 217,
    "fcntl": 72, "fsync": 74, "fdatasync": 75, "syncfs": 306,
    "openat": 257, "newfstatat": 262, "readlinkat": 267, "faccessat": 269,
    "pselect6": 270, "ppoll": 271, "set_robust_list": 273,
    "sched_getaffinity": 204, "getrandom": 318, "statx": 332,
    "arch_prctl": 158, "prlimit64": 302, "set_tid_address": 218,
    "futex": 202, "clock_gettime": 228, "clock_getres": 229,
    "exit": 60, "exit_group": 231, "tgkill": 234, "times": 100,
    "restart_syscall": 219, "epoll_create1": 291, "epoll_ctl": 233,
    "epoll_wait": 232, "eventfd2": 290, "dup3": 292, "pipe2": 293,
    "execve": 59, "wait4": 61, "kill": 62, "mkdir": 83, "rmdir": 84,
    "unlink": 87, "rename": 82, "link": 86, "symlink": 88, "chmod": 90,
    "fchmod": 91, "chown": 92, "fchown": 93, "lchown": 94, "truncate": 76,
    "madvise": 28, "mlock": 149, "getrlimit": 97, "setrlimit": 160,
    "prctl": 157, "getcpu": 309, "rseq": 334, "membarrier": 324,
    "clone3": 435, "openat2": 437, "faccessat2": 439, "getdents": 78,
    "lstat": 6, "poll": 7, "mremap": 25, "getsid": 124, "getpgid": 121,
    "setpgid": 154, "setsid": 112, "getppid": 110, "signalstack": 131,
    "sigaltstack": 131, "vfork": 58, "fork": 57, "clone": 56,
}

# Syscalls a Python 3.12 component needs from exec through steady state:
# interpreter startup (module loading), memory management, file I/O on
# paths inside its surface, synchronization, time, randomness, exit.
_BASE = [
    "read", "write", "open", "openat", "openat2", "close", "stat", "lstat",
    "fstat", "newfstatat", "statx", "lseek", "pread64", "mmap", "mprotect",
    "munmap", "brk", "mremap", "madvise", "arch_prctl", "set_tid_address",
    "set_robust_list", "rseq", "membarrier", "prlimit64", "futex",
    "clock_gettime", "clock_getres", "getrandom", "rt_sigaction",
    "rt_sigprocmask", "rt_sigreturn", "sigaltstack", "ioctl", "fcntl",
    "access", "faccessat", "faccessat2", "readlink", "readlinkat",
    "getcwd", "getdents64", "getdents", "dup", "dup2", "dup3", "fsync",
    "fdatasync", "syncfs", "ftruncate", "truncate", "getpid", "gettid",
    "getuid", "getegid", "getgid", "sysinfo", "uname", "sched_yield",
    "sched_getaffinity", "getcpu", "times", "getsid", "getpgid", "getppid",
    "pause", "nanosleep", "select", "pselect6", "ppoll", "poll",
    "epoll_create1", "epoll_ctl", "epoll_wait", "eventfd2", "exit",
    "exit_group", "restart_syscall", "prctl", "getrlimit", "umask",
    "mkdir", "rmdir", "unlink", "rename", "link", "symlink", "chmod",
    "fchmod",
]

# Stage 1 additionally permits the one execve that starts the component.
STAGE1_ALLOW = sorted(set(_BASE) | {"execve"})
# Stage 2 removes execve. Process creation (clone/fork/vfork/clone3),
# every socket-family call, ptrace, mount/umount, unshare, setns and
# pivot_root are absent from BOTH stages: denied by absence.
STAGE2_ALLOW = sorted(set(_BASE))

# Per-role additions, applied at BOTH stages: seccomp filters stack
# and the most restrictive action wins, so a syscall allowed only at
# stage 2 would still be denied by the stage-1 filter. The authority
# writer's store engine (SQLite's unix VFS) writes at offsets through
# pwrite64; no other role needs it, so it is granted to the writer
# role only.
ROLE_EXTRA = {"writer": ["pwrite64"]}

# Roles whose processes hold key material clear the dumpable flag and
# disable core dumps (addendum section 4.5 custody controls).
CUSTODY_ROLES = {"anchor-keeper", "floor-keeper", "custody", "signer"}


def _load(allow_names: list[str]) -> None:
    ctx = _libseccomp.seccomp_init(SCMP_ACT_ERRNO_EPERM)
    if not ctx:
        raise RuntimeError("seccomp_init failed")
    try:
        for name in allow_names:
            nr = SYSCALLS[name]
            rc = _libseccomp.seccomp_rule_add(
                ctypes.c_void_p(ctx), SCMP_ACT_ALLOW, nr, 0
            )
            if rc != 0:
                raise RuntimeError(f"seccomp_rule_add({name}) -> {rc}")
        rc = _libseccomp.seccomp_load(ctypes.c_void_p(ctx))
        if rc != 0:
            raise RuntimeError(f"seccomp_load -> {rc}")
    finally:
        _libseccomp.seccomp_release(ctypes.c_void_p(ctx))


def load_stage1(role: str | None = None) -> None:
    """Install the pre-exec filter. Called by the launcher's forked child."""
    allow = sorted(set(STAGE1_ALLOW) | set(ROLE_EXTRA.get(role or "", [])))
    _load(allow)


def load_stage2(role: str | None = None) -> None:
    """Install the post-start filter. Called by the component shim first."""
    allow = sorted(set(STAGE2_ALLOW) | set(ROLE_EXTRA.get(role or "", [])))
    _load(allow)


def profile_digest() -> str:
    """Digest of the effective profile definition, for the manifest."""
    import hashlib

    extras = "|".join(
        f"{role}:{','.join(sorted(names))}"
        for role, names in sorted(ROLE_EXTRA.items())
    )
    payload = (
        "S1:" + ",".join(STAGE1_ALLOW) + "|S2:" + ",".join(STAGE2_ALLOW)
        + "|X:" + extras
    )
    return hashlib.sha256(payload.encode()).hexdigest()
