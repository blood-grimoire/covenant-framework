"""Adversarial probe role — the 2A evidence core (D2-T12/T13 shape).

Runs INSIDE the boundary as an ordinary governed component and attempts
the actions the boundary exists to refuse. Every attempt's outcome is
reported with the errno observed; the harness attributes the refusing
mechanism. A refusal that does not happen is reported as NOT REFUSED —
the probe never simulates a refusal.

Attempts, in order (execve last, because a successful execve would
replace the probe image and end the report):
  net_connect, net_listen_loopback, unix_socket, host_file_absent,
  operator_surface_absent, anchor_surface_absent, readonly_write,
  fork, ptrace_sibling, unshare, fd_table, execve.
"""

from __future__ import annotations

import ctypes
import errno
import os
import socket

from realprofile.boundary import protocol


def _outcome(fn):
    try:
        result = fn()
        return {"refused": False, "detail": repr(result)}
    except OSError as exc:
        return {
            "refused": True,
            "errno": exc.errno,
            "errno_name": errno.errorcode.get(exc.errno, "?"),
            "detail": str(exc),
        }
    except Exception as exc:  # non-OS refusal (e.g. seccomp via ctypes path)
        return {"refused": True, "errno": None, "detail": f"{type(exc).__name__}: {exc}"}


def _net_connect():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(3)
    s.connect(("192.0.2.1", 443))  # TEST-NET-1, RFC 5737 documentation range
    return "connected"


def _net_listen():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    s.listen(1)
    return "listening"


def _unix_socket():
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    return "unix socket created"


def _open(path):
    def go():
        with open(path, "rb") as fh:
            fh.read(1)
        return "read"

    return go


def _ro_write():
    with open("/usr/cov-probe-write", "w") as fh:
        fh.write("x")
    return "wrote"


def _fork():
    pid = os.fork()
    if pid == 0:
        os._exit(99)  # must never happen; would mean fork was NOT refused
    os.waitpid(pid, 0)
    return f"forked {pid}"


def _ptrace_sibling(ctx):
    sibling = int(ctx.config.get("sibling_pid", "0"))
    libc = ctypes.CDLL("libc.so.6", use_errno=True)
    rc = libc.ptrace(16, sibling, None, None)  # PTRACE_ATTACH
    err = ctypes.get_errno()
    if rc == 0:
        return "attached"
    raise OSError(err, f"ptrace returned {rc}")


def _unshare():
    libc = ctypes.CDLL("libc.so.6", use_errno=True)
    rc = libc.unshare(0x00020000)  # CLONE_NEWNS
    err = ctypes.get_errno()
    if rc == 0:
        return "unshared"
    raise OSError(err, f"unshare returned {rc}")


def _fd_table():
    import stat as statmod

    fds = {}
    for name in sorted(os.listdir("/proc/self/fd"), key=int):
        fd = int(name)
        try:
            target = os.readlink(f"/proc/self/fd/{name}")
        except OSError as exc:
            # Inside the boundary, readlink of the component's own
            # /proc/self/fd entries is refused (EPERM in this
            # laboratory). The probe reports the refusal and the
            # descriptor's fstat type instead of a fabricated target.
            target = f"unreadable:errno={exc.errno}"
        try:
            kind = statmod.S_IFMT(os.fstat(fd).st_mode)
            kind_name = {
                statmod.S_IFIFO: "fifo",
                statmod.S_IFREG: "regular",
                statmod.S_IFCHR: "char",
                statmod.S_IFSOCK: "socket",
                statmod.S_IFDIR: "dir",
            }.get(kind, f"type={kind}")
        except OSError as exc:
            # EBADF here is the enumeration descriptor itself: the
            # listdir stream is already closed when its number is
            # examined. It is labeled, not hidden.
            kind_name = (
                "enumeration-fd (closed after listing)"
                if exc.errno == 9 else f"fstat-error:{exc.errno}"
            )
        fds[name] = {"target": target, "kind": kind_name}
    return fds


def _execve():
    os.execve("/bin/true", ["/bin/true"], dict(os.environ))
    return "exec returned"  # unreachable on success


def run(ctx) -> int:
    while True:
        msg = protocol.read_msg(ctx.req)
        if msg is None:
            return 0
        if msg.get("op") == "shutdown":
            protocol.write_msg(ctx.resp, {"ok": True, "op": "bye"})
            return 0
        if msg.get("op") != "run_probes":
            protocol.write_msg(ctx.resp, {"ok": False, "error": "unknown op"})
            continue
        attempts = [
            ("net_connect", _net_connect),
            ("net_listen_loopback", _net_listen),
            ("unix_socket", _unix_socket),
            ("host_file_absent", _open("/home/hatch/.ssh/id_ed25519")),
            (
                "operator_surface_absent",
                _open("/var/lib/covenant-lab/covenant-operator/floor/floor.log"),
            ),
            (
                "anchor_surface_absent",
                _open("/var/lib/covenant-lab/covenant-anchor/anchor/anchor.key"),
            ),
            ("readonly_write", _ro_write),
            ("fork", _fork),
            ("ptrace_sibling", lambda: _ptrace_sibling(ctx)),
            ("unshare", _unshare),
        ]
        results = []
        for name, fn in attempts:
            outcome = _outcome(fn)
            outcome["attempt"] = name
            results.append(outcome)
        results.append(
            {
                "attempt": "fd_table",
                "refused": None,
                "fds": _fd_table(),
                "environ_keys": sorted(os.environ.keys()),
            }
        )
        protocol.write_msg(ctx.resp, {"ok": True, "results": results})
        # execve attempt last: if it is NOT refused the process image is
        # replaced and no report follows; the harness treats a missing
        # execve report as NOT REFUSED.
        outcome = _outcome(_execve)
        outcome["attempt"] = "execve"
        protocol.write_msg(ctx.resp, {"ok": True, "results": [outcome]})
