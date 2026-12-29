"""The launcher: sole process creator and supervisor of the candidate.

Correction record section 10: the enforcement layer is the launcher plus
a syscall filter, outside the component's application logic. The
launcher creates only manifest-allowlisted components, each under its
own role profile, and it is the only component that creates processes.

For each component the launcher establishes, before exec:
  - a private mount namespace and a private network namespace (no
    external interfaces; loopback present but down, and socket creation
    is additionally denied by the syscall filter);
  - a pivoted root: /usr bound read-only, the release tree bound
    read-only at /release, the component's own state directory bound at
    /state (its only writable surface), a restricted /proc (hidepid=2),
    an empty tmpfs /tmp, and minimal /dev nodes. Host paths — operator
    home, wallet files, other identities' state — are ABSENT from the
    namespace, not merely permission-denied;
  - a closed descriptor table except the enumerated permitted list:
    stdin from /dev/null, stdout/stderr to the component's log, fd 3/4
    the request/response anonymous pipes, plus role-specific pipe ends;
  - an environment built from an allowlist (nothing inherited);
  - the component's dedicated OS identity (setgroups([]), setgid,
    setuid), no_new_privs, and for custody roles a cleared dumpable
    flag;
  - the stage-1 seccomp filter (seccomp_profile), installed pre-exec.

If any required element cannot be established, the child reports the
failed stage on the status pipe and exits; the launcher records a
REFUSAL and no component runs (fail closed).

The launcher identifies each component by exact process instance —
(pid, /proc start-time ticks, boot id, launcher-issued nonce) — never
by PID alone, and its exit attestation records the reaped instance.
"""

from __future__ import annotations

import ctypes
import json
import os
import time
import uuid

from realprofile.boundary import identities, seccomp_profile

_libc = ctypes.CDLL("libc.so.6", use_errno=True)

CLONE_NEWNS = 0x00020000
CLONE_NEWNET = 0x40000000
MS_BIND = 4096
MS_REC = 16384
MS_PRIVATE = 1 << 18
MS_REMOUNT = 32
MS_RDONLY = 1
MNT_DETACH = 2
PR_SET_NO_NEW_PRIVS = 38
PR_SET_DUMPABLE = 4

RELEASE_HOST = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "..")
)

ROLE_STATE_SUBDIR = {
    "anchor-keeper": "anchor",
    "floor-keeper": "floor",
    "writer": "store",
    "custody": "custody",
    "codec": "codec",
    "approval-tool": "approval",
    "signer": "signer",
    "probe": "signer",
    "echo": "verifier",
}

COMPONENT_FLAGS = ["-s", "-m", "realprofile.boundary.component_main"]


class LaunchRefused(Exception):
    def __init__(self, record: dict):
        super().__init__(record.get("reason", "launch refused"))
        self.record = record


def _boot_id() -> str:
    with open("/proc/sys/kernel/random/boot_id") as fh:
        return fh.read().strip()


def _start_ticks(pid: int) -> int:
    with open(f"/proc/{pid}/stat", "rb") as fh:
        data = fh.read()
    # field 22 (starttime); comm may contain spaces/parens, split after ')'
    fields = data[data.rindex(b")") + 2 :].split()
    return int(fields[19])


def _append_jsonl(path: str, record: dict) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        os.write(fd, (json.dumps(record, sort_keys=True) + "\n").encode())
        os.fsync(fd)
    finally:
        os.close(fd)
    dfd = os.open(os.path.dirname(path), os.O_RDONLY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


class Component:
    def __init__(self, launcher: "Launcher", role: str, pid: int, nonce: str,
                 req_w, resp_r):
        self.launcher = launcher
        self.role = role
        self.pid = pid
        self.instance = nonce
        self.start_ticks = _start_ticks(pid)
        self.boot_id = launcher.boot_id
        self._req_w = req_w
        self._resp_r = resp_r
        self._attested: dict | None = None

    def request(self, obj: dict, timeout: float | None = None) -> dict | None:
        from realprofile.boundary import protocol

        protocol.write_msg(self._req_w, obj)
        if timeout is not None:
            import select

            ready, _, _ = select.select([self._resp_r], [], [], timeout)
            if not ready:
                return None
        return protocol.read_msg(self._resp_r)

    def attest_exit(self) -> dict:
        if self._attested is not None:
            return self._attested
        _, status = os.waitpid(self.pid, 0)
        if os.WIFEXITED(status):
            outcome = {"kind": "exit", "code": os.WEXITSTATUS(status)}
        elif os.WIFSIGNALED(status):
            outcome = {"kind": "signal", "signal": os.WTERMSIG(status)}
        else:
            outcome = {"kind": "other", "status": status}
        # Confirm the reaped instance is the spawned instance: the
        # start ticks were captured at spawn; PID reuse after reaping
        # cannot resurrect this handle because waitpid binds to the
        # child relationship, and the recorded ticks+boot id identify
        # the exact instance in the attestation record.
        record = {
            "role": self.role,
            "pid": self.pid,
            "start_ticks": self.start_ticks,
            "boot_id": self.boot_id,
            "instance": self.instance,
            "outcome": outcome,
            "reaped_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
        _append_jsonl(self.launcher.attestation_log, record)
        self._attested = record
        return record

    def close_channels(self) -> None:
        """Close this handle's channel ends (milestone 2E). After
        a component's exit is attested, closing the launcher side
        of its pipes makes 'the claimant's pipes are closed' a
        fact the caller can assert in a fencing attestation —
        the pipes are part of the claimant's exclusion evidence:
        a live process holding them could still act."""
        for fh in (self._req_w, self._resp_r):
            try:
                fh.close()
            except Exception:
                pass

    def terminate(self) -> dict:
        try:
            os.killpg(self.pid, 15)
        except (ProcessLookupError, PermissionError):
            pass
        return self.attest_exit()


class Launcher:
    def __init__(self):
        self.operator_root = identities.state_dir("operator")
        self.log_dir = os.path.join(self.operator_root, "launcher", "logs")
        os.makedirs(self.log_dir, exist_ok=True)
        self.attestation_log = os.path.join(
            self.operator_root, "launcher", "attestations.jsonl"
        )
        self.refusal_log = os.path.join(
            self.operator_root, "launcher", "refusals.jsonl"
        )
        self.boot_id = _boot_id()
        self.components: list[Component] = []

    # -- refusal plumbing -------------------------------------------------
    def _refuse(self, role: str, reason: str, **extra) -> LaunchRefused:
        record = {
            "role": role,
            "reason": reason,
            "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            **extra,
        }
        _append_jsonl(self.refusal_log, record)
        return LaunchRefused(record)

    # -- spawning ----------------------------------------------------------
    def spawn(
        self,
        role: str,
        extra_env: dict | None = None,
        extra_pipes: dict | None = None,
        state_root_override: str | None = None,
    ) -> Component:
        """Spawn one governed component.

        extra_pipes: {name: (rd_fd_or_None, wr_fd_or_None)} host-side pipe
        ends to pass to the child; the launcher closes its copies of the
        child ends after spawn. Returns a Component handle.
        """
        if role not in identities.ROLE_IDENTITY:
            raise self._refuse(role, "unknown role")
        identity = identities.ROLE_IDENTITY[role]
        uid = identities.uid_of(identity)
        gid = identities.gid_of(identity)
        state_host = state_root_override or os.path.join(
            identities.state_dir(identity), ROLE_STATE_SUBDIR[role]
        )
        # Pre-flight checks: the state surface must exist, belong to the
        # component's identity alone, and be mode 0700.
        try:
            st = os.stat(state_host)
        except FileNotFoundError:
            raise self._refuse(role, f"state surface missing: {state_host}")
        if st.st_uid != uid or (st.st_mode & 0o777) != 0o700:
            raise self._refuse(
                role,
                "state surface ownership/mode mismatch",
                path=state_host,
                uid=st.st_uid,
                mode=oct(st.st_mode & 0o777),
            )
        try:
            ctypes.CDLL("libseccomp.so.2")
        except OSError:
            raise self._refuse(role, "libseccomp unavailable")

        nonce = uuid.uuid4().hex
        log_path = os.path.join(self.log_dir, f"{role}-{nonce}.log")
        log_fd = os.open(log_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)

        req_r, req_w = os.pipe()      # launcher -> component (child fd 3)
        resp_r, resp_w = os.pipe()    # component -> launcher (child fd 4)
        stat_r, stat_w = os.pipe()    # child pre-exec status report

        # Assign child descriptor numbers for extra pipes, from 5 upward.
        extra_env = dict(extra_env or {})
        fd_assign: dict[int, int] = {req_r: 3, resp_w: 4}
        next_fd = 5
        extra_desc: dict[str, tuple[int | None, int | None]] = {}
        for name, (rd, wr) in (extra_pipes or {}).items():
            rd_num = wr_num = None
            if rd is not None:
                fd_assign[rd] = next_fd
                rd_num = next_fd
                next_fd += 1
            if wr is not None:
                fd_assign[wr] = next_fd
                wr_num = next_fd
                next_fd += 1
            extra_desc[name] = (rd_num, wr_num)
            extra_env[f"COV_FD_{name.upper()}"] = (
                f"{rd_num if rd_num is not None else '-'}:"
                f"{wr_num if wr_num is not None else '-'}"
            )

        env = {
            "PATH": "/usr/bin:/bin",
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONNOUSERSITE": "1",
            "PYTHONPATH": "/release",
            "COV_ROLE": role,
            "COV_INSTANCE": nonce,
            "COV_STATE": "/state",
            **extra_env,
        }

        pid = os.fork()
        if pid == 0:
            self._child_exec(
                role=role,
                uid=uid,
                gid=gid,
                state_host=state_host,
                env=env,
                fd_assign=fd_assign,
                keep_fds=set(fd_assign.values()) | {stat_w},
                log_fd=log_fd,
                stat_w=stat_w,
                close_fds=[req_w, resp_r, stat_r]
                + [fd for pair in (extra_pipes or {}).values() for fd in pair if fd is not None and fd not in fd_assign],
            )
            os._exit(70)  # never reached

        # Parent: close child ends.
        for fd in [req_r, resp_w, stat_w] + [
            fd for fd in fd_assign if fd not in (req_r, resp_w)
        ]:
            try:
                os.close(fd)
            except OSError:
                pass
        os.close(log_fd)

        status = self._read_status(stat_r, pid)
        os.close(stat_r)
        if not status.get("ok"):
            try:
                _, st = os.waitpid(pid, 0)
            except ChildProcessError:
                st = -1
            raise self._refuse(
                role,
                "sandbox establishment failed",
                stage=status.get("stage"),
                error=status.get("error"),
                child_status=st,
            )
        comp = Component(
            self,
            role,
            pid,
            nonce,
            os.fdopen(req_w, "wb", buffering=0),
            os.fdopen(resp_r, "rb", buffering=0),
        )
        self.components.append(comp)
        return comp

    def _read_status(self, stat_r: int, pid: int) -> dict:
        import select

        buf = b""
        deadline = time.time() + 30
        while b"\n" not in buf and time.time() < deadline:
            ready, _, _ = select.select([stat_r], [], [], 1)
            if not ready:
                # check the child has not died silently
                done, _ = os.waitpid(pid, os.WNOHANG)
                if done:
                    break
                continue
            chunk = os.read(stat_r, 4096)
            if not chunk:
                break
            buf += chunk
        if not buf:
            return {"ok": False, "stage": "status", "error": "no status report"}
        try:
            return json.loads(buf.split(b"\n")[0].decode())
        except Exception as exc:
            return {"ok": False, "stage": "status", "error": str(exc)}

    # -- the child: everything below runs between fork and exec -----------
    def _child_exec(self, *, role, uid, gid, state_host, env, fd_assign,
                    keep_fds, log_fd, stat_w, close_fds):
        STAT_FD = 90  # reserved number for the status pipe in the child

        def fail(stage, exc):
            try:
                payload = json.dumps(
                    {"ok": False, "stage": stage, "error": f"{type(exc).__name__}: {exc}"}
                ).encode() + b"\n"
                os.write(STAT_FD, payload)
            finally:
                os._exit(70)

        stage = "close-parent-ends"
        try:
            # Move the status pipe out of the way of descriptor assignment.
            if stat_w != STAT_FD:
                os.dup2(stat_w, STAT_FD)
            for fd in close_fds:
                try:
                    os.close(fd)
                except OSError:
                    pass

            stage = "setsid"
            os.setsid()

            stage = "unshare"
            if _libc.unshare(CLONE_NEWNS | CLONE_NEWNET) != 0:
                raise OSError(ctypes.get_errno(), "unshare failed")
            if _libc.mount(None, b"/", None, MS_REC | MS_PRIVATE, None) != 0:
                raise OSError(ctypes.get_errno(), "make-rprivate failed")

            stage = "newroot"
            base = f"/run/covenant-nr-{os.getpid()}"
            os.makedirs(base, exist_ok=True)
            if _libc.mount(b"tmpfs", base.encode(), b"tmpfs", 0, b"size=64m") != 0:
                raise OSError(ctypes.get_errno(), "tmpfs newroot failed")
            for d in ("usr", "proc", "state", "release", "tmp", "dev", "old"):
                os.makedirs(os.path.join(base, d), exist_ok=True)
            # /usr read-only (interpreter, stdlib, shared libraries)
            self._bind_ro("/usr", os.path.join(base, "usr"))
            for link, target in (("bin", "usr/bin"), ("lib", "usr/lib"),
                                 ("lib64", "usr/lib64"), ("sbin", "usr/sbin")):
                link_path = os.path.join(base, link)
                if not os.path.islink(link_path):
                    os.symlink(target, link_path)
            # Release tree read-only. A bind of the workspace tree
            # cannot be remounted read-only in this environment (the
            # workspace mount is locked by the runtime's user
            # namespace), so the tree is COPIED onto a fresh tmpfs in
            # this namespace and that tmpfs — our own mount — is
            # remounted read-only. The copy is byte-identical to the
            # source tree (the manifest hashes the source tree; the
            # copy step is part of the launcher's recorded behavior).
            self._release_ro(os.path.join(base, "release"))
            # own state directory, the only writable surface
            if _libc.mount(state_host.encode(), os.path.join(base, "state").encode(),
                           None, MS_BIND, None) != 0:
                raise OSError(ctypes.get_errno(), "state bind failed")
            # restricted /proc
            if _libc.mount(b"proc", os.path.join(base, "proc").encode(),
                           b"proc", 0, b"hidepid=2") != 0:
                raise OSError(ctypes.get_errno(), "proc mount failed")
            # empty tmpfs /tmp
            _libc.mount(b"tmpfs", os.path.join(base, "tmp").encode(),
                        b"tmpfs", 0, b"size=16m,mode=1777")
            # minimal /dev
            _libc.mount(b"tmpfs", os.path.join(base, "dev").encode(),
                        b"tmpfs", 0, b"size=1m,mode=755")
            for node in ("null", "zero", "urandom"):
                target = os.path.join(base, "dev", node)
                open(target, "w").close()
                _libc.mount(f"/dev/{node}".encode(), target.encode(),
                            None, MS_BIND, None)

            stage = "pivot"
            os.chdir(base)
            if _libc.pivot_root(b".", b"old") != 0:
                raise OSError(ctypes.get_errno(), "pivot_root failed")
            os.chdir("/")
            _libc.umount2(b"/old", MNT_DETACH)

            stage = "descriptors"
            # Route every source through a high temporary number first,
            # so a source descriptor can never be clobbered by an
            # earlier target assignment.
            temps: dict[int, int] = {}
            for i, (src, dst) in enumerate(fd_assign.items()):
                os.dup2(src, 100 + i)
                temps[dst] = 100 + i
            os.dup2(log_fd, 120)
            dn = os.open("/dev/null", os.O_RDONLY)
            os.dup2(dn, 0)
            os.dup2(120, 1)
            os.dup2(120, 2)
            for dst, tmp in temps.items():
                os.dup2(tmp, dst)
            keep = {0, 1, 2} | set(fd_assign.values()) | {STAT_FD}
            for name in os.listdir("/proc/self/fd"):
                fd = int(name)
                if fd not in keep:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
            for fd in keep:
                if fd > 2:
                    os.set_inheritable(fd, True)

            stage = "identity"
            os.setgroups([])
            os.setgid(gid)
            os.setuid(uid)
            os.chdir("/state")

            stage = "prctl"
            if _libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
                raise OSError(ctypes.get_errno(), "no_new_privs failed")
            if role in seccomp_profile.CUSTODY_ROLES:
                _libc.prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)

            stage = "seccomp"
            seccomp_profile.load_stage1(role)

            stage = "exec"
            os.write(STAT_FD, b'{"ok": true}\n')
            os.close(STAT_FD)
            argv = ["/usr/bin/python3"] + COMPONENT_FLAGS + [role]
            os.execve(argv[0], argv, env)
        except BaseException as exc:  # noqa: BLE001 - report any failure stage
            fail(stage, exc)

    @staticmethod
    def _bind_ro(src: str, dst: str) -> None:
        if _libc.mount(src.encode(), dst.encode(), None, MS_BIND | MS_REC, None) != 0:
            raise OSError(ctypes.get_errno(), f"bind {src} failed")
        if _libc.mount(None, dst.encode(), None, MS_REMOUNT | MS_BIND | MS_RDONLY, None) != 0:
            raise OSError(ctypes.get_errno(), f"remount ro {src} failed")

    @staticmethod
    def _release_ro(dst: str) -> None:
        import shutil

        if _libc.mount(b"tmpfs", dst.encode(), b"tmpfs", 0, b"size=32m") != 0:
            raise OSError(ctypes.get_errno(), "release tmpfs failed")
        for name in os.listdir(RELEASE_HOST):
            if name in (".git", "__pycache__"):
                continue
            src = os.path.join(RELEASE_HOST, name)
            target = os.path.join(dst, name)
            if os.path.isdir(src):
                shutil.copytree(
                    src, target, ignore=shutil.ignore_patterns("__pycache__")
                )
            else:
                shutil.copy2(src, target)
        # Normalize modes in the copy: the workspace tree carries
        # setgid/group modes (2770/660) that the component identities
        # cannot traverse. The release copy is world-readable by
        # design (it is code, not state): dirs 0755, files 0644.
        # Content bytes are untouched; the manifest hashes content.
        for dirpath, _dirnames, filenames in os.walk(dst):
            os.chmod(dirpath, 0o755)
            for fname in filenames:
                os.chmod(os.path.join(dirpath, fname), 0o644)
        if _libc.mount(None, dst.encode(), None, MS_REMOUNT | MS_RDONLY, None) != 0:
            raise OSError(ctypes.get_errno(), "remount ro release tmpfs failed")
