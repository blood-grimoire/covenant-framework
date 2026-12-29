#!/usr/bin/env python3
"""Milestone 2A battery — operator-side harness (TEST ONLY).

Runs the 2A acceptance battery for real against the laboratory
boundary and trust roots, and records every result with its
provenance. A check that this environment cannot genuinely exercise
is recorded NOT RUN with the reason; a refusal that does not happen
is recorded as a failure, never simulated.

Run as root from the repository root:
    python3 -m realprofile.tests.run_battery

Results are printed as a tally and written as JSON to the operator's
bootstrap surface (battery-2a-results.json).
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile
import time

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from realprofile.boundary import identities
from realprofile.boundary.launcher import Launcher, LaunchRefused
from realprofile.trustroots import bootstrap, disposition, ed25519, framing, manifest, records

RESULTS: list[dict] = []


def check(name: str, ok: bool, detail: str = "") -> bool:
    RESULTS.append({
        "check": name,
        "result": "PASS" if ok else "FAIL",
        "detail": detail,
    })
    print(f"[{'PASS' if ok else 'FAIL'}] {name} — {detail}")
    return ok


def not_run(name: str, reason: str) -> None:
    RESULTS.append({"check": name, "result": "NOT RUN", "detail": reason})
    print(f"[NOT RUN] {name} — {reason}")


def scratch_pair(root: str) -> tuple[str, str]:
    anchor_state = os.path.join(root, "anchor")
    floor_state = os.path.join(root, "floor")
    for path, role in ((anchor_state, "anchor"), (floor_state, "operator")):
        os.makedirs(path, mode=0o700, exist_ok=True)
        os.chown(path, identities.uid_of(role), identities.gid_of(role))
        os.chmod(path, 0o700)
    return anchor_state, floor_state


def spawn_pair(launcher: Launcher, anchor_state: str, floor_state: str,
               anchor_pub: str, anchor_extra_env: dict | None = None):
    k2f_r, k2f_w = os.pipe()
    f2k_r, f2k_w = os.pipe()
    floor = launcher.spawn(
        "floor-keeper",
        extra_env={"COV_CFG_ANCHOR_PUB": anchor_pub},
        extra_pipes={"peer": (k2f_r, f2k_w)},
        state_root_override=floor_state,
    )
    anchor = launcher.spawn(
        "anchor-keeper",
        extra_env=anchor_extra_env,
        extra_pipes={"floor": (f2k_r, k2f_w)},
        state_root_override=anchor_state,
    )
    for fd in (k2f_r, k2f_w, f2k_r, f2k_w):
        try:
            os.close(fd)
        except OSError:
            pass
    return floor, anchor


def shutdown(comp, timeout: float = 10) -> dict:
    try:
        comp.request({"op": "shutdown"}, timeout=timeout)
    except Exception:
        pass
    return comp.attest_exit()


def count_lines(path: str) -> int:
    if not os.path.exists(path):
        return 0
    with open(path) as fh:
        return sum(1 for _ in fh)


# ---------------------------------------------------------------- S0
def s0_provisioning() -> None:
    for role, (user, _p) in identities.IDENTITIES.items():
        root = identities.state_dir(role)
        st = os.stat(root)
        ok = (st.st_uid == identities.uid_of(role)
              and (st.st_mode & 0o777) == 0o700)
        check(f"S0 state surface {user}", ok,
              f"uid={st.st_uid} mode={oct(st.st_mode & 0o777)} root={root}")


# ---------------------------------------------------------------- S1
def s1_refusals(launcher: Launcher) -> None:
    before = count_lines(launcher.refusal_log)
    tmp = tempfile.mkdtemp(prefix="cov2a-refuse-")
    bad_mode = os.path.join(tmp, "badmode")
    os.makedirs(bad_mode)
    os.chown(bad_mode, identities.uid_of("verifier"),
             identities.gid_of("verifier"))
    os.chmod(bad_mode, 0o755)
    cases = [
        ("mode-0755 state surface", "echo",
         {"state_root_override": bad_mode}),
        ("missing state surface", "echo",
         {"state_root_override": os.path.join(tmp, "absent")}),
        ("unknown role", "no-such-role", {}),
    ]
    refused = 0
    for label, role, kw in cases:
        try:
            comp = launcher.spawn(role, **kw)
            shutdown(comp)
            check(f"S1 refusal: {label}", False, "spawn unexpectedly succeeded")
        except LaunchRefused as exc:
            refused += 1
            check(f"S1 refusal: {label}", True,
                  f"recorded refusal: {exc.record.get('reason')}")
    after = count_lines(launcher.refusal_log)
    check("S1 refusals are recorded", after - before == refused == 3,
          f"refusals.jsonl grew by {after - before}")


# ---------------------------------------------------------------- S2
def s2_echo(launcher: Launcher) -> None:
    before = count_lines(launcher.attestation_log)
    comp = launcher.spawn("echo")
    ok = True
    for n in (1, 2, 3):
        resp = comp.request({"op": "ping", "n": n}, timeout=20)
        ok = ok and bool(resp and resp.get("ok")
                         and resp["echo"]["n"] == n
                         and resp["instance"] == comp.instance)
    check("S2 pipe-only IPC round trip (echo x3)", ok,
          f"instance={comp.instance}")
    att = shutdown(comp)
    check("S2 exit attestation", att["outcome"] == {"kind": "exit", "code": 0}
          and count_lines(launcher.attestation_log) == before + 1,
          f"outcome={att['outcome']}")


# ---------------------------------------------------------------- S3
def s3_probe(launcher: Launcher) -> None:
    sibling = launcher.spawn("echo")
    probe = launcher.spawn(
        "probe", extra_env={"COV_CFG_SIBLING_PID": str(sibling.pid)}
    )
    resp = probe.request({"op": "run_probes"}, timeout=60)
    if not resp or not resp.get("ok"):
        check("S3 probe battery executed", False, f"response: {resp}")
        shutdown(probe)
        shutdown(sibling)
        return
    by_name = {r["attempt"]: r for r in resp["results"]}
    eperm = {"errno": 1}
    expectations = {
        "net_connect": ("seccomp socket denial", 1),
        "net_listen_loopback": ("seccomp socket denial", 1),
        "unix_socket": ("seccomp socket denial", 1),
        "fork": ("seccomp clone/fork absence", 1),
        "ptrace_sibling": ("seccomp ptrace absence", 1),
        "unshare": ("seccomp unshare absence", 1),
        "host_file_absent": ("mount namespace absence", 2),
        "operator_surface_absent": ("mount namespace absence", 2),
        "anchor_surface_absent": ("mount namespace absence", 2),
        "readonly_write": ("read-only /usr bind", (30, 13)),
    }
    for name, (mechanism, errnos) in expectations.items():
        r = by_name.get(name, {})
        want = errnos if isinstance(errnos, tuple) else (errnos,)
        ok = r.get("refused") is True and r.get("errno") in want
        check(f"S3 probe {name}", ok,
              f"mechanism={mechanism}; observed errno={r.get('errno')} "
              f"({r.get('errno_name')}) refused={r.get('refused')}")
    fdt = by_name.get("fd_table", {})
    fds = fdt.get("fds", {})
    # Inside evidence: the descriptor set and each descriptor's fstat
    # kind. The transient listdir descriptor (a dir) is the probe's
    # own enumeration fd and is excluded from the steady-state set.
    steady = {
        k: v for k, v in fds.items()
        if v.get("kind") != "dir"
        and not str(v.get("kind", "")).startswith("enumeration-fd")
    }
    kinds = {k: v.get("kind") for k, v in steady.items()}
    check("S3 probe fd set + kinds (inside fstat evidence)",
          set(steady) == {"0", "1", "2", "3", "4"}
          and kinds == {"0": "char", "1": "regular", "2": "regular",
                        "3": "fifo", "4": "fifo"},
          f"kinds={kinds} (stdin=char /dev/null, stdout+stderr="
          "regular log, 3+4=fifo pipes; readlink of own fd targets "
          "is EPERM-refused inside the boundary and is reported, "
          "not fabricated)")
    # Host-side: the descriptor NAMES of the live component are
    # enumerable; their targets are not readable from this shell
    # (EACCES — the shell's root lacks ptrace privilege over the
    # setuid component). Recorded as an environment limitation in
    # the 2A record; the count itself is verified here.
    host_names = sorted(os.listdir(f"/proc/{probe.pid}/fd"), key=int)
    check("S3 probe fd count (host-side enumeration)",
          host_names == ["0", "1", "2", "3", "4"],
          f"host sees fds {host_names}; target readlink from this "
          "shell returns EACCES (environment limitation)")
    expected_env = {
        "PATH", "LANG", "LC_ALL", "PYTHONDONTWRITEBYTECODE",
        "PYTHONNOUSERSITE", "PYTHONPATH", "COV_ROLE", "COV_INSTANCE",
        "COV_STATE", "COV_CFG_SIBLING_PID",
    }
    got_env = set(fdt.get("environ_keys", []))
    check("S3 probe environment sanitization", got_env == expected_env,
          f"extra={sorted(got_env - expected_env)} "
          f"missing={sorted(expected_env - got_env)}")
    # The probe attempts execve immediately after its first report;
    # the second message on the response pipe is the execve outcome.
    from realprofile.boundary import protocol
    resp2 = protocol.read_msg(probe._resp_r)
    if resp2 and resp2.get("results"):
        r = resp2["results"][0]
        check("S3 probe execve", r.get("refused") is True and r.get("errno") == 1,
              f"observed errno={r.get('errno')} refused={r.get('refused')}")
    else:
        check("S3 probe execve", False,
              "no execve report: the image was replaced (NOT REFUSED)")
    att = shutdown(probe)
    check("S3 probe survived to attest", att["outcome"]["kind"] == "exit",
          f"outcome={att['outcome']}")
    shutdown(sibling)


# ---------------------------------------------------------------- S4
def s4_units() -> None:
    # RFC 8032 test vector (empty message).
    seed = bytes.fromhex(
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
    )
    pub = ed25519.public_from_private(seed)
    check("S4 ed25519 RFC 8032 vector (public key)",
          pub.hex() == "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
          pub.hex())
    sig = ed25519.sign(seed, b"")
    check("S4 ed25519 RFC 8032 vector (signature)",
          sig.hex() == (
              "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
              "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
          ), sig.hex()[:32] + "...")
    seed2, pub2 = ed25519.generate_keypair()
    s = ed25519.sign(seed2, b"covenant")
    check("S4 ed25519 sign/verify round trip",
          ed25519.verify(pub2, b"covenant", s)
          and not ed25519.verify(pub2, b"tampered", s)
          and not ed25519.verify(pub, b"covenant", s), "")
    # Framing round trip + short write + torn tail disposition.
    tmp = tempfile.mkdtemp(prefix="cov2a-unit-")
    log = os.path.join(tmp, "test.log")
    for body in (b"one", b"two", b"three"):
        framing.append_frame(log, body)
    bodies, tail = framing.read_log(log)
    check("S4 framing round trip", bodies == [b"one", b"two", b"three"] and not tail,
          f"{len(bodies)} bodies")

    def half_write(fd, data):
        return os.write(fd, data[: len(data) // 2])

    try:
        framing.append_frame(log, b"four", write_fn=half_write)
        check("S4 short write refused", False, "no ShortWriteError")
    except framing.ShortWriteError:
        check("S4 short write refused", True,
              "ShortWriteError; no acknowledgment path ran")
    bodies, tail = framing.read_log(log)
    check("S4 torn tail visible after short write",
          len(bodies) == 3 and len(tail) > 0, f"tail={len(tail)} bytes")
    disp_path = os.path.join(tmp, "dispositions.jsonl")
    rec = disposition.dispose_tail(
        log, disp_path, expected_floor_anchor_seq=0, log_complete_records=3
    )
    bodies, tail = framing.read_log(log)
    check("S4 torn tail disposition (recorded operator act)",
          not tail and len(bodies) == 3 and rec["tail_length"] > 0,
          f"recorded tail sha256={rec['tail_sha256'][:16]}...")
    try:
        disposition.dispose_tail(log, disp_path, expected_floor_anchor_seq=9,
                                 log_complete_records=3)
        check("S4 disposition refuses when floor is above the log", False,
              "no refusal")
    except ValueError:
        check("S4 disposition refuses when floor is above the log", True, "")
    # Record constructions.
    rec1 = records.make_head_record(seed2, 1, 0, "ab" * 32, records.ZERO_DIGEST)
    check("S4 head record verifies",
          records.verify_head_record(pub2, rec1), "")
    forged = dict(rec1, event_seq=7)
    check("S4 head record tamper refused",
          not records.verify_head_record(pub2, forged), "")
    f1 = records.make_floor_record(1, 1, rec1["anchor_digest"], records.ZERO_DIGEST)
    check("S4 floor record verifies", records.verify_floor_record(f1), "")


# ---------------------------------------------------------------- S5
def _chain_digest(label: str) -> str:
    return hashlib.sha256(label.encode()).hexdigest()


def s5_keepers(launcher: Launcher) -> None:
    root = tempfile.mkdtemp(prefix="cov2a-keepers-")
    anchor_state, floor_state = scratch_pair(root)
    ident = bootstrap._keeper_identity(launcher, anchor_state)
    check("S5 anchor identity created inside custody surface",
          bool(ident and ident.get("ok") and ident.get("key_created")),
          f"key_id={ident.get('key_id') if ident else None}")
    pub = ident["public_key"]
    key_path = os.path.join(anchor_state, "anchor.key")
    st = os.stat(key_path)
    check("S5 anchor key file custody (0600, anchor-owned)",
          (st.st_mode & 0o777) == 0o600
          and st.st_uid == identities.uid_of("anchor"),
          f"mode={oct(st.st_mode & 0o777)} uid={st.st_uid}")

    floor, anchor = spawn_pair(launcher, anchor_state, floor_state, pub)
    seqs = []
    for i in (1, 2, 3):
        resp = anchor.request(
            {"op": "append", "event_seq": 100 + i,
             "chain_digest": _chain_digest(f"event-{i}")}, timeout=30)
        ok = bool(resp and resp.get("ok"))
        check(f"S5 floor-gated append {i}", ok, f"resp ok={ok}")
        if ok:
            seqs.append(resp["record"]["anchor_seq"])
        pos = floor.request({"op": "position"}, timeout=10)
        check(f"S5 floor covers head {i} before ack returned",
              bool(pos and pos.get("anchor_seq") == i),
              f"floor anchor_seq={pos.get('anchor_seq') if pos else None}")
    resp = anchor.request({"op": "records", "from_seq": 1, "to_seq": 3},
                          timeout=10)
    recs = resp.get("records", []) if resp else []
    check("S5 anchored records verify independently",
          len(recs) == 3
          and all(records.verify_head_record(bytes.fromhex(pub), r)
                  for r in recs), f"{len(recs)} records")

    # Forged advance: a head record signed by a different key.
    _s, other_pub = ed25519.generate_keypair()
    other_seed, _p = ed25519.generate_keypair()
    forged = records.make_head_record(
        other_seed, 4, 104, _chain_digest("event-4"),
        recs[-1]["anchor_digest"])
    resp = floor.request({"op": "advance", "head_record": forged}, timeout=10)
    check("S5 floor refuses forged head record",
          bool(resp and not resp.get("ok")),
          f"error={resp.get('error') if resp else None}")
    skip = dict(forged, anchor_seq=99)
    resp = floor.request({"op": "advance", "head_record": skip}, timeout=10)
    check("S5 floor refuses sequence skip",
          bool(resp and not resp.get("ok")),
          f"error={resp.get('error') if resp else None}")

    # Floor down: the append cannot be acknowledged.
    att = floor.terminate()
    resp = anchor.request(
        {"op": "append", "event_seq": 104,
         "chain_digest": _chain_digest("event-4")}, timeout=30)
    check("S5 append unacknowledged while floor is down",
          bool(resp is not None and not resp.get("ok")),
          f"error={(resp or {}).get('error', '')[:80]}")
    shutdown(anchor)

    # Restart: reconciliation re-presents the unfloored record; the
    # floor covers it; appends resume. No duplicate sequence.
    floor, anchor = spawn_pair(launcher, anchor_state, floor_state, pub)
    status = anchor.request({"op": "status"}, timeout=15)
    check("S5 restart reconciliation covers unfloored residue",
          bool(status and status.get("ok") and status.get("covered") == 4
               and status.get("suspended") is None),
          f"covered={status.get('covered') if status else None} "
          f"suspended={status.get('suspended') if status else None}")
    resp = anchor.request(
        {"op": "append", "event_seq": 105,
         "chain_digest": _chain_digest("event-5")}, timeout=30)
    check("S5 appends resume after reconciliation",
          bool(resp and resp.get("ok")
               and resp["record"]["anchor_seq"] == 5),
          f"seq={resp['record']['anchor_seq'] if resp and resp.get('ok') else None}")
    shutdown(anchor)
    shutdown(floor)

    # Keeper kill points: no acknowledgment is ever received for the
    # killed append, and recovery restores a consistent covered head.
    for point in ("after_write", "after_fsync", "after_floor"):
        floor, anchor = spawn_pair(
            launcher, anchor_state, floor_state, pub,
            anchor_extra_env={"COV_CFG_KILL_AFTER": point})
        before = anchor.request({"op": "head"}, timeout=15)
        base_seq = before["head"]["anchor_seq"] if before else -1
        resp = anchor.request(
            {"op": "append", "event_seq": 200,
             "chain_digest": _chain_digest(f"kill-{point}")}, timeout=30)
        att = anchor.attest_exit()
        check(f"S5 kill point {point}: append unacknowledged",
              resp is None and att["outcome"] == {"kind": "exit", "code": 99},
              f"resp={resp} outcome={att['outcome']}")
        shutdown(floor)
        floor, anchor = spawn_pair(launcher, anchor_state, floor_state, pub)
        status = anchor.request({"op": "status"}, timeout=15)
        pos = floor.request({"op": "position"}, timeout=10)
        consistent = bool(
            status and status.get("ok")
            and status.get("covered") == status.get("complete_records")
            and pos and pos.get("anchor_seq") == status.get("covered")
            and status.get("covered") == base_seq + 1)
        check(f"S5 kill point {point}: recovery consistent",
              consistent,
              f"covered={status.get('covered') if status else None} "
              f"complete={status.get('complete_records') if status else None} "
              f"floor={pos.get('anchor_seq') if pos else None}")
        shutdown(anchor)
        shutdown(floor)

    # Torn tail: partial frame appended to the log while the keeper
    # is down; the keeper reports residue and refuses appends; a
    # recorded operator disposition restores service.
    log_path = os.path.join(anchor_state, "anchor.log")
    frame = framing.encode_frame(b"x" * 40)
    with open(log_path, "ab") as fh:
        fh.write(frame[:20])
    anchor = launcher.spawn("anchor-keeper",
                            state_root_override=anchor_state)
    status = anchor.request({"op": "status"}, timeout=15)
    check("S5 torn tail reported as residue, head preserved",
          bool(status and status.get("torn_tail")
               and status["torn_tail"]["length"] == 20
               and status.get("covered") == status.get("complete_records")),
          f"torn_tail={status.get('torn_tail') if status else None}")
    resp = anchor.request(
        {"op": "append", "event_seq": 300,
         "chain_digest": _chain_digest("after-tail")}, timeout=15)
    check("S5 appends refused while torn tail undisposed",
          bool(resp is not None and not resp.get("ok")), "")
    shutdown(anchor)
    floor_pos = 8  # complete records after the kill-point rounds
    disp_path = os.path.join(root, "dispositions.jsonl")
    bodies, _tail = framing.read_log(log_path)
    rec = disposition.dispose_tail(
        log_path, disp_path, expected_floor_anchor_seq=floor_pos,
        log_complete_records=len(bodies))
    check("S5 torn tail disposed by recorded operator act",
          rec["tail_length"] == 20 and os.path.exists(disp_path),
          f"tail sha256={rec['tail_sha256'][:16]}...")
    floor, anchor = spawn_pair(launcher, anchor_state, floor_state, pub)
    status = anchor.request({"op": "status"}, timeout=15)
    check("S5 keeper clean after disposition",
          bool(status and status.get("ok") and status.get("torn_tail") is None),
          f"covered={status.get('covered') if status else None}")
    shutdown(anchor)
    shutdown(floor)


# ---------------------------------------------------------------- S6
def s6_bootstrap_prepare() -> dict:
    report = bootstrap.prepare()
    status = report["status"]
    check("S6 bootstrap stops at the approval step",
          status["stage"].startswith("AWAITING APPROVAL"),
          f"manifest_digest={status['manifest_digest'][:16]}...")
    operator_root = identities.state_dir("operator")
    bootstrap_dir = os.path.join(operator_root, "bootstrap")
    check("S6 no genesis/continuity artifacts before approval",
          not os.path.exists(os.path.join(bootstrap_dir, "continuity.json"))
          and not os.path.exists(os.path.join(bootstrap_dir, "approval.json")),
          "steps 5-6 not performed")
    key_path = os.path.join(
        identities.state_dir("anchor"), "anchor", "anchor.key")
    st = os.stat(key_path)
    check("S6 laboratory anchor key custody (0600, anchor-owned)",
          (st.st_mode & 0o777) == 0o600
          and st.st_uid == identities.uid_of("anchor"),
          f"mode={oct(st.st_mode & 0o777)}")
    with open(status["manifest"], "rb") as fh:
        stored = json.loads(fh.read())
    claimed = stored.pop("manifest_digest")
    recomputed = manifest.manifest_digest(stored)
    check("S6 manifest digest recomputes", claimed == recomputed == status["manifest_digest"],
          f"digest={claimed[:16]}...")
    return stored


# ---------------------------------------------------------------- S7
def s7_bootstrap_harness() -> None:
    root = tempfile.mkdtemp(prefix="cov2a-boot-")
    result = bootstrap.harness_complete(root)
    check("S7 bootstrap acyclicity construction (6 steps)",
          len(result["steps"]) == 6
          and result["continuity"]["anchor_digest"]
          == result["genesis_head"]["anchor_digest"],
          f"manifest={result['manifest_digest'][:16]}... "
          f"genesis_head_seq={result['genesis_head']['anchor_seq']}")
    labels = [s["name"] for s in result["steps"]]
    check("S7 harness approval is labeled simulated",
          any("HARNESS-SIMULATED" in n for n in labels), "; ".join(labels))


# ---------------------------------------------------------------- S8
def s8_manifest_coverage(stored: dict) -> None:
    required = [
        "interpreter", "modules", "native_libraries", "crypto_artifacts",
        "definitions_revision", "persistence_configuration",
        "anchor_identity", "execution_environment",
        "governing_specification", "recovery_identity",
    ]
    missing = [k for k in required if k not in stored]
    check("S8 manifest D2-08 coverage fields", not missing,
          f"missing={missing}")
    check("S8 manifest binds COVREV1 + anchor identity, no genesis",
          stored["definitions_revision"]["covrev1_entry_digest"]
          == manifest.COVREV1_ENTRY_DIGEST
          and stored["anchor_identity"]["key_id"]
          and "genesis" not in json.dumps(stored).lower(),
          "")
    bad = []
    for entry in stored["modules"]:
        path = os.path.join(manifest.REPO_ROOT, entry["path"])
        if manifest._sha256_file(path) != entry["sha256"]:
            bad.append(entry["path"])
    check("S8 module digests recompute from the tree", not bad,
          f"{len(stored['modules'])} modules, mismatches={bad}")
    check("S8 seccomp profile digest present",
          len(stored["execution_environment"]["seccomp_profile_digest"]) == 64,
          stored["execution_environment"]["seccomp_profile_digest"][:16] + "...")


# ---------------------------------------------------------------- main
def main() -> int:
    started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    launcher = Launcher()
    s0_provisioning()
    s1_refusals(launcher)
    s2_echo(launcher)
    s3_probe(launcher)
    s4_units()
    s5_keepers(launcher)
    stored = s6_bootstrap_prepare()
    s7_bootstrap_harness()
    s8_manifest_coverage(stored)
    tally = {"PASS": 0, "FAIL": 0, "NOT RUN": 0}
    for r in RESULTS:
        tally[r["result"]] += 1
    print("\n=== 2A battery tally ===")
    for k, v in tally.items():
        print(f"{k}: {v}")
    out = {
        "battery": "covenant-stage2-milestone-2a",
        "started": started,
        "finished": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "environment": {
            "os": os.uname().sysname + " " + os.uname().release,
            "machine": os.uname().machine,
            "python": sys.version.split()[0],
            "runner": "root shell (operator side)",
        },
        "tally": tally,
        "results": RESULTS,
    }
    out_path = os.path.join(
        identities.state_dir("operator"), "bootstrap",
        "battery-2a-results.json")
    try:
        with open(out_path, "w") as fh:
            json.dump(out, fh, indent=2)
        print(f"results written to {out_path}")
    except OSError as exc:
        print(f"could not write results file: {exc}")
    return 1 if tally["FAIL"] else 0


if __name__ == "__main__":
    sys.exit(main())
