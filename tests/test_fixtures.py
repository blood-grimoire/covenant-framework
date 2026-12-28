"""The 13 approval fixtures of COVENANT-APPROVAL-FIXTURES-v0.3,
executed against the implementation.

Each fixture runs against a fresh boundary in the fixtures' shared
context (except Fixture 11, which by definition follows Fixture 1).
For the mutated-body fixtures (3–8, 11) the harness builds a
complete, otherwise-valid artifact around the mutated body with the
synthetic providers, so the fixture's named refusal reason is the
isolated cause — and each mutated body's envelope digest is asserted
against the value the fixtures file states.
"""

import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))

from harness import CRED_DIGEST, CRED_REF, Suite, World  # noqa: E402
from covenant.canon import sha256_hex  # noqa: E402
from covenant.envelope import build_artifact, parse_artifact, parse_body  # noqa: E402
from synthetic_providers.covauth import build_evidence, oath1_binding  # noqa: E402

FIXTURES_MD = os.path.expanduser(
    "~/workspace/grimoire-public/grimoire/strategy/COVENANT-APPROVAL-FIXTURES-v0.3.md")
MANDATE_DIGEST = sha256_hex(b"COV-FIXTURE synthetic mandate mandate-1 version 1")
TIP = 109299000
ISSUANCE = 109298500


def filed_blocks():
    text = open(FIXTURES_MD).read()
    return [b.rstrip("\n") for b in re.findall(r"```\n(.*?)```", text, re.S)]


BLOCKS = filed_blocks()
FILED_ARTIFACT = [b for b in BLOCKS if b.startswith("COVART1")][0].encode()
F11_BODY = [b for b in BLOCKS if b.startswith("COVAP1") and "1000000" in b][0].encode()
F9_EVIDENCE = [b for b in BLOCKS if b.startswith("COVAUTH1")
               and "issuance_ledger" not in b][0].encode()
F12_EVIDENCE = [b for b in BLOCKS if b.startswith("COVAUTH1")
                and "a7bffe50" in b][0].encode()
F1_BODY = parse_artifact(FILED_ARTIFACT).envelope.body


def fixture_world():
    w = World(tip=TIP, mandate_digest=MANDATE_DIGEST)
    return w


def artifact_around(w, body_bytes, tip=TIP, issuance=ISSUANCE):
    """Build a complete, otherwise-valid artifact around a body."""
    digest = sha256_hex(body_bytes)
    w.issuance.record(CRED_REF, digest, issuance)
    evidence = build_evidence(CRED_DIGEST, CRED_REF, digest, issuance, tip)
    binding = oath1_binding(CRED_DIGEST, body_bytes)
    return build_artifact(body_bytes, binding, CRED_REF, evidence)


def mutate(body_bytes, old, new):
    return body_bytes.replace(old.encode(), new.encode(), 1)


def tx_for(amount, fee=12):
    return {"TransactionType": "Payment",
            "Account": "r9cZA1mLK5R5Am25ArfXFmqgNwjZgnfk59",
            "Destination": "rf1BiGeXwwQoi8Z2ueFYTEXSwuJYfV2Jpn",
            "Amount": amount, "Fee": fee, "Sequence": 12345,
            "LastLedgerSequence": 109299500, "Flags": 0x80000000}


def main():
    s = Suite("Approval fixtures (13)")

    # Fixture 1 — complete valid approval, byte-for-byte from the file.
    w = fixture_world()
    art = parse_artifact(FILED_ARTIFACT)
    rebuilt = build_artifact(art.envelope.body, art.binding,
                             art.credential_ref, art.auth_evidence)
    s.check("F1 artifact reconstructs byte-for-byte (1,160 B)",
            rebuilt == FILED_ARTIFACT and len(FILED_ARTIFACT) == 1160)
    s.check("F1 binding recomputes under covauth/oath stand-in",
            oath1_binding(CRED_DIGEST, art.envelope.body) == art.binding)
    w.issuance.record(CRED_REF, art.envelope.digest, ISSUANCE)
    d = w.present(FILED_ARTIFACT, tx_for(1500000))
    s.check("F1 decision is ACCEPT (commitment reached)", d.granted, repr(d))
    rec = w.boundary.approvals.get(d.op_id) if d.granted else None
    s.check("F1 approval stands committed with outcome pending",
            bool(rec) and rec.permission == "committed" and rec.outcome == "pending")

    # Fixture 2 — changed transaction.
    w = fixture_world()
    w.issuance.record(CRED_REF, art.envelope.digest, ISSUANCE)
    d = w.present(FILED_ARTIFACT, tx_for(1500001))
    s.check("F2 REFUSE — changed transaction (COV-I02)",
            not d.granted and d.rule == "COV-I02", repr(d))

    # Fixture 3 — mismatched principal.
    w = fixture_world()
    body = mutate(F1_BODY, "principal_id=agent-1", "principal_id=agent-2")
    s.check("F3 body digest matches the fixtures file",
            sha256_hex(body) == "78f74c0f5095b1c6a25aae71474cb10b5f5d62f21f579e40cedf2f381a034afd")
    d = w.present(artifact_around(w, body), tx_for(1500000))
    s.check("F3 REFUSE — principal mismatch (COV-A01)",
            not d.granted and d.rule == "COV-A01", repr(d))

    # Fixture 4 — superseded policy identity.
    w = fixture_world()
    body = mutate(F1_BODY,
                  "policy_digest=0b8a5bb17d83bb46e7e6a3c0dad596cb51af0a31925f236efd9fc249c6c0b74f",
                  "policy_digest=065fdc28414dfb7a2d4ece7d10a7bd40c7db3df4c15ad2428eaa7dfd35f04147")
    s.check("F4 body digest matches the fixtures file",
            sha256_hex(body) == "471876b661ee6a5f1305d32c91ef68e6912116ecb4ce180f8302107c93acf5d6")
    d = w.present(artifact_around(w, body), tx_for(1500000))
    s.check("F4 REFUSE — superseded policy (COV-A03)",
            not d.granted and d.rule == "COV-A03", repr(d))

    # Fixture 5 — unsupported protocol version.
    w = fixture_world()
    body = mutate(F1_BODY, "protocol_version=cov/1", "protocol_version=cov/2")
    s.check("F5 body digest matches the fixtures file",
            sha256_hex(body) == "c1f76da78fa2b84fab5a8cee21d6e71c59e24b84dd3a3bfd4530326ed016afb4")
    d = w.present(artifact_around(w, body), tx_for(1500000))
    s.check("F5 REFUSE — unsupported protocol version",
            not d.granted and "protocol version" in d.reason, repr(d))

    # Fixture 6 — missing fee_cap line.
    w = fixture_world()
    body = F1_BODY.replace(b"\nfee_cap=100", b"")
    s.check("F6 body digest matches the fixtures file",
            sha256_hex(body) == "9911a52b2dbd285c17f9c8aef88083bba9406c9ce7df38386d48046b14d8682b")
    d = w.present(artifact_around(w, body), tx_for(1500000))
    s.check("F6 REFUSE — required field absent",
            not d.granted and "absent" in d.reason, repr(d))

    # Fixture 7 — signer-configuration mismatch.
    w = fixture_world()
    body = mutate(F1_BODY, "signature_mode=regular-key", "signature_mode=multi-sign")
    s.check("F7 body digest matches the fixtures file",
            sha256_hex(body) == "7c2b33159d205e562c87844c230cb7e9954a6b18e2174136a1c4d864850d2cb4")
    d = w.present(artifact_around(w, body), tx_for(1500000))
    s.check("F7 REFUSE — signer-configuration mismatch (COV-A23)",
            not d.granted and d.rule == "COV-A23", repr(d))

    # Fixture 8 — disallowed network.
    w = fixture_world()
    body = mutate(F1_BODY, "network=xrpl-testnet", "network=xrpl-mainnet")
    s.check("F8 body digest matches the fixtures file",
            sha256_hex(body) == "47a864f4ee0eb2755e840926fa50f50dbb144be9879def70594027dca245a6ba")
    d = w.present(artifact_around(w, body), tx_for(1500000))
    s.check("F8 REFUSE — disallowed network (COV-A20)",
            not d.granted and d.rule == "COV-A20", repr(d))

    # Fixture 9 — evidence without the issuance line (filed bytes).
    w = fixture_world()
    bad = build_artifact(F1_BODY, art.binding, CRED_REF, F9_EVIDENCE)
    d = w.present(bad, tx_for(1500000))
    s.check("F9 REFUSE — missing issuance observation",
            not d.granted and "issuance_ledger" in d.reason, repr(d))

    # Fixture 10 — stale decision observation.
    w = fixture_world()
    w.issuance.record(CRED_REF, art.envelope.digest, ISSUANCE)
    d = w.present(FILED_ARTIFACT, tx_for(1500000), decision_observation=109298999)
    s.check("F10 REFUSE — stale observation (COV-POL-23)",
            not d.granted and d.rule == "COV-POL-23", repr(d))

    # Fixture 11 — nonce reuse by a different approval (after F1).
    w = fixture_world()
    w.issuance.record(CRED_REF, art.envelope.digest, ISSUANCE)
    d1 = w.present(FILED_ARTIFACT, tx_for(1500000))
    s.check("F11 body digest matches the fixtures file",
            sha256_hex(F11_BODY) == "556a311f1a4d1f27ea5bd38a0f5eef8fd256f5460d3e8ad34c03f89d9f2768ed")
    d = w.present(artifact_around(w, F11_BODY), tx_for(1000000))
    s.check("F11 REFUSE — nonce reuse (SUB-10)",
            d1.granted and not d.granted and d.rule == "SUB-10", repr(d))

    # Fixture 12 — evidence attesting a different envelope (filed bytes).
    w = fixture_world()
    bad = build_artifact(F1_BODY, art.binding, CRED_REF, F12_EVIDENCE)
    d = w.present(bad, tx_for(1500000))
    s.check("F12 REFUSE — evidence for a different envelope (COV-A02)",
            not d.granted and d.rule == "COV-A02", repr(d))

    # Fixture 13 — superseded credential.
    w = fixture_world()
    w.boundary.credential_history[0]["superseded_at"] = 109298900
    w.boundary.add_credential("approver-1", "approver-1-cred-2",
                              sha256_hex(b"COV-FIXTURE synthetic credential approver-1 version 2"),
                              effective_from=109298900)
    w.issuance.record(CRED_REF, art.envelope.digest, ISSUANCE)
    d = w.present(FILED_ARTIFACT, tx_for(1500000))
    s.check("F13 REFUSE — superseded credential (COV-A02)",
            not d.granted and d.rule == "COV-A02", repr(d))

    ok = s.report()
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
