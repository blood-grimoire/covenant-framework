# Phase 1 conformance results

Run: 2026-12-28, against the accepted v0.3 specification bytes
(book `4e0019a`, sha256 `67f96b3c…e0083f`). Reproduce with
`python3 tests/run_all.py`. Every tally below is the tally the
suites printed; a missing or invented receipt would be an integrity
failure, so NOT RUN items are listed as such, with reasons.

## Tallies

| Suite | Result |
|---|---|
| Approval fixtures (13 fixtures; 23 checks incl. body-digest cross-checks) | **23 pass, 0 fail** |
| Lifecycle properties | **16 pass, 0 fail** |
| SUB cases | **10 pass, 0 fail** |
| COV-A groups | **24 pass, 0 fail** |
| Paper scenarios F1–F12 | **12 pass, 0 fail** |
| Freshness (COV-POL-23) | **5 pass, 0 fail** |
| Verifier five-way exercise | **6 pass, 0 fail** |
| Demonstration profile, offline form (9 assertions) | **9 pass, 0 fail** |
| Synthetic-provider separation scan | **PASS** |

## Approval fixtures — per-fixture actual vs expected

| # | Expected | Actual |
|---|---|---|
| 1 | ACCEPT (synthetic context) | ACCEPT — artifact reconstructs byte-for-byte (1,160 B), binding recomputes, commitment reached, approval committed/pending |
| 2 | REFUSE, changed transaction | REFUSE COV-I02 |
| 3 | REFUSE, principal mismatch | REFUSE COV-A01 |
| 4 | REFUSE, superseded policy | REFUSE COV-A03 |
| 5 | REFUSE, unsupported protocol version | REFUSE COV-ENV-01 |
| 6 | REFUSE, required field absent | REFUSE COV-ENV-01 (fee_cap) |
| 7 | REFUSE, signer-configuration mismatch | REFUSE COV-A23 |
| 8 | REFUSE, disallowed network | REFUSE COV-A20 |
| 9 | REFUSE, missing issuance observation | REFUSE COV-ENV-08 (issuance_ledger field absent) |
| 10 | REFUSE, stale observation | REFUSE COV-POL-23 (lag 1; zero permitted) |
| 11 | REFUSE, nonce reuse | REFUSE SUB-10 |
| 12 | REFUSE, evidence for a different envelope | REFUSE COV-A02 |
| 13 | REFUSE, superseded credential | REFUSE COV-A02 |

13/13 decisions reproduced; all mutated-body digests in the
fixtures file also recompute to their stated values.

## Lifecycle properties (all PASS)

Stop before commitment prevents it; stop and revocation *between*
reservation and commitment prevent it (no commitment entry is
written); expiry reached before commitment prevents it (SUB-09 at
the strengthened final check); a committed approval never returns to
issued; successful settlement requires the commitment (crossing) —
settlement against a reserved-only approval refuses; validated
failure releases principal, consumes the actual fee, and spends the
approval; success consumes exactly once and a repeat application
changes nothing; conclusive non-execution releases expenditure and
spends the approval; a missing outcome preserves the reservation
with the unresolved annotation derived; pre-commit cancellation
releases and voids; recovery never restarts the approval-age clock
(the provider issuance record and the recorded issuance ledger
survive restore unchanged) and never restores committed permission
(consumed stays consumed); a durable record that does not extend
the acknowledged anchor suspends new grants (COV-PER-05); mandate
amendment carries consumed totals and outstanding reservations
(COV-MAN-03).

## Acceptance battery

All 10 SUB cases, all 24 COV-A groups, and all 12 paper scenarios
executed as scripted decision tests and passed. Notes on three:

- **SUB-05** (network context changed after evaluation): refusal
  surfaces as COV-A03 — the change breaks the policy/mandate network
  agreement, which is checked before the envelope-network rule.
- **SUB-09** is exercised at the commitment boundary (expiry reached
  inside the reservation–commit interval): an expiry at or below the
  decision tip combined with the profile's last-ledger bound is the
  §7 forbidden combination and refuses earlier by construction.
- **COV-A20** refuses at envelope validation (disallowed network),
  the same path as Fixture 8.

## Verifier five-way exercise (COV-EVD-12)

| Package | Result |
|---|---|
| Complete package from a real engine run | **VERIFIED** |
| Policy artifact bytes altered after the fact | **INVALID** |
| Issuance record removed | **INCOMPLETE** (gap named) |
| Wrong accepted operator trust digest | **UNTRUSTED** |
| Anchor truncated behind the record | **STALE** |
| Evidence record tampered and re-chained against the original anchor | **INVALID** (SUB-16) |

## Freshness (COV-POL-23)

Agreeing live channels: the grant path works. A replaying channel
disagreeing with a live channel: obtaining a tip refuses
(COV-POL-23). A replaying channel as the only source: presentation
still refuses — its tip becomes the decision observation and the
attested decision context in the authentication evidence no longer
matches (COV-A02); the stale channel cannot produce a grant. A down
channel refuses with no cached fallback. A stale caller-supplied
decision observation refuses (lag 1).

## Demonstration profile (§16.4), offline form

All 9 assertions executed against the synthetic ledger under the
P-EX-1 bounds (per-op 2,000,000; cumulative 3,000,000; fees
100/300): A (1,500,000) succeeds; B (2,000,000) refused on the
remaining cumulative authority (COV-POL-18); C (1,000,000) succeeds
(consumed 2,500,000); re-presenting A refuses (SUB-10); a changed
transaction under a fresh approval refuses (COV-I02); a committed
operation with no settlement stays unresolved with its reservation
retained; restart preserves consumed totals; stop prevents further
commitments; the independent verifier returns VERIFIED on the
exported package.

## NOT RUN — with reasons

| Item | Status | Reason |
|---|---|---|
| §16.4 demonstration, live form (testnet signing) | **NOT RUN** | Outside the release: no live signing authority of any kind, including testnet, was authorized. Never simulated into a pass. |
| Freshness qualification, live-endpoint part | **NOT RUN — still owed** | Astra's obligation requires evidence against a real endpoint; this phase is offline-only. The offline part (simulated stale/replaying channels refuse) is discharged above. |
| Real authentication mechanism | **NOT RUN** | Requires a future spec revision (COV-ENV-08) before execution-capable signing can be considered. The synthetic providers are the only providers in this phase, by design. |
| §7 binary transaction codec / real XRPL serialization | **NOT RUN** | Live-profile work. Phase 1 uses the synthetic codec below. |
| sTLA+ differential against the models | **NOT RUN** | Deferred by ruling in the tribunal record; not part of this phase. |

## Named limitations

- **Synthetic transaction codec (`covtxsyn/1`):** the transaction
  digest is SHA-256 of the fixtures' labeled string and therefore
  binds the amount; it does not bind fee or sequence. Fee and
  sequence deviations are still refused — by the cap/field
  validation rules (COV-A14, COV-TXN-05) — not by the digest. The
  codec enforces the COV-TXN-05 closed field table. A digest that
  binds every field requires the §7 binary codec, which is
  live-profile work (NOT RUN above).
- **Mandate wire form (`COVMAN1`):** the spec fixes mandate
  contents and order but names no wire format; COVMAN1 is this
  phase's representation of it.
- **Anchor:** local and append-only in this phase; it is an
  ordering/commitment device for the evidence record, not an
  external publication.
- **Verification** is independence relative to a declared trust
  identity (COV-EVD-11), never "trustless": the verifier starts
  from a previously accepted operator trust digest obtained
  out-of-band.
