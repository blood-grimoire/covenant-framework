# blood-covenant — Covenant framework, Phase 1 implementation

A synthetic/offline implementation of the Covenant authorization
framework, built against the accepted specification:

- **Law:** `COVENANT-FRAMEWORK-SPEC-v0.3.md` (book commit `4e0019a`;
  107,947 bytes; sha256
  `67f96b3c12ec6e5a4dd80f79ca4083d9ba8a9c44f1988600414f0b7c46e0083f`)
- **Gate:** GATE-0 closed 15/15 by Astra's closure review #3 (book
  `9a52ab5`)
- **Release:** Mike Mingucci, 2026-12-28 13:42 PT — "approved for
  release" (first restricted implementation phase)

## Scope — read this first

This codebase makes authorization **decisions** and records durable
commitments against a synthetic ledger. Honestly stated:

- **No signing capability exists in this codebase.** There is no
  signer, no submission component, no network client, and no key
  material of any kind. Nothing here can move value on any network,
  including testnet.
- The only authentication/binding providers are the **synthetic**
  ones (`covauth/1` and the synthetic `oath/1` binding substitute),
  which live in the physically separated `synthetic_providers/`
  package. They are test-only constructions defined by the spec for
  this phase; per COV-ENV-08 they must never provide authority to an
  actual signing component. A real authentication mechanism requires
  a future spec revision.
- All ledger interaction is simulated/recorded observations
  (`covenant/observation.py`): synthetic endpoints, including a
  replaying/stale channel that must refuse.
- Post-commitment progression is driven only by synthetic settlement
  evidence supplied by the test harness, applying the spec's §11
  settlement table.

## Layout

- `covenant/` — the core: canonical serialization + digests
  (`canon.py`), COVPOL1 policy interpreter (`policy.py`), COVART1
  envelope codec (`envelope.py`), the synthetic transaction codec
  (`tx.py`), mandates (`mandate.py`), the observation layer
  (`observation.py`), the hash-chained evidence record + append-only
  anchor (`evidence.py`), the lifecycle/boundary engine
  (`boundary.py`), and the independent verifier (`verify.py`).
- `synthetic_providers/` — `covauth.py`: the covauth/1 attestation,
  the oath/1 binding substitute, and the provider issuance record.
  The core never imports this package and it never imports the core;
  `tests/test_separation.py` scans for exactly that, and for any
  network/process capability in either package.
- `wire.py` — the only place core and providers meet: it injects the
  provider functions into the verifier CLI.
- `tests/` — the conformance suites (below) plus `harness.py`, the
  synthetic world builder. Run everything with
  `python3 tests/run_all.py`.

## Stack

Python 3.12, standard library only. Blood is the house language for
spells, but Blood 0.0.23 is pre-alpha and impractical for this
multi-component deterministic engine (canonical serialization,
thread-safe commitment boundary, evidence chains, test harness)
within this phase; a companion Python implementation was chosen for
determinism and reproducibility, as the release permitted. The
choice and its reason are recorded here and in `RESULTS.md`.

## Conformance

See `RESULTS.md` for the real tallies: the 13 approval fixtures,
the 34 acceptance groups (SUB ×10, COV-A ×24), the 12 paper
scenarios, lifecycle property tests, the verifier's five-way
exercise, the freshness exercise, and the offline form of the §16.4
demonstration profile — plus the NOT RUN table (the live
demonstration and the live-endpoint freshness qualification are not
authorized in this phase and are recorded, never simulated into
passes).
