"""Synthetic providers for Covenant Phase 1 — TEST ONLY.

This package is physically separated from the framework core
(``covenant/``): it imports nothing from the core, and the core
imports nothing from it. The harness (tests, demo, verifier wiring)
injects provider functions into the boundary; the providers
themselves are pure deterministic functions over nonsecret values.

WARNING (COV-ENV-08, Astra closure review #3 §3.4): ``covauth/1``
and the synthetic ``oath/1`` stand-in provide NO cryptographic proof
of possession or genuine human authorization — anyone holding the
(nonsecret) credential digest can reproduce every value here. They
exist so the specification's construction rules can be implemented
and conformance-tested offline. They must never provide authority
to a transaction-signing component, on any network. A real
authentication mechanism requires a new specification revision.
"""
