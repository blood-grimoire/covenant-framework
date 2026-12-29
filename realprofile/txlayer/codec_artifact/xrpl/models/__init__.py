"""Codec-only artifact initializer - ARTIFACT-LOCAL, NOT UPSTREAM.

This file is authored content of the Covenant codec-only artifact
construction (correction record section 9.2, step 3). The upstream
initializer at this position in the pinned xrpl-py 5.2.2 wheel
imports the full SDK surface - network clients, wallet,
transaction and ledger subpackages - and is replaced in this
artifact by this minimal file. It imports nothing and defines
nothing. The artifact is codec-only: no network client, wallet,
keypair, or transaction subpackage exists in this tree.
"""
