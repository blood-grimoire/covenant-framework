#!/usr/bin/env python3
"""Wiring entry points for Covenant Phase 1.

This module — and only this module and the tests — imports both the
framework core (``covenant``) and the synthetic providers
(``synthetic_providers``) and injects the provider functions into
the core's entry points. The core never imports the providers, and
the providers never import the core: the separation is physical and
is checked by tests/test_separation.py.
"""

import json
import sys

from covenant.verify import verify_package
from synthetic_providers.covauth import covauth_attestation, oath1_binding


def main(argv=None):
    argv = argv or sys.argv[1:]
    if len(argv) == 3 and argv[0] == "verify":
        with open(argv[1]) as fh:
            package = json.load(fh)
        out = verify_package(package, argv[2], oath1_binding, covauth_attestation)
        print(json.dumps(out, indent=2))
        return 0 if out["result"] == "VERIFIED" else 1
    print("usage: python3 wire.py verify <package.json> <accepted-trust-digest>")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
