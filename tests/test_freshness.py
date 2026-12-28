"""COV-POL-23 freshness: the decision observation must be a
validated tip the boundary obtained itself, at zero ledger-index
lag from its decision-observation tip. The stale/replaying channel
refuses; a down channel refuses; agreement of independent channels
grants.

This discharges the OFFLINE part of Astra's freshness-qualification
obligation. The live-endpoint part — evidence that a real unhealthy
endpoint replaying an obsolete ledger cannot satisfy the rule — is
still owed and is recorded as NOT RUN in the results record.
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))

from harness import Suite, World  # noqa: E402
from covenant.canon import Refusal  # noqa: E402
from covenant.observation import (DownEndpoint, LiveEndpoint,  # noqa: E402
                                  ObservationService, ReplayingEndpoint,
                                  SyntheticLedger)


def main():
    s = Suite("Freshness (COV-POL-23)")

    # Live channels agree: the grant path works.
    w = World()
    art, tx, _ = w.issue()
    d = w.present(art, tx)
    s.check("agreeing live channels: grant path works", d.granted, repr(d))

    # A replaying channel replaying an obsolete ledger disagrees
    # with the live channel: obtaining a tip refuses.
    ledger = SyntheticLedger(109299000)
    stale = ReplayingEndpoint(109298500)
    obs = ObservationService({"stale-replay": stale, "live-1": LiveEndpoint(ledger)})
    try:
        obs.obtain_tip()
        refused = False
    except Refusal as r:
        refused = r.rule == "COV-POL-23"
    s.check("replaying channel vs live channel: tip refused (COV-POL-23)", refused)

    # A replaying channel as the only source also refuses end-to-end:
    # its tip becomes the decision observation, and the attested
    # decision context in the authentication evidence no longer
    # matches it (COV-A02) — the stale channel cannot produce a grant.
    w = World(endpoints={"stale-replay": stale})
    art, tx, _ = w.issue()
    d = w.present(art, tx)
    s.check("replaying channel end-to-end: presentation refuses (attested-context binding)",
            not d.granted and d.rule == "COV-A02", repr(d))

    # A down channel refuses rather than falling back to a cache.
    w = World(endpoints={"dead": DownEndpoint()})
    art, tx, _ = w.issue()
    d = w.present(art, tx)
    s.check("unavailable channel: refusal, no cached fallback",
            not d.granted and d.rule == "COV-POL-23", repr(d))

    # A decision observation that is not the boundary's own fresh
    # tip refuses even if it once was valid (cached/stale path): the
    # caller-supplied observation must equal the self-obtained tip.
    w = World()
    art, tx, _env = w.issue()
    d = w.boundary.present(art, tx, decision_observation=w.ledger.index)
    w2 = World()
    art2, tx2, _ = w2.issue()
    d2 = w2.boundary.present(art2, tx2,
                             decision_observation=w2.ledger.index - 1)
    s.check("stale caller-supplied decision observation: refused (COV-POL-23)",
            d.granted and not d2.granted and d2.rule == "COV-POL-23", repr(d2))

    ok = s.report()
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
