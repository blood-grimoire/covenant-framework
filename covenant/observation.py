"""Observation layer (COV-POL-17, COV-POL-23).

All ledger interaction in Phase 1 is simulated: a SyntheticLedger
stands in for the network, and observation endpoints read from it
(or misbehave, for the qualification tests). The boundary obtains
its tip itself, freshly, for each decision; endpoints must agree,
and the obtained tip is the only tip a decision may rest on.

The stale/replaying channel is the offline discharge of Astra's
freshness-qualification obligation: a channel that keeps serving an
obsolete index while the ledger has advanced disagrees with a live
channel, and the disagreement refuses (COV-POL-23 — an inconsistent
observation channel cannot establish freshness). The live-endpoint
form of that obligation remains owed and is labeled as such in the
RESULTS record.
"""

from .canon import Refusal


class SyntheticLedger:
    """A stand-in ledger: a current validated index that advances."""

    def __init__(self, index):
        self.index = index

    def advance(self, n=1):
        self.index += n
        return self.index


class LiveEndpoint:
    def __init__(self, ledger):
        self.ledger = ledger

    def tip(self):
        return self.ledger.index


class ReplayingEndpoint:
    """An unhealthy endpoint: serves one fixed, obsolete index forever."""

    def __init__(self, fixed_index):
        self.fixed_index = fixed_index

    def tip(self):
        return self.fixed_index


class DownEndpoint:
    def tip(self):
        raise Refusal("COV-POL-23", "observation channel unavailable")


class ObservationService:
    """The boundary's own observation: all endpoints must agree."""

    def __init__(self, endpoints):
        if not endpoints:
            raise ValueError("an observation service needs at least one endpoint")
        self.endpoints = dict(endpoints)

    def obtain_tip(self):
        values = {}
        for name, ep in self.endpoints.items():
            try:
                values[name] = ep.tip()
            except Refusal:
                raise
            except Exception as exc:  # channel failure is unavailability
                raise Refusal("COV-POL-23", f"observation channel {name} unavailable: {exc}")
        distinct = set(values.values())
        if len(distinct) != 1:
            raise Refusal(
                "COV-POL-23",
                f"observation channels disagree: {values}")
        return distinct.pop()
