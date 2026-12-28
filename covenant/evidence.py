"""Evidence record and independent anchor (spec §15).

The evidence record is append-only and hash-chained: each entry's
digest binds the previous entry's digest and the entry's canonical
content, so a substituted record is detectable. The anchor is a
separate append-only chain committing to (entry count, head
digest) points of the record; an anchor history that does not
extend the previously accepted history is a substitution, not an
update (COV-EVD-09).
"""

import json

from .canon import ZERO_DIGEST, sha256_hex


def _canonical(entry: dict) -> bytes:
    return json.dumps(entry, sort_keys=True, separators=(",", ":")).encode("utf-8")


class EvidenceRecord:
    def __init__(self, entries=None):
        self.entries = entries or []

    def __len__(self):
        return len(self.entries)

    @property
    def head_digest(self):
        return self.entries[-1]["digest"] if self.entries else ZERO_DIGEST

    def append(self, kind, data):
        entry = {
            "seq": len(self.entries),
            "kind": kind,
            "data": data,
            "prev": self.head_digest,
        }
        entry["digest"] = sha256_hex(entry["prev"].encode() + _canonical(
            {k: entry[k] for k in ("seq", "kind", "data", "prev")}))
        self.entries.append(entry)
        return entry

    def verify_chain(self) -> bool:
        prev = ZERO_DIGEST
        for i, e in enumerate(self.entries):
            if e["seq"] != i or e["prev"] != prev:
                return False
            expect = sha256_hex(e["prev"].encode() + _canonical(
                {k: e[k] for k in ("seq", "kind", "data", "prev")}))
            if expect != e["digest"]:
                return False
            prev = e["digest"]
        return True

    def to_dict(self):
        return {"entries": self.entries}

    @classmethod
    def from_dict(cls, d):
        return cls(entries=[dict(e) for e in d["entries"]])


class Anchor:
    """Append-only anchor chain over evidence-record heads."""

    def __init__(self, identity, entries=None):
        self.identity = identity
        self.entries = entries or []

    @property
    def head(self):
        return self.entries[-1] if self.entries else None

    def commit(self, record: EvidenceRecord):
        entry = {
            "seq": len(self.entries),
            "record_count": len(record),
            "record_head": record.head_digest,
            "prev": self.entries[-1]["digest"] if self.entries else ZERO_DIGEST,
        }
        entry["digest"] = sha256_hex(entry["prev"].encode() + _canonical(
            {k: entry[k] for k in ("seq", "record_count", "record_head", "prev")}))
        self.entries.append(entry)
        return entry

    def covers(self, record: EvidenceRecord) -> bool:
        """True iff the anchor's latest entry commits to the record's
        current head (the anchor is not behind the record)."""
        h = self.head
        return bool(h) and h["record_head"] == record.head_digest \
            and h["record_count"] == len(record)

    def extends(self, other: "Anchor") -> bool:
        """True iff this anchor's history has `other`'s as a prefix."""
        if len(self.entries) < len(other.entries):
            return False
        return all(self.entries[i]["digest"] == other.entries[i]["digest"]
                   for i in range(len(other.entries)))

    def verify_chain(self) -> bool:
        prev = ZERO_DIGEST
        for i, e in enumerate(self.entries):
            if e["seq"] != i or e["prev"] != prev:
                return False
            expect = sha256_hex(e["prev"].encode() + _canonical(
                {k: e[k] for k in ("seq", "record_count", "record_head", "prev")}))
            if expect != e["digest"]:
                return False
            prev = e["digest"]
        return True

    def to_dict(self):
        return {"identity": self.identity, "entries": self.entries}

    @classmethod
    def from_dict(cls, d):
        return cls(d["identity"], entries=[dict(e) for e in d["entries"]])
