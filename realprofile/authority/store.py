"""The authority store: SQLite under the pinned durability contract.

Addendum DR-02 section 2.2: SQLite 3.45.1 via CPython's sqlite3, with
the durability configuration pinned and VERIFIED BY READBACK at every
open — journal_mode=WAL, synchronous=FULL, foreign_keys=ON,
locking_mode=EXCLUSIVE on the writer connection, busy_timeout=0,
wal_autocheckpoint=1000, library version exactly 3.45.1. A setting
that cannot be confirmed is a startup refusal. The SQLite BUILD
identity (library artifact digest + compile-options readback) is
captured at open and recorded in the run evidence (correction record
section 11: the build identity, not the version number alone).

One transaction per event (addendum section 2.3): the event row and
its derived-state effects commit together under BEGIN IMMEDIATE, or
neither exists. Uniqueness lives in the schema: the issuance key,
one claim per operation, receipt consumption per receipt, the nonce
per mandate lineage, and the COVREQ1 replay key (actor, run, request
identity).

Derived state is a cache of the event order, never an authority
(correction record section 2): it is rebuilt by replaying the
accepted events, and recovery validates it against that replay
before any resume. Recovery overlays — reconciliation dispositions
recorded in writer.recovery events — are honored by the replay: a
residue grant disposed as refused on reconciliation contributes no
state effect, and the original event stands in the history either
way.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3

from realprofile.authority import credentials, events

SQLITE_VERSION_PIN = "3.45.1"
LIBSQLITE_PATH = "/usr/lib/x86_64-linux-gnu/libsqlite3.so.0"

SCHEMA = """
CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE events(
  seq INTEGER PRIMARY KEY,
  class TEXT NOT NULL,
  actor TEXT NOT NULL,
  generation INTEGER NOT NULL,
  request_digest TEXT NOT NULL UNIQUE,
  replay_actor TEXT NOT NULL,
  replay_identity TEXT NOT NULL,
  operation_id TEXT NOT NULL,
  payload BLOB NOT NULL,
  framed BLOB NOT NULL,
  decision INTEGER NOT NULL,
  reason TEXT NOT NULL,
  prev_chain TEXT NOT NULL,
  chain_digest TEXT NOT NULL UNIQUE,
  anchored INTEGER NOT NULL DEFAULT 0,
  anchor_seq INTEGER
);
CREATE UNIQUE INDEX events_replay_key ON events(replay_actor, replay_identity);
CREATE TABLE dispositions(
  replay_actor TEXT NOT NULL,
  replay_identity TEXT NOT NULL,
  event_seq INTEGER NOT NULL,
  response TEXT NOT NULL,
  PRIMARY KEY(replay_actor, replay_identity)
);
CREATE TABLE request_archive(
  seq INTEGER PRIMARY KEY,
  framed BLOB NOT NULL
);
CREATE TABLE mandates(
  lineage TEXT PRIMARY KEY,
  state TEXT NOT NULL,
  cap INTEGER NOT NULL,
  version INTEGER NOT NULL,
  state_digest TEXT NOT NULL,
  updated_seq INTEGER NOT NULL
);
CREATE TABLE nonces(
  lineage TEXT NOT NULL,
  nonce TEXT NOT NULL,
  operation_id TEXT NOT NULL,
  PRIMARY KEY(lineage, nonce)
);
CREATE TABLE operations(
  operation_id TEXT PRIMARY KEY,
  lineage TEXT NOT NULL,
  nonce TEXT NOT NULL,
  approval_state TEXT NOT NULL DEFAULT 'none',
  reserved INTEGER NOT NULL DEFAULT 0,
  committed INTEGER NOT NULL DEFAULT 0,
  settled INTEGER NOT NULL DEFAULT 0,
  commitment_digest TEXT,
  claim_actor TEXT,
  claim_instance TEXT,
  production_state TEXT NOT NULL DEFAULT 'none',
  production_config TEXT,
  prod_claim_actor TEXT,
  prod_claim_instance TEXT,
  release_state TEXT NOT NULL DEFAULT 'none',
  output_identity TEXT,
  attempt_state TEXT NOT NULL DEFAULT 'none',
  attempt_claimant TEXT,
  delivery_state TEXT NOT NULL DEFAULT 'none',
  recovery_generation INTEGER,
  successor_actor TEXT,
  successor_instance TEXT
);
CREATE TABLE accounting(
  lineage TEXT PRIMARY KEY,
  reserved_total INTEGER NOT NULL DEFAULT 0,
  committed_total INTEGER NOT NULL DEFAULT 0,
  settled_total INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE authority_flags(
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  updated_seq INTEGER NOT NULL
);
CREATE TABLE retired_instances(
  actor TEXT NOT NULL,
  instance TEXT NOT NULL,
  retired_seq INTEGER NOT NULL,
  PRIMARY KEY(actor, instance)
);
CREATE TABLE overlays(
  seq INTEGER PRIMARY KEY,
  outcome TEXT NOT NULL,
  recorded_seq INTEGER NOT NULL
);
CREATE TABLE credentials(
  credential_ref TEXT PRIMARY KEY,
  approver TEXT NOT NULL,
  credential_digest TEXT NOT NULL UNIQUE,
  public_key TEXT NOT NULL,
  cred_class TEXT NOT NULL,
  state TEXT NOT NULL,
  effective_from INTEGER NOT NULL,
  effective_until INTEGER,
  state_digest TEXT NOT NULL,
  updated_seq INTEGER NOT NULL
);
CREATE TABLE issuance_intents(
  credential_ref TEXT NOT NULL,
  envelope_digest TEXT NOT NULL,
  issuance_ledger INTEGER NOT NULL,
  payload_hash TEXT NOT NULL,
  signature TEXT NOT NULL,
  state TEXT NOT NULL,
  closure_class TEXT,
  attempts INTEGER NOT NULL DEFAULT 0,
  last_attempt_seq INTEGER,
  last_attempt_reason TEXT,
  preserved_seq INTEGER NOT NULL,
  registered_seq INTEGER,
  state_digest TEXT NOT NULL,
  PRIMARY KEY(credential_ref, envelope_digest)
);
CREATE TABLE policies(
  lineage TEXT PRIMARY KEY,
  policy_id TEXT NOT NULL,
  version INTEGER NOT NULL,
  policy_digest TEXT NOT NULL,
  body TEXT NOT NULL,
  state_digest TEXT NOT NULL,
  updated_seq INTEGER NOT NULL
);
"""

# Milestone 2C: the credentials table enforces COV-ENV-15 rule 1 at
# the schema level — a credential_ref permanently identifies exactly
# one COVCRED1 block (primary key) and a credential digest names
# exactly one credential (unique) — and the issuance_intents table
# enforces the COV-ENV-17 uniqueness key (credential_ref,
# envelope_digest) atomically: exactly one intent per key.

DERIVED_TABLES = [
    "mandates", "nonces", "operations", "accounting",
    "authority_flags", "retired_instances", "overlays",
    "credentials", "issuance_intents", "policies",
]


def schema_digest() -> str:
    return hashlib.sha256(SCHEMA.encode()).hexdigest()


def build_identity() -> dict:
    lib_digest = None
    if os.path.exists(LIBSQLITE_PATH):
        h = hashlib.sha256()
        with open(LIBSQLITE_PATH, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
        lib_digest = h.hexdigest()
    con = sqlite3.connect(":memory:")
    try:
        options = sorted(r[0] for r in con.execute("PRAGMA compile_options"))
    finally:
        con.close()
    return {
        "sqlite_version": sqlite3.sqlite_version,
        "library_path": LIBSQLITE_PATH,
        "library_sha256": lib_digest,
        "compile_options": options,
        "compile_options_digest": hashlib.sha256(
            "\n".join(options).encode()
        ).hexdigest(),
    }


class StoreRefusal(RuntimeError):
    pass


def mandate_state_digest(lineage: str, state: str, cap: int, version: int) -> str:
    return hashlib.sha256(events.canonical({
        "lineage": lineage, "state": state, "cap": cap, "version": version,
    })).hexdigest()


def policy_state_digest(lineage: str, policy_id: str, version: int,
                        policy_digest: str) -> str:
    """Milestone 2D: the derived-state digest of a policy
    registration (the value a superseding registration binds as
    its expected predecessor)."""
    return hashlib.sha256(events.canonical({
        "lineage": lineage, "policy_id": policy_id,
        "version": version, "policy_digest": policy_digest,
    })).hexdigest()


class Store:
    def __init__(self, conn: sqlite3.Connection, path: str):
        self.conn = conn
        self.path = path
        self.pragma_evidence: dict = {}
        self.build = build_identity()

    # -- open / create -------------------------------------------------
    @classmethod
    def _connect(cls, path: str) -> sqlite3.Connection:
        conn = sqlite3.connect(path, isolation_level=None, timeout=0)
        conn.row_factory = sqlite3.Row
        return conn

    @classmethod
    def _configure(cls, conn: sqlite3.Connection) -> dict:
        """Apply the pinned configuration and verify every setting by
        readback. Any mismatch is a refusal (addendum section 2.2)."""
        evidence = {}
        jm = conn.execute("PRAGMA journal_mode=WAL").fetchone()[0]
        evidence["journal_mode"] = jm
        if jm != "wal":
            raise StoreRefusal(f"journal_mode readback {jm!r}, pinned 'wal'")
        conn.execute("PRAGMA synchronous=FULL")
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA locking_mode=EXCLUSIVE")
        conn.execute("PRAGMA busy_timeout=0")
        conn.execute("PRAGMA wal_autocheckpoint=1000")
        for pragma, want in (
            ("synchronous", 2), ("foreign_keys", 1),
            ("locking_mode", "exclusive"), ("busy_timeout", 0),
            ("wal_autocheckpoint", 1000),
        ):
            got = conn.execute(f"PRAGMA {pragma}").fetchone()[0]
            evidence[pragma] = got
            if got != want:
                raise StoreRefusal(
                    f"PRAGMA {pragma} readback {got!r}, pinned {want!r}"
                )
        if sqlite3.sqlite_version != SQLITE_VERSION_PIN:
            raise StoreRefusal(
                f"sqlite library version {sqlite3.sqlite_version}, "
                f"pinned {SQLITE_VERSION_PIN}"
            )
        evidence["sqlite_version"] = sqlite3.sqlite_version
        return evidence

    @classmethod
    def create(cls, path: str, genesis_payload: dict) -> "Store":
        if os.path.exists(path):
            raise StoreRefusal("store file already exists")
        conn = cls._connect(path)
        store = cls(conn, path)
        store.pragma_evidence = cls._configure(conn)
        conn.executescript(SCHEMA)
        app_id = int(schema_digest()[:7], 16)
        conn.execute(f"PRAGMA application_id={app_id}")
        conn.execute(
            "INSERT INTO meta(key, value) VALUES('schema_digest', ?)",
            (schema_digest(),),
        )
        conn.execute(
            "INSERT INTO meta(key, value) VALUES('sqlite_build', ?)",
            (json.dumps(store.build, sort_keys=True),),
        )
        # Genesis event, seq 0: binds the manifest digest, the frozen
        # COVREV1 entry digest, the anchor genesis identity, and the
        # stage 2 release record digest (addendum section 2.3).
        payload = events.canonical(genesis_payload)
        framed = events.frame_event(
            0, "genesis", b"\x00" * 32, 0,
            hashlib.sha256(b"COVGENESIS-REQ" + payload).digest(),
            b"\x00" * 32, payload, events.DECISION_RECORD, "",
            b"\x00" * 32,
        )
        chain = events.chain_digest(framed)
        conn.execute("BEGIN IMMEDIATE")
        try:
            conn.execute(
                "INSERT INTO events(seq, class, actor, generation,"
                " request_digest, replay_actor, replay_identity,"
                " operation_id, payload, framed, decision, reason,"
                " prev_chain, chain_digest, anchored, anchor_seq)"
                " VALUES(0, 'genesis', ?, 0, ?, '', '', ?, ?, ?, 2, '',"
                " ?, ?, 0, NULL)",
                (
                    "00" * 32,
                    hashlib.sha256(b"COVGENESIS-REQ" + payload).hexdigest(),
                    "00" * 32, payload, framed, "00" * 32, chain.hex(),
                ),
            )
            conn.execute("COMMIT")
        except BaseException:
            conn.execute("ROLLBACK")
            raise
        return store

    @classmethod
    def open(cls, path: str) -> "Store":
        if not os.path.exists(path):
            raise StoreRefusal("store file does not exist")
        conn = cls._connect(path)
        store = cls(conn, path)
        store.pragma_evidence = cls._configure(conn)
        row = conn.execute(
            "SELECT value FROM meta WHERE key='schema_digest'"
        ).fetchone()
        if row is None or row[0] != schema_digest():
            raise StoreRefusal("schema digest mismatch at open")
        app_id = conn.execute("PRAGMA application_id").fetchone()[0]
        if app_id != int(schema_digest()[:7], 16):
            raise StoreRefusal("application_id mismatch at open")
        return store

    # -- basic accessors -------------------------------------------------
    def meta(self, key: str) -> str | None:
        row = self.conn.execute(
            "SELECT value FROM meta WHERE key=?", (key,)
        ).fetchone()
        return row[0] if row else None

    def set_meta(self, key: str, value: str) -> None:
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            self.conn.execute(
                "INSERT INTO meta(key, value) VALUES(?, ?)"
                " ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (key, value),
            )
            self.conn.execute("COMMIT")
        except BaseException:
            self.conn.execute("ROLLBACK")
            raise

    def genesis(self) -> dict:
        row = self.conn.execute(
            "SELECT payload FROM events WHERE seq=0"
        ).fetchone()
        if row is None:
            raise StoreRefusal("no genesis event in the store")
        return json.loads(row[0].decode())

    def head(self) -> tuple[int, str]:
        row = self.conn.execute(
            "SELECT seq, chain_digest FROM events ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        return row[0], row[1]

    def anchored_head(self) -> tuple[int, str | None]:
        row = self.conn.execute(
            "SELECT seq, chain_digest FROM events WHERE anchored=1"
            " ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        if row is None:
            return -1, None
        return row[0], row[1]

    def get_event(self, seq: int) -> dict | None:
        row = self.conn.execute(
            "SELECT * FROM events WHERE seq=?", (seq,)
        ).fetchone()
        return dict(row) if row else None

    def all_events(self) -> list[dict]:
        return [dict(r) for r in self.conn.execute(
            "SELECT * FROM events ORDER BY seq"
        )]

    def disposition(self, replay_actor: str, replay_identity: str) -> dict | None:
        row = self.conn.execute(
            "SELECT response FROM dispositions"
            " WHERE replay_actor=? AND replay_identity=?",
            (replay_actor, replay_identity),
        ).fetchone()
        return json.loads(row[0]) if row else None

    # -- original request archive (Q3-R02) -------------------------------
    # Evidence, not derived state: the exact framed COVREQ1 bytes of
    # every recorded request, retained under the event's own sequence
    # number inside the same transaction that inserts the event.
    # Recovery authenticates the ORIGINAL request from this archive;
    # it never reconstructs one. The table is deliberately absent
    # from DERIVED_TABLES: a derived-state rebuild must not touch
    # the evidence recovery authenticates against.
    def archive_request(self, seq: int, framed: bytes) -> None:
        """Retain the framed request bytes for event `seq`. Runs
        inside the caller's transaction (the event insert's)."""
        self.conn.execute(
            "INSERT INTO request_archive(seq, framed) VALUES(?, ?)",
            (seq, framed),
        )

    def archived_request(self, seq: int) -> bytes | None:
        row = self.conn.execute(
            "SELECT framed FROM request_archive WHERE seq=?", (seq,)
        ).fetchone()
        return row[0] if row else None

    def registered_intents(self, envelope_digest: str) -> list[dict]:
        """Every issuance intent for an envelope digest whose state
        is 'registered' (a completed, authenticated issuance). The
        commitment's binding resolution (Q3-R01) requires exactly
        one; zero or several are both refusals there."""
        return [dict(r) for r in self.conn.execute(
            "SELECT * FROM issuance_intents"
            " WHERE envelope_digest=? AND state='registered'",
            (envelope_digest,),
        )]

    def mark_anchored(self, seq: int, anchor_seq: int) -> None:
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            self.conn.execute(
                "UPDATE events SET anchored=1, anchor_seq=? WHERE seq=?",
                (anchor_seq, seq),
            )
            self.conn.execute("COMMIT")
        except BaseException:
            self.conn.execute("ROLLBACK")
            raise

    # -- chain validation --------------------------------------------------
    def validate_chain(self) -> str | None:
        """Recompute every event digest from its stored fields and
        verify the framed bytes and the chain linkage. Returns a
        refusal string, or None when the chain is intact. A
        substituted class or metadata field fails here, because
        COVEVT1 binds them all (correction record section 2)."""
        prev = "00" * 32
        for ev in self.all_events():
            try:
                framed = events.frame_event(
                    ev["seq"], ev["class"], bytes.fromhex(ev["actor"]),
                    ev["generation"], bytes.fromhex(ev["request_digest"]),
                    bytes.fromhex(ev["operation_id"]), ev["payload"],
                    ev["decision"], ev["reason"], bytes.fromhex(prev),
                )
            except (ValueError, KeyError) as exc:
                return f"event {ev['seq']}: reframing failed: {exc}"
            if framed != ev["framed"]:
                return f"event {ev['seq']}: stored frame does not recompute"
            if events.chain_digest(framed).hex() != ev["chain_digest"]:
                return f"event {ev['seq']}: chain digest mismatch"
            if ev["prev_chain"] != prev:
                return f"event {ev['seq']}: previous-chain linkage broken"
            prev = ev["chain_digest"]
        return None

    # -- derived state -----------------------------------------------------
    def mandate(self, lineage: str) -> dict | None:
        row = self.conn.execute(
            "SELECT * FROM mandates WHERE lineage=?", (lineage,)
        ).fetchone()
        return dict(row) if row else None

    def operation(self, operation_id: str) -> dict | None:
        row = self.conn.execute(
            "SELECT * FROM operations WHERE operation_id=?", (operation_id,)
        ).fetchone()
        return dict(row) if row else None

    def accounting(self, lineage: str) -> dict:
        row = self.conn.execute(
            "SELECT * FROM accounting WHERE lineage=?", (lineage,)
        ).fetchone()
        if row is None:
            return {"lineage": lineage, "reserved_total": 0,
                    "committed_total": 0, "settled_total": 0}
        return dict(row)

    def flag(self, key: str) -> str | None:
        row = self.conn.execute(
            "SELECT value FROM authority_flags WHERE key=?", (key,)
        ).fetchone()
        return row[0] if row else None

    def credential(self, credential_ref: str) -> dict | None:
        row = self.conn.execute(
            "SELECT * FROM credentials WHERE credential_ref=?",
            (credential_ref,),
        ).fetchone()
        return dict(row) if row else None

    def credential_by_digest(self, credential_digest: str) -> dict | None:
        row = self.conn.execute(
            "SELECT * FROM credentials WHERE credential_digest=?",
            (credential_digest,),
        ).fetchone()
        return dict(row) if row else None

    def active_credential_for(self, approver: str) -> dict | None:
        row = self.conn.execute(
            "SELECT * FROM credentials WHERE approver=? AND state='active'",
            (approver,),
        ).fetchone()
        return dict(row) if row else None

    def intent(self, credential_ref: str,
               envelope_digest: str) -> dict | None:
        row = self.conn.execute(
            "SELECT * FROM issuance_intents"
            " WHERE credential_ref=? AND envelope_digest=?",
            (credential_ref, envelope_digest),
        ).fetchone()
        return dict(row) if row else None

    def policy(self, lineage: str) -> dict | None:
        """The policy of record for a mandate lineage (milestone
        2D): the current COVPOL1 registration, if any."""
        row = self.conn.execute(
            "SELECT * FROM policies WHERE lineage=?", (lineage,)
        ).fetchone()
        return dict(row) if row else None

    def open_intents_for(self, credential_ref: str) -> list[dict]:
        rows = self.conn.execute(
            "SELECT * FROM issuance_intents"
            " WHERE credential_ref=? AND state='open'",
            (credential_ref,),
        ).fetchall()
        return [dict(r) for r in rows]

    def outstanding_count(self) -> int:
        """Committed and not yet settled (DR-05 section 5.3:
        outstanding operations are counted at the commitment class)."""
        return self.conn.execute(
            "SELECT COUNT(*) FROM operations"
            " WHERE approval_state='consumed' AND settled=0"
        ).fetchone()[0]

    def pipeline_count(self) -> int:
        """Operations inside the production/release pipeline: a claim
        stands and the delivery has not reached a final state."""
        return self.conn.execute(
            "SELECT COUNT(*) FROM operations"
            " WHERE production_state IN ('claimed', 'authorized', 'consumed')"
            " AND delivery_state NOT IN ('confirmed', 'uncertain')"
        ).fetchone()[0]

    # -- effect application (shared by live evaluation and replay) --------
    def _acct(self, lineage: str) -> None:
        self.conn.execute(
            "INSERT OR IGNORE INTO accounting(lineage) VALUES(?)", (lineage,)
        )

    def apply_effect(self, ev: dict, overlay_refused: bool = False) -> None:
        """Apply one event's derived-state effect inside the caller's
        transaction. Refusals and overlay-refused grants have no
        effect. This is the single effect path: live evaluation and
        recovery replay both use it, so the derived state the writer
        authorizes from is the state the replay reconstructs."""
        if ev["decision"] != events.DECISION_GRANT or overlay_refused:
            if ev["class"] == "writer.recovery" and ev["decision"] == events.DECISION_RECORD:
                self._apply_recovery_record(ev)
            elif ev["class"] == "issuance.complete" \
                    and ev["decision"] == events.DECISION_REFUSAL \
                    and not overlay_refused:
                self._apply_completion_refusal(ev)
            return
        cls = ev["class"]
        p = json.loads(ev["payload"].decode()) if ev["payload"] else {}
        seq = ev["seq"]
        c = self.conn
        if cls == "mandate.grant":
            sd = mandate_state_digest(p["lineage"], "active", p["cap"], 1)
            c.execute(
                "INSERT INTO mandates VALUES(?, 'active', ?, 1, ?, ?)",
                (p["lineage"], p["cap"], sd, seq),
            )
            self._acct(p["lineage"])
        elif cls in ("mandate.amend", "mandate.suspend", "mandate.lift",
                     "mandate.stop"):
            m = self.mandate(p["lineage"])
            state = {"mandate.amend": m["state"],
                     "mandate.suspend": "suspended",
                     "mandate.lift": "active",
                     "mandate.stop": "stopped"}[cls]
            cap = p["cap"] if cls == "mandate.amend" else m["cap"]
            version = m["version"] + 1
            sd = mandate_state_digest(p["lineage"], state, cap, version)
            c.execute(
                "UPDATE mandates SET state=?, cap=?, version=?,"
                " state_digest=?, updated_seq=? WHERE lineage=?",
                (state, cap, version, sd, seq, p["lineage"]),
            )
        elif cls == "authority.stop":
            c.execute(
                "INSERT INTO authority_flags VALUES('global_stop', '1', ?)"
                " ON CONFLICT(key) DO UPDATE SET value='1', updated_seq=?",
                (seq, seq),
            )
        elif cls == "nonce.register":
            op_id = hashlib.sha256(
                b"COVOP1" + p["lineage"].encode()
                + bytes.fromhex(p["nonce"])
            ).hexdigest()
            c.execute(
                "INSERT INTO nonces VALUES(?, ?, ?)",
                (p["lineage"], p["nonce"], op_id),
            )
            c.execute(
                "INSERT INTO operations(operation_id, lineage, nonce)"
                " VALUES(?, ?, ?)",
                (op_id, p["lineage"], p["nonce"]),
            )
        elif cls == "accounting.reserve":
            op = self.operation(p["operation"])
            c.execute(
                "UPDATE operations SET approval_state='standing',"
                " reserved=? WHERE operation_id=?",
                (p["amount"], p["operation"]),
            )
            a = self.accounting(op["lineage"])
            c.execute(
                "UPDATE accounting SET reserved_total=? WHERE lineage=?",
                (a["reserved_total"] + p["amount"], op["lineage"]),
            )
        elif cls == "accounting.release":
            op = self.operation(p["operation"])
            a = self.accounting(op["lineage"])
            c.execute(
                "UPDATE accounting SET reserved_total=? WHERE lineage=?",
                (a["reserved_total"] - op["reserved"], op["lineage"]),
            )
            c.execute(
                "UPDATE operations SET reserved=0 WHERE operation_id=?",
                (p["operation"],),
            )
        elif cls == "commitment.record":
            op = self.operation(p["operation"])
            a = self.accounting(op["lineage"])
            c.execute(
                "UPDATE operations SET approval_state='consumed',"
                " commitment_digest=?, committed=?, reserved=0"
                " WHERE operation_id=?",
                (p["commitment_digest"], p["amount"], p["operation"]),
            )
            c.execute(
                "UPDATE accounting SET reserved_total=?, committed_total=?"
                " WHERE lineage=?",
                (a["reserved_total"] - op["reserved"],
                 a["committed_total"] + p["amount"], op["lineage"]),
            )
        elif cls in ("accounting.settle", "settlement.record"):
            op = self.operation(p["operation"])
            a = self.accounting(op["lineage"])
            c.execute(
                "UPDATE operations SET settled=?, committed=0"
                " WHERE operation_id=?",
                (op["committed"], p["operation"]),
            )
            c.execute(
                "UPDATE accounting SET committed_total=?, settled_total=?"
                " WHERE lineage=?",
                (a["committed_total"] - op["committed"],
                 a["settled_total"] + op["committed"], op["lineage"]),
            )
        elif cls == "approval.cancel":
            op = self.operation(p["operation"])
            a = self.accounting(op["lineage"])
            c.execute(
                "UPDATE accounting SET reserved_total=? WHERE lineage=?",
                (a["reserved_total"] - op["reserved"], op["lineage"]),
            )
            c.execute(
                "UPDATE operations SET approval_state='voided',"
                " reserved=0 WHERE operation_id=?",
                (p["operation"],),
            )
        elif cls == "gate.claim":
            c.execute(
                "UPDATE operations SET claim_actor=?, claim_instance=?,"
                " production_state='claimed' WHERE operation_id=?",
                (ev["actor"], p["instance"], p["operation"]),
            )
        elif cls == "gate.production":
            c.execute(
                "UPDATE operations SET production_state='authorized',"
                " production_config=? WHERE operation_id=?",
                (p["config"], p["operation"]),
            )
        elif cls == "production.claim":
            c.execute(
                "UPDATE operations SET production_state='consumed',"
                " prod_claim_actor=?, prod_claim_instance=?"
                " WHERE operation_id=?",
                (ev["actor"], p["instance"], p["operation"]),
            )
        elif cls == "gate.release":
            c.execute(
                "UPDATE operations SET release_state='authorized',"
                " output_identity=? WHERE operation_id=?",
                (p["output"], p["operation"]),
            )
        elif cls == "delivery.attempt":
            c.execute(
                "UPDATE operations SET attempt_state='recorded',"
                " attempt_claimant=?, delivery_state='attempted'"
                " WHERE operation_id=?",
                (ev["actor"], p["operation"]),
            )
        elif cls == "delivery.confirm":
            c.execute(
                "UPDATE operations SET delivery_state='confirmed'"
                " WHERE operation_id=?",
                (p["operation"],),
            )
        elif cls == "delivery.uncertain":
            c.execute(
                "UPDATE operations SET delivery_state='uncertain'"
                " WHERE operation_id=?",
                (p["operation"],),
            )
        elif cls == "recovery.claim":
            c.execute(
                "UPDATE operations SET recovery_generation=?,"
                " successor_actor=?, successor_instance=?"
                " WHERE operation_id=?",
                (p["new_generation"], p["successor_actor"],
                 p["successor_instance"], p["operation"]),
            )
            c.execute(
                "INSERT OR REPLACE INTO retired_instances VALUES(?, ?, ?)",
                (p["claimant_actor_digest"], p["claimant_instance"], seq),
            )
        elif cls == "credential.enroll":
            blk = credentials.parse_block(p["block"])
            sd = credentials.credential_state_digest(
                p["credential_ref"], p["approver"], p["credential_digest"],
                "active", seq, None)
            c.execute(
                "INSERT INTO credentials VALUES(?, ?, ?, ?, ?, 'active',"
                " ?, NULL, ?, ?)",
                (p["credential_ref"], p["approver"], p["credential_digest"],
                 blk["public_key"], p["cred_class"], seq, sd, seq),
            )
        elif cls == "credential.supersede":
            old = self.credential(p["predecessor_ref"])
            sd_old = credentials.credential_state_digest(
                old["credential_ref"], old["approver"],
                old["credential_digest"], "superseded",
                old["effective_from"], seq)
            c.execute(
                "UPDATE credentials SET state='superseded',"
                " effective_until=?, state_digest=?, updated_seq=?"
                " WHERE credential_ref=?",
                (seq, sd_old, seq, old["credential_ref"]),
            )
            blk = credentials.parse_block(p["block"])
            sd = credentials.credential_state_digest(
                p["credential_ref"], p["approver"], p["credential_digest"],
                "active", seq, None)
            c.execute(
                "INSERT INTO credentials VALUES(?, ?, ?, ?, ?, 'active',"
                " ?, NULL, ?, ?)",
                (p["credential_ref"], p["approver"], p["credential_digest"],
                 blk["public_key"], p["cred_class"], seq, sd, seq),
            )
        elif cls in ("credential.revoke", "credential.emergency_revoke"):
            cred = self.credential(p["credential_ref"])
            sd = credentials.credential_state_digest(
                cred["credential_ref"], cred["approver"],
                cred["credential_digest"], "revoked",
                cred["effective_from"], seq)
            c.execute(
                "UPDATE credentials SET state='revoked', effective_until=?,"
                " state_digest=?, updated_seq=? WHERE credential_ref=?",
                (seq, sd, seq, cred["credential_ref"]),
            )
            if cls == "credential.emergency_revoke":
                # Closure package section 2, row 4: the compromise
                # revocation and the T3 closure of every open intent
                # naming the credential are one ordered authority
                # effect — neither half lands without the other.
                for row in self.open_intents_for(cred["credential_ref"]):
                    sd_i = credentials.intent_state_digest(
                        row["credential_ref"], row["envelope_digest"],
                        "closed", "T3", row["issuance_ledger"],
                        row["payload_hash"])
                    c.execute(
                        "UPDATE issuance_intents SET state='closed',"
                        " closure_class='T3', state_digest=?"
                        " WHERE credential_ref=? AND envelope_digest=?",
                        (sd_i, row["credential_ref"],
                         row["envelope_digest"]),
                    )
        elif cls == "issuance.preserve":
            if self.intent(p["credential_ref"],
                           p["envelope_digest"]) is None:
                sd = credentials.intent_state_digest(
                    p["credential_ref"], p["envelope_digest"], "open",
                    None, p["issuance_ledger"], p["payload_hash"])
                c.execute(
                    "INSERT INTO issuance_intents VALUES(?, ?, ?, ?, ?,"
                    " 'open', NULL, 0, NULL, NULL, ?, NULL, ?)",
                    (p["credential_ref"], p["envelope_digest"],
                     p["issuance_ledger"], p["payload_hash"],
                     p.get("signature") or "", seq, sd),
                )
        elif cls == "issuance.complete":
            row = self.intent(p["credential_ref"], p["envelope_digest"])
            if row is not None and row["state"] == "open":
                sd = credentials.intent_state_digest(
                    row["credential_ref"], row["envelope_digest"],
                    "registered", None, row["issuance_ledger"],
                    row["payload_hash"])
                # Milestone 2D form: the intent was preserved
                # without a signature (COV-ENV-17: intent precedes
                # signature); the completing signature is recorded
                # on the intent here. The 2C form preserved its
                # signature already and is unchanged.
                signature = row["signature"] or p.get("signature") or ""
                c.execute(
                    "UPDATE issuance_intents SET state='registered',"
                    " registered_seq=?, state_digest=?, signature=?"
                    " WHERE credential_ref=? AND envelope_digest=?",
                    (seq, sd, signature, row["credential_ref"],
                     row["envelope_digest"]),
                )
        elif cls == "policy.register":
            sd = policy_state_digest(
                p["lineage"], p["policy_id"], p["version"],
                p["policy_digest"])
            c.execute(
                "INSERT OR REPLACE INTO policies VALUES(?, ?, ?, ?,"
                " ?, ?, ?)",
                (p["lineage"], p["policy_id"], p["version"],
                 p["policy_digest"], p["body"], sd, seq),
            )
        elif cls == "issuance.close":
            row = self.intent(p["credential_ref"], p["envelope_digest"])
            if row is not None and row["state"] == "open":
                sd = credentials.intent_state_digest(
                    row["credential_ref"], row["envelope_digest"],
                    "closed", "T3", row["issuance_ledger"],
                    row["payload_hash"])
                c.execute(
                    "UPDATE issuance_intents SET state='closed',"
                    " closure_class='T3', state_digest=?"
                    " WHERE credential_ref=? AND envelope_digest=?",
                    (sd, row["credential_ref"], row["envelope_digest"]),
                )

    def _apply_completion_refusal(self, ev: dict) -> None:
        """A completion refusal's derived effect (COV-ENV-17 as
        amended): an attempt refusal is recorded against the request
        (attempt count, ledger and reason of the attempt; the intent
        itself is unchanged and stays open — its state digest covers
        lifecycle state, not attempt bookkeeping, so a conforming
        retry binds the same predecessor); a terminal determination
        (T1 INTENT_INTEGRITY, T2 INTENT_VOID) closes the intent
        permanently under its class. No other refusal reason touches
        the intent."""
        p = json.loads(ev["payload"].decode()) if ev["payload"] else {}
        reason = ev["reason"]
        row = self.intent(p.get("credential_ref", ""),
                          p.get("envelope_digest", ""))
        if row is None or row["state"] != "open":
            return
        if reason in ("EVIDENCE_MISMATCH", "SIGNATURE_INVALID"):
            self.conn.execute(
                "UPDATE issuance_intents SET attempts=attempts+1,"
                " last_attempt_seq=?, last_attempt_reason=?"
                " WHERE credential_ref=? AND envelope_digest=?",
                (ev["seq"], reason, row["credential_ref"],
                 row["envelope_digest"]),
            )
        elif reason in ("INTENT_INTEGRITY", "INTENT_VOID"):
            closure = "T1" if reason == "INTENT_INTEGRITY" else "T2"
            sd = credentials.intent_state_digest(
                row["credential_ref"], row["envelope_digest"], "closed",
                closure, row["issuance_ledger"], row["payload_hash"])
            self.conn.execute(
                "UPDATE issuance_intents SET state='closed',"
                " closure_class=?, state_digest=?"
                " WHERE credential_ref=? AND envelope_digest=?",
                (closure, sd, row["credential_ref"],
                 row["envelope_digest"]),
            )

    def _apply_recovery_record(self, ev: dict) -> None:
        p = json.loads(ev["payload"].decode()) if ev["payload"] else {}
        for item in p.get("reconciled", []):
            if item.get("outcome") == "refused-on-reconciliation":
                self.conn.execute(
                    "INSERT OR REPLACE INTO overlays VALUES(?, ?, ?)",
                    (item["seq"], "refused-on-reconciliation", ev["seq"]),
                )

    # -- replay / rebuild ----------------------------------------------------
    def rebuild_derived(self, upto_seq: int | None = None) -> None:
        """Rebuild every derived table by replaying the accepted
        events (optionally only those at or below upto_seq), honoring
        recovery overlays. Runs inside the caller's transaction."""
        c = self.conn
        for table in DERIVED_TABLES:
            c.execute(f"DELETE FROM {table}")
        overlays = {}
        evs = self.all_events()
        for ev in evs:
            if upto_seq is not None and ev["seq"] > upto_seq:
                continue
            if ev["class"] == "writer.recovery":
                p = json.loads(ev["payload"].decode()) if ev["payload"] else {}
                for item in p.get("reconciled", []):
                    if item.get("outcome") == "refused-on-reconciliation":
                        overlays[item["seq"]] = True
        for ev in evs:
            if upto_seq is not None and ev["seq"] > upto_seq:
                continue
            self.apply_effect(ev, overlay_refused=overlays.get(ev["seq"], False))

    def derived_dump(self) -> bytes:
        out = []
        for table in DERIVED_TABLES:
            rows = self.conn.execute(
                f"SELECT * FROM {table} ORDER BY 1, 2"
            ).fetchall()
            out.append(table + ":" + json.dumps(
                [list(r) for r in rows], sort_keys=True))
        return "\n".join(out).encode()

    def derived_valid(self) -> bool:
        """Validate the live derived tables against an independent
        replay: snapshot, rebuild, compare, and keep the rebuilt
        state (identical when valid)."""
        before = self.derived_dump()
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            self.rebuild_derived()
            after = self.derived_dump()
            self.conn.execute("COMMIT")
        except BaseException:
            self.conn.execute("ROLLBACK")
            raise
        return before == after
