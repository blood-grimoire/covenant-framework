"""Finalized-transaction representation (spec §7, COV-TXN-01..05).

Phase 1 synthetic codec ``covtxsyn/1``: a transaction is a closed
field set validated against the normative transaction table
(COV-TXN-05) — Payment only, sequence-based, tfFullyCanonicalSig
required, no memos, no tickets, no NetworkID, no signing fields in
the presented form. The digest derivation follows the fixtures
file's labeled-string scheme (SHA-256 of
"COV-FIXTURE synthetic finalized transaction payment <amount>
drops"), which the fixtures define as the stand-in for the
network's canonical binary encoding. §7's binary codec is
implementation-stage work for a live profile and is not claimed
here; field-level binding in this phase is enforced by validation
of the closed field set plus the envelope's own bindings.
"""

from .canon import Refusal, is_account, parse_int, sha256_hex

REQUIRED = ["TransactionType", "Account", "Destination", "Amount",
            "Fee", "Sequence", "LastLedgerSequence", "Flags"]
OPTIONAL = ["DestinationTag"]
FORBIDDEN = ["SigningPubKey", "TxnSignature", "NetworkID",
             "TicketSequence", "Memos", "Paths", "SendMax", "AccountTxnID"]
FULLY_CANONICAL_SIG = 0x80000000


class Transaction:
    def __init__(self, fields):
        self.fields = dict(fields)
        self.amount = int(fields["Amount"])
        self.fee = int(fields["Fee"])
        self.digest = synthetic_tx_digest(self.amount)


def synthetic_tx_digest(amount_drops: int) -> str:
    return sha256_hex(
        f"COV-FIXTURE synthetic finalized transaction payment {amount_drops} drops"
        .encode("utf-8"))


def validate_transaction(fields, rule="COV-TXN-05"):
    """Validate a presented finalized transaction's field set.

    Returns a Transaction. Raises Refusal on any shape violation.
    """
    if not isinstance(fields, dict):
        raise Refusal(rule, "transaction is not a field set")
    for name in FORBIDDEN:
        if name in fields:
            raise Refusal("COV-A13", f"forbidden field present: {name}")
    for name in fields:
        if name not in REQUIRED + OPTIONAL:
            raise Refusal("COV-A13", f"unlisted field present: {name}")
    for name in REQUIRED:
        if name not in fields:
            raise Refusal("COV-A13", f"required field absent: {name}")
    if fields["TransactionType"] != "Payment":
        raise Refusal("COV-A13", "transaction type is not Payment")
    if not is_account(fields["Account"]):
        raise Refusal(rule, "Account is not a canonical account")
    if not is_account(fields["Destination"]):
        raise Refusal(rule, "Destination is not a canonical account")
    amt = fields["Amount"]
    if isinstance(amt, dict):
        raise Refusal("COV-A13", "Amount names an issued asset; native only")
    parse_int(str(amt) if not isinstance(amt, int) else _int_str(amt),
              rule, lo=1, hi=10**17, what="Amount")
    if isinstance(amt, int) and amt <= 0:
        raise Refusal(rule, "Amount must be positive")
    fee = fields["Fee"]
    parse_int(str(fee) if not isinstance(fee, int) else _int_str(fee),
              rule, lo=0, hi=10**9, what="Fee")
    parse_int(str(fields["Sequence"]), rule, lo=0, what="Sequence")
    parse_int(str(fields["LastLedgerSequence"]), rule, lo=1,
              what="LastLedgerSequence")
    flags = fields["Flags"]
    if not isinstance(flags, int) or flags != FULLY_CANONICAL_SIG:
        raise Refusal(rule, "Flags must be exactly tfFullyCanonicalSig")
    if "DestinationTag" in fields:
        parse_int(str(fields["DestinationTag"]), rule, lo=0, hi=4294967295,
                  what="DestinationTag")
    return Transaction(fields)


def _int_str(n: int) -> str:
    return str(n)
