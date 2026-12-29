"""Annex TXN-A representations (covspec-0.4.1 section 8).

Layer-1 Covenant code over the Layer-2 boundary: R1..R5 and the
closed transaction class of COV-TXN-05 as amended by the
corrected draft section 3. Nothing in this module produces a
transaction signature: R4/R5 are exercised at the representation
level only (a signature VALUE, where present, is data carried in
the object — producing one is milestone 2E's signer, which does
not exist in 2D).
"""

from __future__ import annotations

import hashlib

from realprofile.core.canon import Refusal
from realprofile.txlayer import boundary

TXN_PREFIX = bytes.fromhex("54584e00")
STX_PREFIX = bytes.fromhex("53545800")


def sha512half(data: bytes) -> bytes:
    return hashlib.sha512(data).digest()[:32]


def r1_of(tx: dict) -> bytes:
    """R1: the canonical binary serialization (Annex TXN-A)."""
    return boundary.encode_tx(tx)


def r2_of(r1: bytes) -> str:
    """R2: the transaction ID — SHA-512Half(TXN prefix || R1)."""
    return sha512half(TXN_PREFIX + r1).hex()


def r3_of(r1: bytes) -> bytes:
    """R3: the signing payload bytes — STX prefix || R1."""
    return STX_PREFIX + r1


def r4_of(r1_tx: dict, txn_signature_hex: str) -> bytes:
    """R4: R1's object with exactly the TxnSignature field added.

    Representation-level only: the signature value is carried as
    data. Nothing here signs."""
    tx = dict(r1_tx)
    tx["TxnSignature"] = txn_signature_hex.upper()
    return boundary.encode_tx(tx)


def r5_of(r4: bytes) -> str:
    """R5: the signed transaction's ID — SHA-512Half(TXN || R4)."""
    return sha512half(TXN_PREFIX + r4).hex()


def strip_signature(r4: bytes) -> bytes:
    """COV-TXN-06 rule 4: removing TxnSignature from R4 and
    re-serializing yields exactly R1. Raises (via the codec) on
    malformed input."""
    tx = boundary.decode_tx(r4)
    tx.pop("TxnSignature", None)
    return boundary.encode_tx(tx)


# --- The closed class (COV-TXN-05 as amended; COV-ATH-07 step 1) ---
CLOSED_CLASS_FIELDS = {
    "TransactionType", "Account", "Destination", "Amount", "Fee",
    "Sequence", "LastLedgerSequence", "Flags", "SigningPubKey",
    "DestinationTag",
}


def validate_r1(r1: bytes, rule="COV-TXN-05") -> dict:
    """Parse and validate R1 as a member of the closed class in
    its final (approval) form: a native XRP Payment with every
    economic field final, SigningPubKey present, TxnSignature
    absent, no field outside the closed set, and re-serialization
    of the decoded object byte-identical to the presented bytes
    (a non-canonical presentation is refused, never repaired).

    Returns the decoded transaction object. Raises Refusal."""
    try:
        tx = boundary.decode_tx(r1)
    except Exception as exc:
        raise Refusal(rule, f"R1 does not decode: {exc}")
    unknown = set(tx) - CLOSED_CLASS_FIELDS
    if unknown:
        raise Refusal(rule, f"fields outside the closed class: "
                            f"{sorted(unknown)}")
    if tx.get("TransactionType") != "Payment":
        raise Refusal(rule, "transaction is not a Payment")
    if "TxnSignature" in tx:
        raise Refusal(rule, "TxnSignature present in the unsigned "
                            "final form")
    if not tx.get("SigningPubKey"):
        raise Refusal(rule, "SigningPubKey absent")
    for field in ("Account", "Destination", "Amount", "Fee",
                  "Sequence", "LastLedgerSequence"):
        if field not in tx:
            raise Refusal(rule, f"final-form field absent: {field}")
    if not isinstance(tx["Amount"], str):
        raise Refusal(rule, "Amount is not a native XRP amount")
    try:
        amount = int(tx["Amount"])
        int(tx["Fee"])
        int(tx["Sequence"])
        int(tx["LastLedgerSequence"])
    except (TypeError, ValueError):
        raise Refusal(rule, "a numeric field is not an integer")
    if amount <= 0:
        raise Refusal(rule, "Amount is not positive")
    if boundary.encode_tx(tx) != r1:
        raise Refusal(rule, "R1 is not the canonical serialization "
                            "of its decoded object")
    return tx


def tx_facts(tx: dict) -> dict:
    """The decision facts of a validated R1 object, in the form
    the policy evaluation consumes."""
    return {
        "destination": tx["Destination"],
        "amount": int(tx["Amount"]),
        "fee": int(tx["Fee"]),
        "sequence": int(tx["Sequence"]),
        "last_ledger_sequence": int(tx["LastLedgerSequence"]),
        "signing_pub_key": tx["SigningPubKey"].upper(),
        "account": tx["Account"],
        "destination_tag": tx.get("DestinationTag"),
    }
