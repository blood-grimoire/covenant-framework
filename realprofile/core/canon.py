"""Canonical-encoding primitives for the Covenant framework (Phase 1).

Implements the construction rules shared by COVAP1 (COV-ENV-01),
COVPOL1 (Annex C) and COVAUTH1 (COV-ENV-08): LF-joined ``key=value``
lines, no trailing LF, printable ASCII only, closed field sets in a
fixed order, and strict value encodings per logical type.

Every parse failure raises :class:`Refusal` carrying the requirement
identifier that failed. A refused artifact is never partially
interpreted further by the caller.
"""

# ---------------------------------------------------------------------
# Candidate copy (addendum section 4.8 reuse map: "Reuse as copied").
# Source module: covenant/canon.py at Phase 1 commit 80eb806,
# sha256 993abb63b00b37d7f1c97e333cfb1b06002727a5e8d95838d381d12ebda5e49c.
# Copied without modification in milestone 2D; the Phase 1 original
# is immutable and is not imported by the candidate.
# ---------------------------------------------------------------------

import hashlib
import re

ZERO_DIGEST = "0" * 64

_IDENT_RE = re.compile(r"^[a-z0-9._-]{1,64}$")
_DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")
_INT_RE = re.compile(r"^(0|[1-9][0-9]*)$")
_NONCE_RE = re.compile(r"^[0-9a-f]{32}$")


class Refusal(Exception):
    """A framework refusal: requirement identifier + human reason.

    Refusal messages disclose only the refusal class and the
    requirement identifier (COV-R01(d)).
    """

    def __init__(self, rule, reason):
        super().__init__(f"{rule}: {reason}")
        self.rule = rule
        self.reason = reason


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def is_identifier(v) -> bool:
    return isinstance(v, str) and bool(_IDENT_RE.match(v))


def is_digest(v) -> bool:
    return isinstance(v, str) and bool(_DIGEST_RE.match(v))


def is_nonce(v) -> bool:
    return isinstance(v, str) and bool(_NONCE_RE.match(v))


def parse_int(v, rule, lo=None, hi=None, what="integer"):
    """Strict unsigned decimal: no leading zeros, exact range."""
    if not isinstance(v, str) or not _INT_RE.match(v):
        raise Refusal(rule, f"{what} is not a canonical unsigned integer: {v!r}")
    n = int(v)
    if lo is not None and n < lo:
        raise Refusal(rule, f"{what} below permitted range: {n}")
    if hi is not None and n > hi:
        raise Refusal(rule, f"{what} above permitted range: {n}")
    return n


# --- XRPL classic address (base58check, 20-byte payload) -------------------

_B58_ALPHABET = "rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz"
_B58_INDEX = {c: i for i, c in enumerate(_B58_ALPHABET)}


def _b58decode(s: str) -> bytes:
    n = 0
    for ch in s:
        if ch not in _B58_INDEX:
            raise ValueError("character outside the base58 alphabet")
        n = n * 58 + _B58_INDEX[ch]
    body = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    pad = len(s) - len(s.lstrip(_B58_ALPHABET[0]))
    return b"\x00" * pad + body


def is_account(v) -> bool:
    """True iff v is the unique canonical classic address of an account."""
    if not isinstance(v, str) or not (25 <= len(v) <= 35):
        return False
    try:
        raw = _b58decode(v)
    except ValueError:
        return False
    if len(raw) != 25 or raw[0] != 0x00:
        return False
    payload, checksum = raw[:21], raw[21:]
    expect = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    return checksum == expect


# --- Strict key=value block parsing -----------------------------------------


def parse_block(text, header, field_order, rule):
    """Parse a canonical block: exact header line, then each field of
    ``field_order`` exactly once, in order. Returns (fields, body_bytes).

    Refuses: wrong header, non-ASCII / non-printable content, blank
    lines, trailing LF, missing / duplicate / unknown / out-of-order
    fields, whitespace around '='.
    """
    if isinstance(text, bytes):
        raw = text
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            raise Refusal(rule, "block is not valid UTF-8")
    else:
        raw = text.encode("utf-8")
    if any(b < 0x20 or b > 0x7E for b in raw if b != 0x0A):
        raise Refusal(rule, "block contains a character outside printable ASCII")
    if text.endswith("\n") or "\n\n" in text or "\r" in text:
        raise Refusal(rule, "block is not in canonical LF form")
    lines = text.split("\n")
    if not lines or lines[0] != header:
        raise Refusal(rule, f"header is not exactly {header!r}")
    fields = {}
    order_seen = []
    for line in lines[1:]:
        if "=" not in line:
            raise Refusal(rule, f"line is not of the form <field-id>=<value>: {line!r}")
        key, _, value = line.partition("=")
        if key != key.strip() or value != value.strip() or " " in key:
            raise Refusal(rule, "whitespace around '=' or in a field identifier")
        if key in fields:
            raise Refusal(rule, f"duplicate field: {key}")
        if key not in field_order:
            raise Refusal(rule, f"unknown field: {key}")
        fields[key] = value
        order_seen.append(key)
    if order_seen != [f for f in field_order if f in fields]:
        raise Refusal(rule, "fields are out of order")
    missing = [f for f in field_order if f not in fields]
    if missing:
        raise Refusal(rule, f"required field absent: {missing[0]}")
    return fields, raw


def build_block(header, field_order, fields) -> bytes:
    lines = [header] + [f"{k}={fields[k]}" for k in field_order]
    return "\n".join(lines).encode("utf-8")
