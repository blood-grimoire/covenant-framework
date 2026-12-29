"""COVSIG-VERIFY-1 — the strict Ed25519 acceptance layer
(COV-ENV-16; addendum DR-04 section 4.2; correction record
section 11, DR4-F03).

SEPARATELY ROOTED CRYPTOGRAPHIC CODE. This module is the strict
acceptance layer for every `covsig/1` verification in the
candidate (credential proof-of-possession checks and issuance
completion checks). It is verify-only: it produces no signatures,
holds no keys, and imports nothing outside the standard library.
Signature production remains with the custody component and its
named substrate; this layer accepts or refuses what production
presents.

The rule, implemented step by step (COV-ENV-16):

1. VARIANT. Only pure Ed25519 (RFC 8032) is accepted. The layer
   has no pre-hash or context parameter and no variant fallback:
   a signature produced under Ed25519ph or Ed25519ctx is an
   ordinary invalid signature here. This step is discharged by
   construction — the layer exposes no other variant.
2. PUBLIC KEY CANONICAL FORM. The 32-byte public key must decode
   canonically: the encoded y-coordinate must be less than p.
   Non-canonical representatives (y >= p) are refused.
3. PUBLIC KEY MEMBERSHIP. The decoded point A must lie in the
   prime-order subgroup, checked directly: [L]A = identity AND
   A != identity. Together these exclude the identity and every
   small-order point and admit exactly the non-identity points of
   the prime-order subgroup.
4. SIGNATURE FORM. The signature must be exactly 64 bytes
   R || S. R must decode canonically and satisfy the same
   membership rule as step 3. S must satisfy 0 <= S < L exactly,
   in its canonical little-endian encoding: a non-canonical
   scalar (S >= L) is refused, never reduced modulo L.
5. STRICT EQUATION. The cofactorless equation must hold:
   [S]B = R + [k]A, with k = SHA-512(R || A || M) reduced mod L
   over the exact presented encodings of R and A and the exact
   message bytes. A signature satisfying only the cofactored
   equation [8][S]B = [8]R + [8][k]A is refused.
6. IMPLEMENTATION RULE. Any acceptance path that cannot perform
   a check above must refuse rather than skip it. This
   implementation performs every check itself, in exact integer
   arithmetic; no library result is relied on for any step (the
   DR-04 section 4.2 discharge table is recorded in the milestone
   2D record).

Point arithmetic is affine over the twisted Edwards curve
-edwards25519, mirroring the exact-arithmetic discipline the
candidate already uses for credential registration checks
(realprofile/authority/credentials.py) — implemented here
independently, because this layer is separately rooted and
shares no code path with the components whose presentations it
judges.

verify() returns a Verdict(accepted, step, reason): on refusal,
`step` names the COV-ENV-16 step at which the presentation was
refused, so a refusal is evidence about exactly which rule fired.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)
_IDENTITY = (0, 1)


def _decode_point(enc: bytes):
    """Canonical decode of a 32-byte point encoding, or None.

    Canonical means the encoded y is less than p (step 2's rule,
    applied to R as well by step 4). Also refuses encodings whose
    x-recovery fails, and the x = 0 with sign-bit-set encoding,
    which RFC 8032 declares non-canonical."""
    if len(enc) != 32:
        return None
    y = int.from_bytes(enc, "little") & ((1 << 255) - 1)
    sign = enc[31] >> 7
    if y >= _P:
        return None
    xx = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P) % _P
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P != 0:
        x = x * _I % _P
    if (x * x - xx) % _P != 0:
        return None
    if x == 0 and sign == 1:
        return None
    if (x & 1) != sign:
        x = _P - x
    return (x, y)


def _encode_point(pt) -> bytes:
    x, y = pt
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _add(p1, p2):
    x1, y1 = p1
    x2, y2 = p2
    t = _D * x1 * x2 * y1 * y2 % _P
    x3 = (x1 * y2 + x2 * y1) * pow(1 + t, _P - 2, _P) % _P
    y3 = (y1 * y2 + x1 * x2) * pow(1 - t, _P - 2, _P) % _P
    return (x3, y3)


def _mul(pt, n: int):
    result = _IDENTITY
    addend = pt
    while n:
        if n & 1:
            result = _add(result, addend)
        addend = _add(addend, addend)
        n >>= 1
    return result


_BASE_Y = 4 * pow(5, _P - 2, _P) % _P
_BASE_X = pow((_BASE_Y * _BASE_Y - 1)
              * pow(_D * _BASE_Y * _BASE_Y + 1, _P - 2, _P) % _P,
              (_P + 3) // 8, _P)
if (_BASE_X * _BASE_X - (_BASE_Y * _BASE_Y - 1)
        * pow(_D * _BASE_Y * _BASE_Y + 1, _P - 2, _P)) % _P != 0:
    _BASE_X = _BASE_X * _I % _P
if _BASE_X & 1:
    _BASE_X = _P - _BASE_X
_BASE = (_BASE_X, _BASE_Y)


def in_prime_subgroup(pt) -> bool:
    """Step 3's membership rule: [L]P = identity and P != identity."""
    return pt != _IDENTITY and _mul(pt, _L) == _IDENTITY


@dataclass
class Verdict:
    accepted: bool
    step: int | None     # the COV-ENV-16 step that refused, if any
    reason: str


def decode_public_key(enc: bytes):
    """Steps 2–3 for a presented public key. Returns the point or
    raises ValueError naming the failed step."""
    pt = _decode_point(bytes(enc))
    if pt is None:
        raise ValueError("step 2: public key encoding is not canonical")
    if not in_prime_subgroup(pt):
        raise ValueError("step 3: public key is not a non-identity "
                         "member of the prime-order subgroup")
    return pt


def verify(public_key: bytes, message: bytes,
           signature: bytes) -> Verdict:
    """Strict verification of one Ed25519 presentation under
    COV-ENV-16. Pure function; no state; no fallback path."""
    public_key = bytes(public_key)
    signature = bytes(signature)
    message = bytes(message)
    # Step 2: the public key must decode canonically.
    a_pt = _decode_point(public_key)
    if a_pt is None:
        return Verdict(False, 2,
                       "public key encoding is not canonical "
                       "(encoded y >= p or no curve point)")
    # Step 3: the public key must be a non-identity member of the
    # prime-order subgroup.
    if not in_prime_subgroup(a_pt):
        return Verdict(False, 3,
                       "public key is the identity or a small-order "
                       "point, not a prime-order subgroup member")
    # Step 4: signature form — exactly 64 bytes; R canonically
    # decodable and in the subgroup; S canonical (0 <= S < L).
    if len(signature) != 64:
        return Verdict(False, 4,
                       f"signature is {len(signature)} bytes, "
                       "not exactly 64")
    r_enc, s_enc = signature[:32], signature[32:]
    r_pt = _decode_point(r_enc)
    if r_pt is None:
        return Verdict(False, 4,
                       "R encoding is not canonical (encoded y >= p "
                       "or no curve point)")
    if not in_prime_subgroup(r_pt):
        return Verdict(False, 4,
                       "R is the identity or a small-order point, "
                       "not a prime-order subgroup member")
    s = int.from_bytes(s_enc, "little")
    if s >= _L:
        return Verdict(False, 4,
                       "S is not canonical (S >= L); never reduced")
    # Step 5: the strict (cofactorless) equation over the exact
    # presented encodings.
    k = int.from_bytes(
        hashlib.sha512(r_enc + public_key + message).digest(),
        "little") % _L
    if _mul(_BASE, s) != _add(r_pt, _mul(a_pt, k)):
        return Verdict(False, 5,
                       "strict equation [S]B = R + [k]A does not hold")
    return Verdict(True, None, "accepted under COV-ENV-16")


def substrate_identity() -> dict:
    """The build identity this layer's evidence rests on.

    DEPENDENCY DECISION (milestone 2D, on evidence; the full
    reasoning is in the 2D record): the strict layer is built on
    exact integer arithmetic in this module plus the custody
    component's OpenSSL-EVP signature substrate for production.
    The `cryptography` package (pyca) is NOT installed on this
    machine and is not used anywhere in the candidate; the
    acceptance rule of COV-ENV-16 is implemented here in full
    regardless of substrate, because neither substrate exposes
    the rule's membership and canonicality rejections."""
    import ctypes
    import ctypes.util
    import hashlib as _h
    lib = ctypes.util.find_library("crypto") or "libcrypto.so.3"
    path = lib if lib.startswith("/") else \
        "/usr/lib/x86_64-linux-gnu/" + lib
    try:
        with open(path, "rb") as fh:
            digest = _h.sha256(fh.read()).hexdigest()
    except OSError:
        digest = None
    return {
        "strict_layer": "realprofile.strictsig (pure Python, "
                        "stdlib-only, exact arithmetic)",
        "signature_substrate": "OpenSSL libcrypto via EVP "
                               "(custody component)",
        "libcrypto_path": path,
        "libcrypto_sha256": digest,
        "pyca_cryptography": "not installed; not used",
    }
