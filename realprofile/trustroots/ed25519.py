"""Ed25519 signing for the laboratory anchor identity, via OpenSSL.

The design (addendum DR-04 section 4.1, correction record section 11)
requires vetted cryptographic operations. This laboratory has no Python
`cryptography` package installed; the vetted library present is OpenSSL
3 (libcrypto.so.3), used here through ctypes EVP calls. Only raw-key
construction, signing, and verification are exposed. Key material is
handled as bytes in memory; this module never logs or prints it.

This is the anchor keeper's signing path only. It is NOT the COV-ENV-16
strict acceptance layer (that is milestone 2D work).

Q3-R04 remediation (Stage 3 Requalification Review No. 2, register
item 1 implementation): the ctypes interface is declared COMPLETELY —
every EVP function accessed carries explicit argtypes and restype,
with pointer parameters typed as c_void_p / POINTER forms, so no
pointer ever crosses the FFI as a default C int (the truncation risk
the review named). Every allocation result is checked before use;
raw key and signature output lengths are confirmed (32 / 64 bytes)
and any other length refuses; ownership is released on every path,
success and error alike; the OpenSSL error queue is drained on
failure paths (and cleared at entry) so a stale error can neither
mask nor imitate a later one; verification is fail-closed — any
anomaly, including malformed inputs, returns False, never raises.
OpenSSL itself is unchanged (the adopted item 1 disposition retains
the EVP substrate under DR-04).
"""

from __future__ import annotations

import ctypes
import hashlib
import os

_libcrypto = ctypes.CDLL("libcrypto.so.3")

# -- complete ABI declarations (Q3-R04) --------------------------------
# Every function this module accesses, with its full prototype.
# Pointer-typed parameters are c_void_p (or an explicit POINTER), so
# ctypes marshals full-width addresses in both directions.
_VP = ctypes.c_void_p
_SZ = ctypes.c_size_t

_libcrypto.EVP_PKEY_CTX_new_id.argtypes = [ctypes.c_int, _VP]
_libcrypto.EVP_PKEY_CTX_new_id.restype = _VP
_libcrypto.EVP_PKEY_CTX_free.argtypes = [_VP]
_libcrypto.EVP_PKEY_CTX_free.restype = None
_libcrypto.EVP_PKEY_keygen_init.argtypes = [_VP]
_libcrypto.EVP_PKEY_keygen_init.restype = ctypes.c_int
_libcrypto.EVP_PKEY_keygen.argtypes = [_VP, ctypes.POINTER(_VP)]
_libcrypto.EVP_PKEY_keygen.restype = ctypes.c_int
_libcrypto.EVP_PKEY_new_raw_private_key.argtypes = [
    ctypes.c_int, _VP, _VP, _SZ]
_libcrypto.EVP_PKEY_new_raw_private_key.restype = _VP
_libcrypto.EVP_PKEY_new_raw_public_key.argtypes = [
    ctypes.c_int, _VP, _VP, _SZ]
_libcrypto.EVP_PKEY_new_raw_public_key.restype = _VP
_libcrypto.EVP_PKEY_free.argtypes = [_VP]
_libcrypto.EVP_PKEY_free.restype = None
_libcrypto.EVP_PKEY_get_raw_private_key.argtypes = [
    _VP, _VP, ctypes.POINTER(_SZ)]
_libcrypto.EVP_PKEY_get_raw_private_key.restype = ctypes.c_int
_libcrypto.EVP_PKEY_get_raw_public_key.argtypes = [
    _VP, _VP, ctypes.POINTER(_SZ)]
_libcrypto.EVP_PKEY_get_raw_public_key.restype = ctypes.c_int
_libcrypto.EVP_MD_CTX_new.argtypes = []
_libcrypto.EVP_MD_CTX_new.restype = _VP
_libcrypto.EVP_MD_CTX_free.argtypes = [_VP]
_libcrypto.EVP_MD_CTX_free.restype = None
# EVP_DigestSignInit / EVP_DigestVerifyInit:
# (EVP_MD_CTX *ctx, EVP_PKEY_CTX **pctx, const EVP_MD *type,
#  ENGINE *e, EVP_PKEY *pkey)
_libcrypto.EVP_DigestSignInit.argtypes = [_VP, _VP, _VP, _VP, _VP]
_libcrypto.EVP_DigestSignInit.restype = ctypes.c_int
_libcrypto.EVP_DigestVerifyInit.argtypes = [_VP, _VP, _VP, _VP, _VP]
_libcrypto.EVP_DigestVerifyInit.restype = ctypes.c_int
# EVP_DigestSign: (ctx, sigret, *sigsize, tbs, tbslen)
_libcrypto.EVP_DigestSign.argtypes = [_VP, _VP, ctypes.POINTER(_SZ),
                                      _VP, _SZ]
_libcrypto.EVP_DigestSign.restype = ctypes.c_int
# EVP_DigestVerify: (ctx, sigret, sigsize, tbs, tbslen)
_libcrypto.EVP_DigestVerify.argtypes = [_VP, _VP, _SZ, _VP, _SZ]
_libcrypto.EVP_DigestVerify.restype = ctypes.c_int
# Error queue (Q3-R04 secondary): drained on failure paths.
_libcrypto.ERR_get_error.argtypes = []
_libcrypto.ERR_get_error.restype = ctypes.c_ulong
_libcrypto.ERR_clear_error.argtypes = []
_libcrypto.ERR_clear_error.restype = None

EVP_PKEY_ED25519 = 1087  # NID_ed25519


def _drain_errors() -> None:
    """Consume every queued OpenSSL error code. Called on failure
    paths (and to clear the queue at operation entry) so error
    state never leaks across operations."""
    while _libcrypto.ERR_get_error():
        pass


def libcrypto_path() -> str:
    return "/usr/lib/x86_64-linux-gnu/libcrypto.so.3"


def generate_keypair() -> tuple[bytes, bytes]:
    """Return (private_seed_32, public_key_32) from OpenSSL keygen."""
    _drain_errors()
    ctx = _libcrypto.EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, None)
    if not ctx:
        _drain_errors()
        raise RuntimeError("EVP_PKEY_CTX_new_id failed")
    pkey = ctypes.c_void_p()
    try:
        if _libcrypto.EVP_PKEY_keygen_init(ctx) != 1:
            _drain_errors()
            raise RuntimeError("EVP_PKEY_keygen_init failed")
        if _libcrypto.EVP_PKEY_keygen(ctx, ctypes.byref(pkey)) != 1 \
                or not pkey:
            _drain_errors()
            raise RuntimeError("EVP_PKEY_keygen failed")
        return _raw_private(pkey), _raw_public(pkey)
    finally:
        _libcrypto.EVP_PKEY_CTX_free(ctx)
        if pkey:
            _libcrypto.EVP_PKEY_free(pkey)


def _pkey_from_private(seed: bytes):
    if len(seed) != 32:
        raise ValueError("Ed25519 private seed must be 32 bytes")
    buf = ctypes.create_string_buffer(seed, 32)
    pkey = _libcrypto.EVP_PKEY_new_raw_private_key(
        EVP_PKEY_ED25519, None, buf, 32)
    if not pkey:
        _drain_errors()
        raise RuntimeError("EVP_PKEY_new_raw_private_key failed")
    return pkey


def _pkey_from_public(pub: bytes):
    if len(pub) != 32:
        raise ValueError("Ed25519 public key must be 32 bytes")
    buf = ctypes.create_string_buffer(pub, 32)
    pkey = _libcrypto.EVP_PKEY_new_raw_public_key(
        EVP_PKEY_ED25519, None, buf, 32)
    if not pkey:
        _drain_errors()
        raise RuntimeError("EVP_PKEY_new_raw_public_key failed")
    return pkey


def _raw_private(pkey) -> bytes:
    buf = ctypes.create_string_buffer(32)
    ln = ctypes.c_size_t(32)
    if _libcrypto.EVP_PKEY_get_raw_private_key(
            pkey, buf, ctypes.byref(ln)) != 1:
        _drain_errors()
        raise RuntimeError("EVP_PKEY_get_raw_private_key failed")
    if ln.value != 32:
        # An Ed25519 raw private key is exactly 32 bytes; any other
        # reported length is an ABI/substrate anomaly — refuse.
        raise RuntimeError(
            f"raw private key length is {ln.value}, expected 32")
    return buf.raw[: ln.value]


def _raw_public(pkey) -> bytes:
    buf = ctypes.create_string_buffer(32)
    ln = ctypes.c_size_t(32)
    if _libcrypto.EVP_PKEY_get_raw_public_key(
            pkey, buf, ctypes.byref(ln)) != 1:
        _drain_errors()
        raise RuntimeError("EVP_PKEY_get_raw_public_key failed")
    if ln.value != 32:
        raise RuntimeError(
            f"raw public key length is {ln.value}, expected 32")
    return buf.raw[: ln.value]


def public_from_private(seed: bytes) -> bytes:
    pkey = _pkey_from_private(seed)
    try:
        return _raw_public(pkey)
    finally:
        _libcrypto.EVP_PKEY_free(pkey)


def sign(seed: bytes, message: bytes) -> bytes:
    _drain_errors()
    pkey = _pkey_from_private(seed)
    ctx = None
    try:
        ctx = _libcrypto.EVP_MD_CTX_new()
        if not ctx:
            _drain_errors()
            raise RuntimeError("EVP_MD_CTX_new failed")
        if _libcrypto.EVP_DigestSignInit(
                ctx, None, None, None, pkey) != 1:
            _drain_errors()
            raise RuntimeError("EVP_DigestSignInit failed")
        siglen = ctypes.c_size_t(64)
        sig = ctypes.create_string_buffer(64)
        msg = ctypes.create_string_buffer(message, max(1, len(message))) \
            if message else None
        if _libcrypto.EVP_DigestSign(
                ctx, sig, ctypes.byref(siglen), msg,
                len(message)) != 1:
            _drain_errors()
            raise RuntimeError("EVP_DigestSign failed")
        if siglen.value != 64:
            raise RuntimeError(
                f"signature length is {siglen.value}, expected 64")
        return sig.raw[: siglen.value]
    finally:
        if ctx:
            _libcrypto.EVP_MD_CTX_free(ctx)
        _libcrypto.EVP_PKEY_free(pkey)


def verify(pub: bytes, message: bytes, signature: bytes) -> bool:
    """Fail-closed verification: any anomaly — malformed key or
    signature lengths, allocation failure, substrate error — is a
    refusal (False), never an exception and never an acceptance."""
    try:
        if len(pub) != 32 or len(signature) != 64:
            return False
        _drain_errors()
        pkey = _pkey_from_public(pub)
        ctx = None
        try:
            ctx = _libcrypto.EVP_MD_CTX_new()
            if not ctx:
                _drain_errors()
                return False
            if _libcrypto.EVP_DigestVerifyInit(
                    ctx, None, None, None, pkey) != 1:
                _drain_errors()
                return False
            sig = ctypes.create_string_buffer(signature, 64)
            msg = ctypes.create_string_buffer(
                message, max(1, len(message))) if message else None
            result = _libcrypto.EVP_DigestVerify(
                ctx, sig, len(signature), msg, len(message))
            if result != 1:
                _drain_errors()
                return False
            return True
        finally:
            if ctx:
                _libcrypto.EVP_MD_CTX_free(ctx)
            _libcrypto.EVP_PKEY_free(pkey)
    except Exception:
        _drain_errors()
        return False


def key_id(pub: bytes) -> str:
    """Public identity digest of an anchor public key."""
    return hashlib.sha256(b"COVANCHOR1-PUB" + pub).hexdigest()


def load_or_create_keyfile(path: str) -> tuple[bytes, bytes, bool]:
    """Load the anchor private seed from `path` (mode 0600), or create it.

    Returns (seed, public_key, created). The seed is written with
    O_EXCL and fsynced (file, then directory) when created. The caller
    is the anchor keeper, running under the anchor identity; this file
    is the anchor's only key material.
    """
    if os.path.exists(path):
        with open(path, "rb") as fh:
            seed = fh.read()
        if len(seed) != 32:
            raise RuntimeError("anchor key file has wrong length")
        return seed, public_from_private(seed), False
    seed, pub = generate_keypair()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        written = os.write(fd, seed)
        if written != len(seed):
            raise RuntimeError("short write creating anchor key file")
        os.fsync(fd)
    finally:
        os.close(fd)
    dfd = os.open(os.path.dirname(path), os.O_RDONLY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)
    return seed, pub, True
