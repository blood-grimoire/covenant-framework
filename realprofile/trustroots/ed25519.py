"""Ed25519 signing for the laboratory anchor identity, via OpenSSL.

The design (addendum DR-04 section 4.1, correction record section 11)
requires vetted cryptographic operations. This laboratory has no Python
`cryptography` package installed; the vetted library present is OpenSSL
3 (libcrypto.so.3), used here through ctypes EVP calls. Only raw-key
construction, signing, and verification are exposed. Key material is
handled as bytes in memory; this module never logs or prints it.

This is the anchor keeper's signing path only. It is NOT the COV-ENV-16
strict acceptance layer (that is milestone 2D work).
"""

from __future__ import annotations

import ctypes
import hashlib
import os

_libcrypto = ctypes.CDLL("libcrypto.so.3")

_libcrypto.EVP_PKEY_CTX_new_id.restype = ctypes.c_void_p
_libcrypto.EVP_PKEY_new_raw_private_key.restype = ctypes.c_void_p
_libcrypto.EVP_PKEY_new_raw_public_key.restype = ctypes.c_void_p
_libcrypto.EVP_MD_CTX_new.restype = ctypes.c_void_p
for _f in (
    "EVP_PKEY_keygen_init",
    "EVP_PKEY_keygen",
    "EVP_PKEY_get_raw_private_key",
    "EVP_PKEY_get_raw_public_key",
    "EVP_DigestSignInit",
    "EVP_DigestSign",
    "EVP_DigestVerifyInit",
    "EVP_DigestVerify",
):
    getattr(_libcrypto, _f).restype = ctypes.c_int

EVP_PKEY_ED25519 = 1087  # NID_ed25519


def libcrypto_path() -> str:
    return "/usr/lib/x86_64-linux-gnu/libcrypto.so.3"


def generate_keypair() -> tuple[bytes, bytes]:
    """Return (private_seed_32, public_key_32) from OpenSSL keygen."""
    ctx = _libcrypto.EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, None)
    if not ctx:
        raise RuntimeError("EVP_PKEY_CTX_new_id failed")
    pkey = ctypes.c_void_p()
    try:
        if _libcrypto.EVP_PKEY_keygen_init(ctypes.c_void_p(ctx)) != 1:
            raise RuntimeError("EVP_PKEY_keygen_init failed")
        if _libcrypto.EVP_PKEY_keygen(
            ctypes.c_void_p(ctx), ctypes.byref(pkey)
        ) != 1:
            raise RuntimeError("EVP_PKEY_keygen failed")
        return _raw_private(pkey), _raw_public(pkey)
    finally:
        _libcrypto.EVP_PKEY_CTX_free(ctypes.c_void_p(ctx))
        if pkey:
            _libcrypto.EVP_PKEY_free(pkey)


def _pkey_from_private(seed: bytes) -> ctypes.c_void_p:
    if len(seed) != 32:
        raise ValueError("Ed25519 private seed must be 32 bytes")
    pkey = _libcrypto.EVP_PKEY_new_raw_private_key(
        EVP_PKEY_ED25519, None, seed, len(seed)
    )
    if not pkey:
        raise RuntimeError("EVP_PKEY_new_raw_private_key failed")
    return ctypes.c_void_p(pkey)


def _pkey_from_public(pub: bytes) -> ctypes.c_void_p:
    if len(pub) != 32:
        raise ValueError("Ed25519 public key must be 32 bytes")
    pkey = _libcrypto.EVP_PKEY_new_raw_public_key(
        EVP_PKEY_ED25519, None, pub, len(pub)
    )
    if not pkey:
        raise RuntimeError("EVP_PKEY_new_raw_public_key failed")
    return ctypes.c_void_p(pkey)


def _raw_private(pkey: ctypes.c_void_p) -> bytes:
    buf = ctypes.create_string_buffer(32)
    ln = ctypes.c_size_t(32)
    if _libcrypto.EVP_PKEY_get_raw_private_key(pkey, buf, ctypes.byref(ln)) != 1:
        raise RuntimeError("EVP_PKEY_get_raw_private_key failed")
    return buf.raw[: ln.value]


def _raw_public(pkey: ctypes.c_void_p) -> bytes:
    buf = ctypes.create_string_buffer(32)
    ln = ctypes.c_size_t(32)
    if _libcrypto.EVP_PKEY_get_raw_public_key(pkey, buf, ctypes.byref(ln)) != 1:
        raise RuntimeError("EVP_PKEY_get_raw_public_key failed")
    return buf.raw[: ln.value]


def public_from_private(seed: bytes) -> bytes:
    pkey = _pkey_from_private(seed)
    try:
        return _raw_public(pkey)
    finally:
        _libcrypto.EVP_PKEY_free(pkey)


def sign(seed: bytes, message: bytes) -> bytes:
    pkey = _pkey_from_private(seed)
    ctx = _libcrypto.EVP_MD_CTX_new()
    try:
        if _libcrypto.EVP_DigestSignInit(ctx, None, None, None, pkey) != 1:
            raise RuntimeError("EVP_DigestSignInit failed")
        siglen = ctypes.c_size_t(64)
        sig = ctypes.create_string_buffer(64)
        if (
            _libcrypto.EVP_DigestSign(
                ctx, sig, ctypes.byref(siglen), message, len(message)
            )
            != 1
        ):
            raise RuntimeError("EVP_DigestSign failed")
        return sig.raw[: siglen.value]
    finally:
        _libcrypto.EVP_MD_CTX_free(ctx)
        _libcrypto.EVP_PKEY_free(pkey)


def verify(pub: bytes, message: bytes, signature: bytes) -> bool:
    if len(signature) != 64:
        return False
    pkey = _pkey_from_public(pub)
    ctx = _libcrypto.EVP_MD_CTX_new()
    try:
        if _libcrypto.EVP_DigestVerifyInit(ctx, None, None, None, pkey) != 1:
            return False
        return (
            _libcrypto.EVP_DigestVerify(
                ctx, signature, len(signature), message, len(message)
            )
            == 1
        )
    finally:
        _libcrypto.EVP_MD_CTX_free(ctx)
        _libcrypto.EVP_PKEY_free(pkey)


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
