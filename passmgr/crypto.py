import os
import unicodedata

from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import secmem

KEY_LEN = 32
IV_LEN = 12
SALT_LEN = 16
TAG_LEN = 16

GENERIC_AUTH_ERROR = "Authentication failed or corrupted vault."


class AuthFailure(Exception):
    pass


def random_bytes(n: int) -> bytes:
    return os.urandom(n)


def random_secret(n: int) -> bytearray:
    """Random key material in a wipeable, memory-locked buffer."""
    raw = os.urandom(n)
    try:
        buf = bytearray(raw)
    finally:
        secmem.zeroize(raw)
    secmem.lock(buf)
    return buf


def zeroize(buf) -> None:
    """Wipe ``buf`` in place and release its memory lock (see secmem)."""
    secmem.wipe(buf)


def _kdf_input(password) -> bytes:
    """Private ``bytes`` copy of the NFKC-normalised UTF-8 password.

    ASCII passwords (the common case) never become ``str``; non-ASCII ones go
    through a transient ``str`` because normalisation needs one. The caller
    wipes the returned copy.
    """
    work = secmem.as_secret(password)
    try:
        if work.isascii():
            return bytes(work)
        try:
            text = work.decode("utf-8")
        except UnicodeDecodeError:
            raise AuthFailure(GENERIC_AUTH_ERROR) from None
        return unicodedata.normalize("NFKC", text).encode("utf-8")
    finally:
        secmem.zeroize(work)


def derive_kek(password, salt: bytes, time_cost: int, memory_cost: int,
               parallelism: int) -> bytearray:
    pw = _kdf_input(password)
    try:
        raw = hash_secret_raw(
            secret=pw,
            salt=salt,
            time_cost=time_cost,
            memory_cost=memory_cost,
            parallelism=parallelism,
            hash_len=KEY_LEN,
            type=Type.ID,
        )
    finally:
        secmem.zeroize(pw)
    try:
        kek = bytearray(raw)
    finally:
        secmem.zeroize(raw)
    secmem.lock(kek)
    return kek


def _key_bytes(key) -> bytes:
    """Short-lived ``bytes`` copy of a key (the AEAD API wants bytes); the
    caller wipes it as soon as the operation finishes."""
    if len(key) != KEY_LEN:
        raise ValueError("keys must be 256 bits")
    tmp = bytearray(key)
    try:
        return bytes(tmp)
    finally:
        secmem.zeroize(tmp)


def encrypt(key, plaintext, aad: bytes):
    iv = random_bytes(IV_LEN)
    k = _key_bytes(key)
    try:
        ct = AESGCM(k).encrypt(iv, plaintext, aad)
    finally:
        secmem.zeroize(k)
    return iv, ct


def decrypt(key, iv: bytes, ciphertext: bytes, aad: bytes) -> bytearray:
    """Authenticated decryption. Returns the plaintext in a wipeable bytearray
    which the caller must zeroize."""
    k = _key_bytes(key)
    try:
        pt = AESGCM(k).decrypt(iv, ciphertext, aad)
    except (InvalidTag, ValueError):
        raise AuthFailure(GENERIC_AUTH_ERROR) from None
    finally:
        secmem.zeroize(k)
    try:
        return bytearray(pt)
    finally:
        secmem.zeroize(pt)
