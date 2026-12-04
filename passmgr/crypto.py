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
    raw = os.urandom(n)
    try:
        buf = bytearray(raw)
    finally:
        secmem.zeroize(raw)
    secmem.lock(buf)
    return buf


def zeroize(buf) -> None:
    secmem.wipe(buf)


def _kdf_input(password) -> bytes:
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
