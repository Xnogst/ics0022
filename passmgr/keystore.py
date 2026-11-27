import base64
import binascii
import json

from . import crypto, validation
from .crypto import AuthFailure
from .errors import ValidationError

# Version 2 binds the keystore to its owner: the user name is stored in the
# file and authenticated as part of the AES-GCM associated data, so a keystore
# copied under another user's name no longer unlocks.
FORMAT_VERSION = 2
DEFAULT_KDF = {"time_cost": 3, "memory_cost": 65536, "parallelism": 4}
MIN_KDF = {"time_cost": 2, "memory_cost": 19456, "parallelism": 1}
MAX_KDF = {"time_cost": 10, "memory_cost": 1048576, "parallelism": 16}

MIN_PASSWORD_LEN = 12


class PasswordPolicyError(ValidationError):
    pass


def check_password_policy(password) -> None:
    """Enforce the master-password policy. ``password`` may be str or bytes-like."""
    length = validation.validate_secret(
        password, "master password",
        max_chars=validation.MAX_MASTER_PASSWORD_LEN, field="master_password")
    if length < MIN_PASSWORD_LEN:
        raise PasswordPolicyError(
            f"Master password must be at least {MIN_PASSWORD_LEN} characters.",
            "master_password")
    if validation.password_classes(password) < 3:
        raise PasswordPolicyError(
            "Master password must include at least 3 character types "
            "(lowercase, uppercase, digits, symbols).", "master_password")


def validate_kdf(params) -> dict:
    if not isinstance(params, dict) or set(params) != set(DEFAULT_KDF):
        raise ValueError("bad kdf params")
    for key, value in params.items():
        if type(value) is not int or not (MIN_KDF[key] <= value <= MAX_KDF[key]):
            raise ValueError("kdf param out of range")
    return {k: params[k] for k in DEFAULT_KDF}


def _aad(version: int, user: str, salt: bytes, kdf: dict) -> bytes:
    u = user.encode("utf-8")
    kdf_json = json.dumps(kdf, sort_keys=True, separators=(",", ":")).encode()
    return b"PMKS" + bytes([version, len(u)]) + u + salt + kdf_json


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _unb64(value, length: int) -> bytes:
    if not isinstance(value, str):
        raise ValueError("not a string")
    raw = base64.b64decode(value, validate=True)
    if len(raw) != length:
        raise ValueError("wrong length")
    return raw


def _wrap(password, mk: bytearray, kdf: dict, user: str) -> dict:
    salt = crypto.random_bytes(crypto.SALT_LEN)
    kek = crypto.derive_kek(password, salt, **kdf)
    try:
        iv, wrapped = crypto.encrypt(kek, mk, _aad(FORMAT_VERSION, user, salt, kdf))
    finally:
        crypto.zeroize(kek)
    return {
        "version": FORMAT_VERSION,
        "user": user,
        "salt": _b64(salt),
        "kdf_params": dict(kdf),
        "kek_iv": _b64(iv),
        "wrapped_mk": _b64(wrapped),
    }


def create(password, user: str, kdf: dict = None):
    """New keystore for ``user``. Returns (keystore dict, master key bytearray)."""
    kdf = validate_kdf(kdf or DEFAULT_KDF)
    mk = crypto.random_secret(crypto.KEY_LEN)
    try:
        return _wrap(password, mk, kdf, user), mk
    except BaseException:
        crypto.zeroize(mk)
        raise


def unlock(keystore: dict, password, user: str) -> bytearray:
    try:
        if keystore["version"] != FORMAT_VERSION or keystore["user"] != user:
            raise ValueError("version/user")
        salt = _unb64(keystore["salt"], crypto.SALT_LEN)
        iv = _unb64(keystore["kek_iv"], crypto.IV_LEN)
        wrapped = _unb64(keystore["wrapped_mk"], crypto.KEY_LEN + crypto.TAG_LEN)
        kdf = validate_kdf(keystore["kdf_params"])
    except (KeyError, TypeError, ValueError, binascii.Error):
        raise AuthFailure(crypto.GENERIC_AUTH_ERROR) from None

    kek = crypto.derive_kek(password, salt, **kdf)
    try:
        mk = crypto.decrypt(kek, iv, wrapped, _aad(FORMAT_VERSION, user, salt, kdf))
    finally:
        crypto.zeroize(kek)
    crypto.secmem.lock(mk)
    return mk


def rewrap(keystore: dict, old_password, new_password, user: str) -> dict:
    mk = unlock(keystore, old_password, user)
    try:
        kdf = validate_kdf(keystore["kdf_params"])
        return _wrap(new_password, mk, kdf, user)
    finally:
        crypto.zeroize(mk)


def burn_time(password) -> None:
    """Spend the same KDF time as a real unlock. Used for unknown users so that
    response time does not reveal whether an account exists."""
    kek = crypto.derive_kek(password, crypto.random_bytes(crypto.SALT_LEN), **DEFAULT_KDF)
    crypto.zeroize(kek)


def dumps(keystore: dict) -> bytes:
    return (json.dumps(keystore, indent=2) + "\n").encode("utf-8")


def loads(data: bytes) -> dict:
    try:
        obj = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise AuthFailure(crypto.GENERIC_AUTH_ERROR) from None
    if not isinstance(obj, dict):
        raise AuthFailure(crypto.GENERIC_AUTH_ERROR)
    return obj
