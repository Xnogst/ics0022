"""Allow-list input validation for every field the program accepts.

Rules of thumb used throughout:

* validate type, then length (cheaply, before any expensive work), then content;
* reject rather than silently "fix" input, except for Unicode NFC
  normalisation and stripping plain spaces around names;
* error messages never echo the rejected value;
* secrets are validated as bytes-like objects so they need not become ``str``.
"""

import os
import re
import unicodedata

from . import secmem
from .errors import ValidationError

MAX_SERVICE_LEN = 128
MAX_ACCOUNT_LEN = 256
MAX_NOTES_LEN = 1024
MAX_ENTRY_PASSWORD_LEN = 1024
MAX_MASTER_PASSWORD_LEN = 256
MAX_ENTRIES = 10_000
MAX_PATH_LEN = 4096

USER_RE = re.compile(r"[a-z][a-z0-9_-]{2,31}")
RESERVED_USERS = frozenset(
    {"con", "prn", "aux", "nul"}
    | {f"com{i}" for i in range(1, 10)}
    | {f"lpt{i}" for i in range(1, 10)}
)


def is_unsafe_char(ch: str) -> bool:
    """True for control, format (e.g. bidi overrides, zero-width), surrogate,
    private-use, unassigned, line/paragraph separator and non-ASCII space chars."""
    cat = unicodedata.category(ch)
    if cat[0] == "C" or cat in ("Zl", "Zp"):
        return True
    return cat == "Zs" and ch != " "


def _fail(message: str, field: str):
    raise ValidationError(message, field)


# ---------------------------------------------------------------- text fields

def check_text(value, what: str, max_len: int, *, required: bool, field: str) -> str:
    if not isinstance(value, str):
        _fail(f"Invalid {what}.", field)
    if len(value) > max_len * 8:                      # cheap guard before normalising
        _fail(f"{what.capitalize()} is too long (max {max_len} characters).", field)
    value = unicodedata.normalize("NFC", value)
    if required and not value:
        _fail(f"{what.capitalize()} must not be empty.", field)
    if len(value) > max_len:
        _fail(f"{what.capitalize()} is too long (max {max_len} characters).", field)
    if any(is_unsafe_char(c) for c in value):
        _fail(f"{what.capitalize()} contains characters that are not allowed "
              f"(control, invisible or unusual whitespace characters).", field)
    return value


def validate_service(value) -> str:
    if isinstance(value, str):
        value = value.strip(" ")
    return check_text(value, "service name", MAX_SERVICE_LEN, required=True, field="service")


def validate_account(value) -> str:
    return check_text(value, "username", MAX_ACCOUNT_LEN, required=False, field="username")


def validate_notes(value) -> str:
    return check_text(value, "notes", MAX_NOTES_LEN, required=False, field="notes")


def validate_user(value) -> str:
    """Account name that owns a vault. Also used as a directory name, so it is
    restricted to a tiny ASCII alphabet (no path separators, dots or Unicode
    look-alikes) and lower-cased for case-insensitive file systems."""
    if not isinstance(value, str) or len(value) > 64 or not value.isascii():
        _fail("Invalid user name.", "user")
    value = value.lower()          # safe: ASCII only (e.g. no Kelvin-sign tricks)
    if not USER_RE.fullmatch(value) or value in RESERVED_USERS:
        _fail("User name must be 3-32 characters: lowercase letters, digits, '_' or '-', "
              "starting with a letter.", "user")
    return value


# --------------------------------------------------------------------- secrets

def _secret_chars(work: bytearray, what: str, field: str) -> int:
    """Validate a secret held in ``work`` and return its length in characters."""
    if work.isascii():
        if any(b < 32 or b == 127 for b in work):
            _fail(f"{what.capitalize()} contains control characters.", field)
        return len(work)
    try:
        text = work.decode("utf-8")
    except UnicodeDecodeError:
        _fail(f"{what.capitalize()} is not valid UTF-8.", field)
    if any(is_unsafe_char(c) for c in text):
        _fail(f"{what.capitalize()} contains characters that are not allowed.", field)
    return len(text)


def validate_secret(secret, what: str, *, max_chars: int, field: str, min_chars: int = 1) -> int:
    """Validate a secret (str or bytes-like) without mutating or keeping it.

    Returns its length in characters. ASCII secrets are checked at byte level;
    only non-ASCII ones are decoded (a transient ``str`` Python cannot wipe).
    """
    try:
        work = secmem.as_secret(secret)
    except (UnicodeEncodeError, TypeError):
        _fail(f"Invalid {what}.", field)
    try:
        if not work:
            _fail(f"{what.capitalize()} must not be empty.", field)
        if len(work) > max_chars * 4:
            _fail(f"{what.capitalize()} is too long (max {max_chars} characters).", field)
        n = _secret_chars(work, what, field)
        if n > max_chars:
            _fail(f"{what.capitalize()} is too long (max {max_chars} characters).", field)
        if n < min_chars:
            _fail(f"{what.capitalize()} must be at least {min_chars} characters.", field)
        return n
    finally:
        secmem.zeroize(work)


def password_classes(secret) -> int:
    """How many of {lowercase, uppercase, digit, symbol} the secret contains."""
    work = secmem.as_secret(secret)
    try:
        if work.isascii():
            lower = any(97 <= b <= 122 for b in work)
            upper = any(65 <= b <= 90 for b in work)
            digit = any(48 <= b <= 57 for b in work)
            other = any(not (97 <= b <= 122 or 65 <= b <= 90 or 48 <= b <= 57) for b in work)
        else:
            text = work.decode("utf-8")
            lower = any(c.islower() for c in text)
            upper = any(c.isupper() for c in text)
            digit = any(c.isdigit() for c in text)
            other = any(not c.isalnum() for c in text)
        return sum((lower, upper, digit, other))
    finally:
        secmem.zeroize(work)


# ----------------------------------------------------------- numbers and paths

def validate_int(value, lo: int, hi: int, what: str, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        _fail(f"{what.capitalize()} must be an integer.", field)
    if not lo <= value <= hi:
        _fail(f"{what.capitalize()} must be between {lo} and {hi}.", field)
    return value


def validate_directory(path) -> str:
    if not isinstance(path, str) or not path or len(path) > MAX_PATH_LEN:
        _fail("Invalid data directory.", "dir")
    if any(ord(c) < 32 or ord(c) == 127 for c in path):
        _fail("Invalid data directory.", "dir")
    return os.path.abspath(os.path.expanduser(path))
