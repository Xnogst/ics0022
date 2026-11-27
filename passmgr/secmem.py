"""Best-effort secure-memory helpers.

Python cannot *guarantee* that secrets leave memory: immutable ``str`` objects
cannot be wiped, and the interpreter may copy buffers. What we do instead is
reduce exposure as far as the language allows:

* secrets are kept in mutable ``bytearray`` buffers, never in ``str``, for as
  long as possible;
* every buffer we own is overwritten in place as soon as it is no longer
  needed (``zeroize``), including the short-lived ``bytes`` copies handed to
  the crypto libraries (CPython only, see ``zeroize``);
* long-lived key material is ``mlock``-ed so the OS does not swap it to disk;
* the process is made non-dumpable (see ``set_undumpable``).

Everything here degrades silently: failure to lock or wipe never aborts the
program, it only means the protection is not available on this platform.
"""

import ctypes
import hmac
import os
import sys

_CPYTHON = sys.implementation.name == "cpython"
_lock_available = True
_libc = None


def as_secret(data) -> bytearray:
    """Return a NEW bytearray copy of a str / bytes-like secret.

    The caller owns the copy and must wipe it. The original is never touched.
    """
    if isinstance(data, str):
        raw = data.encode("utf-8")
        try:
            return bytearray(raw)
        finally:
            zeroize(raw)
    return bytearray(data)


def zeroize(buf) -> None:
    """Overwrite ``buf`` with zeros in place (best effort, never raises).

    * ``bytearray``: overwritten with a same-length slice assignment (no
      reallocation).
    * ``bytes``: overwritten through its internal buffer. This relies on a
      CPython implementation detail and must only be used on objects the
      caller created and exclusively owns (never on literals or interned
      objects); objects of length <= 1 are skipped because CPython shares them.
    """
    if buf is None:
        return
    if isinstance(buf, bytearray):
        n = len(buf)
        if n:
            buf[:] = bytes(n)
    elif isinstance(buf, bytes) and _CPYTHON and len(buf) > 1:
        try:
            addr = ctypes.cast(ctypes.c_char_p(buf), ctypes.c_void_p).value
            if addr:
                ctypes.memset(addr, 0, len(buf))
        except (ctypes.ArgumentError, ValueError, TypeError):
            pass


def is_zeroed(buf) -> bool:
    return not any(buf)


def _address(buf: bytearray) -> int:
    return ctypes.addressof((ctypes.c_char * len(buf)).from_buffer(buf))


def _get_libc():
    global _libc
    if _libc is None:
        _libc = ctypes.CDLL(None, use_errno=True)
    return _libc


def lock(buf) -> bool:
    """Pin ``buf`` in RAM (mlock / VirtualLock). Returns True on success.

    After the first failure (e.g. RLIMIT_MEMLOCK too low) further attempts are
    skipped. Locking works on whole pages, so it is a mitigation against swap,
    not a hard guarantee.
    """
    global _lock_available
    if not _lock_available or not isinstance(buf, bytearray) or not buf:
        return False
    ok = False
    try:
        addr = _address(buf)
        if os.name == "posix":
            ok = _get_libc().mlock(ctypes.c_void_p(addr), ctypes.c_size_t(len(buf))) == 0
        elif os.name == "nt":
            ok = bool(ctypes.windll.kernel32.VirtualLock(
                ctypes.c_void_p(addr), ctypes.c_size_t(len(buf))))
    except (OSError, AttributeError, ValueError, TypeError, BufferError):
        ok = False
    if not ok:
        _lock_available = False
    return ok


def unlock(buf) -> None:
    if not isinstance(buf, bytearray) or not buf:
        return
    try:
        addr = _address(buf)
        if os.name == "posix":
            _get_libc().munlock(ctypes.c_void_p(addr), ctypes.c_size_t(len(buf)))
        elif os.name == "nt":
            ctypes.windll.kernel32.VirtualUnlock(
                ctypes.c_void_p(addr), ctypes.c_size_t(len(buf)))
    except (OSError, AttributeError, ValueError, TypeError, BufferError):
        pass


def wipe(buf) -> None:
    """Zeroize ``buf`` and release any memory lock on it."""
    zeroize(buf)
    unlock(buf)


def lock_available() -> bool:
    return _lock_available


def constant_time_equal(a, b) -> bool:
    """Compare two secrets without leaking where they differ; wipes the copies."""
    x, y = as_secret(a), as_secret(b)
    try:
        return hmac.compare_digest(x, y)
    finally:
        zeroize(x)
        zeroize(y)


def set_undumpable() -> bool:
    """Linux: mark the process non-dumpable (blocks ptrace attach by same-UID
    processes and core dumps regardless of ulimit). Returns True if applied."""
    if not sys.platform.startswith("linux"):
        return False
    try:
        PR_SET_DUMPABLE = 4
        return _get_libc().prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) == 0
    except (OSError, AttributeError):
        return False
