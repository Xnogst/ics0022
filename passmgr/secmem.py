import ctypes
import hmac
import os
import sys

_CPYTHON = sys.implementation.name == "cpython"
_lock_available = True
_libc = None


def as_secret(data) -> bytearray:
    if isinstance(data, str):
        raw = data.encode("utf-8")
        try:
            return bytearray(raw)
        finally:
            zeroize(raw)
    return bytearray(data)


def zeroize(buf) -> None:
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
    zeroize(buf)
    unlock(buf)


def lock_available() -> bool:
    return _lock_available


def constant_time_equal(a, b) -> bool:
    x, y = as_secret(a), as_secret(b)
    try:
        return hmac.compare_digest(x, y)
    finally:
        zeroize(x)
        zeroize(y)


def set_undumpable() -> bool:
    if not sys.platform.startswith("linux"):
        return False
    try:
        PR_SET_DUMPABLE = 4
        return _get_libc().prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) == 0
    except (OSError, AttributeError):
        return False
