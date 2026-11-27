"""Terminal input/output helpers.

* ``read_secret`` reads a password with echo disabled **directly into a
  bytearray** (POSIX: ``os.readv`` into a preallocated buffer), so the typed
  secret never becomes an immutable ``str`` the way ``getpass`` makes it.
* ``safe_text`` neutralises control characters before anything read from the
  vault is printed (terminal-escape injection).
"""

import contextlib
import getpass
import os
import sys

from . import secmem, validation
from .errors import UserError, ValidationError

MAX_INPUT_BYTES = 4096
_NO_TTY = "An interactive terminal is required to enter passwords."


def safe_text(value: str) -> str:
    """Escape control/invisible characters so output cannot drive the terminal."""
    out = []
    for ch in value:
        if validation.is_unsafe_char(ch):
            code = ord(ch)
            out.append(f"\\u{code:04x}" if code <= 0xFFFF else f"\\U{code:08x}")
        else:
            out.append(ch)
    return "".join(out)


def read_line(prompt: str) -> str:
    """Read a non-secret line (e.g. a user name) from an interactive terminal."""
    if not sys.stdin.isatty():
        raise UserError("Specify --user (or set PASSMGR_USER) when not using a terminal.")
    return input(prompt).strip()


def _read_secret_posix(prompt: str, fd):
    import termios

    out_fd = fd if fd is not None else sys.stderr.fileno()
    if fd is None:
        fd = sys.stdin.fileno()
    if not os.isatty(fd):
        raise UserError(_NO_TTY)
    saved = termios.tcgetattr(fd)
    quiet = termios.tcgetattr(fd)
    quiet[3] &= ~termios.ECHO
    buf = bytearray(MAX_INPUT_BYTES + 1)
    try:
        termios.tcsetattr(fd, termios.TCSAFLUSH, quiet)
        os.write(out_fd, prompt.encode("utf-8"))
        n = os.readv(fd, [memoryview(buf)])      # canonical mode: one line, kernel-edited
        if n == 0:
            raise EOFError
        if n > MAX_INPUT_BYTES:
            raise ValidationError("Input is too long.", "secret")
        if buf[n - 1] == 10:
            n -= 1
        if n and buf[n - 1] == 13:
            n -= 1
        result = buf[:n]                          # slicing a bytearray copies into a new bytearray
    finally:
        secmem.zeroize(buf)
        termios.tcsetattr(fd, termios.TCSAFLUSH, saved)
        try:
            os.write(out_fd, b"\n")
        except OSError:
            pass
    secmem.lock(result)
    return result


def _read_secret_windows(prompt: str):
    import msvcrt

    if not sys.stdin.isatty():
        raise UserError(_NO_TTY)
    sys.stderr.write(prompt)
    sys.stderr.flush()
    buf = bytearray()
    try:
        while True:
            ch = msvcrt.getwch()
            if ch in ("\r", "\n"):
                break
            if ch == "\x03":
                raise KeyboardInterrupt
            if ch in ("\x00", "\xe0"):            # function / arrow key: swallow
                msvcrt.getwch()
                continue
            if ch == "\b":
                while buf and (buf[-1] & 0xC0) == 0x80:
                    buf.pop()
                if buf:
                    buf.pop()
                continue
            buf.extend(ch.encode("utf-8", "surrogatepass"))
            if len(buf) > MAX_INPUT_BYTES:
                raise ValidationError("Input is too long.", "secret")
    except BaseException:
        secmem.zeroize(buf)
        raise
    finally:
        sys.stderr.write("\n")
    return buf


def read_secret(prompt: str, fd=None) -> bytearray:
    """Read a secret without echo into a wipeable bytearray (caller wipes it)."""
    if os.name == "posix":
        try:
            return _read_secret_posix(prompt, fd)
        except ImportError:
            pass
    elif os.name == "nt":
        return _read_secret_windows(prompt)
    # Last resort: getpass (the typed value passes through an immutable str).
    if not sys.stdin.isatty():
        raise UserError(_NO_TTY)
    text = getpass.getpass(prompt)
    return secmem.as_secret(text)


@contextlib.contextmanager
def secret(prompt: str):
    """Prompt for a secret and wipe it when the block ends, however it ends."""
    buf = read_secret(prompt)
    try:
        yield buf
    finally:
        secmem.wipe(buf)


@contextlib.contextmanager
def new_secret(prompt: str, confirm_prompt: str = "Repeat: "):
    """Prompt twice, require both entries to match, wipe both afterwards."""
    first = read_secret(prompt)
    try:
        second = read_secret(confirm_prompt)
        try:
            if not secmem.constant_time_equal(first, second):
                raise UserError("The two entries did not match.")
        finally:
            secmem.wipe(second)
        yield first
    finally:
        secmem.wipe(first)
