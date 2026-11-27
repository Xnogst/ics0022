import os
import secrets
import stat

NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
CLOEXEC = getattr(os, "O_CLOEXEC", 0)
IS_POSIX = os.name == "posix"
MAX_FILE_SIZE = 16 * 1024 * 1024


class SafeIOError(Exception):
    pass

def ensure_private_dir(path: str) -> None:
    if not os.path.lexists(path):
        os.makedirs(path, mode=0o700)
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise SafeIOError(f"{path} is not a plain directory (symlinks are rejected).")
    if IS_POSIX:
        if st.st_uid != os.getuid():
            raise SafeIOError(f"{path} is not owned by the current user.")
        if st.st_mode & 0o077:
            raise SafeIOError(
                f"{path} is accessible by other users. Fix with: chmod 700 '{path}'"
            )


def read_private_file(path: str) -> bytes:
    try:
        fd = os.open(path, os.O_RDONLY | NOFOLLOW | CLOEXEC)
    except FileNotFoundError:
        raise
    except OSError as exc:
        raise SafeIOError(f"Cannot open {path} safely (symlink or access error).") from exc
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise SafeIOError(f"{path} is not a regular file.")
        if IS_POSIX:
            if st.st_uid != os.getuid():
                raise SafeIOError(f"{path} is not owned by the current user.")
            if st.st_mode & 0o077:
                raise SafeIOError(
                    f"{path} has unsafe permissions. Fix with: chmod 600 '{path}'"
                )
        if st.st_size > MAX_FILE_SIZE:
            raise SafeIOError(f"{path} is unexpectedly large.")
        return f.read(MAX_FILE_SIZE + 1)


def atomic_write_private(path: str, data: bytes) -> None:
    directory = os.path.dirname(path) or "."
    try:
        st = os.lstat(path)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise SafeIOError(f"{path} exists and is not a regular file.")
    except FileNotFoundError:
        pass

    tmp = os.path.join(directory, f".{os.path.basename(path)}.{secrets.token_hex(8)}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | NOFOLLOW | CLOEXEC, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            if IS_POSIX:
                os.fchmod(f.fileno(), 0o600)
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    _fsync_dir(directory)


def _fsync_dir(directory: str) -> None:
    if not IS_POSIX:
        return
    fd = os.open(directory, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)

# ---------------------------------------------------------------------------
# Checkpoint 3 additions: nested private directories and a private, append-only
# file used by the audit log.
# ---------------------------------------------------------------------------

def ensure_private_tree(base: str, *parts: str) -> str:
    """Create/verify ``base`` and every nested component as a private directory."""
    path = base
    ensure_private_dir(path)
    for part in parts:
        path = os.path.join(path, part)
        ensure_private_dir(path)
    return path


def open_private_append(path: str) -> int:
    """Open (creating with 0600) a regular file for appending; refuse symlinks,
    foreign owners and group/world-accessible files. Returns a file descriptor."""
    try:
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | NOFOLLOW | CLOEXEC, 0o600)
    except OSError as exc:
        raise SafeIOError(f"Cannot open {path} safely (symlink or access error).") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise SafeIOError(f"{path} is not a regular file.")
        if IS_POSIX:
            if st.st_uid != os.getuid():
                raise SafeIOError(f"{path} is not owned by the current user.")
            if st.st_mode & 0o077:
                raise SafeIOError(f"{path} has unsafe permissions. Fix with: chmod 600 '{path}'")
    except BaseException:
        os.close(fd)
        raise
    return fd


def rotate_private(path: str, max_bytes: int) -> None:
    """If ``path`` has grown past ``max_bytes`` move it to ``path + '.1'``
    (replacing an older backup). Symlinks and non-regular files are rejected."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise SafeIOError(f"{path} is not a regular file.")
    if st.st_size >= max_bytes:
        os.replace(path, path + ".1")
