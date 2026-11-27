import hashlib
import json
import logging
import os
import sys
import time

from . import safeio

LOG_NAME = "audit.log"
MAX_LOG_BYTES = 1024 * 1024
MAX_VALUE_LEN = 200

ALLOWED_FIELDS = frozenset({
    "action", "command", "count", "error_type", "field",
    "location", "reason", "record_ref", "ref", "locked",
})

_logger = logging.getLogger("passmgr.audit")
_logger.setLevel(logging.INFO)
_logger.propagate = False


class _PrivateFileHandler(logging.Handler):
    def __init__(self, path: str):
        super().__init__(level=logging.INFO)
        self.path = path
        self._warned = False
        self.setFormatter(logging.Formatter("%(message)s"))

    def emit(self, record):
        try:
            line = (self.format(record) + "\n").encode("utf-8")
            safeio.rotate_private(self.path, MAX_LOG_BYTES)
            fd = safeio.open_private_append(self.path)
            try:
                os.write(fd, line)
            finally:
                os.close(fd)
        except Exception:
            self.handleError(record)

    def handleError(self, record):
        if not self._warned:
            self._warned = True
            print("Warning: the audit log could not be written.", file=sys.stderr)


def configure(directory: str, create: bool = False) -> bool:
    shutdown()
    if not os.path.lexists(directory) and not create:
        return False
    safeio.ensure_private_dir(directory)
    _logger.addHandler(_PrivateFileHandler(os.path.join(directory, LOG_NAME)))
    return True


def shutdown() -> None:
    for handler in list(_logger.handlers):
        _logger.removeHandler(handler)
        handler.close()


def record_ref(user: str, service: str) -> str:
    digest = hashlib.sha256(f"{user}\x00{service}".encode("utf-8")).hexdigest()
    return digest[:12]


def _clean(value):
    if isinstance(value, (bool, int)):
        return value
    return str(value)[:MAX_VALUE_LEN]


def event(name: str, outcome: str, user=None, **fields) -> None:
    """Record one event. ``outcome`` is 'success', 'failure' or 'denied'."""
    if not _logger.handlers:
        return
    entry = {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "event": name,
        "outcome": outcome,
        "pid": os.getpid(),
    }
    if user is not None:
        entry["user"] = _clean(user)
    for key, value in fields.items():
        if key in ALLOWED_FIELDS and value is not None:
            entry[key] = _clean(value)
    _logger.info(json.dumps(entry, ensure_ascii=True, separators=(",", ":")))
