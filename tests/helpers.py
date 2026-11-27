"""Shared test fixtures (stdlib unittest only, so no extra dependencies)."""

import os
import shutil
import tempfile
import unittest
from unittest import mock

from passmgr import audit, keystore

def _symlinks_work() -> bool:
    d = tempfile.mkdtemp()
    try:
        os.symlink(d, os.path.join(d, "probe"))
        return True
    except (OSError, NotImplementedError):
        return False
    finally:
        shutil.rmtree(d, True)


# Windows has no Unix permission bits and needs a privilege for symlinks.
posix_only = unittest.skipUnless(os.name == "posix", "needs POSIX file permissions")
needs_symlinks = unittest.skipUnless(_symlinks_work(), "symlinks not available on this system")

GOOD_PW = "Correct-Horse-9-Battery"
OTHER_PW = "Another-Strong-Passw0rd!"


class BaseCase(unittest.TestCase):
    """Fast KDF parameters, a private temp data directory, clean audit state."""

    def setUp(self):
        self._old_umask = os.umask(0o077)
        patcher = mock.patch.dict(keystore.DEFAULT_KDF, keystore.MIN_KDF)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.root = tempfile.mkdtemp(prefix="passmgr-test-")
        os.chmod(self.root, 0o700)
        self.base = os.path.join(self.root, "data")
        self.addCleanup(shutil.rmtree, self.root, True)
        self.addCleanup(audit.shutdown)
        self.addCleanup(os.umask, self._old_umask)

    def log_lines(self):
        import json
        path = os.path.join(self.base, audit.LOG_NAME)
        if not os.path.exists(path):
            return []
        with open(path, encoding="utf-8") as fh:
            return [json.loads(line) for line in fh.read().splitlines()]

    def log_text(self):
        path = os.path.join(self.base, audit.LOG_NAME)
        with open(path, encoding="utf-8") as fh:
            return fh.read()
