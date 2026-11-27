import os
import select
import threading
import unittest

from passmgr import secmem, terminal
from passmgr.errors import UserError

try:
    import pty
    import termios
except ImportError:          # Windows
    pty = termios = None


@unittest.skipIf(pty is None, "POSIX terminal tests")
class ReadSecretTests(unittest.TestCase):
    def read(self, typed: bytes, prompt="Password: "):
        master, slave = pty.openpty()
        self.addCleanup(os.close, master)
        self.addCleanup(os.close, slave)
        timer = threading.Timer(0.3, os.write, (master, typed))
        timer.start()
        self.addCleanup(timer.cancel)
        result = terminal.read_secret(prompt, fd=slave)
        echoed = b""
        while select.select([master], [], [], 0.2)[0]:
            echoed += os.read(master, 4096)
        return result, echoed, slave

    def test_returns_bytearray_without_echo(self):
        secret, echoed, slave = self.read("pässw0rd-é\n".encode())
        self.assertIsInstance(secret, bytearray)
        self.assertEqual(bytes(secret), "pässw0rd-é".encode())
        self.assertIn(b"Password: ", echoed)
        self.assertNotIn(b"ssw0rd", echoed)                       # typed text never echoed
        self.assertTrue(termios.tcgetattr(slave)[3] & termios.ECHO)   # terminal restored
        secmem.wipe(secret)

    def test_line_editing_and_crlf(self):
        secret, _, _ = self.read(b"abcd\x7f\r\n")
        self.assertEqual(bytes(secret), b"abc")

    def test_empty_line(self):
        secret, _, _ = self.read(b"\n")
        self.assertEqual(bytes(secret), b"")

    def test_non_terminal_is_refused(self):
        r, w = os.pipe()
        self.addCleanup(os.close, r)
        self.addCleanup(os.close, w)
        with self.assertRaises(UserError):
            terminal.read_secret("x", fd=r)


class SecretContextTests(unittest.TestCase):
    def test_secret_is_wiped_on_normal_and_error_exit(self):
        from unittest import mock
        made = []

        def fake(prompt, fd=None):
            made.append(bytearray(b"typed-secret"))
            return made[-1]

        with mock.patch.object(terminal, "read_secret", fake):
            with terminal.secret("p") as s:
                self.assertEqual(s, bytearray(b"typed-secret"))
            with self.assertRaises(RuntimeError):
                with terminal.secret("p"):
                    raise RuntimeError
            with terminal.new_secret("p") as s:
                self.assertEqual(s, bytearray(b"typed-secret"))
        self.assertTrue(all(secmem.is_zeroed(b) for b in made))
        self.assertEqual(len(made), 4)

    def test_new_secret_mismatch(self):
        from unittest import mock
        values = iter([bytearray(b"one"), bytearray(b"two")])
        with mock.patch.object(terminal, "read_secret", lambda p, fd=None: next(values)):
            with self.assertRaises(UserError):
                with terminal.new_secret("a", "b"):
                    self.fail("should not be reached")


if __name__ == "__main__":
    unittest.main()
