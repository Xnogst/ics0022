"""Memory-handling checks: secrets are wiped, buffers are bytearrays, process is hardened."""

import os
import subprocess
import sys
import unittest
from unittest import mock

from passmgr import cli, crypto, keystore, secmem, vault
from passmgr.crypto import AuthFailure
from .helpers import GOOD_PW, BaseCase, posix_only

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class ZeroizeTests(unittest.TestCase):
    def test_bytearray_wiped_in_place_keeps_length(self):
        buf = bytearray(b"super secret")
        alias = buf
        secmem.zeroize(buf)
        self.assertEqual(alias, bytearray(12))

    @unittest.skipUnless(sys.implementation.name == "cpython", "CPython-only")
    def test_bytes_wiped_in_place(self):
        raw = os.urandom(32)
        alias = raw
        self.assertTrue(any(raw))
        secmem.zeroize(raw)
        self.assertEqual(alias, bytes(32))

    def test_edge_cases_do_not_raise(self):
        secmem.zeroize(None)
        secmem.zeroize(bytearray())
        secmem.zeroize(b"")
        secmem.zeroize(b"x")           # shared single-byte object must be left alone
        secmem.zeroize("str")          # unsupported type: ignored
        self.assertEqual(b"x", b"x")

    def test_as_secret_returns_independent_copy(self):
        src = bytearray(b"abc")
        copy = secmem.as_secret(src)
        secmem.zeroize(copy)
        self.assertEqual(src, bytearray(b"abc"))
        self.assertIsInstance(secmem.as_secret("pässword"), bytearray)

    def test_constant_time_equal_does_not_touch_inputs(self):
        a, b = bytearray(b"same-secret"), bytearray(b"same-secret")
        self.assertTrue(secmem.constant_time_equal(a, b))
        self.assertFalse(secmem.constant_time_equal(a, bytearray(b"other")))
        self.assertEqual(a, bytearray(b"same-secret"))

    def test_lock_and_wipe_are_safe(self):
        buf = bytearray(b"k" * 32)
        self.assertIn(secmem.lock(buf), (True, False))   # False if RLIMIT_MEMLOCK is 0
        secmem.wipe(buf)
        self.assertTrue(secmem.is_zeroed(buf))
        self.assertFalse(secmem.lock(b"immutable"))
        self.assertFalse(secmem.lock(bytearray()))


class CryptoWipingTests(unittest.TestCase):
    def test_kdf_input_copies_are_wiped(self):
        seen = {}

        def fake_hash(secret, salt, time_cost, memory_cost, parallelism, hash_len, type):
            seen["secret"] = secret
            seen["raw"] = os.urandom(32)
            seen["raw_copy"] = bytearray(seen["raw"])
            return seen["raw"]

        with mock.patch.object(crypto, "hash_secret_raw", fake_hash):
            kek = crypto.derive_kek(bytearray(b"my master password"), b"s" * 16, 2, 19456, 1)
        self.assertIsInstance(kek, bytearray)
        self.assertEqual(kek, seen["raw_copy"])              # correct key returned
        self.assertEqual(bytes(seen["secret"]), bytes(len(b"my master password")))
        self.assertEqual(bytes(seen["raw"]), bytes(32))      # library's raw output wiped
        crypto.zeroize(kek)

    def test_non_ascii_password_is_normalised_and_wiped(self):
        seen = {}

        def fake_hash(secret, **kw):
            seen["secret"] = secret
            seen["value"] = bytes(bytearray(secret))
            return os.urandom(32)

        with mock.patch.object(crypto, "hash_secret_raw", fake_hash):
            crypto.zeroize(crypto.derive_kek("cafe\u0301-\uff21", b"s" * 16, 2, 19456, 1))
        self.assertEqual(seen["value"], "caf\u00e9-A".encode())   # NFKC applied
        self.assertEqual(bytes(seen["secret"]), bytes(len(seen["value"])))

    def test_key_copy_wiped_after_encrypt_and_decrypt(self):
        keys = []
        real = crypto.AESGCM

        class Spy:
            def __init__(self, key):
                keys.append(key)
                self._real = real(key)

            def encrypt(self, *a):
                return self._real.encrypt(*a)

            def decrypt(self, *a):
                return self._real.decrypt(*a)

        key = crypto.random_secret(32)
        with mock.patch.object(crypto, "AESGCM", Spy):
            iv, ct = crypto.encrypt(key, b"hello", b"aad")
            pt = crypto.decrypt(key, iv, ct, b"aad")
        self.assertEqual(len(keys), 2)
        for k in keys:
            self.assertEqual(bytes(k), bytes(32))
        self.assertTrue(any(key))                    # caller's key untouched
        self.assertEqual(pt, bytearray(b"hello"))
        crypto.zeroize(key)

    def test_decrypt_returns_wipeable_bytearray(self):
        key = crypto.random_secret(32)
        iv, ct = crypto.encrypt(key, b"payload", b"")
        pt = crypto.decrypt(key, iv, ct, b"")
        self.assertIsInstance(pt, bytearray)
        crypto.zeroize(pt)
        self.assertTrue(secmem.is_zeroed(pt))

    def test_random_secret_is_bytearray(self):
        a, b = crypto.random_secret(32), crypto.random_secret(32)
        self.assertIsInstance(a, bytearray)
        self.assertNotEqual(a, b)


class SessionWipingTests(BaseCase):
    def setUp(self):
        super().setUp()
        vault.init_store(self.base, "alice", GOOD_PW)

    def test_close_wipes_master_key_and_every_password(self):
        session = vault.open_store(self.base, "alice", GOOD_PW)
        session.add_entry("one", "u", bytearray(b"first-secret-pw"))
        session.add_entry("two", "u", "second-secret-pw")
        buffers = [session.get_entry(s).password for s in ("one", "two")]
        mk = session._mk
        self.assertTrue(all(any(b) for b in buffers) and any(mk))
        session.close()
        self.assertTrue(all(secmem.is_zeroed(b) for b in buffers))
        self.assertTrue(secmem.is_zeroed(mk))
        self.assertTrue(session.closed)

    def test_context_manager_wipes_on_exception(self):
        with self.assertRaises(RuntimeError):
            with vault.open_store(self.base, "alice", GOOD_PW) as session:
                mk = session._mk
                raise RuntimeError("boom")
        self.assertTrue(secmem.is_zeroed(mk))

    def test_overwrite_and_delete_wipe_old_password_buffer(self):
        with vault.open_store(self.base, "alice", GOOD_PW) as session:
            session.add_entry("site", "u", "old-password-1")
            old = session.get_entry("site").password
            session.add_entry("site", "u", "new-password-2", overwrite=True)
            self.assertTrue(secmem.is_zeroed(old))
            new = session.get_entry("site").password
            session.delete_entry("site")
            self.assertTrue(secmem.is_zeroed(new))

    def test_master_key_wiped_when_vault_decryption_fails(self):
        captured = []
        real_unlock = keystore.unlock

        def spy(*a, **kw):
            mk = real_unlock(*a, **kw)
            captured.append(mk)
            return mk

        with mock.patch.object(keystore, "unlock", spy), \
                mock.patch.object(vault, "decrypt_vault", side_effect=AuthFailure("x")):
            with self.assertRaises(AuthFailure):
                vault.open_store(self.base, "alice", GOOD_PW)
        self.assertEqual(len(captured), 1)
        self.assertTrue(secmem.is_zeroed(captured[0]))

    def test_closed_session_refuses_operations(self):
        session = vault.open_store(self.base, "alice", GOOD_PW)
        session.close()
        session.close()                                   # idempotent
        for call in (session.list_entries, session.save,
                     lambda: session.get_entry("x"),
                     lambda: session.add_entry("x", "", "pw"),
                     lambda: session.delete_entry("x")):
            with self.assertRaises(vault.UserError):
                call()


class GeneratorTests(unittest.TestCase):
    def test_generated_password_is_bytearray_with_all_classes(self):
        for _ in range(20):
            pw = cli.generate_password(24)
            self.assertIsInstance(pw, bytearray)
            self.assertEqual(len(pw), 24)
            text = pw.decode()
            self.assertTrue(any(c.islower() for c in text) and any(c.isupper() for c in text))
            self.assertTrue(any(c.isdigit() for c in text) and any(not c.isalnum() for c in text))

    def test_length_bounds(self):
        for bad in (11, 129, "20"):
            with self.assertRaises(Exception):
                cli.generate_password(bad)


class HardeningTests(unittest.TestCase):
    @posix_only
    def test_harden_process_in_subprocess(self):
        code = (
            "import os, sys, resource, ctypes\n"
            "from passmgr import cli\n"
            "os.umask(0o022)\n"
            "cli.harden_process()\n"
            "um = os.umask(0o077); os.umask(um)\n"
            "dump = ctypes.CDLL(None).prctl(3, 0, 0, 0, 0) if sys.platform.startswith('linux') else 0\n"
            "print(um, resource.getrlimit(resource.RLIMIT_CORE), dump)\n"
        )
        env = dict(os.environ, PYTHONPATH=os.pathsep.join(
            [ROOT] + [p for p in os.environ.get("PYTHONPATH", "").split(os.pathsep) if p]))
        out = subprocess.run([sys.executable, "-c", code], cwd=ROOT, env=env,
                             capture_output=True, text=True, timeout=30)
        self.assertEqual(out.returncode, 0, out.stderr)
        um, core, dump = out.stdout.strip().split(" ", 1)[0], None, None
        self.assertEqual(int(um), 0o077)
        self.assertIn("(0, 0)", out.stdout)
        if sys.platform.startswith("linux"):
            self.assertTrue(out.stdout.strip().endswith(" 0"), out.stdout)


if __name__ == "__main__":
    unittest.main()
