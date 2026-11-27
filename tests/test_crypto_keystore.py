import copy
import unittest
from unittest import mock

from passmgr import crypto, keystore
from passmgr.crypto import AuthFailure
from .helpers import GOOD_PW, OTHER_PW, BaseCase


class CryptoTests(unittest.TestCase):
    def setUp(self):
        self.key = crypto.random_secret(32)
        self.addCleanup(crypto.zeroize, self.key)

    def test_round_trip_and_unique_ivs(self):
        iv1, ct1 = crypto.encrypt(self.key, b"data", b"aad")
        iv2, ct2 = crypto.encrypt(self.key, b"data", b"aad")
        self.assertNotEqual(iv1, iv2)
        self.assertEqual(len(iv1), crypto.IV_LEN)
        self.assertEqual(len(ct1), 4 + crypto.TAG_LEN)
        self.assertEqual(crypto.decrypt(self.key, iv1, ct1, b"aad"), bytearray(b"data"))

    def test_tampering_is_detected(self):
        iv, ct = crypto.encrypt(self.key, b"data", b"aad")
        flipped = bytes([ct[0] ^ 1]) + ct[1:]
        for args in ((iv, flipped, b"aad"), (iv, ct, b"other-aad"),
                     (b"\x00" * 12, ct, b"aad"), (iv, ct[:-1], b"aad"), (iv[:-1], ct, b"aad")):
            with self.assertRaises(AuthFailure):
                crypto.decrypt(self.key, *args)

    def test_wrong_key_fails_with_generic_message(self):
        iv, ct = crypto.encrypt(self.key, b"data", b"")
        other = crypto.random_secret(32)
        with self.assertRaises(AuthFailure) as cm:
            crypto.decrypt(other, iv, ct, b"")
        self.assertEqual(str(cm.exception), crypto.GENERIC_AUTH_ERROR)

    def test_only_256_bit_keys(self):
        for n in (0, 16, 24, 31, 33):
            with self.assertRaises(ValueError):
                crypto.encrypt(bytearray(n), b"x", b"")

    def test_kdf_is_deterministic_and_salted(self):
        kdf = keystore.MIN_KDF
        a = crypto.derive_kek("pw", b"a" * 16, **kdf)
        b = crypto.derive_kek("pw", b"a" * 16, **kdf)
        c = crypto.derive_kek("pw", b"b" * 16, **kdf)
        d = crypto.derive_kek("other", b"a" * 16, **kdf)
        self.assertEqual(a, b)
        self.assertNotEqual(a, c)
        self.assertNotEqual(a, d)
        self.assertEqual(len(a), 32)

    def test_unicode_equivalent_passwords_derive_same_key(self):
        kdf = keystore.MIN_KDF
        composed = crypto.derive_kek("caf\u00e9-Pass", b"s" * 16, **kdf)
        decomposed = crypto.derive_kek(bytearray("cafe\u0301-Pass".encode()), b"s" * 16, **kdf)
        self.assertEqual(composed, decomposed)

    def test_invalid_utf8_password_is_auth_failure(self):
        with self.assertRaises(AuthFailure):
            crypto.derive_kek(bytearray(b"\xff\xfe\xfd"), b"s" * 16, **keystore.MIN_KDF)


class KeystoreTests(BaseCase):
    def test_create_unlock_round_trip(self):
        ks, mk = keystore.create(GOOD_PW, "alice")
        self.addCleanup(crypto.zeroize, mk)
        self.assertEqual(ks["version"], keystore.FORMAT_VERSION)
        self.assertEqual(ks["user"], "alice")
        again = keystore.unlock(ks, bytearray(GOOD_PW.encode()), "alice")
        self.assertEqual(again, mk)
        self.assertIsInstance(again, bytearray)

    def test_wrong_password_and_wrong_user(self):
        ks, mk = keystore.create(GOOD_PW, "alice")
        crypto.zeroize(mk)
        with self.assertRaises(AuthFailure):
            keystore.unlock(ks, OTHER_PW, "alice")
        with self.assertRaises(AuthFailure):            # right password, other user
            keystore.unlock(ks, GOOD_PW, "bob")
        forged = dict(ks, user="bob")                    # relabelled keystore
        with self.assertRaises(AuthFailure):
            keystore.unlock(forged, GOOD_PW, "bob")

    def test_tampered_or_malformed_keystores_fail_generically(self):
        ks, mk = keystore.create(GOOD_PW, "alice")
        crypto.zeroize(mk)
        bad_versions = []
        for key, value in [("version", 1), ("version", "2"), ("salt", "!!notb64"),
                           ("salt", "AAAA"), ("kek_iv", None), ("wrapped_mk", 5),
                           ("kdf_params", {"time_cost": 1, "memory_cost": 19456, "parallelism": 1}),
                           ("kdf_params", {"time_cost": 3, "memory_cost": 2 ** 30, "parallelism": 4}),
                           ("kdf_params", {"time_cost": True, "memory_cost": 65536, "parallelism": 4}),
                           ("kdf_params", {"time_cost": 3}), ("kdf_params", "x")]:
            bad_versions.append(dict(ks, **{key: value}))
        for k in ("version", "user", "salt", "kdf_params", "kek_iv", "wrapped_mk"):
            missing = dict(ks)
            del missing[k]
            bad_versions.append(missing)
        for bad in bad_versions:
            with self.subTest(bad=str(bad)[:60]):
                with self.assertRaises(AuthFailure):
                    keystore.unlock(bad, GOOD_PW, "alice")

    def test_kdf_changes_are_authenticated(self):
        ks, mk = keystore.create(GOOD_PW, "alice")
        crypto.zeroize(mk)
        weaker = copy.deepcopy(ks)
        weaker["kdf_params"]["time_cost"] = 2 if ks["kdf_params"]["time_cost"] != 2 else 3
        with self.assertRaises(AuthFailure):
            keystore.unlock(weaker, GOOD_PW, "alice")

    def test_rewrap_keeps_master_key_and_replaces_password(self):
        ks, mk = keystore.create(GOOD_PW, "alice")
        self.addCleanup(crypto.zeroize, mk)
        new_ks = keystore.rewrap(ks, GOOD_PW, OTHER_PW, "alice")
        self.assertNotEqual(new_ks["salt"], ks["salt"])
        self.assertNotEqual(new_ks["kek_iv"], ks["kek_iv"])
        self.assertEqual(keystore.unlock(new_ks, OTHER_PW, "alice"), mk)
        with self.assertRaises(AuthFailure):
            keystore.unlock(new_ks, GOOD_PW, "alice")
        with self.assertRaises(AuthFailure):
            keystore.rewrap(ks, OTHER_PW, "Whatever-Else-1234", "alice")

    def test_kdf_bounds_enforced_on_create(self):
        for bad in ({"time_cost": 1, "memory_cost": 19456, "parallelism": 1},
                    {"time_cost": 2, "memory_cost": 1024, "parallelism": 1}):
            with self.assertRaises(ValueError):
                keystore.create(GOOD_PW, "alice", bad)

    def test_burn_time_runs_a_full_kdf(self):
        with mock.patch.object(crypto, "derive_kek", wraps=crypto.derive_kek) as spy:
            keystore.burn_time(GOOD_PW)
        self.assertEqual(spy.call_count, 1)

    def test_loads_rejects_garbage(self):
        for blob in (b"\xff\xfe", b"not json", b"[1,2]", b'"x"', b""):
            with self.assertRaises(AuthFailure):
                keystore.loads(blob)


if __name__ == "__main__":
    unittest.main()
