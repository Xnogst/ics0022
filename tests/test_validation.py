import os
import unittest

from passmgr import keystore, terminal, validation
from passmgr.errors import ValidationError


class ServiceTests(unittest.TestCase):
    def test_accepts_normal_names(self):
        for name in ("github", "My Bank (EU)", "café ☕", "a", "x" * 128):
            self.assertEqual(validation.validate_service(name), name)

    def test_strips_surrounding_spaces_only(self):
        self.assertEqual(validation.validate_service("  github  "), "github")

    def test_nfc_normalisation(self):
        self.assertEqual(validation.validate_service("cafe\u0301"), "caf\u00e9")

    def test_rejects_empty_and_blank(self):
        for bad in ("", "   "):
            with self.assertRaises(ValidationError):
                validation.validate_service(bad)

    def test_length_boundary(self):
        with self.assertRaises(ValidationError):
            validation.validate_service("x" * 129)

    def test_rejects_control_and_invisible_characters(self):
        bad = ["a\nb", "a\tb", "a\x00b", "a\x1b[31mred", "a\x7fb", "a\x85b",
               "evil\u202egnp.exe", "a\u200bb", "a\u00a0b", "a\u2028b", "a\ud800b", "git\r"]
        for value in bad:
            with self.subTest(value=repr(value)):
                with self.assertRaises(ValidationError):
                    validation.validate_service(value)

    def test_rejects_non_strings(self):
        for bad in (None, 5, b"github", ["x"], object()):
            with self.assertRaises(ValidationError):
                validation.validate_service(bad)

    def test_error_message_does_not_echo_input(self):
        with self.assertRaises(ValidationError) as cm:
            validation.validate_service("secret-token\x00")
        self.assertNotIn("secret-token", str(cm.exception))
        self.assertEqual(cm.exception.field, "service")


class AccountAndNotesTests(unittest.TestCase):
    def test_account_may_be_empty_but_bounded(self):
        self.assertEqual(validation.validate_account(""), "")
        self.assertEqual(validation.validate_account("u" * 256), "u" * 256)
        with self.assertRaises(ValidationError):
            validation.validate_account("u" * 257)

    def test_notes_bounds_and_controls(self):
        self.assertEqual(validation.validate_notes("n" * 1024), "n" * 1024)
        for bad in ("n" * 1025, "line1\nline2", "\x00"):
            with self.assertRaises(ValidationError):
                validation.validate_notes(bad)

    def test_huge_input_rejected_cheaply(self):
        with self.assertRaises(ValidationError):
            validation.validate_notes("x" * 10_000_000)


class UserNameTests(unittest.TestCase):
    def test_valid_and_lowercased(self):
        self.assertEqual(validation.validate_user("Alice"), "alice")
        self.assertEqual(validation.validate_user("bob_2-x"), "bob_2-x")
        self.assertEqual(validation.validate_user("a" * 32), "a" * 32)

    def test_rejections(self):
        bad = ["", "ab", "a" * 33, "1abc", "-abc", "_abc", "al ice", "alice\n", "../etc",
               "a/b", "a\\b", "a.b", "alice\x00", "\u212aaren",   # Kelvin sign
               "\u0430lice",                                       # Cyrillic a
               "con", "nul", "com1", "lpt9", None, 7, b"alice"]
        for value in bad:
            with self.subTest(value=repr(value)):
                with self.assertRaises(ValidationError):
                    validation.validate_user(value)


class SecretTests(unittest.TestCase):
    def check(self, value, **kw):
        kw.setdefault("max_chars", 16)
        kw.setdefault("field", "password")
        return validation.validate_secret(value, "password", **kw)

    def test_accepts_str_and_bytearray(self):
        self.assertEqual(self.check("hunter2"), 7)
        self.assertEqual(self.check(bytearray(b"hunter2")), 7)
        self.assertEqual(self.check("pässwörd"), 8)           # chars, not bytes
        self.assertEqual(self.check(bytearray("pässwörd".encode())), 8)

    def test_does_not_modify_input(self):
        buf = bytearray(b"hunter2")
        self.check(buf)
        self.assertEqual(buf, bytearray(b"hunter2"))

    def test_rejections(self):
        cases = [b"", b"a\nb", b"a\x00b", b"\x7f", b"a\x1bb", b"\xff\xfe",
                 "a\u202eb".encode(), "a\u200bb".encode(), b"x" * 17, "é".encode() * 17]
        for raw in cases:
            with self.subTest(raw=raw):
                with self.assertRaises(ValidationError):
                    self.check(bytearray(raw))

    def test_min_chars(self):
        with self.assertRaises(ValidationError):
            self.check("abc", min_chars=4)

    def test_lone_surrogate_str_rejected(self):
        with self.assertRaises(ValidationError):
            self.check("a\ud800")


class MasterPasswordPolicyTests(unittest.TestCase):
    def test_policy(self):
        keystore.check_password_policy("Correct-Horse-9")            # ok
        keystore.check_password_policy(bytearray(b"lower UPPER 12345"))
        for bad in ("Short1!a", "alllowercaseonly", "ALLUPPERCASE123"[:12],
                    "lowercase-only-but-long", "a" * 257 + "A1!", "Control\nChars-12345A"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValidationError):
                    keystore.check_password_policy(bad)

    def test_error_field_and_no_echo(self):
        with self.assertRaises(keystore.PasswordPolicyError) as cm:
            keystore.check_password_policy("tooShort1")
        self.assertNotIn("tooShort1", str(cm.exception))
        self.assertEqual(cm.exception.field, "master_password")


class NumbersAndPathsTests(unittest.TestCase):
    def test_int_range(self):
        self.assertEqual(validation.validate_int(12, 12, 128, "length", "length"), 12)
        for bad in (11, 129, True, "20", 1.5, None):
            with self.assertRaises(ValidationError):
                validation.validate_int(bad, 12, 128, "length", "length")

    def test_directory(self):
        self.assertTrue(os.path.isabs(validation.validate_directory("relative/dir")))
        self.assertEqual(validation.validate_directory("~/x"), os.path.abspath(os.path.expanduser("~/x")))
        for bad in ("", "a\x00b", "a\nb", "x" * 5000, None, 5):
            with self.assertRaises(ValidationError):
                validation.validate_directory(bad)


class OutputSanitisationTests(unittest.TestCase):
    def test_safe_text(self):
        self.assertEqual(terminal.safe_text("plain café ☕"), "plain café ☕")
        out = terminal.safe_text("a\x1b[2Jb\nc\u202ed")
        for ch in ("\x1b", "\n", "\u202e"):
            self.assertNotIn(ch, out)
        self.assertIn("\\u001b", out)


if __name__ == "__main__":
    unittest.main()
