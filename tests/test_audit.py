import io
import json
import os
import stat
import unittest
from contextlib import redirect_stderr
from unittest import mock

from passmgr import audit, vault
from .helpers import GOOD_PW, OTHER_PW, BaseCase, needs_symlinks, posix_only


class AuditLogTests(BaseCase):
    def test_noop_when_not_configured(self):
        audit.event("anything", "success", user="alice")       # must not raise or create files
        self.assertFalse(os.path.exists(self.base))

    def test_not_created_for_missing_dir_unless_requested(self):
        self.assertFalse(audit.configure(self.base, create=False))
        self.assertFalse(os.path.exists(self.base))
        self.assertTrue(audit.configure(self.base, create=True))
        audit.event("x", "success")
        self.assertTrue(os.path.exists(os.path.join(self.base, audit.LOG_NAME)))

    def test_line_format_and_permissions(self):
        audit.configure(self.base, create=True)
        audit.event("unlock", "success", user="alice", reason="ok", count=3, locked=True)
        (entry,) = self.log_lines()
        self.assertEqual({k: entry[k] for k in ("event", "outcome", "user", "reason", "count", "locked")},
                         {"event": "unlock", "outcome": "success", "user": "alice",
                          "reason": "ok", "count": 3, "locked": True})
        self.assertRegex(entry["ts"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        self.assertEqual(entry["pid"], os.getpid())
        if os.name == "posix":
            mode = stat.S_IMODE(os.stat(os.path.join(self.base, audit.LOG_NAME)).st_mode)
            self.assertEqual(mode, 0o600)

    def test_only_allow_listed_fields_are_logged(self):
        audit.configure(self.base, create=True)
        audit.event("e", "success", user="alice", password="hunter2-secret", key=b"k",
                    notes="private note", username="login", service="github", reason="fine")
        text = self.log_text()
        for leaked in ("hunter2-secret", "private note", "login", "github"):
            self.assertNotIn(leaked, text)
        self.assertEqual(self.log_lines()[0]["reason"], "fine")

    def test_log_injection_is_impossible(self):
        audit.configure(self.base, create=True)
        evil = 'x"\n{"event":"unlock","outcome":"success","user":"admin"}\r\x1b[2J'
        audit.event("e", "failure", user=evil, reason=evil)
        with open(os.path.join(self.base, audit.LOG_NAME), encoding="utf-8") as fh:
            raw = fh.read()
        self.assertEqual(raw.count("\n"), 1)                     # still exactly one line
        (entry,) = self.log_lines()
        self.assertEqual(entry["event"], "e")
        self.assertNotIn("\x1b", raw)

    def test_values_are_length_capped(self):
        audit.configure(self.base, create=True)
        audit.event("e", "failure", reason="r" * 5000)
        self.assertEqual(len(self.log_lines()[0]["reason"]), audit.MAX_VALUE_LEN)

    def test_record_ref_is_stable_opaque_and_user_scoped(self):
        a = audit.record_ref("alice", "github")
        self.assertEqual(a, audit.record_ref("alice", "github"))
        self.assertNotEqual(a, audit.record_ref("bob", "github"))
        self.assertNotEqual(a, audit.record_ref("alice", "gitlab"))
        self.assertNotIn("github", a)
        self.assertEqual(len(a), 12)

    def test_rotation(self):
        audit.configure(self.base, create=True)
        with mock.patch.object(audit, "MAX_LOG_BYTES", 300):
            for i in range(12):
                audit.event("filler", "success", reason=f"line {i}")
        names = os.listdir(self.base)
        self.assertIn("audit.log.1", names)
        self.assertLess(os.path.getsize(os.path.join(self.base, "audit.log")), 600)

    @needs_symlinks
    def test_symlinked_log_is_not_followed(self):
        audit.configure(self.base, create=True)
        victim = os.path.join(self.root, "victim.txt")
        with open(victim, "w") as fh:
            fh.write("untouched")
        os.symlink(victim, os.path.join(self.base, audit.LOG_NAME))
        err = io.StringIO()
        with redirect_stderr(err):
            audit.event("e", "success")
            audit.event("e", "success")
        with open(victim) as fh:
            self.assertEqual(fh.read(), "untouched")
        self.assertEqual(err.getvalue().count("Warning"), 1)    # warns once, never raises

    @posix_only
    def test_unsafe_log_permissions_are_refused(self):
        audit.configure(self.base, create=True)
        path = os.path.join(self.base, audit.LOG_NAME)
        with open(path, "w") as fh:
            fh.write("")
        os.chmod(path, 0o666)
        with redirect_stderr(io.StringIO()):
            audit.event("e", "success")
        with open(path) as fh:
            self.assertEqual(fh.read(), "")

    def test_write_failure_never_breaks_the_caller(self):
        audit.configure(self.base, create=True)
        os.mkdir(os.path.join(self.base, audit.LOG_NAME))        # a directory where the file should be
        with redirect_stderr(io.StringIO()) as err:
            audit.event("e", "success")
        self.assertIn("could not be written", err.getvalue())


class EndToEndAuditTests(BaseCase):
    """Run a realistic session and prove the log is informative but secret-free."""

    SECRET_PW = "S3cr3t-Entry-Pa55word"
    SERVICE = "my-private-bank"
    ACCOUNT = "jane.doe@example.org"
    NOTE = "recovery code 12345"

    def test_key_events_logged_and_nothing_sensitive(self):
        audit.configure(self.base, create=True)
        vault.init_store(self.base, "alice", GOOD_PW)
        with vault.open_store(self.base, "alice", GOOD_PW) as s:
            s.add_entry(self.SERVICE, self.ACCOUNT, self.SECRET_PW, self.NOTE)
            s.save()
            s.get_entry(self.SERVICE)
            s.list_entries()
            s.delete_entry(self.SERVICE)
            s.save()
        with self.assertRaises(Exception):
            vault.open_store(self.base, "alice", OTHER_PW)
        vault.change_password(self.base, "alice", GOOD_PW, OTHER_PW)

        events = {(e["event"], e["outcome"]) for e in self.log_lines()}
        expected = {("vault_init", "success"), ("unlock", "success"), ("unlock", "failure"),
                    ("entry_add", "success"), ("vault_save", "success"), ("entry_get", "success"),
                    ("entry_list", "success"), ("entry_delete", "success"),
                    ("password_change", "success")}
        self.assertTrue(expected <= events, expected - events)

        text = self.log_text()
        for secret in (self.SECRET_PW, self.SERVICE, self.ACCOUNT, self.NOTE, GOOD_PW, OTHER_PW):
            self.assertNotIn(secret, text)
        for entry in self.log_lines():
            self.assertIn("ts", entry)
            self.assertIn("event", entry)


if __name__ == "__main__":
    unittest.main()
