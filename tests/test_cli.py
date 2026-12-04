import io
import os
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

from passmgr import cli, secmem, terminal, vault
from .helpers import GOOD_PW, OTHER_PW, BaseCase


class CliCase(BaseCase):
    def run_cli(self, *argv, secrets=(), user="alice", answers=()):
        queue = [bytearray(s.encode()) if isinstance(s, str) else s for s in secrets]
        handed_out = list(queue)

        def fake_read_secret(prompt, fd=None):
            if not queue:
                raise AssertionError(f"unexpected prompt: {prompt}")
            return queue.pop(0)

        args = ["--dir", self.base]
        if user:
            args += ["--user", user]
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(terminal, "read_secret", fake_read_secret), \
                mock.patch("builtins.input", side_effect=list(answers)), \
                mock.patch.object(cli.time, "sleep"), \
                redirect_stdout(out), redirect_stderr(err):
            code = cli.main(args + list(argv))
        return code, out.getvalue(), err.getvalue(), handed_out

    def init(self, user="alice", pw=GOOD_PW):
        code, *_ = self.run_cli("init", secrets=[pw, pw], user=user)
        self.assertEqual(code, 0)

    def add(self, service, password, user="alice", master=GOOD_PW, *extra):
        code, out, err, _ = self.run_cli("add", service, *extra,
                                         secrets=[master, password, password], user=user)
        self.assertEqual(code, 0, err)


class WorkflowTests(CliCase):
    def test_full_flow_never_prints_the_password(self):
        self.init()
        self.add("github", "Entry-Pa55word-1", "alice", GOOD_PW, "-u", "kaan", "--notes", "work")
        code, out, err, bufs = self.run_cli("list", secrets=[GOOD_PW])
        self.assertEqual((code, out.strip()), (0, "github  [kaan]"))
        code, out, err, _ = self.run_cli("get", "github", secrets=[GOOD_PW])
        self.assertEqual(code, 0)
        self.assertIn("********", out)
        self.assertNotIn("Entry-Pa55word-1", out + err)
        self.assertIn("work", out)

    def test_get_copy_sets_then_clears_clipboard(self):
        self.init()
        self.add("github", "Entry-Pa55word-1")
        calls = []
        with mock.patch.object(cli, "set_clipboard", lambda d: calls.append(bytes(d)) or True):
            code, out, err, _ = self.run_cli("get", "github", "--copy", "--timeout", "3",
                                             secrets=[GOOD_PW])
        self.assertEqual(code, 0)
        self.assertEqual(calls, [b"Entry-Pa55word-1", b""])
        self.assertNotIn("Entry-Pa55word-1", out + err)

    def test_clipboard_cleared_even_if_interrupted(self):
        self.init()
        self.add("github", "Entry-Pa55word-1")
        calls = []
        with mock.patch.object(cli, "set_clipboard", lambda d: calls.append(bytes(d)) or True):
            with mock.patch.object(cli.time, "sleep", side_effect=KeyboardInterrupt):
                code, *_ = self.run_cli("get", "github", "--copy", secrets=[GOOD_PW])
        self.assertEqual((code, calls[-1]), (0, b""))

    def test_missing_clipboard_tool_is_a_clean_error(self):
        self.init()
        self.add("github", "Entry-Pa55word-1")
        with mock.patch.object(cli, "set_clipboard", return_value=False):
            code, out, err, _ = self.run_cli("get", "github", "--copy", secrets=[GOOD_PW])
        self.assertEqual(code, 1)
        self.assertIn("clipboard", err)
        self.assertNotIn("Entry-Pa55word-1", out + err)

    def test_generate(self):
        self.init()
        code, out, err, _ = self.run_cli("add", "site", "--generate", "--length", "30",
                                         secrets=[GOOD_PW])
        self.assertEqual(code, 0, err)
        self.assertIn("not displayed", out)
        with vault.open_store(self.base, "alice", GOOD_PW) as s:
            self.assertEqual(len(s.get_entry("site").password), 30)

    def test_duplicate_requires_force(self):
        self.init()
        self.add("site", "First-Pa55word-1")
        code, out, err, _ = self.run_cli("add", "site", secrets=[GOOD_PW, "Second-Pa55word-2", "Second-Pa55word-2"])
        self.assertEqual(code, 1)
        self.assertIn("--force", err)
        self.assertEqual(self.run_cli("add", "site", "--force",
                                      secrets=[GOOD_PW, "Second-Pa55word-2", "Second-Pa55word-2"])[0], 0)

    def test_password_confirmation_mismatch(self):
        self.init()
        code, out, err, _ = self.run_cli("add", "site", secrets=[GOOD_PW, "one-Pa55word-1", "two-Pa55word-2"])
        self.assertEqual(code, 1)
        self.assertIn("did not match", err)

    def test_delete_confirmation(self):
        self.init()
        self.add("site", "Entry-Pa55word-1")
        code, out, err, _ = self.run_cli("delete", "site", secrets=[GOOD_PW], answers=["wrong"])
        self.assertEqual(code, 1)
        self.assertIn("Cancelled", err)
        self.assertIn("site", self.run_cli("list", secrets=[GOOD_PW])[1])
        self.assertEqual(self.run_cli("delete", "site", secrets=[GOOD_PW], answers=["site"])[0], 0)
        self.assertIn("empty", self.run_cli("list", secrets=[GOOD_PW])[1])
        self.add("site2", "Entry-Pa55word-1")
        self.assertEqual(self.run_cli("delete", "site2", "-y", secrets=[GOOD_PW])[0], 0)

    def test_update_changes_only_the_given_fields(self):
        self.init()
        self.add("site", "Entry-Pa55word-1", "alice", GOOD_PW, "-u", "old", "--notes", "keep")
        code, out, err, _ = self.run_cli("update", "site", "-u", "new", secrets=[GOOD_PW])
        self.assertEqual(code, 0, err)
        self.assertIn("username", out)
        with vault.open_store(self.base, "alice", GOOD_PW) as s:
            rec = s.get_entry("site")
            self.assertEqual((rec.username, rec.notes, bytes(rec.password)),
                             ("new", "keep", b"Entry-Pa55word-1"))
        self.assertEqual(self.run_cli("update", "site", "--notes", "", secrets=[GOOD_PW])[0], 0)
        with vault.open_store(self.base, "alice", GOOD_PW) as s:
            self.assertEqual(s.get_entry("site").notes, "")

    def test_update_password_prompted_and_generated(self):
        self.init()
        self.add("site", "Entry-Pa55word-1")
        code, out, err, bufs = self.run_cli("update", "site", "--password",
                                            secrets=[GOOD_PW, "Newer-Pa55word-2", "Newer-Pa55word-2"])
        self.assertEqual(code, 0, err)
        self.assertNotIn("Newer-Pa55word-2", out + err)
        self.assertTrue(all(secmem.is_zeroed(b) for b in bufs))
        with vault.open_store(self.base, "alice", GOOD_PW) as s:
            self.assertEqual(bytes(s.get_entry("site").password), b"Newer-Pa55word-2")
        code, out, err, _ = self.run_cli("update", "site", "--generate", "--length", "40",
                                         secrets=[GOOD_PW])
        self.assertEqual(code, 0, err)
        self.assertIn("not displayed", out)
        with vault.open_store(self.base, "alice", GOOD_PW) as s:
            self.assertEqual(len(s.get_entry("site").password), 40)

    def test_update_rejections(self):
        self.init()
        self.add("site", "Entry-Pa55word-1")
        for argv in (("update", "site"), ("update", "site", "--notes", "a\x1b[2Jb"),
                     ("update", "../x", "-u", "y")):
            with self.subTest(argv=argv):
                code, out, err, _ = self.run_cli(*argv, secrets=[])
                self.assertEqual(code, 1)
        with self.assertRaises(SystemExit) as cm, redirect_stderr(io.StringIO()):
            self.run_cli("update", "site", "-p", "-g", secrets=[])
        self.assertEqual(cm.exception.code, 2)
        code, out, err, _ = self.run_cli("update", "missing", "-u", "x", secrets=[GOOD_PW])
        self.assertEqual(code, 1)
        self.assertIn("No entry", err)
        code, out, err, _ = self.run_cli("update", "site", "-u", "x", secrets=[OTHER_PW])
        self.assertEqual(code, 1)

    def test_passwd(self):
        self.init()
        code, out, err, _ = self.run_cli("passwd", secrets=[GOOD_PW, OTHER_PW, OTHER_PW])
        self.assertEqual(code, 0, err)
        self.assertEqual(self.run_cli("list", secrets=[GOOD_PW])[0], 1)
        self.assertEqual(self.run_cli("list", secrets=[OTHER_PW])[0], 0)

    def test_weak_master_password_rejected_on_init(self):
        code, out, err, _ = self.run_cli("init", secrets=["weak", "weak"])
        self.assertEqual(code, 1)
        self.assertIn("at least 12", err)


class ValidationBeforePromptTests(CliCase):
    def test_bad_arguments_rejected_without_asking_for_the_master_password(self):
        self.init()
        cases = [("add", "bad\nname"), ("add", "x" * 129), ("add", "ok", "--username", "u\x00"),
                 ("add", "ok", "--notes", "a\x1bb"), ("get", "evil\u202ename"),
                 ("delete", "a\tb"), ("get", "   ")]
        for argv in cases:
            with self.subTest(argv=argv):
                code, out, err, _ = self.run_cli(*argv, secrets=[])
                self.assertEqual(code, 1)
                self.assertTrue(err.startswith("Error:"))

    def test_bad_user_names_rejected(self):
        for bad in ("../x", "a", "al ice", "con", "x" * 40):
            code, out, err, _ = self.run_cli("list", secrets=[], user=bad)
            self.assertEqual(code, 1, bad)

    def test_argparse_range_errors(self):
        for argv in (["get", "x", "--timeout", "0"], ["get", "x", "--timeout", "999"],
                     ["get", "x", "--timeout", "abc"], ["add", "x", "-g", "--length", "5"],
                     ["add", "x", "-g", "--length", "500"], ["bogus"], []):
            with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as cm:
                self.run_cli(*argv, secrets=[])
            self.assertEqual(cm.exception.code, 2)

    def test_bad_dir_rejected(self):
        for bad in ("", "a\x00b", "a\nb"):
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as err:
                code = cli.main(["--dir", bad, "--user", "alice", "list"])
            self.assertEqual(code, 1)

    def test_nonexistent_dir_is_not_created_by_other_commands(self):
        code, out, err, _ = self.run_cli("list", secrets=[GOOD_PW])
        self.assertEqual(code, 1)
        self.assertFalse(os.path.exists(self.base))

    def test_user_prompt_needs_a_terminal(self):
        with mock.patch.object(terminal.sys.stdin, "isatty", return_value=False), \
                mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("PASSMGR_USER", None)
            code, out, err, _ = self.run_cli("list", secrets=[], user=None)
        self.assertEqual(code, 1)
        self.assertIn("--user", err)

    def test_user_from_environment(self):
        self.init()
        with mock.patch.dict(os.environ, {"PASSMGR_USER": "ALICE"}):
            self.assertEqual(self.run_cli("list", secrets=[GOOD_PW], user=None)[0], 0)


class SecureErrorTests(CliCase):
    def test_wrong_password_and_unknown_user_give_the_same_generic_error(self):
        self.init()
        results = {
            self.run_cli("list", secrets=[OTHER_PW])[:3:2] + (),
            self.run_cli("list", secrets=[GOOD_PW], user="nobody")[:3:2],
        }
        self.assertEqual(len(results), 1)
        (code, err), = results
        self.assertEqual(code, 1)
        self.assertEqual(err.strip(), "Authentication failed or corrupted vault.")

    def test_internal_errors_show_no_traceback_or_details_but_are_logged(self):
        self.init()
        with mock.patch.object(vault, "open_store", side_effect=RuntimeError("boom Entry-Pa55word-1")):
            code, out, err, _ = self.run_cli("list", secrets=[GOOD_PW])
        self.assertEqual(code, 1)
        self.assertRegex(err, r"^Error: the operation failed \(ref [0-9a-f]{8}\)\.\n$")
        self.assertNotIn("boom", out + err)
        self.assertNotIn("Traceback", out + err)
        (event,) = [e for e in self.log_lines() if e["event"] == "internal_error"]
        self.assertEqual(event["error_type"], "RuntimeError")
        self.assertIn(event["ref"], err)
        self.assertRegex(event["location"], r"^\w+\.py:\d+$")
        self.assertNotIn("boom", self.log_text())

    def test_interrupts_and_eof(self):
        self.init()
        with mock.patch.object(vault, "open_store", side_effect=KeyboardInterrupt):
            self.assertEqual(self.run_cli("list", secrets=[GOOD_PW])[0], 130)
        with mock.patch.object(vault, "open_store", side_effect=EOFError):
            code, out, err, _ = self.run_cli("list", secrets=[GOOD_PW])
        self.assertEqual(code, 1)
        self.assertIn("Aborted", err)

    def test_rejections_are_logged_without_values(self):
        self.init()
        self.run_cli("get", "bad\nname-SENSITIVE", secrets=[])
        events = [e for e in self.log_lines() if e["event"] == "operation_rejected"]
        self.assertEqual(events[-1]["field"], "service")
        self.assertNotIn("SENSITIVE", self.log_text())

    def test_signal_handlers_are_restored(self):
        import signal
        before = signal.getsignal(signal.SIGTERM)
        self.init()
        self.assertEqual(signal.getsignal(signal.SIGTERM), before)


class MemoryHandlingCliTests(CliCase):
    def test_every_typed_secret_buffer_is_wiped_after_the_command(self):
        self.init()
        _, _, _, bufs = self.run_cli("add", "site", secrets=[GOOD_PW, "Entry-Pa55word-1", "Entry-Pa55word-1"])
        self.assertEqual(len(bufs), 3)
        self.assertTrue(all(secmem.is_zeroed(b) for b in bufs))

    def test_buffers_wiped_on_failure_paths_too(self):
        self.init()
        _, _, _, bufs = self.run_cli("list", secrets=[OTHER_PW])
        self.assertTrue(all(secmem.is_zeroed(b) for b in bufs))
        _, _, _, bufs = self.run_cli("init", secrets=["weak", "weak"])
        self.assertTrue(all(secmem.is_zeroed(b) for b in bufs))
        _, _, _, bufs = self.run_cli("passwd", secrets=[GOOD_PW, OTHER_PW, "mismatch-Pa55-1"])
        self.assertTrue(all(secmem.is_zeroed(b) for b in bufs))


class MultiUserCliTests(CliCase):
    def test_users_are_isolated(self):
        self.init("alice", GOOD_PW)
        self.init("bob", OTHER_PW)
        self.add("github", "Alice-Pa55word-1", "alice", GOOD_PW, "-u", "alice-login")
        code, out, err, _ = self.run_cli("get", "github", secrets=[OTHER_PW], user="bob")
        self.assertEqual(code, 1)
        self.assertIn("No entry named", err)
        self.assertIn("empty", self.run_cli("list", secrets=[OTHER_PW], user="bob")[1])
        self.assertEqual(self.run_cli("get", "github", secrets=[GOOD_PW], user="bob")[0], 1)
        self.assertIn("alice-login", self.run_cli("get", "github", secrets=[GOOD_PW])[1])

    def test_init_twice_is_refused(self):
        self.init()
        code, out, err, _ = self.run_cli("init", secrets=[OTHER_PW, OTHER_PW])
        self.assertEqual(code, 1)
        self.assertIn("already has a vault", err)


class ClipboardHelperTests(unittest.TestCase):
    def test_set_clipboard_uses_available_tool_and_accepts_bytes(self):
        with mock.patch.object(cli, "_clipboard_command", return_value=["tool"]), \
                mock.patch.object(cli.subprocess, "run") as run:
            self.assertTrue(cli.set_clipboard(bytearray(b"pw")))
            self.assertEqual(run.call_args.kwargs["input"], bytearray(b"pw"))
            self.assertTrue(cli.set_clipboard("str"))
        with mock.patch.object(cli, "_clipboard_command", return_value=None):
            self.assertFalse(cli.set_clipboard(b"x"))
        with mock.patch.object(cli, "_clipboard_command", return_value=["tool"]), \
                mock.patch.object(cli.subprocess, "run", side_effect=OSError):
            self.assertFalse(cli.set_clipboard(b"x"))


if __name__ == "__main__":
    unittest.main()
