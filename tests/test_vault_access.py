import json
import os
import shutil
import stat
import unittest
from unittest import mock

from passmgr import access, audit, crypto, keystore, secmem, validation, vault
from passmgr.access import Action
from passmgr.crypto import AuthFailure
from passmgr.errors import AccessDenied, UserError, ValidationError
from .helpers import GOOD_PW, OTHER_PW, BaseCase, needs_symlinks, posix_only


def udir(base, user):
    return vault.user_dir(base, user)


def read_bytes(path):
    with open(path, "rb") as fh:
        return fh.read()


class StoreLifecycleTests(BaseCase):
    def test_init_layout_and_permissions(self):
        vault.init_store(self.base, "Alice", GOOD_PW)
        d = udir(self.base, "alice")
        if os.name == "posix":
            for path in (self.base, os.path.join(self.base, "users"), d):
                self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o700, path)
            for name in ("keystore.json", "vault.enc"):
                self.assertEqual(stat.S_IMODE(os.stat(os.path.join(d, name)).st_mode), 0o600)
        for name in ("keystore.json", "vault.enc"):
            self.assertTrue(os.path.isfile(os.path.join(d, name)))
        self.assertTrue(vault.is_initialized(self.base, "alice"))
        self.assertFalse(vault.is_initialized(self.base, "bob"))

    def test_init_refuses_overwrite_and_bad_input(self):
        vault.init_store(self.base, "alice", GOOD_PW)
        before = read_bytes(os.path.join(udir(self.base, "alice"), "vault.enc"))
        with self.assertRaises(UserError):
            vault.init_store(self.base, "alice", OTHER_PW)
        self.assertEqual(read_bytes(os.path.join(udir(self.base, "alice"), "vault.enc")), before)
        for bad_user in ("../evil", "a", "al ice", "con"):
            with self.assertRaises(ValidationError):
                vault.init_store(self.base, bad_user, GOOD_PW)
        with self.assertRaises(ValidationError):
            vault.init_store(self.base, "carol", "weak")
        self.assertFalse(os.path.exists(udir(self.base, "carol")))

    @posix_only
    def test_refuses_group_accessible_directory(self):
        os.makedirs(self.base, mode=0o755)
        os.chmod(self.base, 0o755)
        with self.assertRaises(Exception):
            vault.init_store(self.base, "alice", GOOD_PW)

    @needs_symlinks
    def test_refuses_symlinked_user_directory(self):
        vault.init_store(self.base, "alice", GOOD_PW)
        target = os.path.join(self.root, "elsewhere")
        shutil.copytree(udir(self.base, "alice"), target)
        shutil.rmtree(udir(self.base, "alice"))
        os.symlink(target, udir(self.base, "alice"))
        with self.assertRaises(Exception):
            vault.open_store(self.base, "alice", GOOD_PW)


class EntryTests(BaseCase):
    def setUp(self):
        super().setUp()
        vault.init_store(self.base, "alice", GOOD_PW)

    def open(self):
        return vault.open_store(self.base, "alice", GOOD_PW)

    def test_round_trip_persists(self):
        with self.open() as s:
            s.add_entry("github", "kaan", "pw-github-1", "work account")
            s.add_entry("bank", "", bytearray(b"pw-bank-2"))
            s.save()
        with self.open() as s:
            self.assertEqual(s.list_entries(), [("bank", ""), ("github", "kaan")])
            rec = s.get_entry("github")
            self.assertEqual(bytes(rec.password), b"pw-github-1")
            self.assertEqual((rec.owner, rec.notes), ("alice", "work account"))

    def test_unsaved_changes_are_not_persisted(self):
        with self.open() as s:
            s.add_entry("temp", "", "pw-temp-xx")
        with self.open() as s:
            self.assertEqual(s.list_entries(), [])

    def test_overwrite_requires_flag_and_keeps_created(self):
        with self.open() as s:
            s.add_entry("site", "u1", "first-password")
            created = s.get_entry("site").created
            with self.assertRaises(UserError):
                s.add_entry("site", "u2", "second-password")
            self.assertEqual(s.get_entry("site").username, "u1")
            with mock.patch("passmgr.vault.time.time", return_value=created + 100):
                s.add_entry("site", "u2", "second-password", overwrite=True)
            rec = s.get_entry("site")
            self.assertEqual((rec.username, rec.created, rec.updated),
                             ("u2", created, created + 100))

    def test_delete(self):
        with self.open() as s:
            s.add_entry("site", "", "pw-site-xyz")
            s.delete_entry("site")
            with self.assertRaises(UserError):
                s.get_entry("site")
            with self.assertRaises(UserError):
                s.delete_entry("site")

    def test_input_validation_at_the_vault_boundary(self):
        with self.open() as s:
            bad_calls = [
                lambda: s.add_entry("bad\nname", "", "pw-ok-12345"),
                lambda: s.add_entry("", "", "pw-ok-12345"),
                lambda: s.add_entry("x" * 129, "", "pw-ok-12345"),
                lambda: s.add_entry("ok", "user\x00", "pw-ok-12345"),
                lambda: s.add_entry("ok", "", ""),
                lambda: s.add_entry("ok", "", "tab\tinside"),
                lambda: s.add_entry("ok", "", "x" * 1025),
                lambda: s.add_entry("ok", "", b"\xff\xfe"),
                lambda: s.add_entry("ok", "", "pw-ok-12345", notes="n" * 1025),
                lambda: s.add_entry("ok", "", "pw-ok-12345", notes="line\nbreak"),
                lambda: s.add_entry(None, "", "pw-ok-12345"),
                lambda: s.get_entry("bad\x1bname"),
                lambda: s.delete_entry("a\rb"),
            ]
            for call in bad_calls:
                with self.assertRaises(ValidationError):
                    call()
            self.assertEqual(s.list_entries(), [])

    def test_entry_limit(self):
        with mock.patch.object(validation, "MAX_ENTRIES", 2):
            with self.open() as s:
                s.add_entry("a", "", "pw-aaaaaaaa")
                s.add_entry("b", "", "pw-bbbbbbbb")
                with self.assertRaises(UserError):
                    s.add_entry("c", "", "pw-cccccccc")
                s.add_entry("a", "", "pw-new-aaaa", overwrite=True)

    def test_unicode_service_names_round_trip(self):
        with self.open() as s:
            s.add_entry("cafe\u0301", "ünï", "pässwörd-123")
            s.save()
        with self.open() as s:
            self.assertEqual(s.list_entries(), [("caf\u00e9", "ünï")])
            self.assertEqual(bytes(s.get_entry("caf\u00e9").password), "pässwörd-123".encode())


class AuthenticationTests(BaseCase):
    def setUp(self):
        super().setUp()
        audit.configure(self.base, create=True)
        vault.init_store(self.base, "alice", GOOD_PW)

    def test_wrong_password_unknown_user_and_missing_base_look_identical(self):
        outcomes = []
        for base, user, pw in ((self.base, "alice", OTHER_PW), (self.base, "nobody", GOOD_PW),
                               (os.path.join(self.root, "absent"), "alice", GOOD_PW)):
            with self.assertRaises(AuthFailure) as cm:
                vault.open_store(base, user, pw)
            outcomes.append((type(cm.exception), str(cm.exception)))
        self.assertEqual(len(set(outcomes)), 1)
        self.assertEqual(outcomes[0][1], crypto.GENERIC_AUTH_ERROR)

    def test_unknown_user_still_spends_kdf_time(self):
        with mock.patch.object(keystore, "burn_time") as burn:
            with self.assertRaises(AuthFailure):
                vault.open_store(self.base, "nobody", GOOD_PW)
        burn.assert_called_once()

    def test_failures_and_successes_are_audited(self):
        with self.assertRaises(AuthFailure):
            vault.open_store(self.base, "alice", OTHER_PW)
        vault.open_store(self.base, "alice", GOOD_PW).close()
        events = [(e["event"], e["outcome"]) for e in self.log_lines()]
        self.assertIn(("unlock", "failure"), events)
        self.assertIn(("unlock", "success"), events)

    def test_tampered_files_are_rejected(self):
        d = udir(self.base, "alice")
        vault_path = os.path.join(d, "vault.enc")
        original = read_bytes(vault_path)

        def write(data):
            with open(vault_path, "wb") as fh:
                fh.write(data)
            os.chmod(vault_path, 0o600)

        mutations = [original[:-1], original[:20], b"", b"X" + original[1:],
                     original[:-1] + bytes([original[-1] ^ 1]),
                     original[:25] + bytes([original[25] ^ 1]) + original[26:]]
        for blob in mutations:
            write(blob)
            with self.assertRaises(AuthFailure):
                vault.open_store(self.base, "alice", GOOD_PW)
        os.unlink(vault_path)
        with self.assertRaises(AuthFailure):
            vault.open_store(self.base, "alice", GOOD_PW)

    @posix_only
    def test_unsafe_permissions_refused(self):
        os.chmod(os.path.join(udir(self.base, "alice"), "vault.enc"), 0o644)
        with self.assertRaises(Exception) as cm:
            vault.open_store(self.base, "alice", GOOD_PW)
        self.assertIn("permissions", str(cm.exception))


class ChangePasswordTests(BaseCase):
    def setUp(self):
        super().setUp()
        vault.init_store(self.base, "alice", GOOD_PW)
        with vault.open_store(self.base, "alice", GOOD_PW) as s:
            s.add_entry("site", "u", "site-password-1")
            s.save()

    def test_change_keeps_vault_file_untouched(self):
        path = os.path.join(udir(self.base, "alice"), "vault.enc")
        before = read_bytes(path)
        vault.change_password(self.base, "alice", GOOD_PW, OTHER_PW)
        self.assertEqual(read_bytes(path), before)
        with self.assertRaises(AuthFailure):
            vault.open_store(self.base, "alice", GOOD_PW)
        with vault.open_store(self.base, "alice", OTHER_PW) as s:
            self.assertEqual(bytes(s.get_entry("site").password), b"site-password-1")

    def test_failures(self):
        with self.assertRaises(AuthFailure):
            vault.change_password(self.base, "alice", OTHER_PW, "Brand-New-Passw0rd!")
        with self.assertRaises(AuthFailure):
            vault.change_password(self.base, "nobody", GOOD_PW, OTHER_PW)
        with self.assertRaises(keystore.PasswordPolicyError):
            vault.change_password(self.base, "alice", GOOD_PW, "weak")
        with self.assertRaises(ValidationError):
            vault.change_password(self.base, "alice", GOOD_PW, GOOD_PW)
        vault.open_store(self.base, "alice", GOOD_PW).close()


class CrossUserIsolationTests(BaseCase):
    def setUp(self):
        super().setUp()
        vault.init_store(self.base, "alice", GOOD_PW)
        vault.init_store(self.base, "bob", OTHER_PW)
        with vault.open_store(self.base, "alice", GOOD_PW) as s:
            s.add_entry("github", "alice-login", "alice-secret-pw")
            s.save()

    def test_bob_cannot_see_alices_records(self):
        with vault.open_store(self.base, "bob", OTHER_PW) as s:
            self.assertEqual(s.list_entries(), [])
            with self.assertRaises(UserError):
                s.get_entry("github")
            with self.assertRaises(UserError):
                s.delete_entry("github")
            s.add_entry("github", "bob-login", "bob-secret-pw")
            s.save()
        with vault.open_store(self.base, "alice", GOOD_PW) as s:
            self.assertEqual(s.get_entry("github").username, "alice-login")

    def test_credentials_do_not_cross_accounts(self):
        for user, pw in (("bob", GOOD_PW), ("alice", OTHER_PW)):
            with self.assertRaises(AuthFailure):
                vault.open_store(self.base, user, pw)

    def test_vault_file_copied_to_another_user_is_useless(self):
        shutil.copy(os.path.join(udir(self.base, "alice"), "vault.enc"),
                    os.path.join(udir(self.base, "bob"), "vault.enc"))
        with self.assertRaises(AuthFailure):
            vault.open_store(self.base, "bob", OTHER_PW)

    def test_whole_account_copied_under_another_name_is_useless(self):
        vault.init_store(self.base, "mallory", "Mallory-Passw0rd-9!")
        for name in ("keystore.json", "vault.enc"):
            shutil.copy(os.path.join(udir(self.base, "alice"), name),
                        os.path.join(udir(self.base, "mallory"), name))
        with self.assertRaises(AuthFailure):
            vault.open_store(self.base, "mallory", GOOD_PW)

    def test_vault_aad_binds_owner_even_with_the_right_key(self):
        mk = crypto.random_secret(32)
        blob = vault.encrypt_vault(mk, "alice", {})
        vault.decrypt_vault(mk, "alice", blob)
        with self.assertRaises(AuthFailure):
            vault.decrypt_vault(mk, "bob", blob)
        iv, ct = blob[len(vault.HEADER):vault.HEADER_LEN], blob[vault.HEADER_LEN:]
        crypto.decrypt(mk, iv, ct, vault._vault_aad("alice"))
        with self.assertRaises(AuthFailure):
            crypto.decrypt(mk, iv, ct, vault._vault_aad("bob"))


class AccessControlTests(BaseCase):
    def setUp(self):
        super().setUp()
        audit.configure(self.base, create=True)
        vault.init_store(self.base, "alice", GOOD_PW)
        self.session = vault.open_store(self.base, "alice", GOOD_PW)
        self.addCleanup(self.session.close)
        self.session.add_entry("mine", "u", "my-password-1")
        self.session.add_entry("shared-name", "u", "other-password-2")
        self.session._records["shared-name"].owner = "bob"

    def denied_events(self):
        return [e for e in self.log_lines() if e["event"] == "access_denied"]

    def test_every_operation_on_a_foreign_record_is_denied(self):
        s = self.session
        before = bytes(s._records["shared-name"].password)
        calls = {
            Action.READ: lambda: s.get_entry("shared-name"),
            Action.UPDATE: lambda: s.add_entry("shared-name", "x", "evil-password-1",
                                               overwrite=True),
            Action.DELETE: lambda: s.delete_entry("shared-name"),
            Action.LIST: s.list_entries,
        }
        for action, call in calls.items():
            with self.subTest(action=action):
                with self.assertRaises(AccessDenied) as cm:
                    call()
                self.assertEqual(str(cm.exception), "Access denied.")
        self.assertEqual(bytes(s._records["shared-name"].password), before)
        self.assertIn("shared-name", s._records)
        logged = {e["action"] for e in self.denied_events()}
        self.assertEqual(logged, {"read", "update", "delete", "list"})

    def test_update_of_a_foreign_record_is_denied_and_changes_nothing(self):
        s = self.session
        before = bytes(s._records["shared-name"].password)
        with self.assertRaises(AccessDenied):
            s.update_entry("shared-name", username="x", password="evil-password-1")
        rec = s._records["shared-name"]
        self.assertEqual((rec.username, bytes(rec.password)), ("u", before))
        self.assertEqual([e["action"] for e in self.denied_events()], ["update"])

    def test_update_validates_everything_before_changing_anything(self):
        s = self.session
        rec = s._records["mine"]
        old_pw = rec.password
        with self.assertRaises(ValidationError):
            s.update_entry("mine", username="ok", notes="bad\u202enote")
        self.assertEqual((rec.username, bytes(rec.password)), ("u", b"my-password-1"))
        changed = s.update_entry("mine", password="brand-new-pass-3")
        self.assertEqual(changed, ["password"])
        self.assertTrue(secmem.is_zeroed(old_pw))
        self.assertEqual(bytes(rec.password), b"brand-new-pass-3")
        with self.assertRaises(UserError):
            s.update_entry("mine")
        with self.assertRaises(UserError):
            s.update_entry("nope", username="x")

    def test_denials_are_logged_with_user_and_opaque_record_ref(self):
        with self.assertRaises(AccessDenied):
            self.session.get_entry("shared-name")
        (event,) = self.denied_events()
        self.assertEqual((event["outcome"], event["user"]), ("denied", "alice"))
        self.assertEqual(event["record_ref"], audit.record_ref("alice", "shared-name"))
        self.assertNotIn("shared-name", self.log_text())

    def test_own_records_still_work(self):
        self.session._records["shared-name"].owner = "alice"
        self.assertEqual(len(self.session.list_entries()), 2)
        self.session.get_entry("mine")
        self.session.delete_entry("mine")

    def test_authorize_policy_directly(self):
        for action in Action:
            access.authorize("alice", "alice", action)
            for owner in ("bob", "", "ALICE", "alice ", None):
                with self.assertRaises(AccessDenied):
                    access.authorize("alice", owner, action)
        for user in ("", None, 5):
            with self.assertRaises(AccessDenied):
                access.authorize(user, "alice", Action.READ)

    def test_foreign_owner_inside_vault_file_is_treated_as_corruption(self):
        mk = crypto.random_secret(32)
        rec = vault.Record("x", "bob", "u", "", bytearray(b"pw-pw-pw-1"), 1, 1)
        blob = vault.encrypt_vault(mk, "alice", {"x": rec})
        with self.assertRaises(AuthFailure):
            vault.decrypt_vault(mk, "alice", blob)


class MalformedPayloadTests(BaseCase):
    def blob(self, mk, user, payload):
        raw = json.dumps(payload).encode()
        iv, ct = crypto.encrypt(mk, raw, vault._vault_aad(user))
        return vault.HEADER + iv + ct

    def good_entry(self, **over):
        entry = {"owner": "alice", "username": "u", "password": "pw-pw-pw-1", "notes": "",
                 "created": 1, "updated": 2}
        entry.update(over)
        return entry

    def test_schema_violations(self):
        mk = crypto.random_secret(32)
        good = {"version": 2, "owner": "alice", "entries": {"svc": self.good_entry()}}
        self.assertEqual(list(vault.decrypt_vault(mk, "alice", self.blob(mk, "alice", good))), ["svc"])

        def variant(**top):
            return dict(good, **top)

        bad_payloads = [
            [], "x", None, variant(version=1), variant(version="2"), variant(owner="bob"),
            variant(entries=[]), variant(entries="x"),
            variant(entries={"svc": []}),
            variant(entries={"svc": self.good_entry(extra=1)}),
            variant(entries={"svc": {k: v for k, v in self.good_entry().items() if k != "notes"}}),
            variant(entries={"svc": self.good_entry(password=123)}),
            variant(entries={"svc": self.good_entry(password="")}),
            variant(entries={"svc": self.good_entry(password="a\nb")}),
            variant(entries={"svc": self.good_entry(username="u\x00")}),
            variant(entries={"svc": self.good_entry(notes="n" * 2000)}),
            variant(entries={"svc": self.good_entry(owner="bob")}),
            variant(entries={"svc": self.good_entry(created=-1)}),
            variant(entries={"svc": self.good_entry(created=True)}),
            variant(entries={"svc": self.good_entry(updated="2")}),
            variant(entries={"bad\nname": self.good_entry()}),
            variant(entries={" padded ": self.good_entry()}),
        ]
        for payload in bad_payloads:
            with self.subTest(payload=str(payload)[:70]):
                with self.assertRaises(AuthFailure):
                    vault.decrypt_vault(mk, "alice", self.blob(mk, "alice", payload))

    def test_not_json_after_decryption(self):
        mk = crypto.random_secret(32)
        iv, ct = crypto.encrypt(mk, b"\xff not json", vault._vault_aad("alice"))
        with self.assertRaises(AuthFailure):
            vault.decrypt_vault(mk, "alice", vault.HEADER + iv + ct)

    def test_partial_records_are_wiped_when_a_later_one_is_bad(self):
        mk = crypto.random_secret(32)
        payload = {"version": 2, "owner": "alice", "entries": {
            "a": self.good_entry(), "b": self.good_entry(created=-5)}}
        created = []
        real = vault.Record.from_json.__func__

        def spy(cls, *a, **kw):
            rec = real(cls, *a, **kw)
            created.append(rec)
            return rec

        with mock.patch.object(vault.Record, "from_json", classmethod(spy)):
            with self.assertRaises(AuthFailure):
                vault.decrypt_vault(mk, "alice", self.blob(mk, "alice", payload))
        self.assertEqual(len(created), 1)
        self.assertTrue(secmem.is_zeroed(created[0].password))


if __name__ == "__main__":
    unittest.main()
