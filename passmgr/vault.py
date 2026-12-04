import atexit
import json
import os
import time
import weakref

from . import access, audit, crypto, keystore, safeio, secmem, validation
from .access import Action
from .crypto import AuthFailure
from .errors import UserError, ValidationError

MAGIC = b"PMVR"
VERSION = 2
HEADER = MAGIC + bytes([VERSION]) + b"\x00\x00\x00"
HEADER_LEN = len(HEADER) + crypto.IV_LEN
KEYSTORE_NAME = "keystore.json"
VAULT_NAME = "vault.enc"
USERS_DIR = "users"

_RECORD_FIELDS = frozenset({"owner", "username", "password", "notes", "created", "updated"})


def _vault_aad(user: str) -> bytes:
    u = user.encode("utf-8")
    return HEADER + bytes([len(u)]) + u


class Record:
    __slots__ = ("service", "owner", "username", "notes", "password", "created", "updated")

    def __init__(self, service, owner, username, notes, password, created, updated):
        self.service = service
        self.owner = owner
        self.username = username
        self.notes = notes
        self.password = password
        self.created = created
        self.updated = updated

    def wipe(self) -> None:
        crypto.zeroize(self.password)

    def to_json(self) -> dict:
        return {
            "owner": self.owner,
            "username": self.username,
            "password": self.password.decode("utf-8"),
            "notes": self.notes,
            "created": self.created,
            "updated": self.updated,
        }

    @classmethod
    def from_json(cls, service: str, data, expected_owner: str) -> "Record":
        if not isinstance(data, dict) or set(data) != _RECORD_FIELDS:
            raise ValueError("record schema")
        try:
            if validation.validate_service(service) != service:
                raise ValueError("service name")
        except ValidationError:
            raise ValueError("service name") from None
        if data["owner"] != expected_owner:
            raise ValueError("record owner")
        for key in ("created", "updated"):
            if type(data[key]) is not int or data[key] < 0:
                raise ValueError("timestamp")
        if not isinstance(data["password"], str):
            raise ValueError("password type")
        try:
            username = validation.validate_account(data["username"])
            notes = validation.validate_notes(data["notes"])
            password = secmem.as_secret(data["password"])
        except (ValidationError, UnicodeEncodeError):
            raise ValueError("field") from None
        data["password"] = None
        try:
            validation.validate_secret(password, "password",
                                       max_chars=validation.MAX_ENTRY_PASSWORD_LEN,
                                       field="password")
        except ValidationError:
            secmem.zeroize(password)
            raise ValueError("password") from None
        return cls(service, expected_owner, username, notes, password,
                   data["created"], data["updated"])


def encrypt_vault(mk, user: str, records: dict) -> bytes:
    entries = {service: rec.to_json() for service, rec in sorted(records.items())}
    raw = json.dumps({"version": VERSION, "owner": user, "entries": entries},
                     separators=(",", ":")).encode("utf-8")
    for entry in entries.values():
        entry["password"] = None
    try:
        iv, ct = crypto.encrypt(mk, raw, _vault_aad(user))
    finally:
        secmem.zeroize(raw)
    return HEADER + iv + ct


def decrypt_vault(mk, user: str, blob: bytes) -> dict:
    if len(blob) < HEADER_LEN + crypto.TAG_LEN or blob[: len(HEADER)] != HEADER:
        raise AuthFailure(crypto.GENERIC_AUTH_ERROR)
    iv = blob[len(HEADER): HEADER_LEN]
    plaintext = crypto.decrypt(mk, iv, blob[HEADER_LEN:], _vault_aad(user))
    try:
        payload = json.loads(plaintext)
    except (UnicodeDecodeError, ValueError):
        raise AuthFailure(crypto.GENERIC_AUTH_ERROR) from None
    finally:
        secmem.zeroize(plaintext)

    records = {}
    try:
        if (not isinstance(payload, dict) or payload.get("version") != VERSION
                or payload.get("owner") != user
                or not isinstance(payload.get("entries"), dict)
                or len(payload["entries"]) > validation.MAX_ENTRIES):
            raise ValueError("payload schema")
        for service, data in payload["entries"].items():
            records[service] = Record.from_json(service, data, user)
    except (ValueError, TypeError, KeyError, AttributeError):
        for rec in records.values():
            rec.wipe()
        raise AuthFailure(crypto.GENERIC_AUTH_ERROR) from None
    finally:
        entries = payload.get("entries") if isinstance(payload, dict) else None
        if isinstance(entries, dict):
            for data in entries.values():
                if isinstance(data, dict) and "password" in data:
                    data["password"] = None
    return records


_open_sessions = weakref.WeakSet()


@atexit.register
def _close_open_sessions() -> None:
    for session in list(_open_sessions):
        session.close()


class Session:
    def __init__(self, directory: str, user: str, mk: bytearray, records: dict):
        self.directory = directory
        self.user = user
        self._mk = mk
        self._records = records
        self._closed = False
        for rec in records.values():
            secmem.lock(rec.password)
        _open_sessions.add(self)

    @property
    def closed(self) -> bool:
        return self._closed

    def _require_open(self) -> None:
        if self._closed:
            raise UserError("The vault session is closed.")

    def list_entries(self):
        self._require_open()
        rows = []
        for service, rec in self._records.items():
            access.authorize(self.user, rec.owner, Action.LIST,
                             record_ref=audit.record_ref(self.user, service))
            rows.append((service, rec.username))
        audit.event("entry_list", "success", user=self.user, count=len(rows))
        return sorted(rows)

    def get_entry(self, service: str) -> Record:
        self._require_open()
        service = validation.validate_service(service)
        ref = audit.record_ref(self.user, service)
        rec = self._records.get(service)
        if rec is None:
            audit.event("entry_get", "failure", user=self.user, reason="not_found",
                        record_ref=ref)
            raise UserError(f"No entry named '{service}'.")
        access.authorize(self.user, rec.owner, Action.READ, record_ref=ref)
        audit.event("entry_get", "success", user=self.user, record_ref=ref)
        return rec

    def add_entry(self, service, username, password, notes="", overwrite=False) -> None:
        self._require_open()
        service = validation.validate_service(service)
        username = validation.validate_account(username)
        notes = validation.validate_notes(notes)
        validation.validate_secret(password, "password",
                                   max_chars=validation.MAX_ENTRY_PASSWORD_LEN,
                                   field="password")
        ref = audit.record_ref(self.user, service)
        existing = self._records.get(service)
        if existing is not None:
            access.authorize(self.user, existing.owner, Action.UPDATE, record_ref=ref)
            if not overwrite:
                audit.event("entry_add", "failure", user=self.user, reason="exists",
                            record_ref=ref)
                raise UserError(
                    f"An entry for '{service}' already exists (use --force to replace it).")
        else:
            access.authorize(self.user, self.user, Action.CREATE, record_ref=ref)
            if len(self._records) >= validation.MAX_ENTRIES:
                raise UserError("The vault is full.")
        now = int(time.time())
        rec = Record(service, self.user, username, notes, secmem.as_secret(password),
                     existing.created if existing else now, now)
        secmem.lock(rec.password)
        if existing is not None:
            existing.wipe()
        self._records[service] = rec
        audit.event("entry_update" if existing else "entry_add", "success",
                    user=self.user, record_ref=ref)

    def update_entry(self, service: str, *, username=None, notes=None, password=None) -> list:
        self._require_open()
        service = validation.validate_service(service)
        ref = audit.record_ref(self.user, service)
        rec = self._records.get(service)
        if rec is None:
            audit.event("entry_update", "failure", user=self.user, reason="not_found",
                        record_ref=ref)
            raise UserError(f"No entry named '{service}'.")
        access.authorize(self.user, rec.owner, Action.UPDATE, record_ref=ref)
        if username is None and notes is None and password is None:
            raise UserError("Nothing to update: give --username, --notes, --password or --generate.")
        if username is not None:
            username = validation.validate_account(username)
        if notes is not None:
            notes = validation.validate_notes(notes)
        if password is not None:
            validation.validate_secret(password, "password",
                                       max_chars=validation.MAX_ENTRY_PASSWORD_LEN,
                                       field="password")
        changed = []
        if username is not None:
            rec.username = username
            changed.append("username")
        if notes is not None:
            rec.notes = notes
            changed.append("notes")
        if password is not None:
            new_pw = secmem.as_secret(password)
            secmem.lock(new_pw)
            rec.wipe()
            rec.password = new_pw
            changed.append("password")
        rec.updated = int(time.time())
        audit.event("entry_update", "success", user=self.user, record_ref=ref,
                    field=",".join(changed))
        return changed

    def delete_entry(self, service: str) -> None:
        self._require_open()
        service = validation.validate_service(service)
        ref = audit.record_ref(self.user, service)
        rec = self._records.get(service)
        if rec is None:
            audit.event("entry_delete", "failure", user=self.user, reason="not_found",
                        record_ref=ref)
            raise UserError(f"No entry named '{service}'.")
        access.authorize(self.user, rec.owner, Action.DELETE, record_ref=ref)
        rec.wipe()
        del self._records[service]
        audit.event("entry_delete", "success", user=self.user, record_ref=ref)

    def save(self) -> None:
        self._require_open()
        blob = encrypt_vault(self._mk, self.user, self._records)
        safeio.atomic_write_private(os.path.join(self.directory, VAULT_NAME), blob)
        audit.event("vault_save", "success", user=self.user, count=len(self._records))

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        for rec in self._records.values():
            rec.wipe()
        self._records.clear()
        crypto.zeroize(self._mk)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def user_dir(directory: str, user: str) -> str:
    return os.path.join(directory, USERS_DIR, user)


def _paths(udir: str):
    return os.path.join(udir, KEYSTORE_NAME), os.path.join(udir, VAULT_NAME)


def is_initialized(directory: str, user: str) -> bool:
    return os.path.lexists(_paths(user_dir(directory, validation.validate_user(user)))[0])


def init_store(directory: str, user: str, password, kdf: dict = None) -> None:
    user = validation.validate_user(user)
    keystore.check_password_policy(password)
    udir = safeio.ensure_private_tree(directory, USERS_DIR, user)
    ks_path, vault_path = _paths(udir)
    if os.path.lexists(ks_path):
        audit.event("vault_init", "failure", user=user, reason="exists")
        raise UserError("This user already has a vault. Refusing to overwrite it.")
    ks, mk = keystore.create(password, user, kdf)
    try:
        safeio.atomic_write_private(vault_path, encrypt_vault(mk, user, {}))
        safeio.atomic_write_private(ks_path, keystore.dumps(ks))
    finally:
        crypto.zeroize(mk)
    audit.event("vault_init", "success", user=user)


def _unlock_failed(user: str) -> AuthFailure:
    audit.event("unlock", "failure", user=user, reason="auth_failed")
    return AuthFailure(crypto.GENERIC_AUTH_ERROR)


def open_store(directory: str, user: str, password) -> Session:
    user = validation.validate_user(user)
    udir = user_dir(directory, user)
    ks_path, vault_path = _paths(udir)
    if not os.path.lexists(ks_path):
        keystore.burn_time(password)
        raise _unlock_failed(user)
    safeio.ensure_private_tree(directory, USERS_DIR, user)
    try:
        ks = keystore.loads(safeio.read_private_file(ks_path))
        blob = safeio.read_private_file(vault_path)
        mk = keystore.unlock(ks, password, user)
    except (AuthFailure, FileNotFoundError):
        raise _unlock_failed(user) from None
    try:
        records = decrypt_vault(mk, user, blob)
    except BaseException as exc:
        crypto.zeroize(mk)
        if isinstance(exc, AuthFailure):
            raise _unlock_failed(user) from None
        raise
    session = Session(udir, user, mk, records)
    audit.event("unlock", "success", user=user, locked=secmem.lock_available())
    return session


def change_password(directory: str, user: str, old_password, new_password) -> None:
    user = validation.validate_user(user)
    keystore.check_password_policy(new_password)
    if secmem.constant_time_equal(old_password, new_password):
        raise ValidationError("The new master password must differ from the current one.",
                              "master_password")
    udir = user_dir(directory, user)
    ks_path, _ = _paths(udir)
    if not os.path.lexists(ks_path):
        keystore.burn_time(old_password)
        raise _unlock_failed(user)
    safeio.ensure_private_tree(directory, USERS_DIR, user)
    try:
        ks = keystore.loads(safeio.read_private_file(ks_path))
        new_ks = keystore.rewrap(ks, old_password, new_password, user)
    except (AuthFailure, FileNotFoundError):
        audit.event("password_change", "failure", user=user, reason="auth_failed")
        raise AuthFailure(crypto.GENERIC_AUTH_ERROR) from None
    safeio.atomic_write_private(ks_path, keystore.dumps(new_ks))
    audit.event("password_change", "success", user=user)
