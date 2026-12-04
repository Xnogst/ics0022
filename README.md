# passmgr — ICS0022 Secure Programming final project

A local, multi-user, command-line password manager written in Python.
Secrets are encrypted with AES-256-GCM under a random master key that is wrapped
with a key derived from the user's master password (Argon2id).

## Install and run

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
python -m passmgr --user alice init            # create alice's vault
python -m passmgr --user alice add github -u me --generate
python -m passmgr --user alice list
python -m passmgr --user alice get github --copy   # clipboard clears after 20 s
python -m passmgr --user alice update github --notes "work" --generate
python -m passmgr --user alice delete github
python -m passmgr --user alice passwd
```

`--user` (or `PASSMGR_USER`) selects whose vault is used; `--dir` (or `PASSMGR_DIR`)
sets the data directory (default `~/.config/passmgr`). Every user has a separate vault
under `<dir>/users/<user>/`. Passwords are never printed; they are typed without echo or
generated, and `get --copy` puts them on the clipboard.

**Full user manual: [MANUAL.md](MANUAL.md)** (every command and option, messages, exit codes,
audit log format, troubleshooting).

> Vault format version 2 (per-user binding). Vaults made by Checkpoint 2 are not readable;
> create new ones with `init`.

### Windows notes

Run the program from PowerShell or cmd (`python -m passmgr --user alice init`). In Git Bash
(mintty) password prompts need a real console: prefix the command with `winpty`.
Windows has no Unix permission bits, so the owner/permission checks and the permission
tests are skipped there; process hardening (core-dump limit, non-dumpable) is Linux/POSIX only.

## Layout

| Module | Role |
|---|---|
| `cli.py` | commands, argument validation, error handling, process hardening |
| `vault.py` | per-user stores, records, `Session` (all record operations) |
| `access.py` | `authorize()` — owner-only policy checked on every record operation |
| `validation.py` | allow-list validation of every input field |
| `secmem.py` | zeroize / mlock / constant-time compare / non-dumpable process |
| `terminal.py` | no-echo secret input into a `bytearray`; output sanitising |
| `audit.py` | JSON-lines audit log (allow-listed fields, `0600`, rotated) |
| `crypto.py`, `keystore.py`, `safeio.py` | primitives, key wrapping, safe file I/O |

## Requirements → implementation

* **Secure memory handling** — secrets live in `bytearray`s, are wiped as soon as they are
  no longer needed (typed passwords, KDF input, keys, decrypted vault, record passwords),
  key buffers are `mlock`-ed, core dumps and ptrace are disabled. Limits are documented in the report.
* **Input validation / sanitisation** — `validation.py` covers user, service, account, notes,
  passwords, master password, numeric options and paths; output is escaped by `terminal.safe_text`.
* **Logging and error handling** — `audit.log` in the data directory; users see generic
  messages (`Authentication failed or corrupted vault.`, `Error: the operation failed (ref …)`),
  details go only to the log.
* **Per-user access control** — separate keys/files per user, owner bound into both
  files' authenticated data, plus `authorize()` before every list/read/create/update/delete.
* **Add / retrieve / update / delete** — `add`, `get`, `list`, `update`, `delete` commands.

## Tests

```bash
pip install pytest          # optional: the suite also runs with plain unittest
python -m unittest discover -s tests -t .      # or: pytest
```
