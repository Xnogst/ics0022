# passmgr user manual

passmgr is a local, multi-user, command-line password manager. Each user has their own
encrypted vault. Stored passwords are never shown on screen: you type them without echo,
let the program generate them, and copy them to the clipboard when you need one.

## 1. Requirements and installation

* Python 3 (tested with 3.13)
* `argon2-cffi` and `cryptography` (listed in `requirements.txt`)
* For `get --copy`: a clipboard tool. On Linux that is `wl-copy` (Wayland) or `xclip`/`xsel` (X11).
  macOS uses `pbcopy` and Windows uses `clip`. Both are built in.

```bash
git clone https://github.com/Xnogst/ics0022.git
cd ics0022
python3 -m venv .venv
. .venv/bin/activate              # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python -m passmgr --help
```

Run passmgr from an interactive terminal: password prompts need a real console, so input
from a pipe or file is refused.

## 2. Choosing the user and the data directory

Every command works on one user's vault.

| Setting | Option | Environment variable | Default |
|---|---|---|---|
| Vault owner | `--user NAME` / `-U NAME` | `PASSMGR_USER` | asked for at a prompt |
| Data directory | `--dir PATH` | `PASSMGR_DIR` | `~/.config/passmgr` |

Global options go **before** the command: `python -m passmgr --user alice list`.

User names are 3–32 characters long. They may contain lowercase ASCII letters, digits, `_` and `-`,
and must start with a letter. Windows device names such as `con` and `nul` are refused.

Files created in the data directory:

```
<dir>/audit.log                    security event log (0600)
<dir>/users/<user>/keystore.json   wrapped master key + Argon2id parameters (0600)
<dir>/users/<user>/vault.enc       encrypted entries (0600)
```

Directories are created with mode 0700. passmgr refuses to use directories or files that
other users can access, that belong to another owner, or that are symbolic links.

## 3. Commands

In the examples, `pm` stands for `python -m passmgr --user alice`.

### init: create a vault

```bash
pm init
```

You are asked for a new master password twice. The master password must be:
* 12–256 characters long
* made up of at least three of: lowercase letters, uppercase letters, digits, symbols
* free of control characters

`init` refuses to overwrite an existing vault.

> There is no password recovery. If you forget the master password, the vault cannot be opened.

### add: store a new entry

```bash
pm add github --username kaan --notes "work account"   # prompts for the password twice
pm add github -u kaan --generate                        # random 20-character password
pm add github -u kaan -g --length 32                    # random password, 12–128 chars
pm add github -u kaan --force                           # replace an existing entry
```

| Field | Rules |
|---|---|
| service (required) | 1–128 characters; spaces around it are removed |
| `--username` | up to 256 characters |
| `--notes` | up to 1024 characters |
| password | 1–1024 characters, valid UTF-8, no control characters |

All text fields refuse control characters, invisible formatting characters (such as bidirectional
overrides or zero-width spaces) and unusual whitespace. Generated passwords contain lowercase,
uppercase, digits and symbols and are never displayed.

### list: show your entries

```bash
pm list
```

Prints each service name with its account name in brackets. Passwords are not shown.

### get: show one entry, copy its password

```bash
pm get github                     # service, username, notes; password shown as ********
pm get github --copy              # also copy the password to the clipboard
pm get github -c --timeout 60     # clear the clipboard after 60 s (1–300, default 20)
```

With `--copy` the program waits and then clears the clipboard. Press Ctrl+C to clear it early.
The clipboard is also cleared if the program is stopped with SIGTERM or SIGHUP.

### update: change an existing entry

```bash
pm update github --username new-name       # change only the account name
pm update github --notes ""                # clear the notes
pm update github --password                # prompt for a new password (twice)
pm update github --generate --length 24    # replace the password with a random one
```

Fields you do not mention stay as they are. `--password` and `--generate` cannot be used together.
Every new value is checked before anything changes, so a rejected update leaves the entry unchanged.

### delete: remove an entry

```bash
pm delete github          # asks you to type the service name to confirm
pm delete github --yes    # no confirmation
```

### passwd: change the master password

```bash
pm passwd
```

Asks for the current password, then for the new one twice. The new password must follow the
policy and must differ from the current one. Only the keystore is rewritten; the vault itself is
not re-encrypted.

## 4. Messages and exit codes

| Message | Meaning |
|---|---|
| `Authentication failed or corrupted vault.` | Wrong master password, unknown user, missing vault or a modified file. All of these show the same message on purpose. |
| `Error: Access denied.` | An operation touched a record that does not belong to the logged-in user. This should never happen in normal use and is logged. |
| `Error: <field> contains characters that are not allowed …` | Input rejected by validation. The rejected value is never repeated back. |
| `Error: the operation failed (ref 1a2b3c4d).` | Unexpected internal error. No details are shown on screen. The reference number points to the matching `internal_error` line in `audit.log`. |
| `An interactive terminal is required to enter passwords.` | stdin is not a terminal (see Troubleshooting). |

| Exit code | Meaning |
|---|---|
| 0 | success |
| 1 | error (authentication, validation, access, I/O or internal error) |
| 2 | invalid command-line syntax (argparse) |
| 130 | interrupted with Ctrl+C |

## 5. The audit log

`<dir>/audit.log` holds one JSON object per line. Each line has a UTC timestamp, the event
name, the outcome, the process id and the user:

```json
{"ts":"2026-12-04T12:51:27Z","event":"entry_update","outcome":"success","pid":416,"user":"alice","record_ref":"8750f6da688f","field":"username,notes"}
```

Logged events:
* vault creation; unlock success and failure
* add, update, get, list and delete; saves
* master password changes; clipboard copies
* access denials, rejected requests and internal errors

Records are identified only by `record_ref`, a truncated SHA-256 of user and service.
Passwords, keys, service names, account names and notes are never written to the log. The log is
rotated to `audit.log.1` when it reaches 1 MiB.

## 6. Security notes for users

* Never pass a password on the command line: passmgr has no option for it. Service names,
  account names and notes given as arguments may be visible in process listings and shell history.
* While a password is on the clipboard, other programs can read it. Keep `--timeout` short.
* Back up the whole `<dir>/users/<user>/` directory. Restoring an older backup is accepted as valid.
* Running as root or an administrator does not let anyone read other users' entries without their
  master passwords, but such an account can modify or delete the files.

## 7. Troubleshooting

| Problem | Fix |
|---|---|
| `No clipboard tool found` | Install `wl-copy` (Wayland) or `xclip`/`xsel` (X11). |
| Password prompt fails in Git Bash on Windows | Run from PowerShell or cmd, or prefix the command with `winpty`. |
| `… is accessible by other users` / `… has unsafe permissions` / `… is not owned by the current user` | Run `chmod 700 <dir> <dir>/users <dir>/users/<user>` and `chmod 600` on the files. Make sure you own them. |
| `Specify --user …` | Give `--user` or set `PASSMGR_USER` when not running interactively. |
| Old vault does not open | Vaults from Checkpoint 2 (format version 1) are not supported. Create a new one with `init`. |
| `"locked":false` in `unlock` log lines | The system limit for locked memory (`ulimit -l`) is too low. passmgr still works, but secrets could be swapped to disk. |

## 8. Running the tests

```bash
python -m unittest discover -s tests -t .     # or: pip install pytest && pytest
```
