import argparse
import os
import secrets
import shutil
import signal
import string
import subprocess
import sys
import time

from . import audit, crypto, safeio, secmem, terminal, validation, vault
from .crypto import AuthFailure
from .errors import AccessDenied, UserError

DEFAULT_DIR = os.path.join("~", ".config", "passmgr")
CLIPBOARD_SECONDS = 20


def harden_process() -> None:
    os.umask(0o077)
    try:
        import resource
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except (ImportError, ValueError, OSError):
        pass
    secmem.set_undumpable()


def generate_password(length: int = 20) -> bytearray:
    length = validation.validate_int(length, 12, 128, "generated password length", "length")
    symbols = b"!@#$%^&*()-_=+[]{};:,.?"
    pools = [string.ascii_lowercase.encode(), string.ascii_uppercase.encode(),
             string.digits.encode(), symbols]
    alphabet = b"".join(pools)
    while True:
        pw = bytearray(secrets.choice(alphabet) for _ in range(length))
        if all(any(c in pool for c in pw) for pool in pools):
            return pw
        secmem.zeroize(pw)


def _clipboard_command():
    candidates = [
        ["pbcopy"],
        ["wl-copy"],
        ["xclip", "-selection", "clipboard"],
        ["xsel", "--clipboard", "--input"],
        ["clip"],
    ]
    for argv in candidates:
        if shutil.which(argv[0]):
            return argv
    return None


def set_clipboard(data) -> bool:
    argv = _clipboard_command()
    if argv is None:
        return False
    payload = data.encode("utf-8") if isinstance(data, str) else data
    try:
        subprocess.run(argv, input=payload, check=True, timeout=5,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        return False
    return True


def _user(args) -> str:
    name = args.user or os.environ.get("PASSMGR_USER")
    if not name:
        name = terminal.read_line("Username: ")
    return validation.validate_user(name)


def _open(args, user: str) -> vault.Session:
    with terminal.secret("Master password: ") as master:
        return vault.open_store(args.directory, user, master)


def cmd_init(args) -> int:
    user = _user(args)
    with terminal.new_secret("Choose master password: ", "Repeat master password: ") as pw:
        vault.init_store(args.directory, user, pw)
    print(f"Vault for user '{user}' created in {args.directory}")
    return 0


def cmd_add(args) -> int:
    service = validation.validate_service(args.service)
    username = validation.validate_account(args.username)
    notes = validation.validate_notes(args.notes)
    user = _user(args)
    with _open(args, user) as session:
        if args.generate:
            secret = generate_password(args.length)
            try:
                session.add_entry(service, username, secret, notes, overwrite=args.force)
            finally:
                secmem.wipe(secret)
            print("A strong password was generated and stored (not displayed).")
        else:
            prompt = f"Password for '{terminal.safe_text(service)}': "
            with terminal.new_secret(prompt) as secret:
                session.add_entry(service, username, secret, notes, overwrite=args.force)
        session.save()
    print(f"Saved '{terminal.safe_text(service)}'.")
    return 0


def cmd_list(args) -> int:
    user = _user(args)
    with _open(args, user) as session:
        rows = session.list_entries()
    if not rows:
        print("(vault is empty)")
    for name, username in rows:
        print(terminal.safe_text(name)
              + (f"  [{terminal.safe_text(username)}]" if username else ""))
    return 0


def cmd_get(args) -> int:
    service = validation.validate_service(args.service)
    user = _user(args)
    with _open(args, user) as session:
        entry = session.get_entry(service)
        print(f"Service:  {terminal.safe_text(service)}")
        print(f"Username: {terminal.safe_text(entry.username)}")
        print("Password: ******** (hidden)")
        if entry.notes:
            print(f"Notes:    {terminal.safe_text(entry.notes)}")
        if not args.copy:
            print("Use --copy to copy the password to the clipboard.")
            return 0
        if not set_clipboard(entry.password):
            raise UserError("No clipboard tool found (pbcopy, wl-copy, xclip, xsel or clip). "
                            "Passwords are never printed to the screen.")
        audit.event("clipboard_copy", "success", user=user,
                    record_ref=audit.record_ref(user, service))
    print(f"Password copied. Clipboard clears in {args.timeout}s (Ctrl+C to clear now).")
    try:
        time.sleep(args.timeout)
    except KeyboardInterrupt:
        pass
    finally:
        set_clipboard(b"")
    print("Clipboard cleared.")
    return 0


def cmd_update(args) -> int:
    service = validation.validate_service(args.service)
    username = None if args.username is None else validation.validate_account(args.username)
    notes = None if args.notes is None else validation.validate_notes(args.notes)
    if username is None and notes is None and not (args.password or args.generate):
        raise UserError("Nothing to update: give --username, --notes, --password or --generate.")
    user = _user(args)
    with _open(args, user) as session:
        session.get_entry(service)
        if args.generate:
            secret = generate_password(args.length)
            try:
                changed = session.update_entry(service, username=username, notes=notes,
                                               password=secret)
            finally:
                secmem.wipe(secret)
        elif args.password:
            prompt = f"New password for '{terminal.safe_text(service)}': "
            with terminal.new_secret(prompt) as secret:
                changed = session.update_entry(service, username=username, notes=notes,
                                               password=secret)
        else:
            changed = session.update_entry(service, username=username, notes=notes)
        session.save()
    print(f"Updated '{terminal.safe_text(service)}': {', '.join(changed)}."
          + (" New password generated (not displayed)." if args.generate else ""))
    return 0


def cmd_delete(args) -> int:
    service = validation.validate_service(args.service)
    user = _user(args)
    with _open(args, user) as session:
        session.get_entry(service)
        if not args.yes:
            answer = input(f"Type the service name '{terminal.safe_text(service)}' "
                           f"to confirm deletion: ")
            if answer.strip() != service:
                raise UserError("Cancelled.")
        session.delete_entry(service)
        session.save()
    print(f"Deleted '{terminal.safe_text(service)}'.")
    return 0


def cmd_passwd(args) -> int:
    user = _user(args)
    with terminal.secret("Current master password: ") as old, \
            terminal.new_secret("New master password: ",
                                "Repeat new master password: ") as new:
        vault.change_password(args.directory, user, old, new)
    print("Master password changed. The vault itself was not modified.")
    return 0


def _int_range(lo: int, hi: int, name: str):
    def convert(text: str) -> int:
        try:
            value = int(text)
        except ValueError:
            raise argparse.ArgumentTypeError(f"{name} must be an integer") from None
        if not lo <= value <= hi:
            raise argparse.ArgumentTypeError(f"{name} must be between {lo} and {hi}")
        return value
    return convert


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="passmgr", description="Local encrypted password manager.")
    p.add_argument("--dir", default=os.environ.get("PASSMGR_DIR", DEFAULT_DIR),
                   help="data directory (default: ~/.config/passmgr)")
    p.add_argument("--user", "-U", default=None,
                   help="vault owner (or set PASSMGR_USER); every user has a separate vault")
    sub = p.add_subparsers(dest="command", required=True)

    sub.add_parser("init", help="create a vault for a new user").set_defaults(func=cmd_init)

    a = sub.add_parser("add", help="add an entry")
    a.add_argument("service")
    a.add_argument("--username", "-u", default="")
    a.add_argument("--notes", default="")
    a.add_argument("--generate", "-g", action="store_true", help="generate a random password")
    a.add_argument("--length", type=_int_range(12, 128, "length"), default=20,
                   help="length for --generate (12-128)")
    a.add_argument("--force", action="store_true", help="replace an existing entry")
    a.set_defaults(func=cmd_add)

    sub.add_parser("list", help="list services").set_defaults(func=cmd_list)

    g = sub.add_parser("get", help="show an entry (password stays hidden)")
    g.add_argument("service")
    g.add_argument("--copy", "-c", action="store_true", help="copy password to clipboard")
    g.add_argument("--timeout", type=_int_range(1, 300, "timeout"), default=CLIPBOARD_SECONDS,
                   help="seconds before the clipboard is cleared (1-300)")
    g.set_defaults(func=cmd_get)

    u = sub.add_parser("update", help="change the username, notes or password of an entry")
    u.add_argument("service")
    u.add_argument("--username", "-u", default=None, help="new account name")
    u.add_argument("--notes", default=None, help="new notes ('' clears them)")
    pw = u.add_mutually_exclusive_group()
    pw.add_argument("--password", "-p", action="store_true",
                    help="prompt for a new password (no echo)")
    pw.add_argument("--generate", "-g", action="store_true",
                    help="replace the password with a random one")
    u.add_argument("--length", type=_int_range(12, 128, "length"), default=20,
                   help="length for --generate (12-128)")
    u.set_defaults(func=cmd_update)

    d = sub.add_parser("delete", help="delete an entry")
    d.add_argument("service")
    d.add_argument("--yes", "-y", action="store_true", help="skip confirmation")
    d.set_defaults(func=cmd_delete)

    sub.add_parser("passwd", help="change the master password").set_defaults(func=cmd_passwd)
    return p


def _raise_interrupt(signum, frame):
    raise KeyboardInterrupt


def _install_signal_handlers() -> dict:
    previous = {}
    for name in ("SIGTERM", "SIGHUP"):
        sig = getattr(signal, name, None)
        if sig is None:
            continue
        try:
            previous[sig] = signal.signal(sig, _raise_interrupt)
        except (ValueError, OSError):
            pass
    return previous


def _restore_signal_handlers(previous: dict) -> None:
    for sig, handler in previous.items():
        if handler is not None:
            try:
                signal.signal(sig, handler)
            except (ValueError, OSError):
                pass


def _origin(exc: BaseException) -> str:
    tb = exc.__traceback__
    while tb is not None and tb.tb_next is not None:
        tb = tb.tb_next
    if tb is None:
        return "unknown"
    return f"{os.path.basename(tb.tb_frame.f_code.co_filename)}:{tb.tb_lineno}"


def main(argv=None) -> int:
    harden_process()
    args = build_parser().parse_args(argv)
    previous = _install_signal_handlers()
    try:
        args.directory = validation.validate_directory(args.dir)
        audit.configure(args.directory, create=(args.command == "init"))
        return args.func(args)
    except KeyboardInterrupt:
        print("\nAborted.", file=sys.stderr)
        return 130
    except EOFError:
        print("\nAborted.", file=sys.stderr)
        return 1
    except AuthFailure:
        print(crypto.GENERIC_AUTH_ERROR, file=sys.stderr)
        return 1
    except AccessDenied as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    except (UserError, safeio.SafeIOError) as exc:
        audit.event("operation_rejected", "failure", command=args.command,
                    reason=type(exc).__name__, field=getattr(exc, "field", None))
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:
        ref = secrets.token_hex(4)
        audit.event("internal_error", "failure", command=args.command,
                    error_type=type(exc).__name__, location=_origin(exc), ref=ref)
        print(f"Error: the operation failed (ref {ref}).", file=sys.stderr)
        return 1
    finally:
        audit.shutdown()
        _restore_signal_handlers(previous)
