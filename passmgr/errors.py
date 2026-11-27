"""Exception types shared by all passmgr modules.

Messages carried by these exceptions are written by us and never contain
secrets or raw user input, so they are safe to show on the terminal.
"""


class UserError(Exception):
    """A problem caused by the user's request; the message is safe to display."""


class ValidationError(UserError):
    """An input field was rejected. ``field`` names it (used for audit logs)."""

    def __init__(self, message: str, field: str = None):
        super().__init__(message)
        self.field = field


class AccessDenied(Exception):
    """The authenticated user tried to touch a record they do not own."""
