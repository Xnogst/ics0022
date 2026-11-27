import enum
import hmac

from . import audit
from .errors import AccessDenied


class Action(enum.Enum):
    LIST = "list"
    READ = "read"
    CREATE = "create"
    UPDATE = "update"
    DELETE = "delete"


def authorize(user, owner, action: Action, *, record_ref=None) -> None:
    allowed = (
        isinstance(user, str) and isinstance(owner, str) and bool(user)
        and hmac.compare_digest(user.encode("utf-8"), owner.encode("utf-8"))
    )
    if not allowed:
        audit.event("access_denied", "denied", user=user,
                    action=action.value, record_ref=record_ref)
        raise AccessDenied("Access denied.")
