class UserError(Exception):
    pass


class ValidationError(UserError):
    def __init__(self, message: str, field: str = None):
        super().__init__(message)
        self.field = field


class AccessDenied(Exception):
    pass
