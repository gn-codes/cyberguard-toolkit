"""Application errors. Each carries a plain-language message that is safe to show to the user."""


class CyberGuardError(Exception):
    def __init__(self, user_message: str, *, detail: str = ""):
        super().__init__(user_message)
        self.user_message = user_message
        self.detail = detail


class UnsupportedPlatformError(CyberGuardError):
    """CyberGuard runs on Windows 11 only (a test mode exists for automated tests)."""


class DataDirError(CyberGuardError):
    """The local data folder could not be created or used."""


class DatabaseInitError(CyberGuardError):
    """The database file could not be opened. The file is never modified or deleted in this case."""


class MigrationError(CyberGuardError):
    """A schema update failed and was rolled back."""


class InputError(CyberGuardError):
    """The user's input was not acceptable (for example a scan target outside the allowed range)."""
