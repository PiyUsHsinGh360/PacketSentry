"""
Structured errors for the ingestion layer.

Every failure mode the validator/reader can hit is represented by a
single exception type carrying a machine-readable error code and a
human-readable, API-safe message. Internal exception details (e.g. the
raw exception raised by Scapy) are captured for local debugging but
never included in the message that would later be exposed through the
API - only the safe summary is.
"""
from enum import Enum


class IngestionErrorCode(str, Enum):
    """Machine-readable ingestion failure categories."""

    FILE_NOT_FOUND = "FILE_NOT_FOUND"
    UNREADABLE_FILE = "UNREADABLE_FILE"
    OVERSIZED_CAPTURE = "OVERSIZED_CAPTURE"
    UNSUPPORTED_FORMAT = "UNSUPPORTED_FORMAT"
    CORRUPTED_CAPTURE = "CORRUPTED_CAPTURE"
    EMPTY_CAPTURE = "EMPTY_CAPTURE"


class IngestionError(Exception):
    """
    Raised for any ingestion failure.

    `code` is machine-readable (safe to serialize in an API response
    once Stage 2's service is wired into an endpoint). `message` is a
    human-readable, already-sanitized description - it never contains
    a raw stack trace or internal exception repr.
    """

    def __init__(self, code: IngestionErrorCode, message: str) -> None:
        self.code = code
        self.message = message
        super().__init__(message)

    def __repr__(self) -> str:
        return f"IngestionError(code={self.code.value}, message={self.message!r})"
