"""Validation helpers for HTTP header names and values.

This module implements the RFC 9110 token rules plus a conservative field-value
check that rejects every control character capable of splitting a header line.
"""

from __future__ import annotations

import re
from typing import Tuple

__all__ = [
    "HeaderValidationError",
    "MAX_HEADER_NAME_LENGTH",
    "MAX_HEADER_VALUE_LENGTH",
    "is_valid_header_name",
    "is_valid_header_value",
    "validate_header_name",
    "validate_header_value",
    "validate_header",
]

MAX_HEADER_NAME_LENGTH = 256
MAX_HEADER_VALUE_LENGTH = 8192

_TOKEN_RE = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
_FORBIDDEN_VALUE_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")


class HeaderValidationError(ValueError):
    """Raised when a header name or value cannot be transmitted safely."""


def is_valid_header_name(name: object) -> bool:
    """Return True when name is a non-empty RFC 9110 token."""
    if not isinstance(name, str):
        return False
    if not name or len(name) > MAX_HEADER_NAME_LENGTH:
        return False
    return bool(_TOKEN_RE.match(name))


def validate_header_name(name: object) -> str:
    """Return name unchanged, or raise HeaderValidationError."""
    if not isinstance(name, str):
        raise HeaderValidationError("header name must be a string")
    if not name:
        raise HeaderValidationError("header name must not be empty")
    if len(name) > MAX_HEADER_NAME_LENGTH:
        raise HeaderValidationError("header name exceeds the length limit")
    if "\r" in name or "\n" in name or "\x00" in name:
        raise HeaderValidationError("header name contains a CR, LF or NUL character")
    if not _TOKEN_RE.match(name):
        raise HeaderValidationError("header name contains characters outside the RFC 9110 token set")
    return name


def is_valid_header_value(value: object) -> bool:
    """Return True when value contains no unsafe control characters."""
    try:
        validate_header_value(value)
    except HeaderValidationError:
        return False
    return True


def validate_header_value(value: object) -> str:
    """Return value unchanged, or raise HeaderValidationError.

    Horizontal tab and printable ISO-8859-1 characters are permitted because
    RFC 9110 allows them inside field content. CR, LF, NUL, all other C0
    controls, DEL and the C1 control range are rejected.
    """
    if not isinstance(value, str):
        raise HeaderValidationError("header value must be a string")
    if "\r" in value or "\n" in value or "\x00" in value:
        raise HeaderValidationError("header value contains a CR, LF or NUL character")
    if len(value) > MAX_HEADER_VALUE_LENGTH:
        raise HeaderValidationError("header value exceeds the length limit")
    if _FORBIDDEN_VALUE_CHARS.search(value):
        raise HeaderValidationError("header value contains an unsafe control character")
    for char in value:
        if ord(char) > 0xFF:
            raise HeaderValidationError("header value contains a non ISO-8859-1 character")
    return value


def validate_header(name: object, value: object) -> Tuple[str, str]:
    """Validate a name/value pair and return it as a tuple."""
    return validate_header_name(name), validate_header_value(value)
