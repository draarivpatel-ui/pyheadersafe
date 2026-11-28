"""Strict RFC 6265 cookie serialization with prefix invariant enforcement."""

from __future__ import annotations

import re
from typing import Optional, Sequence

__all__ = [
    "CookieError",
    "serialize_cookie",
    "parse_cookie_header",
]

_NAME_RE = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
_TOKEN_RE = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
_COOKIE_VALUE_RE = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$")


class CookieError(ValueError):
    """Raised when cookie attributes are invalid or unsafe."""


def _validate_name(name: object) -> str:
    if not isinstance(name, str) or not name:
        raise CookieError("cookie name must be a non-empty string")
    if not _NAME_RE.match(name):
        raise CookieError("cookie name contains characters outside the token set")
    for ch in name:
        if ord(ch) > 127:
            raise CookieError("cookie name must be ASCII")
    return name


def _validate_value(name: str, value: object) -> str:
    if not isinstance(value, str):
        raise CookieError("cookie value must be a string")
    if not value:
        return value
    if "\r" in value or "\n" in value or "\x00" in value:
        raise CookieError("cookie value contains a control character")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise CookieError("cookie value contains a control character")
    if '"' in value or ";" in value or "," in value or "\\" in value:
        raise CookieError("cookie value contains an unsafe character")
    if not _COOKIE_VALUE_RE.match(value):
        raise CookieError("cookie value must be a valid cookie-octet sequence")
    return value


def _validate_domain(domain: object) -> str:
    if not isinstance(domain, str) or not domain:
        raise CookieError("cookie domain must be a non-empty string")
    value = domain.strip().lower()
    if value.startswith("."):
        value = value[1:]
    if not value or value.endswith("."):
        raise CookieError("cookie domain is malformed")
    if len(value) > 253:
        raise CookieError("cookie domain is too long")
    labels = value.split(".")
    if len(labels) < 2:
        raise CookieError("cookie domain must contain at least two labels")
    for label in labels:
        if len(label) > 63 or not _DOMAIN_LABEL_RE.match(label):
            raise CookieError("cookie domain contains an invalid label")
    return value


def _validate_path(path: object) -> str:
    if not isinstance(path, str) or not path:
        raise CookieError("cookie path must be a non-empty string")
    if "\r" in path or "\n" in path or "\x00" in path or ";" in path:
        raise CookieError("cookie path contains an unsafe character")
    if not path.startswith("/"):
        raise CookieError("cookie path must start with a slash")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in path):
        raise CookieError("cookie path contains a control character")
    return path


def serialize_cookie(
    name: str,
    value: str,
    *,
    domain: Optional[str] = None,
    path: str = "/",
    secure: bool = True,
    httponly: bool = True,
    samesite: str = "Lax",
    max_age: Optional[int] = None,
    expires: Optional[str] = None,
) -> str:
    """Serialize one hardened Set-Cookie header value.

    Defaults enforce Secure, HttpOnly and SameSite=Lax. ``__Host-`` cookies
    additionally require Path=/ and no Domain. ``__Secure-`` cookies require
    Secure. SameSite=None requires Secure.
    """
    checked_name = _validate_name(name)
    checked_value = _validate_value(checked_name, value)
    parts = [checked_name + "=" + checked_value]

    prefix_name = checked_name.lower()
    if prefix_name.startswith("__host-"):
        if not secure:
            raise CookieError("__Host- cookies require Secure")
        if path != "/":
            raise CookieError("__Host- cookies require Path=/")
        if domain is not None:
            raise CookieError("__Host- cookies must not set Domain")
    if prefix_name.startswith("__secure-") and not secure:
        raise CookieError("__Secure- cookies require Secure")

    if domain is not None:
        parts.append("Domain=" + _validate_domain(domain))
    checked_path = _validate_path(path)
    parts.append("Path=" + checked_path)

    if not isinstance(samesite, str):
        raise CookieError("SameSite must be a string")
    same = samesite.lower()
    if same not in ("lax", "strict", "none"):
        raise CookieError("SameSite must be Lax, Strict or None")
    if same == "none" and not secure:
        raise CookieError("SameSite=None requires Secure")
    parts.append("SameSite=" + {"lax": "Lax", "strict": "Strict", "none": "None"}[same])

    if max_age is not None:
        if not isinstance(max_age, int) or isinstance(max_age, bool) or max_age < 0:
            raise CookieError("Max-Age must be a non-negative integer")
        parts.append("Max-Age=" + str(max_age))
    if expires is not None:
        if not isinstance(expires, str) or any(ch in expires for ch in "\r\n\x00;"):
            raise CookieError("Expires contains an unsafe character")
        parts.append("Expires=" + expires)

    if secure:
        parts.append("Secure")
    if httponly:
        parts.append("HttpOnly")
    return "; ".join(parts)


def parse_cookie_header(header: str) -> dict:
    """Parse a Set-Cookie value into a dictionary of its attributes."""
    if not isinstance(header, str):
        raise CookieError("cookie header must be a string")
    chunks = header.split(";")
    name, _, value = chunks[0].partition("=")
    result = {"name": name.strip(), "value": value.strip()}
    for chunk in chunks[1:]:
        key, _, val = chunk.strip().partition("=")
        result[key.lower()] = val if val else True
    return result
