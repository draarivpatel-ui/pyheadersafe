"""Typed Content-Security-Policy builder and nonce generation."""

from __future__ import annotations

import re
import secrets
from typing import Dict, Iterable, List, Optional, Sequence

from .validation import HeaderValidationError, validate_header_value

__all__ = [
    "CSPBuilder",
    "CSPValidationError",
    "generate_nonce",
    "NONCE_BYTES",
]

NONCE_BYTES = 16

_DIRECTIVE_RE = re.compile(r"^[a-z][a-z0-9-]*$")
_KEYWORD_RE = re.compile(r"^'[a-z][a-z0-9-]*'$")
_UNSAFE_KEYWORDS = frozenset(("'unsafe-inline'", "'unsafe-eval'", "'unsafe-hashes'"))
_FETCH_DIRECTIVES = frozenset(
    (
        "default-src",
        "script-src",
        "script-src-elem",
        "script-src-attr",
        "style-src",
        "style-src-elem",
        "style-src-attr",
        "img-src",
        "font-src",
        "connect-src",
        "media-src",
        "object-src",
        "frame-src",
        "worker-src",
        "manifest-src",
        "prefetch-src",
    )
)
_VALUE_RE = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z:/?=@\-\[\]()'\"_,]+$")
_NONCE_RE = re.compile(r"^[A-Za-z0-9+/=_-]+$")


class CSPValidationError(HeaderValidationError):
    """Raised when a CSP directive or source token is unsafe or malformed."""


def generate_nonce(num_bytes: int = NONCE_BYTES) -> str:
    """Return a base64 encoded cryptographic nonce suitable for CSP attributes."""
    if not isinstance(num_bytes, int) or isinstance(num_bytes, bool) or num_bytes < 8:
        raise ValueError("nonce size must be an integer of at least 8 bytes")
    import base64

    return base64.b64encode(secrets.token_bytes(num_bytes)).decode("ascii")


class CSPBuilder:
    """Incrementally build a validated Content-Security-Policy string.

    Directives are keyed by their RFC names. Source tokens must be strings that
    contain no semicolons, CRLF sequences, commas or raw whitespace. Unsafe
    inline and eval keywords require explicit opt in via allow_unsafe().
    """

    def __init__(self) -> None:
        self._directives: Dict[str, List[str]] = {}
        self._allowed_unsafe: Dict[str, set] = {}

    def _check_directive(self, directive: object) -> str:
        if not isinstance(directive, str):
            raise CSPValidationError("directive must be a string")
        name = directive.strip().lower()
        if not _DIRECTIVE_RE.match(name):
            raise CSPValidationError("invalid CSP directive name")
        return name

    def _check_token(self, token: object, directive: str) -> str:
        if not isinstance(token, str):
            raise CSPValidationError("CSP source token must be a string")
        if not token:
            raise CSPValidationError("CSP source token must not be empty")
        if any(ch.isspace() for ch in token):
            raise CSPValidationError("CSP source token must not contain whitespace")
        if ";" in token or "," in token:
            raise CSPValidationError("CSP source token must not contain separators")
        if "\r" in token or "\n" in token or "\x00" in token:
            raise CSPValidationError("CSP source token must not contain control characters")
        if not _VALUE_RE.match(token):
            raise CSPValidationError("CSP source token contains unsupported characters")
        # CSP compares keyword sources ASCII case-insensitively, so
        # "'Unsafe-Inline'" is just as dangerous as the lowercase spelling.
        lowered = token.lower()
        if lowered in _UNSAFE_KEYWORDS and lowered not in self._allowed_unsafe.get(directive, set()):
            raise CSPValidationError(
                "unsafe CSP keyword %s requires allow_unsafe()" % token
            )
        return token

    def add(self, directive: str, *sources: str) -> "CSPBuilder":
        """Append one or more source tokens to a directive."""
        name = self._check_directive(directive)
        bucket = self._directives.setdefault(name, [])
        for source in sources:
            bucket.append(self._check_token(source, name))
        return self

    def set(self, directive: str, *sources: str) -> "CSPBuilder":
        """Replace a directive with the given source tokens."""
        name = self._check_directive(directive)
        self._directives[name] = [self._check_token(source, name) for source in sources]
        return self

    def remove(self, directive: str) -> "CSPBuilder":
        """Remove a directive if present."""
        self._directives.pop(self._check_directive(directive), None)
        return self

    def allow_unsafe(self, directive: str, keyword: str) -> "CSPBuilder":
        """Explicitly permit one unsafe keyword in one directive.

        The keyword is matched case-insensitively, mirroring how a browser
        compares CSP keyword sources.
        """
        name = self._check_directive(directive)
        if not isinstance(keyword, str) or keyword.lower() not in _UNSAFE_KEYWORDS:
            raise CSPValidationError("unknown unsafe CSP keyword")
        self._allowed_unsafe.setdefault(name, set()).add(keyword.lower())
        return self

    def use_nonce(self, nonce: str, *directives: str) -> "CSPBuilder":
        """Add a nonce source to selected fetch directives.

        The nonce must be base64 or base64url text, the only shape the CSP
        grammar recognises inside a nonce source. Quotes, separators and
        whitespace are rejected so the policy cannot be reshaped.
        """
        if not isinstance(nonce, str) or not nonce:
            raise CSPValidationError("nonce must be a non-empty string")
        if len(nonce) > 256 or not _NONCE_RE.match(nonce):
            raise CSPValidationError("nonce must be base64 or base64url text")
        token = "'nonce-" + nonce + "'"
        targets = directives or ("script-src", "style-src")
        for name in targets:
            checked = self._check_directive(name)
            if checked not in _FETCH_DIRECTIVES:
                raise CSPValidationError("nonces are only valid on fetch directives")
            self.add(checked, token)
        return self

    def strict_dynamic(self, directive: str = "script-src") -> "CSPBuilder":
        """Add the strict-dynamic keyword to a script directive."""
        name = self._check_directive(directive)
        return self.add(name, "'strict-dynamic'")

    def report_to(self, endpoint: str) -> "CSPBuilder":
        """Set the report-to directive."""
        return self.set("report-to", endpoint)

    def report_uri(self, uri: str) -> "CSPBuilder":
        """Set the legacy report-uri directive."""
        return self.set("report-uri", uri)

    def build(self) -> str:
        """Return the serialized policy string."""
        parts: List[str] = []
        for name in sorted(self._directives):
            values = self._directives[name]
            if values:
                parts.append(name + " " + " ".join(values))
            else:
                parts.append(name)
        return "; ".join(parts)

    def build_header(self) -> str:
        """Return the policy after validating it as an HTTP field value."""
        return validate_header_value(self.build())

    def copy(self) -> "CSPBuilder":
        """Return an independent copy of this builder."""
        clone = CSPBuilder()
        clone._directives = {key: list(value) for key, value in self._directives.items()}
        clone._allowed_unsafe = {key: set(value) for key, value in self._allowed_unsafe.items()}
        return clone

    @classmethod
    def strict(cls) -> "CSPBuilder":
        """Return a restrictive default policy."""
        return (
            cls()
            .set("default-src", "'self'")
            .set("object-src", "'none'")
            .set("base-uri", "'self'")
            .set("frame-ancestors", "'none'")
            .set("form-action", "'self'")
        )
