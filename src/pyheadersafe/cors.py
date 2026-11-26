"""Strict CORS origin validation with explicit default-port normalization."""

from __future__ import annotations

import ipaddress
import re
from typing import FrozenSet, Iterable, Mapping, Optional, Sequence, Tuple
from urllib.parse import urlsplit

from .validation import validate_header_value

__all__ = [
    "CORSPolicy",
    "CORSConfigError",
    "CORSResult",
    "evaluate_cors",
    "normalize_origin",
]

_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*$")
_HOST_RE = re.compile(r"^[a-z0-9.-]+$")
_TOKEN_RE = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
_DEFAULT_PORTS = {"http": 80, "https": 443, "ws": 80, "wss": 443}


def _canonical_ipv6(value: str) -> str:
    """Serialize IPv6 consistently across Python versions.

    Python 3.10 and newer preserve dotted quad notation for IPv4-mapped
    addresses while Python 3.9 serializes the hexadecimal groups. URL host
    canonicalization uses hexadecimal groups, so derive the compressed form
    from the exploded representation instead of depending on stdlib version
    behavior.
    """
    packed = ipaddress.IPv6Address(value).packed
    groups = [(packed[index] << 8) | packed[index + 1] for index in range(0, 16, 2)]
    best_start = -1
    best_length = 0
    index = 0
    while index < len(groups):
        if groups[index] != 0:
            index += 1
            continue
        end = index
        while end < len(groups) and groups[end] == 0:
            end += 1
        length = end - index
        if length > best_length:
            best_start = index
            best_length = length
        index = end
    if best_length < 2:
        return ":".join(format(part, "x") for part in groups)
    left = ":".join(format(part, "x") for part in groups[:best_start])
    right = ":".join(format(part, "x") for part in groups[best_start + best_length :])
    return left + "::" + right


class CORSConfigError(ValueError):
    """Raised when a CORS policy is configured unsafely."""


class CORSResult:
    """Outcome of evaluating one request against a CORS policy."""

    __slots__ = ("allowed", "origin", "preflight", "headers")

    def __init__(
        self,
        allowed: bool,
        origin: Optional[str] = None,
        preflight: bool = False,
        headers: Optional[Mapping[str, str]] = None,
    ) -> None:
        self.allowed = allowed
        self.origin = origin
        self.preflight = preflight
        self.headers = dict(headers or {})

    def __repr__(self) -> str:
        return "CORSResult(allowed=%r, origin=%r, preflight=%r)" % (
            self.allowed,
            self.origin,
            self.preflight,
        )


def normalize_origin(origin: str) -> str:
    """Normalize an origin to scheme://lowercase-host[:non-default-port].

    Raises ValueError for anything that is not a well-formed origin string,
    including the literal ``null``, userinfo, paths, queries and fragments.
    """
    if not isinstance(origin, str):
        raise ValueError("origin must be a string")
    if origin != origin.strip() or any(ch.isspace() for ch in origin):
        raise ValueError("origin contains whitespace")
    value = origin
    if not value or value.lower() == "null":
        raise ValueError("the null origin is not a valid origin")
    if "\r" in value or "\n" in value or "\x00" in value:
        raise ValueError("origin contains a control character")
    if any(ch.isspace() for ch in value):
        raise ValueError("origin contains whitespace")
    if "*" in value:
        raise ValueError("wildcard is not a normalizable origin")
    try:
        parts = urlsplit(value)
    except ValueError as exc:
        raise ValueError("malformed origin") from exc
    if not parts.scheme or not _SCHEME_RE.match(parts.scheme):
        raise ValueError("origin has no valid scheme")
    scheme = parts.scheme.lower()
    if parts.username is not None or parts.password is not None:
        raise ValueError("origin must not contain userinfo")
    if not parts.hostname:
        raise ValueError("origin has no host")
    host = parts.hostname.lower()
    if ":" in host:
        # Bracketed IPv6 literal. urlsplit stops reading the host at the
        # closing bracket, so "[::1].evil.com" would otherwise normalize to
        # the trusted literal. Require the netloc to be exactly one bracketed
        # address with an optional port, then serialize the canonical
        # compressed lowercase form.
        if "%" in host or not re.match(r"^\[[0-9A-Fa-f:.]+\](?::[0-9]*)?$", parts.netloc):
            raise ValueError("origin host is malformed")
        try:
            host = "[" + _canonical_ipv6(host) + "]"
        except ValueError:
            raise ValueError("origin host is not a valid IPv6 address") from None
    else:
        if not _HOST_RE.match(host):
            raise ValueError("origin host contains unsupported characters")
        if host.endswith("."):
            host = host[:-1]
        if not host or ".." in host:
            raise ValueError("origin host is malformed")
    try:
        port = parts.port
    except ValueError as exc:
        raise ValueError("origin has an invalid port") from exc
    if parts.path not in ("", "/"):
        raise ValueError("origin must not contain a path")
    if parts.query or parts.fragment:
        raise ValueError("origin must not contain a query or fragment")
    if port is not None:
        if port == 0 or port > 65535:
            raise ValueError("origin port is out of range")
        if port != _DEFAULT_PORTS.get(scheme):
            return scheme + "://" + host + ":" + str(port)
    return scheme + "://" + host


class CORSPolicy:
    """An exact-match CORS allowlist.

    Wildcard and credentials cannot be combined. The ``null`` origin is never
    accepted. Every result carries ``Vary: Origin`` so caches cannot confuse
    responses for different origins.
    """

    def __init__(
        self,
        allow_origins: Iterable[str] = (),
        allow_methods: Iterable[str] = ("GET", "HEAD", "POST"),
        allow_headers: Iterable[str] = ("Content-Type", "Authorization"),
        expose_headers: Iterable[str] = (),
        allow_credentials: bool = False,
        max_age: int = 600,
    ) -> None:
        if isinstance(allow_origins, str):
            raise CORSConfigError("allow_origins must be an iterable of origins")
        if allow_credentials and "*" in allow_origins:
            raise CORSConfigError(
                "wildcard origin cannot be combined with allow_credentials=True"
            )
        self.allow_credentials = bool(allow_credentials)
        self._wildcard = "*" in allow_origins
        normalized = set()
        for origin in allow_origins:
            if origin == "*":
                continue
            try:
                normalized.add(normalize_origin(origin))
            except ValueError as exc:
                raise CORSConfigError("invalid allowed origin") from exc
        self._origins: FrozenSet[str] = frozenset(normalized)
        self.allow_methods = tuple(self._check_list(allow_methods, "method"))
        self.allow_headers = tuple(self._check_list(allow_headers, "header"))
        self.expose_headers = tuple(self._check_list(expose_headers, "expose header"))
        if not isinstance(max_age, int) or isinstance(max_age, bool) or max_age < 0:
            raise CORSConfigError("max_age must be a non-negative integer")
        self.max_age = max_age

    @staticmethod
    def _check_list(values: Iterable[str], label: str) -> Tuple[str, ...]:
        if isinstance(values, str):
            raise CORSConfigError("CORS %s list must be an iterable" % label)
        checked = []
        for value in values:
            if not isinstance(value, str) or not value:
                raise CORSConfigError("CORS %s must be a non-empty string" % label)
            if not _TOKEN_RE.match(value):
                raise CORSConfigError("CORS %s must be an RFC 9110 token" % label)
            checked.append(value)
        return tuple(checked)

    def _accepted_requested_headers(
        self, requested_headers: Iterable[str]
    ) -> Tuple[str, ...]:
        """Return requested headers that the configured allowlist permits.

        Browsers send Access-Control-Request-Headers on preflight. Reflecting
        that value without checking it would turn the allowlist into a
        wildcard, so only names configured in ``allow_headers`` survive, in
        their configured spelling. Malformed names are dropped instead of
        being reflected or raising, because the value is attacker controlled.
        """
        if isinstance(requested_headers, str):
            items = requested_headers.split(",")
        else:
            try:
                items = list(requested_headers)
            except TypeError:
                return ()
        allowed = {}
        for header in self.allow_headers:
            allowed.setdefault(header.lower(), header)
        accepted = []
        seen = set()
        for item in items:
            if not isinstance(item, str):
                continue
            name = item.strip()
            if not name or not _TOKEN_RE.match(name):
                continue
            lowered = name.lower()
            if lowered not in allowed or lowered in seen:
                continue
            seen.add(lowered)
            accepted.append(allowed[lowered])
        return tuple(accepted)

    @property
    def origins(self) -> FrozenSet[str]:
        """Return the normalized exact-match allowlist."""
        return self._origins

    def evaluate(
        self,
        origin: Optional[str],
        method: Optional[str] = "GET",
        requested_headers: Optional[Iterable[str]] = None,
    ) -> CORSResult:
        """Evaluate one request and return its CORS decision and headers."""
        preflight = bool(method) and method.upper() == "OPTIONS"
        base = {"Vary": "Origin"}
        if origin is None:
            return CORSResult(False, None, preflight, base)
        if not isinstance(origin, str) or origin.strip().lower() == "null":
            return CORSResult(False, None, preflight, base)
        try:
            candidate = normalize_origin(origin)
        except ValueError:
            return CORSResult(False, None, preflight, base)
        allowed = self._wildcard or candidate in self._origins
        if not allowed:
            return CORSResult(False, candidate, preflight, base)

        headers = dict(base)
        headers["Access-Control-Allow-Origin"] = origin if self._wildcard else candidate
        if self.allow_credentials:
            headers["Access-Control-Allow-Credentials"] = "true"
        if not self._wildcard:
            headers["Vary"] = "Origin, Access-Control-Request-Headers"
        else:
            headers["Vary"] = "Origin"
        if self.expose_headers and not preflight:
            headers["Access-Control-Expose-Headers"] = ", ".join(self.expose_headers)
        if preflight:
            headers["Access-Control-Allow-Methods"] = ", ".join(self.allow_methods)
            if requested_headers is None:
                requested = self.allow_headers
            else:
                requested = self._accepted_requested_headers(requested_headers)
            if requested:
                headers["Access-Control-Allow-Headers"] = ", ".join(requested)
            headers["Access-Control-Max-Age"] = str(self.max_age)

        for name, value in headers.items():
            validate_header_value(value)
        return CORSResult(True, candidate, preflight, headers)


def evaluate_cors(
    policy: CORSPolicy,
    origin: Optional[str],
    method: Optional[str] = "GET",
    requested_headers: Optional[Iterable[str]] = None,
) -> CORSResult:
    """Evaluate origin against a policy, returning decision and headers."""
    if not isinstance(policy, CORSPolicy):
        raise TypeError("policy must be a CORSPolicy")
    return policy.evaluate(origin, method, requested_headers)
