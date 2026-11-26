"""Security header builder with strict, api and relaxed presets."""

from __future__ import annotations

from typing import Dict, Iterable, Mapping, Optional

from .validation import HeaderValidationError, validate_header

__all__ = [
    "PRESETS",
    "KNOWN_HEADERS",
    "build_security_headers",
    "SecurityHeaderConfigError",
]

HSTS = "Strict-Transport-Security"
CSP = "Content-Security-Policy"
NOSNIFF = "X-Content-Type-Options"
REFERRER = "Referrer-Policy"
PERMISSIONS = "Permissions-Policy"
COOP = "Cross-Origin-Opener-Policy"
CORP = "Cross-Origin-Resource-Policy"
COEP = "Cross-Origin-Embedder-Policy"
FRAME = "X-Frame-Options"
DNS_PREFETCH = "X-DNS-Prefetch-Control"
OAC = "Origin-Agent-Cluster"

KNOWN_HEADERS = frozenset(
    (
        HSTS,
        CSP,
        NOSNIFF,
        REFERRER,
        PERMISSIONS,
        COOP,
        CORP,
        COEP,
        FRAME,
        DNS_PREFETCH,
        OAC,
        "X-XSS-Protection",
        "Content-Security-Policy-Report-Only",
    )
)

_STRICT_CSP = (
    "default-src 'self'; base-uri 'self'; object-src 'none'; "
    "frame-ancestors 'none'; form-action 'self'; upgrade-insecure-requests"
)
_API_CSP = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
_RELAXED_CSP = "default-src 'self' https: data:; base-uri 'self'; object-src 'none'"

PRESETS: Dict[str, Dict[str, str]] = {
    "strict": {
        HSTS: "max-age=31536000; includeSubDomains",
        CSP: _STRICT_CSP,
        NOSNIFF: "nosniff",
        REFERRER: "no-referrer",
        PERMISSIONS: (
            "accelerometer=(), autoplay=(), camera=(), geolocation=(), gyroscope=(), "
            "magnetometer=(), microphone=(), payment=(), usb=()"
        ),
        COOP: "same-origin",
        CORP: "same-origin",
        COEP: "require-corp",
        FRAME: "DENY",
        DNS_PREFETCH: "off",
        OAC: "?1",
    },
    "api": {
        HSTS: "max-age=31536000; includeSubDomains",
        CSP: _API_CSP,
        NOSNIFF: "nosniff",
        REFERRER: "no-referrer",
        PERMISSIONS: "camera=(), geolocation=(), microphone=(), payment=()",
        COOP: "same-origin",
        CORP: "same-origin",
        COEP: "require-corp",
        FRAME: "DENY",
        DNS_PREFETCH: "off",
        OAC: "?1",
    },
    "relaxed": {
        HSTS: "max-age=86400",
        CSP: _RELAXED_CSP,
        NOSNIFF: "nosniff",
        REFERRER: "strict-origin-when-cross-origin",
        PERMISSIONS: "camera=(), microphone=(), payment=()",
        COOP: "same-origin-allow-popups",
        CORP: "same-origin",
        COEP: "credentialless",
        FRAME: "SAMEORIGIN",
        DNS_PREFETCH: "off",
        OAC: "?1",
    },
}


class SecurityHeaderConfigError(ValueError):
    """Raised for invalid presets or override/disable requests."""


def build_security_headers(
    preset: str = "strict",
    overrides: Optional[Mapping[str, str]] = None,
    disable: Optional[Iterable[str]] = None,
) -> Dict[str, str]:
    """Return a fresh mapping of hardened HTTP response headers.

    Arguments:
        preset: one of strict, api or relaxed.
        overrides: header name to value replacements. Keys must be known
            security headers; unknown keys raise an error to catch typos.
        disable: iterable of header names to omit.
    """
    if preset not in PRESETS:
        raise SecurityHeaderConfigError("unknown security header preset")
    headers = dict(PRESETS[preset])

    if disable is not None:
        if isinstance(disable, str):
            raise SecurityHeaderConfigError("disable must be an iterable of header names")
        for name in disable:
            if name not in KNOWN_HEADERS:
                raise SecurityHeaderConfigError("unknown security header in disable list")
            headers.pop(name, None)

    if overrides is not None:
        if not isinstance(overrides, Mapping):
            raise SecurityHeaderConfigError("overrides must be a mapping")
        for name, value in overrides.items():
            if name not in KNOWN_HEADERS:
                raise SecurityHeaderConfigError("unknown security header in overrides")
            try:
                validate_header(name, value)
            except HeaderValidationError as exc:
                raise SecurityHeaderConfigError(str(exc)) from exc
            headers[name] = value

    for name, value in tuple(headers.items()):
        try:
            validate_header(name, value)
        except HeaderValidationError as exc:
            raise SecurityHeaderConfigError(str(exc)) from exc
    return headers
