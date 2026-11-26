"""pyheadersafe: zero-dependency HTTP security headers, CSP, CORS and cookies.

Public API is intentionally small and typed. Every module works with the
Python standard library only.
"""

from .asgi import PyHeaderSafeASGI
from .cookies import CookieError, parse_cookie_header, serialize_cookie
from .cors import CORSPolicy, CORSResult, CORSConfigError, evaluate_cors, normalize_origin
from .csp import CSPBuilder, CSPValidationError, generate_nonce
from .security_headers import (
    PRESETS,
    SecurityHeaderConfigError,
    build_security_headers,
)
from .validation import (
    HeaderValidationError,
    is_valid_header_name,
    is_valid_header_value,
    validate_header,
    validate_header_name,
    validate_header_value,
)
from .wsgi import PyHeaderSafeWSGI

__version__ = "1.0.0"

__all__ = [
    "__version__",
    "PyHeaderSafeWSGI",
    "PyHeaderSafeASGI",
    "build_security_headers",
    "PRESETS",
    "SecurityHeaderConfigError",
    "CSPBuilder",
    "CSPValidationError",
    "generate_nonce",
    "CORSPolicy",
    "CORSConfigError",
    "CORSResult",
    "evaluate_cors",
    "normalize_origin",
    "serialize_cookie",
    "parse_cookie_header",
    "CookieError",
    "HeaderValidationError",
    "is_valid_header_name",
    "is_valid_header_value",
    "validate_header",
    "validate_header_name",
    "validate_header_value",
]
