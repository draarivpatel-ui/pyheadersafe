"""Zero-dependency WSGI middleware that applies hardened response headers."""

from __future__ import annotations

from typing import Callable, Dict, Iterable, List, Mapping, Optional, Tuple

from .security_headers import build_security_headers
from .validation import validate_header

__all__ = ["PyHeaderSafeWSGI"]


class PyHeaderSafeWSGI:
    """Wrap a WSGI application and add security headers to every response.

    Existing values for the same header name are preserved; security headers
    are only inserted when absent. Vary values are merged without duplicates.
    """

    def __init__(
        self,
        app: Callable,
        preset: str = "strict",
        overrides: Optional[Mapping[str, str]] = None,
        disable: Optional[Iterable[str]] = None,
        force: bool = False,
    ) -> None:
        if not callable(app):
            raise TypeError("app must be a WSGI callable")
        self.app = app
        self.headers = build_security_headers(preset, overrides, disable)
        self.force = bool(force)

    def __call__(self, environ: dict, start_response: Callable):
        def guarded_start(status: str, response_headers: Iterable, exc_info=None):
            for name, value in response_headers:
                validate_header(name, value)
            kept: List[Tuple[str, str]] = []
            existing = set()
            vary: List[str] = []
            security_names = {n.lower() for n in self.headers}
            for name, value in response_headers:
                if name.lower() == "vary":
                    for part in str(value).split(","):
                        part = part.strip()
                        if part and part.lower() not in {v.lower() for v in vary}:
                            vary.append(part)
                else:
                    if not (self.force and name.lower() in security_names):
                        kept.append((name, value))
                    existing.add(name.lower())

            for name, value in self.headers.items():
                if name.lower() == "vary":
                    continue
                if self.force or name.lower() not in existing:
                    kept.append((name, value))

            for token in ("Origin", "Access-Control-Request-Headers"):
                if token.lower() not in {v.lower() for v in vary}:
                    vary.append(token)
            if vary:
                kept.append(("Vary", ", ".join(vary)))
            return start_response(status, kept, exc_info)

        return self.app(environ, guarded_start)
