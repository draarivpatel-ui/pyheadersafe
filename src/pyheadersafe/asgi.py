"""Zero-dependency ASGI 3.0 middleware for FastAPI, Starlette and Quart."""

from __future__ import annotations

from typing import Any, Awaitable, Callable, Dict, Iterable, List, Mapping, Optional, Tuple

from .security_headers import build_security_headers
from .validation import validate_header

__all__ = ["PyHeaderSafeASGI"]

_Scope = Dict[str, Any]
_Message = Dict[str, Any]
_Receive = Callable[[], Awaitable[_Message]]
_Send = Callable[[_Message], Awaitable[None]]


class PyHeaderSafeASGI:
    """ASGI middleware applying hardened headers to http.response.start.

    Headers already present on the response are not overwritten. Vary values
    are merged with the caching dimensions this library relies on, and no
    duplicate Vary header is emitted.
    """

    def __init__(
        self,
        app: Callable,
        preset: str = "strict",
        overrides: Optional[Mapping[str, str]] = None,
        disable: Optional[Iterable[str]] = None,
    ) -> None:
        if not callable(app):
            raise TypeError("app must be an ASGI callable")
        self.app = app
        self.headers = build_security_headers(preset, overrides, disable)

    async def __call__(self, scope: _Scope, receive: _Receive, send: _Send) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        async def guarded_send(message: _Message) -> None:
            if message.get("type") != "http.response.start":
                await send(message)
                return
            raw = message.get("headers", [])
            if not isinstance(raw, (list, tuple)):
                raise TypeError("ASGI response headers must be a list of byte pairs")
            kept: List[Tuple[bytes, bytes]] = []
            existing = set()
            vary: List[str] = []
            for raw_name, raw_value in raw:
                if not isinstance(raw_name, bytes) or not isinstance(raw_value, bytes):
                    raise TypeError("ASGI header names and values must be bytes")
                name = raw_name.decode("latin-1")
                value = raw_value.decode("latin-1")
                validate_header(name, value)
                if name.lower() == "vary":
                    for part in value.split(","):
                        part = part.strip()
                        if part and part.lower() not in {v.lower() for v in vary}:
                            vary.append(part)
                else:
                    kept.append((raw_name, raw_value))
                    existing.add(name.lower())

            for name, value in self.headers.items():
                if name.lower() == "vary":
                    continue
                if name.lower() not in existing:
                    kept.append((name.encode("latin-1"), value.encode("latin-1")))

            for token in ("Origin", "Access-Control-Request-Headers"):
                if token.lower() not in {v.lower() for v in vary}:
                    vary.append(token)
            if vary:
                kept.append((b"vary", ", ".join(vary).encode("latin-1")))

            updated = dict(message)
            updated["headers"] = kept
            await send(updated)

        await self.app(scope, receive, guarded_send)
