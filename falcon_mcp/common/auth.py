"""ASGI middleware for Falcon MCP Server HTTP transports."""

import secrets
from collections.abc import Awaitable, Callable, Iterable, MutableMapping
from typing import Any
from urllib.parse import urlsplit

from starlette.responses import JSONResponse

from falcon_mcp.common.logging import get_logger

# ASGI type aliases - using MutableMapping for Starlette compatibility
Scope = MutableMapping[str, Any]
ASGIReceive = Callable[[], Awaitable[MutableMapping[str, Any]]]
ASGISend = Callable[[MutableMapping[str, Any]], Awaitable[None]]
ASGIApp = Callable[[Scope, ASGIReceive, ASGISend], Awaitable[None]]


def strip_trailing_slash_middleware(app: ASGIApp) -> ASGIApp:
    """Strip trailing slashes from HTTP request paths.

    Args:
        app: The ASGI application to wrap

    Returns:
        ASGI app that normalizes paths by removing trailing slashes
    """

    async def middleware(scope: Scope, receive: ASGIReceive, send: ASGISend) -> None:
        if scope["type"] == "http":
            path: str = scope["path"]
            if path != "/" and path.endswith("/"):
                scope["path"] = path.rstrip("/")
                if "raw_path" in scope and isinstance(scope["raw_path"], bytes):
                    raw = scope["raw_path"]
                    scope["raw_path"] = raw.rstrip(b"/") or b"/"
        await app(scope, receive, send)

    return middleware


_JSON_RPC = b"application/json-rpc"


def _first_header(scope: Scope, name: bytes) -> bytes:
    """Return the first value of a request header, or b"" when it's absent.

    ASGI servers give header names in lowercase, so ``name`` must be lowercase.
    """
    for key, value in scope.get("headers", []):
        if key.lower() == name:
            return bytes(value)
    return b""


def normalize_content_type_middleware(app: ASGIApp) -> ASGIApp:
    """Normalize ``application/json-rpc`` to ``application/json`` in HTTP request headers.

    Args:
        app: The ASGI application to wrap

    Returns:
        ASGI app that normalizes Content-Type headers
    """
    ct_logger = get_logger("falcon_mcp.content_type")

    async def middleware(scope: Scope, receive: ASGIReceive, send: ASGISend) -> None:
        if scope["type"] == "http":
            headers: list[tuple[bytes, bytes]] = scope.get("headers", [])
            new_headers: list[tuple[bytes, bytes]] = []
            for name, value in headers:
                # Match as bytes: a header that isn't valid UTF-8 passes through
                # instead of raising and returning HTTP 500.
                if name == b"content-type" and value.lower().startswith(_JSON_RPC):
                    # Replace only the media type, keep params (e.g. "; charset=utf-8")
                    new_value = b"application/json" + value[len(_JSON_RPC):]
                    ct_logger.debug("Normalized Content-Type: %r -> %r", value, new_value)
                    value = new_value
                new_headers.append((name, value))
            scope["headers"] = new_headers
        await app(scope, receive, send)

    return middleware


_LOOPBACK_ORIGIN_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_DEFAULT_PORTS = {"http": 80, "https": 443}


def _parse_origin(origin: str) -> tuple[str, str, int | None]:
    """Split an origin such as ``https://app.example.com:8443`` into scheme, host and port.

    Raises:
        ValueError: If it isn't a plain origin, for example ``null`` or a URL with a path.
    """
    parts = urlsplit(origin)
    if (
        not parts.scheme
        or not parts.hostname
        or parts.path
        or parts.query
        or parts.fragment
        or "@" in parts.netloc
    ):
        raise ValueError(f"not an origin: {origin!r}")
    return parts.scheme, parts.hostname, parts.port or _DEFAULT_PORTS.get(parts.scheme)


def origin_guard_middleware(app: ASGIApp, allowed_origins: Iterable[str] = ()) -> ASGIApp:
    """Reject requests that a web page on an unknown site sent.

    Browsers put the page's origin on every POST, even after DNS rebinding makes the
    server look same-origin to that page, and a page can't change it. Clients that
    aren't browsers normally send no Origin, so they aren't affected, and Host isn't
    checked because a gateway or a container network can change it.

    Args:
        app: The ASGI application to wrap
        allowed_origins: Origins to accept as well as loopback ones

    Returns:
        ASGI app that answers 403 when an Origin header isn't a known one

    Raises:
        ValueError: If an allowed origin isn't of the form scheme://host[:port].
    """
    allowed = set()
    for origin in allowed_origins:
        try:
            allowed.add(_parse_origin(origin))
        except ValueError as e:
            raise ValueError(
                f"Invalid allowed origin {origin!r}: use scheme://host[:port], "
                "for example https://app.example.com"
            ) from e
    origin_logger = get_logger("falcon_mcp.origin")

    def is_known(value: bytes) -> bool:
        try:
            origin = _parse_origin(value.decode("ascii"))
        except ValueError:
            return False
        scheme, host, _ = origin
        return origin in allowed or (
            scheme in _DEFAULT_PORTS and host in _LOOPBACK_ORIGIN_HOSTS
        )

    async def middleware(scope: Scope, receive: ASGIReceive, send: ASGISend) -> None:
        if scope["type"] == "http":
            for name, value in scope.get("headers", []):
                if name.lower() == b"origin" and not is_known(value):
                    origin_logger.warning(
                        "Rejected a request from web origin %r. If that site should reach this "
                        "server, set --api-key or add it to --allowed-origins.",
                        value,
                    )
                    response = JSONResponse({"error": "Origin not allowed"}, status_code=403)
                    await response(scope, receive, send)
                    return
        await app(scope, receive, send)

    return middleware


def auth_middleware(app: ASGIApp, api_key: str) -> ASGIApp:
    """Wrap an ASGI app with API key authentication.

    Args:
        app: The ASGI application to wrap
        api_key: The expected API key value

    Returns:
        ASGI app that validates x-api-key header before passing to wrapped app

    Raises:
        UnicodeEncodeError: If api_key can't be encoded as UTF-8.
    """
    # Compare bytes, because compare_digest raises TypeError on non-ASCII str.
    # Encoding once here makes an unencodable key fail at startup, not per request.
    expected_key = api_key.encode("utf-8")

    async def middleware(scope: Scope, receive: ASGIReceive, send: ASGISend) -> None:
        if scope["type"] == "http":
            # The raw header bytes, exactly as the client sent them. Starlette's
            # str view decodes them as latin-1, which would garble a UTF-8 key.
            provided_key = _first_header(scope, b"x-api-key")
            if not secrets.compare_digest(provided_key, expected_key):
                response = JSONResponse({"error": "Unauthorized"}, status_code=401)
                await response(scope, receive, send)
                return
        await app(scope, receive, send)

    return middleware
