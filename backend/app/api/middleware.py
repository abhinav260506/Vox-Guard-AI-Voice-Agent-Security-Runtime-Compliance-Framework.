"""Pure ASGI middleware: request IDs, body size limits and security headers.

These are written as raw ASGI callables rather than `BaseHTTPMiddleware`, so they do not buffer
response bodies and they wrap every response, including error responses.
"""

from __future__ import annotations

import json
import logging
import re
from collections.abc import Awaitable, Callable, MutableMapping
from typing import Any
from uuid import uuid4

from app.core.context import request_id_var
from app.core.errors import PayloadTooLargeError

Scope = MutableMapping[str, Any]
Message = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]

logger = logging.getLogger("voxguard.boundary")

REQUEST_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{7,63}$")
DOCS_PATH_PREFIXES = ("/docs", "/openapi.json")

SECURITY_HEADERS: tuple[tuple[bytes, bytes], ...] = (
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"referrer-policy", b"no-referrer"),
    (b"permissions-policy", b"geolocation=(), microphone=(), camera=()"),
    (b"cross-origin-opener-policy", b"same-origin"),
    (b"cross-origin-resource-policy", b"same-site"),
    (b"cache-control", b"no-store"),
)
API_CSP = (b"content-security-policy", b"default-src 'none'; frame-ancestors 'none'; base-uri 'none'")
HSTS = (b"strict-transport-security", b"max-age=31536000; includeSubDomains")


class _BodyLimitExceeded(Exception):
    """Internal signal; converted to PayloadTooLargeError by the error handler."""


def _incoming_request_id(scope: Scope) -> str | None:
    for name, value in scope.get("headers", []):
        if name == b"x-request-id":
            candidate = value.decode("latin-1")
            if REQUEST_ID_PATTERN.match(candidate):
                return candidate
            return None
    return None


def _declared_length(scope: Scope) -> int | None:
    for name, value in scope.get("headers", []):
        if name == b"content-length":
            try:
                return int(value.decode("latin-1"))
            except ValueError:
                return -1
    return None


class RequestContextMiddleware:
    """Assigns a request ID, enforces the body limit and adds security headers to every response."""

    def __init__(
        self, app: Callable[[Scope, Receive, Send], Awaitable[None]], *, max_body_bytes: int, hsts: bool
    ) -> None:
        self.app = app
        self.max_body_bytes = max_body_bytes
        self.hsts = hsts

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        request_id = _incoming_request_id(scope) or str(uuid4())
        token = request_id_var.set(request_id)
        # Also kept on the scope: the error layer runs after this middleware has reset the variable.
        scope.setdefault("state", {})["request_id"] = request_id
        path: str = scope.get("path", "")
        is_docs = path.startswith(DOCS_PATH_PREFIXES)

        declared = _declared_length(scope)
        if declared is not None and (declared < 0 or declared > self.max_body_bytes):
            await self._reject_too_large(send, request_id, is_docs)
            request_id_var.reset(token)
            return

        received = 0
        response_started = False

        async def limited_receive() -> Message:
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > self.max_body_bytes:
                    raise _BodyLimitExceeded
            return message

        async def secured_send(message: Message) -> None:
            nonlocal response_started
            if message["type"] == "http.response.start":
                response_started = True
                headers = list(message.get("headers", []))
                extra = list(SECURITY_HEADERS)
                if not is_docs:
                    extra.append(API_CSP)
                if self.hsts:
                    extra.append(HSTS)
                extra.append((b"x-request-id", request_id.encode("latin-1")))
                existing = {name.lower() for name, _ in headers}
                for name, value in extra:
                    if name not in existing:
                        headers.append((name, value))
                message["headers"] = headers
            await send(message)

        try:
            await self.app(scope, limited_receive, secured_send)
        except _BodyLimitExceeded:
            if response_started:
                raise
            await self._reject_too_large(send, request_id, is_docs)
        finally:
            request_id_var.reset(token)

    async def _reject_too_large(self, send: Send, request_id: str, is_docs: bool) -> None:
        error = PayloadTooLargeError()
        body = json.dumps(
            {"error": {"code": error.code, "message": error.message, "request_id": request_id}}
        ).encode("utf-8")
        headers = [
            (b"content-type", b"application/json"),
            (b"content-length", str(len(body)).encode("ascii")),
            (b"x-request-id", request_id.encode("latin-1")),
            *SECURITY_HEADERS,
        ]
        if not is_docs:
            headers.append(API_CSP)
        await send({"type": "http.response.start", "status": 413, "headers": headers})
        await send({"type": "http.response.body", "body": body})


class ExceptionGuard:
    """Outermost ASGI layer. Stops an exception that escapes the application at the boundary.

    Starlette's ServerErrorMiddleware re-raises after it sends its 500 response, and uvicorn then
    prints the raw traceback to stderr. That output is neither JSON nor redacted, so this guard
    absorbs the exception. The traceback has already been written through the JSON logger.
    """

    def __init__(self, app: Callable[[Scope, Receive, Send], Awaitable[None]]) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        started = False

        async def tracking_send(message: Message) -> None:
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
            await send(message)

        try:
            await self.app(scope, receive, tracking_send)
        except Exception as exc:  # noqa: BLE001 - boundary guard; the handler logged the details
            request_id = scope.get("state", {}).get("request_id")
            logger.error(
                "exception reached the ASGI boundary",
                extra={"event": {"exception_type": type(exc).__name__, "request_id": request_id}},
            )
            if started:
                return
            body = json.dumps(
                {
                    "error": {
                        "code": "INTERNAL_ERROR",
                        "message": "An internal error occurred. Reference the request ID when reporting.",
                        "request_id": request_id,
                    }
                }
            ).encode("utf-8")
            headers = [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode("ascii")),
                *SECURITY_HEADERS,
                API_CSP,
            ]
            if request_id:
                headers.append((b"x-request-id", str(request_id).encode("latin-1")))
            await send({"type": "http.response.start", "status": 500, "headers": headers})
            await send({"type": "http.response.body", "body": body})
