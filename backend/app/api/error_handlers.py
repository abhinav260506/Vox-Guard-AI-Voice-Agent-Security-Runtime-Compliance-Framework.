"""Exception handlers that turn every failure into a generic, client-safe JSON body (SI-07).

Stack traces and exception messages stay in the server log. Request values are never echoed back.
The request ID is read from the ASGI scope rather than from a context variable, because the error
layer that handles unexpected exceptions runs after the middleware has reset that variable.
"""

from __future__ import annotations

import logging
from http import HTTPStatus
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.api.middleware import API_CSP, SECURITY_HEADERS
from app.core.errors import AppError

logger = logging.getLogger("voxguard.errors")

INTERNAL_ERROR_MESSAGE = "An internal error occurred. Reference the request ID when reporting."


def request_id_for(request: Request) -> str | None:
    state = request.scope.get("state")
    if isinstance(state, dict) and state.get("request_id"):
        return str(state["request_id"])
    return None


def _body(
    request: Request,
    code: str,
    message: str,
    details: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    error: dict[str, Any] = {"code": code, "message": message, "request_id": request_id_for(request)}
    if details is not None:
        error["details"] = details
    return {"error": error}


def _route_template(request: Request) -> str:
    route = request.scope.get("route")
    return getattr(route, "path", "unmatched")


def _security_headers(request: Request) -> dict[str, str]:
    """Headers for responses created outside the middleware stack (the 500 path)."""
    headers = {name.decode("latin-1"): value.decode("latin-1") for name, value in SECURITY_HEADERS}
    headers["content-security-policy"] = API_CSP[1].decode("latin-1")
    request_id = request_id_for(request)
    if request_id:
        headers["x-request-id"] = request_id
    return headers


async def app_error_handler(request: Request, exc: AppError) -> JSONResponse:
    return JSONResponse(
        status_code=exc.status_code,
        content=_body(request, exc.code, exc.message),
        headers=exc.headers,
    )


async def validation_error_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
    # Pydantic error dictionaries include the offending input under "input". It is dropped on purpose,
    # because submitted values may be personal data or credentials.
    details = [
        {"location": [str(part) for part in err.get("loc", ())], "reason": err.get("msg", "invalid")}
        for err in exc.errors()
    ]
    return JSONResponse(
        status_code=422,
        content=_body(request, "VALIDATION_ERROR", "The request failed validation.", details),
    )


async def http_error_handler(request: Request, exc: StarletteHTTPException) -> JSONResponse:
    try:
        phrase = HTTPStatus(exc.status_code).phrase
    except ValueError:
        phrase = "Error"
    code = phrase.upper().replace(" ", "_")
    return JSONResponse(
        status_code=exc.status_code,
        content=_body(request, code, f"{phrase}."),
        headers=dict(exc.headers) if exc.headers else None,
    )


async def unhandled_error_handler(request: Request, exc: Exception) -> JSONResponse:
    logger.error(
        "unhandled exception",
        exc_info=(type(exc), exc, exc.__traceback__),
        extra={
            "event": {
                "route": _route_template(request),
                "method": request.method,
                "request_id": request_id_for(request),
            }
        },
    )
    return JSONResponse(
        status_code=500,
        content=_body(request, "INTERNAL_ERROR", INTERNAL_ERROR_MESSAGE),
        headers=_security_headers(request),
    )


def install_error_handlers(app: FastAPI) -> None:
    app.add_exception_handler(AppError, app_error_handler)  # type: ignore[arg-type]
    app.add_exception_handler(RequestValidationError, validation_error_handler)  # type: ignore[arg-type]
    app.add_exception_handler(StarletteHTTPException, http_error_handler)  # type: ignore[arg-type]
    app.add_exception_handler(Exception, unhandled_error_handler)  # type: ignore[arg-type]
