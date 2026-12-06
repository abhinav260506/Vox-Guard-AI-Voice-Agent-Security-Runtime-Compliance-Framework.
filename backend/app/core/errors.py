"""Application errors. Each carries a stable code and a client-safe message (SI-07).

Messages here are written for clients. They never include request values, stack traces, SQL or
configuration details.
"""

from __future__ import annotations


class AppError(Exception):
    status_code: int = 400
    code: str = "BAD_REQUEST"
    message: str = "The request could not be processed."

    def __init__(
        self,
        message: str | None = None,
        *,
        code: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(message or self.message)
        self.message = message or self.message
        if code is not None:
            self.code = code
        # Extra response headers, for example Retry-After on a 429. Never carries request values.
        self.headers = headers


class UnauthorizedError(AppError):
    status_code = 401
    code = "UNAUTHORIZED"
    message = "Authentication is required."


class ForbiddenError(AppError):
    status_code = 403
    code = "FORBIDDEN"
    message = "You do not have permission for this action."


class NotFoundError(AppError):
    status_code = 404
    code = "NOT_FOUND"
    message = "The requested resource was not found."


class ConflictError(AppError):
    status_code = 409
    code = "CONFLICT"
    message = "The request conflicts with the current state."


class PayloadTooLargeError(AppError):
    status_code = 413
    code = "PAYLOAD_TOO_LARGE"
    message = "The request body is larger than the allowed limit."


class LockedError(AppError):
    status_code = 423
    code = "SESSION_LOCKED"
    message = "The session is locked and cannot accept this action."


class RateLimitedError(AppError):
    status_code = 429
    code = "RATE_LIMITED"
    message = "Too many requests. Try again later."


class ServiceUnavailableError(AppError):
    status_code = 503
    code = "SERVICE_UNAVAILABLE"
    message = "A dependency is unavailable. The request was refused."


class ValidationFailedError(AppError):
    """Input that passes the schema but breaks a business rule, such as text too long after normalisation."""

    status_code = 422
    code = "VALIDATION_ERROR"
    message = "The request failed validation."


class UnsupportedMediaTypeError(AppError):
    status_code = 415
    code = "UNSUPPORTED_MEDIA_TYPE"
    message = "The media type of the request body is not supported."
