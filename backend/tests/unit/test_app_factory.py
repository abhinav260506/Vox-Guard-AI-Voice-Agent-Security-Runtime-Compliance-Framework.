"""HTTP behaviour of the application shell: headers, request IDs, body limits, error bodies (SI-07)."""

from __future__ import annotations

import re
from collections.abc import AsyncIterator

import httpx
import pytest
from fastapi import FastAPI, Request
from pydantic import BaseModel

from app.api.app_factory import create_app
from app.api.middleware import ExceptionGuard
from app.core.config import Environment

UUID_PATTERN = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


class _Typed(BaseModel):
    value: int


def _client(app: FastAPI) -> httpx.AsyncClient:
    transport = httpx.ASGITransport(app=ExceptionGuard(app), raise_app_exceptions=True)
    return httpx.AsyncClient(transport=transport, base_url="http://testserver")


def _app_with_test_routes(settings_factory, **overrides) -> FastAPI:
    app = create_app(settings_factory(**overrides))

    async def echo(request: Request) -> dict[str, int]:
        body = await request.body()
        return {"size": len(body)}

    async def typed(payload: _Typed) -> dict[str, int]:
        return {"value": payload.value}

    async def boom() -> None:
        raise RuntimeError("secret-internal-detail-42")

    app.add_api_route("/_test/echo", echo, methods=["POST"])
    app.add_api_route("/_test/typed", typed, methods=["POST"])
    app.add_api_route("/_test/boom", boom, methods=["GET"])
    return app


async def test_liveness_returns_ok_with_security_headers(settings_factory) -> None:
    app = create_app(settings_factory())
    async with _client(app) as client:
        response = await client.get("/health/live")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["referrer-policy"] == "no-referrer"
    assert response.headers["cache-control"] == "no-store"
    assert "default-src 'none'" in response.headers["content-security-policy"]
    assert UUID_PATTERN.match(response.headers["x-request-id"])
    assert "strict-transport-security" not in response.headers


async def test_valid_incoming_request_id_is_echoed(settings_factory) -> None:
    app = create_app(settings_factory())
    async with _client(app) as client:
        response = await client.get("/health/live", headers={"X-Request-ID": "abc-12345678"})
    assert response.headers["x-request-id"] == "abc-12345678"


async def test_invalid_incoming_request_id_is_replaced(settings_factory) -> None:
    app = create_app(settings_factory())
    async with _client(app) as client:
        response = await client.get("/health/live", headers={"X-Request-ID": "bad id!"})
    assert response.headers["x-request-id"] != "bad id!"
    assert UUID_PATTERN.match(response.headers["x-request-id"])


async def test_hsts_is_sent_only_when_enabled(settings_factory) -> None:
    app = create_app(settings_factory(hsts_enabled=True))
    async with _client(app) as client:
        response = await client.get("/health/live")
    assert response.headers["strict-transport-security"].startswith("max-age=31536000")


async def test_api_documentation_is_hidden_by_default(settings_factory) -> None:
    app = create_app(settings_factory())
    async with _client(app) as client:
        assert (await client.get("/docs")).status_code == 404
        assert (await client.get("/openapi.json")).status_code == 404


async def test_api_documentation_can_be_enabled_outside_production(settings_factory) -> None:
    app = create_app(settings_factory(env=Environment.DEVELOPMENT, docs_enabled=True))
    async with _client(app) as client:
        response = await client.get("/docs")
    assert response.status_code == 200
    assert "content-security-policy" not in response.headers


async def test_unknown_route_returns_generic_json_error(settings_factory) -> None:
    app = create_app(settings_factory())
    async with _client(app) as client:
        response = await client.get("/no-such-route")
    assert response.status_code == 404
    body = response.json()
    assert body["error"]["code"] == "NOT_FOUND"
    assert "Traceback" not in response.text


async def test_content_length_over_limit_is_rejected_before_routing(settings_factory) -> None:
    app = _app_with_test_routes(settings_factory, max_body_bytes=1024)
    async with _client(app) as client:
        response = await client.post("/_test/echo", content=b"x" * 5000)
    assert response.status_code == 413
    assert response.json()["error"]["code"] == "PAYLOAD_TOO_LARGE"
    assert response.headers["x-content-type-options"] == "nosniff"


async def test_streamed_body_over_limit_is_rejected(settings_factory) -> None:
    app = _app_with_test_routes(settings_factory, max_body_bytes=1024)

    async def chunks() -> AsyncIterator[bytes]:
        for _ in range(6):
            yield b"y" * 400

    async with _client(app) as client:
        response = await client.post("/_test/echo", content=chunks())
    assert response.status_code == 413
    assert response.json()["error"]["code"] == "PAYLOAD_TOO_LARGE"


async def test_body_within_limit_is_accepted(settings_factory) -> None:
    app = _app_with_test_routes(settings_factory, max_body_bytes=1024)
    async with _client(app) as client:
        response = await client.post("/_test/echo", content=b"z" * 300)
    assert response.status_code == 200
    assert response.json() == {"size": 300}


async def test_validation_error_does_not_echo_submitted_value(settings_factory) -> None:
    app = _app_with_test_routes(settings_factory)
    async with _client(app) as client:
        response = await client.post("/_test/typed", json={"value": "sensitive-raw-value"})
    assert response.status_code == 422
    body = response.json()
    assert body["error"]["code"] == "VALIDATION_ERROR"
    assert body["error"]["details"][0]["location"] == ["body", "value"]
    assert "sensitive-raw-value" not in response.text


async def test_unhandled_exception_returns_generic_500_with_headers(settings_factory) -> None:
    app = _app_with_test_routes(settings_factory)
    async with _client(app) as client:
        response = await client.get("/_test/boom")
    assert response.status_code == 500
    assert response.json()["error"]["code"] == "INTERNAL_ERROR"
    assert "secret-internal-detail-42" not in response.text
    assert "Traceback" not in response.text
    assert UUID_PATTERN.match(response.headers["x-request-id"])
    assert response.headers["x-content-type-options"] == "nosniff"
    assert "content-security-policy" in response.headers


@pytest.mark.parametrize("path", ["/health/live"])
async def test_security_headers_are_present_on_every_path(settings_factory, path: str) -> None:
    app = create_app(settings_factory())
    async with _client(app) as client:
        response = await client.get(path)
    assert response.headers["x-frame-options"] == "DENY"
