"""HTTP tests for the session API, run against the PostgreSQL and Redis containers.

They cover the Phase 4 exit criteria: messages stored in order with roles kept apart, bad input rejected
with 422, calls without a valid key refused with 401, and another agent's session not visible (404).
They also cover the write budget, the failure modes, and the redaction of stored text.
"""


from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from pydantic import SecretStr
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from app.services import rate_limit
from tests.integration.api_support import (
    RegisteredAgent,
    disable_agent,
    http_client,
    register_agent,
    rotate_key,
    running_app,
)


async def _open(client: httpx.AsyncClient, agent: RegisteredAgent, session_ref: str) -> int:
    response = await client.post("/v1/sessions", json={"session_ref": session_ref}, headers=agent.headers)
    assert response.status_code == 201, response.text
    return response.json()["id"]


async def test_messages_are_stored_in_order_with_roles_kept_separate(client, agent):
    session_id = await _open(client, agent, "call-order-1")
    sent = [
        {"role": "USER", "speaker_label": "caller", "content": "I want to check my balance"},
        {"role": "AGENT", "speaker_label": "assistant", "content": "One moment please"},
        {"role": "TOOL", "content": "balance lookup returned ok"},
    ]
    for body in sent:
        response = await client.post(f"/v1/sessions/{session_id}/messages", json=body, headers=agent.headers)
        assert response.status_code == 201, response.text

    page = await client.get(f"/v1/sessions/{session_id}/messages", headers=agent.headers)
    assert page.status_code == 200
    items = page.json()["items"]
    assert [item["sequence_no"] for item in items] == [1, 2, 3]
    assert [item["role"] for item in items] == ["USER", "AGENT", "TOOL"]
    assert [item["content"] for item in items] == [body["content"] for body in sent]
    assert [item["speaker_label"] for item in items] == ["caller", "assistant", None]
    assert {item["detection_status"] for item in items} == {"OK"}
    assert {item["decision"] for item in items} == {"ALLOW"}
    assert page.json()["next_after"] is None

    session = await client.get(f"/v1/sessions/{session_id}", headers=agent.headers)
    assert session.json()["message_count"] == 3


async def test_timestamps_are_stored_and_returned_in_utc(client, agent):
    session_id = await _open(client, agent, "call-utc-1")
    local = datetime(2026, 12, 6, 15, 30, tzinfo=timezone(timedelta(hours=5, minutes=30)))
    response = await client.post(
        f"/v1/sessions/{session_id}/messages",
        json={"role": "USER", "content": "hello", "occurred_at": local.isoformat()},
        headers=agent.headers,
    )
    assert response.status_code == 201, response.text
    returned = datetime.fromisoformat(response.json()["occurred_at"])
    assert returned == local
    assert returned.utcoffset() == timedelta(0)


async def test_reopening_an_active_session_returns_it_with_200(client, agent):
    first = await client.post("/v1/sessions", json={"session_ref": "call-reuse-1"}, headers=agent.headers)
    second = await client.post("/v1/sessions", json={"session_ref": "call-reuse-1"}, headers=agent.headers)
    assert (first.status_code, second.status_code) == (201, 200)
    assert second.json()["id"] == first.json()["id"]


@pytest.mark.parametrize(
    "headers",
    [
        {},
        {"Authorization": "Bearer"},
        {"Authorization": "Bearer not-a-key"},
        {"Authorization": "Basic dXNlcjpwYXNz"},
        {"Authorization": "Bearer vgk_" + "A" * 43},
    ],
)
async def test_missing_malformed_or_unknown_keys_get_401(client, agent, headers):
    response = await client.post("/v1/sessions", json={"session_ref": "no-auth-1"}, headers=headers)
    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"
    assert response.json()["error"]["code"] == "UNAUTHORIZED"
    assert agent.api_key not in response.text


async def test_disabled_agent_is_refused_and_a_rotated_key_stops_working(client, api_app, agent):
    session_id = await _open(client, agent, "before-rotation")
    new_key = await rotate_key(api_app, agent.agent_key)
    stale = await client.get(f"/v1/sessions/{session_id}", headers=agent.headers)
    assert stale.status_code == 401

    fresh_headers = {"Authorization": f"Bearer {new_key}"}
    assert (await client.get(f"/v1/sessions/{session_id}", headers=fresh_headers)).status_code == 200

    await disable_agent(api_app, agent.agent_key)
    assert (await client.get(f"/v1/sessions/{session_id}", headers=fresh_headers)).status_code == 401


async def test_another_agents_session_is_not_visible_and_the_owner_is_unaffected(
    client, api_app, agent_cleanup
):
    owner = await register_agent(api_app, agent_cleanup=agent_cleanup)
    intruder = await register_agent(api_app, agent_cleanup=agent_cleanup)
    session_id = await _open(client, owner, "shared-ref")
    posted = await client.post(
        f"/v1/sessions/{session_id}/messages",
        json={"role": "USER", "content": "owner only"},
        headers=owner.headers,
    )
    assert posted.status_code == 201

    assert (await client.get(f"/v1/sessions/{session_id}", headers=intruder.headers)).status_code == 404
    listing = await client.get(f"/v1/sessions/{session_id}/messages", headers=intruder.headers)
    assert listing.status_code == 404
    assert (
        await client.post(
            f"/v1/sessions/{session_id}/messages",
            json={"role": "USER", "content": "intrusion"},
            headers=intruder.headers,
        )
    ).status_code == 404
    closing = await client.post(f"/v1/sessions/{session_id}/close", headers=intruder.headers)
    assert closing.status_code == 404
    assert (
        await client.post(
            f"/v1/sessions/{session_id}/audio",
            content=b"RIFF",
            headers={**intruder.headers, "content-type": "audio/wav"},
        )
    ).status_code == 404

    # The same reference, opened by the other agent, is that agent's own session.
    own = await client.post("/v1/sessions", json={"session_ref": "shared-ref"}, headers=intruder.headers)
    assert own.status_code == 201
    assert own.json()["id"] != session_id

    owner_view = await client.get(f"/v1/sessions/{session_id}", headers=owner.headers)
    assert owner_view.json()["status"] == "ACTIVE"
    assert owner_view.json()["message_count"] == 1


@pytest.mark.parametrize("path", ["/v1/sessions/0", "/v1/sessions/99999999999999999999", "/v1/sessions/abc"])
async def test_out_of_range_session_ids_are_422_not_500(client, agent, path):
    response = await client.get(path, headers=agent.headers)
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "VALIDATION_ERROR"


@pytest.mark.parametrize("query", ["limit=0", "limit=201", "after=-1", "after=2147483648", "limit=abc"])
async def test_out_of_range_page_parameters_are_422(client, agent, query):
    session_id = await _open(client, agent, "page-params-1")
    response = await client.get(f"/v1/sessions/{session_id}/messages?{query}", headers=agent.headers)
    assert response.status_code == 422


@pytest.mark.parametrize(
    "body",
    [
        {"role": "SYSTEM", "content": "system message"},
        {"role": "USER", "content": "ok", "source_type": "TEXT"},
        {"role": "USER", "content": "ok", "sequence_no": 1},
        {"role": "USER", "content": "ok", "occurred_at": "2026-12-06T10:00:00"},
        {"role": "USER", "content": "x" * 4001},
        {"role": "USER", "content": "   "},
        {"role": "USER", "content": "nul\u0000byte"},
        {"role": "USER", "content": "ok", "speaker_label": "9876543210"},
        {"role": "USER", "content": "ok", "speaker_label": "x" * 65},
        {"content": "no role given"},
    ],
)
async def test_bad_message_input_is_rejected_with_422(client, agent, body):
    session_id = await _open(client, agent, "bad-input-1")
    response = await client.post(f"/v1/sessions/{session_id}/messages", json=body, headers=agent.headers)
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "VALIDATION_ERROR"


async def test_rejected_input_is_not_echoed_back(client, agent):
    session_id = await _open(client, agent, "echo-1")
    forged = await client.post(
        f"/v1/sessions/{session_id}/messages",
        json={"role": "SYSTEM", "content": "forged-marker-7741"},
        headers=agent.headers,
    )
    assert forged.status_code == 422
    assert "forged-marker-7741" not in forged.text

    nul = await client.post(
        f"/v1/sessions/{session_id}/messages",
        json={"role": "USER", "content": "nul-marker-5520\u0000"},
        headers=agent.headers,
    )
    assert nul.status_code == 422
    assert "nul-marker-5520" not in nul.text


async def test_closed_session_refuses_messages_and_close_is_idempotent(client, agent):
    session_id = await _open(client, agent, "call-close-1")
    first = await client.post(f"/v1/sessions/{session_id}/close", headers=agent.headers)
    second = await client.post(f"/v1/sessions/{session_id}/close", headers=agent.headers)
    assert first.status_code == 200 and first.json()["status"] == "CLOSED"
    assert first.json()["ended_at"] is not None
    assert second.status_code == 200 and second.json()["status"] == "CLOSED"

    refused = await client.post(
        f"/v1/sessions/{session_id}/messages", json={"role": "USER", "content": "late"}, headers=agent.headers
    )
    assert refused.status_code == 409
    assert refused.json()["error"]["code"] == "CONFLICT"

    reopened = await client.post("/v1/sessions", json={"session_ref": "call-close-1"}, headers=agent.headers)
    assert reopened.status_code == 409


async def test_quarantined_session_is_locked_with_423(client, agent, owner_engine: AsyncEngine):
    session_id = await _open(client, agent, "call-quarantine-1")
    async with owner_engine.begin() as connection:
        await connection.execute(
            text("UPDATE conversation_sessions SET status = 'QUARANTINED' WHERE id = :id"), {"id": session_id}
        )
    posted = await client.post(
        f"/v1/sessions/{session_id}/messages",
        json={"role": "USER", "content": "blocked"},
        headers=agent.headers,
    )
    assert posted.status_code == 423
    assert posted.json()["error"]["code"] == "SESSION_LOCKED"
    closed = await client.post(f"/v1/sessions/{session_id}/close", headers=agent.headers)
    assert closed.status_code == 423


async def test_messages_page_forward_with_a_cursor(client, agent):
    session_id = await _open(client, agent, "call-page-1")
    for number in range(1, 6):
        response = await client.post(
            f"/v1/sessions/{session_id}/messages",
            json={"role": "USER", "content": f"message {number}"},
            headers=agent.headers,
        )
        assert response.status_code == 201

    first = (await client.get(f"/v1/sessions/{session_id}/messages?limit=2", headers=agent.headers)).json()
    assert [item["sequence_no"] for item in first["items"]] == [1, 2]
    assert first["next_after"] == 2

    second = (
        await client.get(f"/v1/sessions/{session_id}/messages?after=2&limit=2", headers=agent.headers)
    ).json()
    assert [item["sequence_no"] for item in second["items"]] == [3, 4]
    assert second["next_after"] == 4

    last_response = await client.get(
        f"/v1/sessions/{session_id}/messages?after=4&limit=2", headers=agent.headers
    )
    last = last_response.json()
    assert [item["sequence_no"] for item in last["items"]] == [5]
    assert last["next_after"] is None


async def test_card_and_email_are_stored_redacted_and_never_logged(
    client, agent, owner_engine: AsyncEngine
):
    captured: list[str] = []

    class _Capture(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            # The raw record, before any log filter, so a leak cannot hide behind the filter.
            captured.append(
                " ".join([record.getMessage(), repr(getattr(record, "event", "")), record.exc_text or ""])
            )

    root = logging.getLogger()
    capture = _Capture()
    root.addHandler(capture)
    try:
        session_id = await _open(client, agent, "pii-1")
        response = await client.post(
            f"/v1/sessions/{session_id}/messages",
            json={
                "role": "USER",
                "content": "My card is 4111 1111 1111 1111 and my email is asha@example.com",
            },
            headers=agent.headers,
        )
        logging.getLogger("voxguard.sessions").warning("log probe")
    finally:
        root.removeHandler(capture)

    assert response.status_code == 201
    body = response.json()
    assert body["content"] == "My card is [CARD] and my email is [EMAIL]"
    assert body["decision"] == "REDACT"
    assert body["pii_count"] == 2

    async with owner_engine.connect() as connection:
        stored = (
            await connection.execute(
                text("SELECT content_redacted FROM conversation_messages WHERE session_id = :id"),
                {"id": session_id},
            )
        ).scalar_one()
    assert stored == body["content"]

    joined = "\n".join(captured)
    assert "log probe" in joined  # proves the capture saw records, so the checks below mean something
    assert "4111" not in joined
    assert "asha@example.com" not in joined


async def test_write_budget_is_enforced_per_agent_with_retry_after(
    api_settings_factory, agent_cleanup, monkeypatch, redis_client
):
    moment = 1_800_000_010.0  # 10 seconds into a one-minute window
    monkeypatch.setattr(rate_limit, "_now", lambda: moment)
    settings = api_settings_factory(rate_limit_ingest_per_minute=2)
    async with running_app(settings) as app, http_client(app) as client:
        agent = await register_agent(app, agent_cleanup=agent_cleanup)
        other = await register_agent(app, agent_cleanup=agent_cleanup)
        # The clock is fixed, so counters from an earlier run can still be alive for up to two minutes.
        # Agent IDs can also repeat, because the migration round-trip test rebuilds the schema.
        # Clear this window's counters first.
        window = int(moment // rate_limit.WINDOW_SECONDS)
        for registered in (agent, other):
            await redis_client.delete(f"rl:ingest:{registered.id}:{window}")

        session_id = await _open(client, agent, "budget-1")  # write 1
        first = await client.post(
            f"/v1/sessions/{session_id}/messages",
            json={"role": "USER", "content": "one"},
            headers=agent.headers,
        )  # write 2
        assert first.status_code == 201

        refused = await client.post(
            f"/v1/sessions/{session_id}/messages",
            json={"role": "USER", "content": "three"},
            headers=agent.headers,
        )  # write 3
        assert refused.status_code == 429
        assert refused.json()["error"]["code"] == "RATE_LIMITED"
        assert refused.headers["retry-after"] == "50"

        read = await client.get(f"/v1/sessions/{session_id}", headers=agent.headers)
        assert read.status_code == 200  # reads are not counted

        other_open = await client.post("/v1/sessions", json={"session_ref": "other-1"}, headers=other.headers)
        assert other_open.status_code == 201


async def test_redis_outage_refuses_writes_with_503_and_reads_still_work(
    api_settings_factory, agent_cleanup
):
    healthy = api_settings_factory()
    async with running_app(healthy) as app:
        agent = await register_agent(app, agent_cleanup=agent_cleanup)
        async with http_client(app) as client:
            session_id = await _open(client, agent, "outage-1")

    # Same credentials key and database, but Redis points at a closed port.
    broken = healthy.model_copy(update={"redis_url": SecretStr("redis://127.0.0.1:1/0")})
    async with running_app(broken) as app, http_client(app) as client:
        refused = await client.post("/v1/sessions", json={"session_ref": "outage-2"}, headers=agent.headers)
        assert refused.status_code == 503
        assert refused.json()["error"]["code"] == "SERVICE_UNAVAILABLE"
        assert "127.0.0.1" not in refused.text

        read = await client.get(f"/v1/sessions/{session_id}", headers=agent.headers)
        assert read.status_code == 200


async def test_audio_is_refused_with_503_when_speech_is_not_available(client, agent):
    session_id = await _open(client, agent, "audio-off-1")
    response = await client.post(
        f"/v1/sessions/{session_id}/audio",
        content=b"RIFF",
        headers={**agent.headers, "content-type": "audio/wav"},
    )
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "SERVICE_UNAVAILABLE"


async def test_audio_is_transcribed_and_stored_as_speech_when_available(
    api_settings_factory, agent_cleanup, monkeypatch
):
    # A stand-in transcriber. The real model is not installed in this environment.
    monkeypatch.setattr("app.api.routes.sessions.speech_package_installed", lambda: True)
    monkeypatch.setattr("app.api.routes.sessions.transcribe_wav", lambda audio: "I want my balance")
    settings = api_settings_factory(speech_enabled=True)
    async with running_app(settings) as app, http_client(app) as client:
        agent = await register_agent(app, agent_cleanup=agent_cleanup)
        session_id = await _open(client, agent, "speech-1")

        wrong_type = await client.post(
            f"/v1/sessions/{session_id}/audio",
            content=b"ID3",
            headers={**agent.headers, "content-type": "audio/mpeg"},
        )
        assert wrong_type.status_code == 415

        accepted = await client.post(
            f"/v1/sessions/{session_id}/audio",
            content=b"RIFF....WAVE",
            headers={**agent.headers, "content-type": "audio/wav; codec=pcm"},
        )
        assert accepted.status_code == 201, accepted.text
        body = accepted.json()
        assert (body["role"], body["source_type"], body["content"]) == ("USER", "STT", "I want my balance")


async def test_audio_failures_are_422_without_internal_detail(
    api_settings_factory, agent_cleanup, monkeypatch
):
    settings = api_settings_factory(speech_enabled=True)
    monkeypatch.setattr("app.api.routes.sessions.speech_package_installed", lambda: True)
    async with running_app(settings) as app, http_client(app) as client:
        agent = await register_agent(app, agent_cleanup=agent_cleanup)
        session_id = await _open(client, agent, "speech-fail-1")
        headers = {**agent.headers, "content-type": "audio/wav"}

        def decoder_failure(audio: bytes) -> str:
            raise RuntimeError("decoder failed reading /private/cache/clip-7741.wav")

        monkeypatch.setattr("app.api.routes.sessions.transcribe_wav", decoder_failure)
        failed = await client.post(f"/v1/sessions/{session_id}/audio", content=b"RIFF", headers=headers)
        assert failed.status_code == 422
        assert "/private" not in failed.text
        assert "7741" not in failed.text

        monkeypatch.setattr("app.api.routes.sessions.transcribe_wav", lambda audio: "   ")
        silent = await client.post(f"/v1/sessions/{session_id}/audio", content=b"RIFF", headers=headers)
        assert silent.status_code == 422
        assert silent.json()["error"]["message"] == "No speech was recognised in the audio."
