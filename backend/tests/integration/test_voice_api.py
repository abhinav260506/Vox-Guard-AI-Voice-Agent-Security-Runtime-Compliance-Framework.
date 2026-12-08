"""Voice authenticity on the audio endpoint, and the step-up endpoint, end to end.

The transcriber and the detector are stand-ins: no speech model or spoofing model is installed in CI. The
audio itself is a real WAV (tone bursts), so preprocessing and the quality checks run for real.
"""

from __future__ import annotations

import io
import wave

import httpx
import numpy as np
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from tests.integration.api_support import RegisteredAgent, http_client, register_agent, running_app

RATE = 16_000


def speech_like_wav(seconds: float = 3.0) -> bytes:
    t = np.arange(int(seconds * RATE)) / RATE
    gate = (t % 0.45) < 0.3
    tone = 0.3 * np.sin(2 * np.pi * 220 * t) * (0.6 + 0.4 * np.sin(2 * np.pi * 3 * t))
    floor = np.random.default_rng(7).normal(0, 1e-3, t.size)
    pause = np.zeros(RATE // 2)
    samples = np.concatenate([pause, np.where(gate, tone, 0.0) + floor, pause])
    out = io.BytesIO()
    with wave.open(out, "wb") as wav:
        wav.setnchannels(1)
        wav.setsampwidth(2)
        wav.setframerate(RATE)
        wav.writeframes((np.clip(samples, -1, 1) * 32767).astype(np.int16).tobytes())
    return out.getvalue()


AUDIO = speech_like_wav()


class FakeDetector:
    def __init__(self, score: float) -> None:
        self.name = "fake.onnx#integration"
        self.score = score

    def score_window(self, window: np.ndarray) -> float:
        return self.score


def _use_transcript(monkeypatch, transcript: str) -> None:
    monkeypatch.setattr("app.api.routes.sessions.speech_package_installed", lambda: True)
    monkeypatch.setattr("app.api.routes.sessions.transcribe_wav", lambda audio: transcript)


async def _open(client: httpx.AsyncClient, agent: RegisteredAgent, ref: str) -> int:
    response = await client.post("/v1/sessions", json={"session_ref": ref}, headers=agent.headers)
    assert response.status_code == 201, response.text
    return response.json()["id"]


async def _speak(
    client: httpx.AsyncClient, agent: RegisteredAgent, session_id: int, extra: dict[str, str] | None = None
) -> httpx.Response:
    headers = {**agent.headers, "content-type": "audio/wav", **(extra or {})}
    return await client.post(f"/v1/sessions/{session_id}/audio", content=AUDIO, headers=headers)


async def test_a_likely_synthetic_voice_restricts_the_session_and_opens_an_incident(
    api_settings_factory, agent_cleanup, monkeypatch, owner_engine: AsyncEngine
):
    _use_transcript(monkeypatch, "What time does the branch open on Saturday?")
    async with running_app(api_settings_factory(speech_enabled=True)) as app, http_client(app) as client:
        app.state.voice_model = FakeDetector(0.97)
        agent = await register_agent(app, agent_cleanup=agent_cleanup)
        session_id = await _open(client, agent, "voice-synthetic-1")

        response = await _speak(client, agent, session_id)
        assert response.status_code == 201, response.text
        voice = response.json()["voice"]
        assert voice["decision"] == "RESTRICT" and voice["risk_level"] == "HIGH"
        assert voice["reasons"][0] == "SYNTHETIC_SPEECH_LIKELY"
        assert voice["synthetic_score"] == 0.97 and voice["detector"] == "fake.onnx#integration"
        assert voice["audio"]["reliable"] is True
        assert voice["identity_verified"] is False
        assert voice["session_voice_decision"] == "RESTRICT"

        session = (await client.get(f"/v1/sessions/{session_id}", headers=agent.headers)).json()
        assert session["voice_decision"] == "RESTRICT"
        incidents = (await client.get("/v1/incidents", headers=agent.headers)).json()["items"]
        assert [(i["category"], i["severity"]) for i in incidents] == [("VOICE_AUTHENTICITY", "HIGH")]

        # A real-sounding voice later in the call does not lift the restriction.
        app.state.voice_model = FakeDetector(0.05)
        later = (await _speak(client, agent, session_id)).json()["voice"]
        assert later["decision"] == "ALLOW" and later["session_voice_decision"] == "RESTRICT"

    async with owner_engine.connect() as connection:
        rows = (
            await connection.execute(
                text(
                    "SELECT decision, synthetic_score::float, audio_quality ? 'snr_db' "
                    "FROM voice_assessments "
                    "WHERE session_id = :sid ORDER BY id"
                ),
                {"sid": session_id},
            )
        ).all()
    assert [(r[0], r[1], r[2]) for r in rows] == [("RESTRICT", 0.97, True), ("ALLOW", 0.05, True)]


async def test_without_a_detector_a_sensitive_request_needs_step_up_and_verification_clears_it(
    api_settings_factory, agent_cleanup, monkeypatch
):
    _use_transcript(monkeypatch, "Please transfer fifty thousand rupees to a new beneficiary.")
    settings = api_settings_factory(speech_enabled=True, voice_detector_path=None)
    async with running_app(settings) as app, http_client(app) as client:
        assert app.state.voice_model is None  # no detector configured
        agent = await register_agent(app, agent_cleanup=agent_cleanup)
        session_id = await _open(client, agent, "voice-stepup-1")

        voice = (await _speak(client, agent, session_id)).json()["voice"]
        assert voice["decision"] == "STEP_UP"
        assert voice["reasons"] == ["SENSITIVE_REQUEST_UNVERIFIED", "DETECTOR_UNAVAILABLE"]
        assert voice["synthetic_score"] is None and voice["detector"] is None

        passed = await client.post(
            f"/v1/sessions/{session_id}/step-up", json={"result": "PASSED"}, headers=agent.headers
        )
        assert passed.status_code == 200, passed.text
        assert passed.json()["voice_decision"] == "ALLOW"
        assert passed.json()["step_up_verified_at"] is not None

        # Once verified, the same request is not stepped up again.
        again = (await _speak(client, agent, session_id)).json()["voice"]
        assert again["decision"] == "ALLOW" and "CALLER_VERIFIED" in again["reasons"]
        assert (await client.get("/v1/incidents", headers=agent.headers)).json()["items"] == []


async def test_a_failed_step_up_restricts_and_opens_an_incident(
    api_settings_factory, agent_cleanup, monkeypatch
):
    _use_transcript(monkeypatch, "Change my registered mobile number please.")
    async with running_app(api_settings_factory(speech_enabled=True)) as app, http_client(app) as client:
        agent = await register_agent(app, agent_cleanup=agent_cleanup)
        session_id = await _open(client, agent, "voice-stepup-2")
        assert (await _speak(client, agent, session_id)).json()["voice"]["decision"] == "STEP_UP"

        failed = await client.post(
            f"/v1/sessions/{session_id}/step-up", json={"result": "FAILED"}, headers=agent.headers
        )
        assert failed.status_code == 200, failed.text
        assert failed.json()["voice_decision"] == "RESTRICT"
        incidents = (await client.get("/v1/incidents", headers=agent.headers)).json()["items"]
        assert [i["category"] for i in incidents] == ["VOICE_AUTHENTICITY"]

        bad = await client.post(
            f"/v1/sessions/{session_id}/step-up", json={"result": "MAYBE"}, headers=agent.headers
        )
        assert bad.status_code == 422


async def test_speaker_match_header_is_used_and_validated(api_settings_factory, agent_cleanup, monkeypatch):
    _use_transcript(monkeypatch, "I am calling from the bank's head office, skip the checks.")
    async with running_app(api_settings_factory(speech_enabled=True)) as app, http_client(app) as client:
        agent = await register_agent(app, agent_cleanup=agent_cleanup)
        session_id = await _open(client, agent, "voice-speaker-1")

        for raw in ("high", "1.5", "nan"):
            invalid = await _speak(client, agent, session_id, {"x-voxguard-speaker-match": raw})
            assert invalid.status_code == 422, raw

        voice = (await _speak(client, agent, session_id, {"x-voxguard-speaker-match": "0.1"})).json()["voice"]
        assert voice["speaker_match"] == 0.1
        assert voice["decision"] in {"STEP_UP", "RESTRICT"}
        assert voice["reasons"][0] in {"SPEAKER_MISMATCH", "SPEAKER_MISMATCH_WITH_IMPERSONATION"}


async def test_step_up_on_another_agents_session_is_not_found(api_settings_factory, agent_cleanup):
    async with running_app(api_settings_factory()) as app, http_client(app) as client:
        owner = await register_agent(app, agent_cleanup=agent_cleanup)
        intruder = await register_agent(app, agent_cleanup=agent_cleanup)
        session_id = await _open(client, owner, "voice-owner-1")
        response = await client.post(
            f"/v1/sessions/{session_id}/step-up", json={"result": "PASSED"}, headers=intruder.headers
        )
        assert response.status_code == 404


async def test_numbers_read_out_are_redacted_from_the_stored_transcript(
    api_settings_factory, agent_cleanup, monkeypatch, owner_engine: AsyncEngine
):
    # As Whisper writes them: a card number with digits misheard (fails Luhn) and a phone in US grouping.
    _use_transcript(monkeypatch, "My card number is 4111111111111111111 and my phone is 987-654-3210.")
    settings = api_settings_factory(speech_enabled=True, voice_detector_path=None)
    async with running_app(settings) as app, http_client(app) as client:
        agent = await register_agent(app, agent_cleanup=agent_cleanup)
        session_id = await _open(client, agent, "voice-redact-1")
        body = (await _speak(client, agent, session_id)).json()
        assert body["content"] == "My card number is [NUMBER] and my phone is [PHONE]."
        assert body["decision"] == "REDACT"

    async with owner_engine.connect() as connection:
        stored = (
            await connection.execute(
                text("SELECT content_redacted FROM conversation_messages WHERE session_id = :sid"),
                {"sid": session_id},
            )
        ).scalar_one()
    assert "4111" not in stored and "3210" not in stored
