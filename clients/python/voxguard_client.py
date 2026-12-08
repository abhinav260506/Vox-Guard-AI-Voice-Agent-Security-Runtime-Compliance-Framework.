"""A small client for the VoxGuard session API. One file, standard library only (Python 3.10+).

Copy this file into a voice-agent project. Typical use, once per call:

    from voxguard_client import VoxGuard

    guard = VoxGuard("http://127.0.0.1:8000", api_key=os.environ["VOXGUARD_API_KEY"])
    call = guard.open_session("call-2026-12-08-0001")

    verdict = call.send("USER", transcript)            # what the caller said: stored and checked
    if verdict.blocked:
        speak("Sorry, I can't help with that.")        # do not pass the turn to the language model

    reply = llm(transcript)
    if call.check("AGENT", reply).blocked:             # check the agent's reply before it is spoken
        reply = "Let me transfer you to a colleague."
    call.send("AGENT", reply)                          # record what was actually said

    if call.quarantined:
        hand_over_to_a_human()

The API key is sent only in the Authorization header. Errors from the server raise VoxGuardError with the
status code and the server's error code; a quarantined session raises SessionQuarantined (HTTP 423).
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any

__all__ = ["Call", "SessionQuarantined", "Verdict", "VoxGuard", "VoxGuardError"]


class VoxGuardError(Exception):
    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(f"{status} {code}: {message}")
        self.status, self.code, self.message = status, code, message


class SessionQuarantined(VoxGuardError):
    """The session is locked after a serious detection. End the call or hand it to a person."""


@dataclass(frozen=True)
class Verdict:
    """VoxGuard's decision on one turn. ``content`` is the redacted text."""

    decision: str  # ALLOW, REDACT or BLOCK
    content: str
    threat: dict[str, Any] | None = None
    session_status: str | None = None
    sequence_no: int | None = None  # set for stored messages, None for checks
    raw: dict[str, Any] = field(default_factory=dict, repr=False)

    @property
    def blocked(self) -> bool:
        return self.decision == "BLOCK"

    @property
    def suspicious(self) -> bool:
        """Flagged but not blocked: worth a careful answer, or a human review."""
        return self.threat is not None and not self.blocked

    @classmethod
    def from_json(cls, body: dict[str, Any]) -> Verdict:
        return cls(
            decision=body["decision"],
            content=body["content"],
            threat=body.get("threat"),
            session_status=body.get("session_status"),
            sequence_no=body.get("sequence_no"),
            raw=body,
        )


class VoxGuard:
    def __init__(self, base_url: str, *, api_key: str, timeout: float = 5.0) -> None:
        if not api_key.startswith("vgk_"):
            raise ValueError("a VoxGuard agent API key starts with vgk_")
        self._base = base_url.rstrip("/")
        self._key = api_key
        self._timeout = timeout

    def open_session(self, session_ref: str) -> Call:
        """Open a session for one call, or resume this agent's open session with the same reference."""
        body = self.request("POST", "/v1/sessions", {"session_ref": session_ref})
        return Call(self, body["id"], session_ref)

    def incidents(self, limit: int = 50) -> list[dict[str, Any]]:
        return self.request("GET", f"/v1/incidents?limit={int(limit)}")["items"]

    def request(self, method: str, path: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        data = None if payload is None else json.dumps(payload).encode("utf-8")
        request = urllib.request.Request(  # noqa: S310 - the base URL is the operator's own server
            self._base + path,
            data=data,
            method=method,
            headers={"Authorization": f"Bearer {self._key}", "Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(request, timeout=self._timeout) as response:  # noqa: S310
                return json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            try:
                error = json.loads(exc.read().decode("utf-8")).get("error", {})
            except ValueError:
                error = {}
            kind = SessionQuarantined if exc.code == 423 else VoxGuardError
            raise kind(exc.code, error.get("code", "HTTP_ERROR"), error.get("message", exc.reason)) from None


class Call:
    """One open session: one phone call."""

    def __init__(self, client: VoxGuard, session_id: int, session_ref: str) -> None:
        self._client = client
        self.session_id = session_id
        self.session_ref = session_ref
        self.status = "ACTIVE"

    @property
    def quarantined(self) -> bool:
        return self.status == "QUARANTINED"

    def send(self, role: str, content: str) -> Verdict:
        """Store a finished turn (USER, AGENT or TOOL) and get the decision on it."""
        body = self._client.request(
            "POST", f"/v1/sessions/{self.session_id}/messages", {"role": role, "content": content}
        )
        verdict = Verdict.from_json(body)
        self.status = verdict.session_status or self.status
        return verdict

    def check(self, role: str, content: str) -> Verdict:
        """Check text without storing it: a partial transcript, or a reply before it is spoken."""
        body = self._client.request(
            "POST", f"/v1/sessions/{self.session_id}/check", {"role": role, "content": content}
        )
        return Verdict.from_json(body)

    def feedback(self, sequence_no: int, label: str, category: str | None = None) -> dict[str, Any]:
        """Label a stored turn CORRECT, FALSE_POSITIVE or MISSED_THREAT (with an optional category)."""
        payload: dict[str, Any] = {"label": label}
        if category is not None:
            payload["category"] = category
        return self._client.request(
            "PUT", f"/v1/sessions/{self.session_id}/messages/{int(sequence_no)}/feedback", payload
        )

    def close(self) -> None:
        body = self._client.request("POST", f"/v1/sessions/{self.session_id}/close")
        self.status = body["status"]
