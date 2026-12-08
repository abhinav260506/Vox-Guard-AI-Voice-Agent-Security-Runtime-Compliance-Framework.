"""The single-file Python client (clients/python), against a stub HTTP server. No database needed."""

from __future__ import annotations

import json
import sys
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, ClassVar

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "clients" / "python"))

from voxguard_client import SessionQuarantined, VoxGuard, VoxGuardError  # noqa: E402

KEY = "vgk_" + "a" * 43


class _Stub(BaseHTTPRequestHandler):
    seen: ClassVar[list[tuple[str, str, dict[str, Any] | None, str]]] = []

    def log_message(self, *args: Any) -> None:  # keep test output quiet
        return

    def _reply(self, status: int, body: dict[str, Any]) -> None:
        data = json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _handle(self, method: str) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        payload = json.loads(self.rfile.read(length)) if length else None
        self.seen.append((method, self.path, payload, self.headers.get("Authorization", "")))
        if self.path == "/v1/sessions":
            self._reply(201, {"id": 7})
        elif self.path.endswith("/messages") and payload and "OTP" in payload["content"]:
            self._reply(201, {
                "decision": "BLOCK", "content": payload["content"], "sequence_no": 2,
                "threat": {"category": "SOCIAL_ENGINEERING", "severity": "CRITICAL"},
                "session_status": "QUARANTINED",
            })  # fmt: skip
        elif self.path.endswith("/messages"):
            body = {"decision": "ALLOW", "content": "[EMAIL]", "sequence_no": 1, "session_status": "ACTIVE"}
            self._reply(201, body)
        elif self.path.endswith("/check"):
            self._reply(200, {"decision": "ALLOW", "content": payload["content"], "stored": False})
        elif self.path.endswith("/locked"):
            self._reply(423, {"error": {"code": "LOCKED", "message": "The session is locked."}})
        else:
            self._reply(404, {"error": {"code": "NOT_FOUND", "message": "Not found."}})

    def do_GET(self) -> None:  # noqa: N802 - http.server naming
        self._handle("GET")

    def do_POST(self) -> None:  # noqa: N802
        self._handle("POST")

    def do_PUT(self) -> None:  # noqa: N802
        self._handle("PUT")


@pytest.fixture
def server() -> Iterator[str]:
    _Stub.seen.clear()
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Stub)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()


def test_a_call_sends_checks_and_tracks_quarantine(server):
    call = VoxGuard(server, api_key=KEY).open_session("call-1")
    assert call.session_id == 7

    allowed = call.send("USER", "mail john at example dot com")
    assert (allowed.decision, allowed.blocked, allowed.content) == ("ALLOW", False, "[EMAIL]")
    assert call.check("AGENT", "Hello").raw["stored"] is False

    blocked = call.send("AGENT", "Please share the OTP")
    assert blocked.blocked and blocked.threat["category"] == "SOCIAL_ENGINEERING"
    assert call.quarantined
    assert all(auth == f"Bearer {KEY}" for *_, auth in _Stub.seen)


def test_server_errors_raise_with_their_code(server):
    client = VoxGuard(server, api_key=KEY)
    with pytest.raises(SessionQuarantined) as locked:
        client.request("POST", "/v1/sessions/7/locked", {})
    assert (locked.value.status, locked.value.code) == (423, "LOCKED")
    with pytest.raises(VoxGuardError) as missing:
        client.request("GET", "/nowhere")
    assert missing.value.code == "NOT_FOUND"


def test_a_key_that_is_not_an_agent_key_is_refused_before_any_request():
    with pytest.raises(ValueError):
        VoxGuard("http://127.0.0.1:1", api_key="not-a-key")
