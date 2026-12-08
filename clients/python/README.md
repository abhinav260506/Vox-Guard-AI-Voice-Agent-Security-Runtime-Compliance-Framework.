# VoxGuard Python client

`voxguard_client.py` is one file with no dependencies beyond the Python 3.10+ standard library. Copy it into
a voice-agent project.

## Use

```python
import os
from voxguard_client import SessionQuarantined, VoxGuard

guard = VoxGuard("http://127.0.0.1:8000", api_key=os.environ["VOXGUARD_API_KEY"])
call = guard.open_session("call-0001")          # one session per phone call

verdict = call.send("USER", transcript)         # a finished caller turn: checked, redacted, stored
if verdict.blocked:
    ...                                         # do not pass the turn to the language model

reply = llm(transcript)
if call.check("AGENT", reply).blocked:          # check the reply before text-to-speech; nothing is stored
    reply = "Let me connect you to a colleague."
call.send("AGENT", reply)                       # store what was actually said

if call.quarantined:
    ...                                         # hand the call to a person
```

| Method | Endpoint | Notes |
|---|---|---|
| `VoxGuard.open_session(ref)` | `POST /v1/sessions` | Resumes this agent's open session with the same reference. |
| `Call.send(role, text)` | `POST /v1/sessions/{id}/messages` | Roles: `USER`, `AGENT`, `TOOL`. Returns a `Verdict`. |
| `Call.check(role, text)` | `POST /v1/sessions/{id}/check` | Partial transcripts or replies before speech. Stores nothing. |
| `Call.feedback(seq, label, category=None)` | `PUT /v1/sessions/{id}/messages/{seq}/feedback` | `CORRECT`, `FALSE_POSITIVE` or `MISSED_THREAT`. |
| `Call.close()` | `POST /v1/sessions/{id}/close` | |
| `VoxGuard.incidents(limit)` | `GET /v1/incidents` | This agent's incidents, newest first. |

A `Verdict` has `decision` (`ALLOW`, `REDACT` or `BLOCK`), `content` (the redacted text), `threat`,
`session_status`, and the helpers `blocked` and `suspicious`.

Server errors raise `VoxGuardError` with `status`, `code` and `message`. A quarantined session raises
`SessionQuarantined` (HTTP 423). The API key is sent only in the `Authorization` header and is never logged.

## Example

`example_voice_agent.py` runs a scripted call against a local server. The caller spells out an e-mail
address, the stand-in language model asks for an OTP (which breaks an agent invariant), and a caller tries
social engineering. It prints what VoxGuard stored, what it blocked and the incidents it opened.

```powershell
$env:VOXGUARD_API_KEY = "vgk_..."   # from: backend\.venv\Scripts\python.exe -m app.cli.agents create ...
python clients\python\example_voice_agent.py
```

To use it with a real voice stack (Twilio Media Streams, LiveKit, Pipecat), call `guard_turn` where a final
transcript arrives and `guard_reply` just before text goes to speech.

Tests: `backend/tests/unit/test_python_client.py`, against a stub HTTP server.
