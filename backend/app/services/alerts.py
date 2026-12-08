"""Delivery of incident alerts to a webhook (Slack-compatible, or any HTTPS receiver).

Set VOXGUARD_ALERT_WEBHOOK_URL to enable delivery. Each alert is POSTed as JSON after the transaction that
created its incident commits, so a receiver never hears about an incident that was rolled back. When
VOXGUARD_ALERT_WEBHOOK_SECRET is set, the body is signed: `X-VoxGuard-Signature: sha256=<hex HMAC-SHA256>`,
so the receiver can check the alert came from this server.

The body carries a `text` line for Slack incoming webhooks and the full alert under `alert`. It holds no
message text. Delivery is best effort: a failure is logged by exception type and never fails the API request,
because the incident is already stored and visible in GET /v1/incidents.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
from collections.abc import Sequence
from typing import Any, Final

import httpx

from app.services.response import Alert

TIMEOUT_SECONDS: Final = 3.0
SIGNATURE_HEADER: Final = "X-VoxGuard-Signature"
EVENT_HEADER: Final = "X-VoxGuard-Event"

logger = logging.getLogger("voxguard.alerts")


def alert_body(alert: Alert) -> dict[str, Any]:
    text = (
        f"VoxGuard {alert.severity}: {alert.event} ({alert.incident_ref}) for agent {alert.agent_key}, "
        f"session {alert.session_ref}: {alert.reason}."
    )
    return {"text": text, "alert": alert.payload()}


def sign(body: bytes, secret: bytes) -> str:
    return "sha256=" + hmac.new(secret, body, hashlib.sha256).hexdigest()


async def deliver(
    alerts: Sequence[Alert],
    *,
    url: str,
    secret: bytes | None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> int:
    """POST each alert. Returns how many the receiver accepted (2xx)."""
    delivered = 0
    client = httpx.AsyncClient(timeout=TIMEOUT_SECONDS, transport=transport, follow_redirects=False)
    async with client:
        for alert in alerts:
            body = json.dumps(alert_body(alert), separators=(",", ":")).encode("utf-8")
            headers = {"Content-Type": "application/json", EVENT_HEADER: alert.event}
            if secret is not None:
                headers[SIGNATURE_HEADER] = sign(body, secret)
            try:
                response = await client.post(url, content=body, headers=headers)
            except httpx.HTTPError as exc:
                logger.warning("alert delivery failed", extra={"event": {"error_type": type(exc).__name__}})
                continue
            if 200 <= response.status_code < 300:
                delivered += 1
            else:
                logger.warning("alert rejected", extra={"event": {"status_code": response.status_code}})
    return delivered
