"""Structured JSON logging with a privacy filter.

Every log line is one JSON object. The whole line passes through `redact_text` before it is
written, so a sensitive value passed to any field, message or traceback is masked.
"""

from __future__ import annotations

import json
import logging
import sys
from datetime import UTC, datetime
from typing import Any

from app.core.context import request_id_var
from app.core.redaction import redact_text


class JsonLogFormatter(logging.Formatter):
    """Formats records as single-line JSON. Structured fields come from `extra={"event": {...}}`."""

    def format(self, record: logging.LogRecord) -> str:
        entry: dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(record.created, tz=UTC)
            .isoformat(timespec="milliseconds")
            .replace("+00:00", "Z"),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        request_id = request_id_var.get()
        if request_id:
            entry["request_id"] = request_id
        event = getattr(record, "event", None)
        if isinstance(event, dict):
            for key, value in event.items():
                if key not in entry and value is not None:
                    entry[key] = value
        if record.exc_info and record.exc_info[0] is not None:
            entry["exception_type"] = record.exc_info[0].__name__
            entry["stack"] = self.formatException(record.exc_info)
        line = json.dumps(entry, ensure_ascii=True, default=str, separators=(",", ":"))
        return redact_text(line)


def configure_logging(level: str = "INFO") -> None:
    """Route the root logger to stdout as JSON. Safe to call more than once."""
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonLogFormatter())
    root = logging.getLogger()
    root.handlers = [handler]
    root.setLevel(level)
    # Access logs from uvicorn repeat request paths; the application logs its own events instead.
    logging.getLogger("uvicorn.access").disabled = True
