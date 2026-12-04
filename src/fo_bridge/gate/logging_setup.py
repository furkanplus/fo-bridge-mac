"""Structured logging to stderr.

stdout is reserved exclusively for MCP stdio framing, so every log line goes to
stderr. Log lines are JSON objects with the job/session id when known, and all
control characters are escaped so untrusted command output cannot forge log
records (log injection).
"""

from __future__ import annotations

import json
import logging
import os
import sys
from pathlib import Path
from typing import Any

_configured = False


class _JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": self.formatTime(record, "%Y-%m-%dT%H:%M:%S%z"),
            "level": record.levelname.lower(),
            "logger": record.name,
            "event": record.getMessage(),
        }
        for key in ("job_id", "session_id", "state", "exit_code", "signal", "detail"):
            value = getattr(record, key, None)
            if value is not None:
                payload[key] = value
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        # ensure_ascii keeps control characters/newlines escaped.
        return json.dumps(payload, ensure_ascii=True, default=str)


def configure_logging(level: str = "INFO", log_file: Path | None = None) -> None:
    """Idempotently install the JSON handler on the root logger."""
    global _configured
    root = logging.getLogger()
    if _configured:
        root.setLevel(level.upper())
        return
    for handler in list(root.handlers):
        root.removeHandler(handler)

    root.setLevel(level.upper())
    stream = logging.StreamHandler(sys.stderr)
    stream.setFormatter(_JsonFormatter())
    root.addHandler(stream)

    if log_file is not None:
        log_file.parent.mkdir(parents=True, exist_ok=True)
        file_handler = logging.FileHandler(log_file, encoding="utf-8")
        file_handler.setFormatter(_JsonFormatter())
        root.addHandler(file_handler)

    # Third-party loggers must never touch stdout.
    logging.getLogger("mcp").setLevel(max(logging.WARNING, root.level))
    _configured = True


def get_logger(name: str) -> logging.Logger:
    configure_logging(os.environ.get("BPG_LOG_LEVEL", "INFO"))
    return logging.getLogger(name)
