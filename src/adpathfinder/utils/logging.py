"""Logging setup.

Two things matter here more than in a typical app: (1) credentials must
never reach a log line, even accidentally via a repr() of a connection
object, and (2) the tool needs a quiet/verbose toggle for CLI ergonomics.
"""
from __future__ import annotations

import logging
import re
import sys

_SECRET_PATTERNS = [
    re.compile(r"(password\s*=\s*)([^\s,;]+)", re.IGNORECASE),
    re.compile(r"(pwd\s*=\s*)([^\s,;]+)", re.IGNORECASE),
    re.compile(r"(secret\s*=\s*)([^\s,;]+)", re.IGNORECASE),
    re.compile(r"(ntlm[: ]hash\s*[:=]\s*)([a-fA-F0-9:]+)", re.IGNORECASE),
]


class RedactingFilter(logging.Filter):
    """Scrubs anything that looks like a credential out of log records
    before they are formatted. Defense in depth: callers should still
    never pass secrets into log calls, but this catches mistakes."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            msg = record.getMessage()
        except Exception:  # pragma: no cover - defensive
            return True
        redacted = msg
        for pattern in _SECRET_PATTERNS:
            redacted = pattern.sub(r"\1[REDACTED]", redacted)
        if redacted != msg:
            record.msg = redacted
            record.args = ()
        return True


def configure_logging(level: str = "INFO", log_file: str | None = None, quiet: bool = False) -> logging.Logger:
    logger = logging.getLogger("adpathfinder")
    logger.setLevel(logging.CRITICAL if quiet else getattr(logging, level.upper(), logging.INFO))
    logger.handlers.clear()

    formatter = logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s")

    stream_handler = logging.StreamHandler(sys.stderr)
    stream_handler.setFormatter(formatter)
    stream_handler.addFilter(RedactingFilter())
    logger.addHandler(stream_handler)

    if log_file:
        file_handler = logging.FileHandler(log_file)
        file_handler.setFormatter(formatter)
        file_handler.addFilter(RedactingFilter())
        logger.addHandler(file_handler)

    logger.propagate = False
    return logger


def get_logger() -> logging.Logger:
    return logging.getLogger("adpathfinder")
