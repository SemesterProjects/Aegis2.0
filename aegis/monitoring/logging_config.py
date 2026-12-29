"""Structured logging configuration (console + optional rotating file logs)."""

from __future__ import annotations

import logging
import sys
from logging.handlers import RotatingFileHandler
from pathlib import Path

DEFAULT_LOG_FORMAT = "%(asctime)s | %(levelname)-8s | %(name)s | %(message)s"
DEFAULT_MAX_BYTES = 5 * 1024 * 1024  # 5 MB
DEFAULT_BACKUP_COUNT = 5


def configure_logging(
    level: int = logging.INFO,
    *,
    log_file: str | Path | None = None,
    max_bytes: int = DEFAULT_MAX_BYTES,
    backup_count: int = DEFAULT_BACKUP_COUNT,
    console: bool = True,
) -> logging.Logger:
    """Configure and return the base `aegis.monitoring` logger.

    Calling this multiple times will not attach duplicate console or identical
    file handlers. When running headless as a Windows Service, pass
    `console=False` and a `log_file` path for bounded rotating logs.
    """
    logger = logging.getLogger("aegis.monitoring")
    logger.setLevel(level)
    formatter = logging.Formatter(DEFAULT_LOG_FORMAT)

    if console and not any(
        isinstance(h, logging.StreamHandler) and not isinstance(h, RotatingFileHandler)
        for h in logger.handlers
    ):
        stream_handler = logging.StreamHandler(sys.stdout)
        stream_handler.setFormatter(formatter)
        logger.addHandler(stream_handler)

    if log_file is not None:
        resolved = str(Path(log_file).expanduser().resolve())
        already_attached = any(
            isinstance(h, RotatingFileHandler) and getattr(h, "baseFilename", None) == resolved
            for h in logger.handlers
        )
        if not already_attached:
            Path(resolved).parent.mkdir(parents=True, exist_ok=True)
            file_handler = RotatingFileHandler(
                resolved,
                maxBytes=max(1024, int(max_bytes)),
                backupCount=max(1, int(backup_count)),
                encoding="utf-8",
            )
            file_handler.setFormatter(formatter)
            logger.addHandler(file_handler)

    logger.propagate = False
    return logger


def get_logger(name: str) -> logging.Logger:
    """Return a child logger under `aegis.monitoring`."""
    return logging.getLogger(f"aegis.monitoring.{name}")
