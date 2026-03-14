"""
logger.py
---------
Centralised logging configuration for the PQC Migration Toolkit.

All modules import `get_logger(__name__)` from here.
Uses structlog for structured JSON logging in production,
with a readable console format in development.
"""

import logging
import os
import sys
from typing import Any

# Try structlog; fall back to stdlib logging
try:
    import structlog
    _STRUCTLOG = True
except ImportError:
    _STRUCTLOG = False


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

LOG_LEVEL = os.environ.get("LOG_LEVEL", "INFO").upper()
APP_ENV   = os.environ.get("APP_ENV", "development")


def _configure_stdlib() -> None:
    logging.basicConfig(
        stream=sys.stdout,
        level=getattr(logging, LOG_LEVEL, logging.INFO),
        format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S",
    )


def _configure_structlog() -> None:
    import structlog

    shared_processors: list[Any] = [
        structlog.stdlib.add_log_level,
        structlog.stdlib.add_logger_name,
        structlog.processors.TimeStamper(fmt="iso"),
        structlog.processors.StackInfoRenderer(),
        structlog.processors.format_exc_info,
    ]

    if APP_ENV == "production":
        # JSON output for log aggregators (Loki, Elasticsearch …)
        shared_processors.append(structlog.processors.JSONRenderer())
    else:
        # Human-readable coloured console output
        shared_processors.append(structlog.dev.ConsoleRenderer(colors=True))

    structlog.configure(
        processors=shared_processors,
        wrapper_class=structlog.make_filtering_bound_logger(
            getattr(logging, LOG_LEVEL, logging.INFO)
        ),
        context_class=dict,
        logger_factory=structlog.PrintLoggerFactory(),
        cache_logger_on_first_use=True,
    )

    # Also configure stdlib so third-party libs log consistently
    _configure_stdlib()


# Initialise once at import time
if _STRUCTLOG:
    _configure_structlog()
else:
    _configure_stdlib()


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def get_logger(name: str) -> Any:
    """
    Return a logger for the given module name.

    Usage:
        from modules.logger import get_logger
        logger = get_logger(__name__)
        logger.info("event.name", key="value")
    """
    if _STRUCTLOG:
        import structlog
        return structlog.get_logger(name)
    return logging.getLogger(name)
