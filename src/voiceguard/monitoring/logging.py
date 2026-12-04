"""Structured JSON logging with PII and secret scrubbing."""

import logging
from collections.abc import MutableMapping
from typing import Any

import structlog

_SENSITIVE_LOG_KEYS: frozenset[str] = frozenset(
    {
        "otp",
        "pin",
        "cvv",
        "cvc",
        "cvv2",
        "passcode",
        "security_code",
        "secret_code",
        "one_time_password",
        "text",
        "raw_text",
        "pan",
        "card_number",
        "ssn",
    }
)


def _scrub_event_dict(
    _logger: Any, _method_name: str, event_dict: MutableMapping[str, Any]
) -> MutableMapping[str, Any]:
    for key in list(event_dict.keys()):
        if key.lower() in _SENSITIVE_LOG_KEYS:
            event_dict[key] = "[REDACTED]"
    return event_dict


def configure_logging(log_level: str = "INFO") -> None:
    """Configure structlog JSON logging with automatic sensitive-field scrubbing."""
    numeric_level = getattr(logging, log_level.upper(), logging.INFO)
    logging.basicConfig(level=numeric_level, format="%(message)s")
    structlog.configure(
        processors=[
            structlog.processors.TimeStamper(fmt="iso", utc=True),
            structlog.stdlib.add_log_level,
            _scrub_event_dict,
            structlog.processors.JSONRenderer(),
        ],
        wrapper_class=structlog.make_filtering_bound_logger(numeric_level),
        context_class=dict,
        logger_factory=structlog.PrintLoggerFactory(),
        cache_logger_on_first_use=False,
    )


def get_logger(name: str) -> structlog.stdlib.BoundLogger:
    """Return a structured logger bound to component name."""
    logger: structlog.stdlib.BoundLogger = structlog.get_logger(name)
    return logger
