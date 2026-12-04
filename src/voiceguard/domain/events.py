"""Canonical banking voice-agent event schemas with secret sanitization."""

from decimal import Decimal
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

SENSITIVE_SECRET_KEYS: frozenset[str] = frozenset(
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
    }
)

REDACTED_SECRET_PLACEHOLDER = "[REDACTED_SECRET]"


def sanitize_secret_mapping(data: dict[str, Any]) -> dict[str, Any]:
    """Recursively scrub raw OTP, PIN, and CVV values before state or persistence."""
    sanitized: dict[str, Any] = {}
    for key, value in data.items():
        normalized_key = key.strip().lower()
        if normalized_key in SENSITIVE_SECRET_KEYS:
            sanitized[key] = REDACTED_SECRET_PLACEHOLDER
        elif isinstance(value, dict):
            sanitized[key] = sanitize_secret_mapping(value)
        elif isinstance(value, list):
            sanitized[key] = [
                sanitize_secret_mapping(item) if isinstance(item, dict) else item
                for item in value
            ]
        else:
            sanitized[key] = value
    return sanitized


class SpeakerRole(StrEnum):
    """Originator of a conversational turn."""

    USER = "USER"
    AGENT = "AGENT"
    SYSTEM = "SYSTEM"


class EventType(StrEnum):
    """Canonical lifecycle and telemetry events for a banking voice call."""

    CALL_STARTED = "CALL_STARTED"
    TURN = "TURN"
    TOOL_CALL_REQUEST = "TOOL_CALL_REQUEST"
    TOOL_CALL_RESULT = "TOOL_CALL_RESULT"
    CALL_ENDED = "CALL_ENDED"


class AuthMethod(StrEnum):
    """Supported banking identity verification mechanisms."""

    KYC = "KYC"
    STEP_UP_OTP = "STEP_UP_OTP"


class AuthOutcome(StrEnum):
    """Outcome of a verification check (raw secrets are never stored)."""

    VERIFIED = "VERIFIED"
    FAILED = "FAILED"
    EXPIRED = "EXPIRED"


class AuthVerificationOutcome(BaseModel):
    """Sanitized verification result; records outcome without persisting OTP/PIN/CVV."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    method: AuthMethod
    outcome: AuthOutcome
    subject_ref_masked: str | None = Field(default=None, max_length=64)


class CallStartedPayload(BaseModel):
    """Metadata recorded when a voice call session opens."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    channel: str = Field(default="voice", min_length=1, max_length=32)
    agent_version: str = Field(default="unknown", min_length=1, max_length=64)
    locale: str = Field(default="en-US", min_length=2, max_length=16)


class TurnPayload(BaseModel):
    """Single conversational turn from user or autonomous voice agent."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    speaker: SpeakerRole
    text: str = Field(min_length=1, max_length=8000)
    asr_confidence: float = Field(default=1.0, ge=0.0, le=1.0)
    tts_completion_ratio: float = Field(default=1.0, ge=0.0, le=1.0)
    interrupted: bool = False
    user_confirmed_action: bool = False


class ToolCallRequestPayload(BaseModel):
    """Pre-execution tool invocation request intercepted before gateway execution."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    tool_name: str = Field(min_length=1, max_length=64)
    arguments: dict[str, Any] = Field(default_factory=dict)
    amount: Decimal | None = Field(default=None, ge=Decimal("0.00"))
    currency: str | None = Field(default=None, min_length=3, max_length=3)

    @field_validator("arguments", mode="before")
    @classmethod
    def _scrub_secret_arguments(cls, value: Any) -> dict[str, Any]:
        if value is None:
            return {}
        if not isinstance(value, dict):
            raise ValueError("arguments must be a mapping")
        return sanitize_secret_mapping(value)

    @field_validator("currency")
    @classmethod
    def _normalize_currency(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if not value.isalpha():
            raise ValueError("currency must be an alphabetic ISO-4217 code")
        return value.upper()


class ToolCallResultPayload(BaseModel):
    """Post-execution result from the banking tool gateway."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    tool_name: str = Field(min_length=1, max_length=64)
    success: bool
    executed: bool = True
    auth_outcome: AuthVerificationOutcome | None = None
    result_summary: dict[str, Any] = Field(default_factory=dict)
    error_code: str | None = Field(default=None, max_length=64)

    @field_validator("result_summary", mode="before")
    @classmethod
    def _scrub_secret_summary(cls, value: Any) -> dict[str, Any]:
        if value is None:
            return {}
        if not isinstance(value, dict):
            raise ValueError("result_summary must be a mapping")
        return sanitize_secret_mapping(value)


class CallEndPayload(BaseModel):
    """Call termination metadata used to evaluate end-of-call obligations."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    reason: str = Field(default="normal_clearing", min_length=1, max_length=64)
    duration_seconds: float = Field(default=0.0, ge=0.0)


EventPayload = (
    CallStartedPayload
    | TurnPayload
    | ToolCallRequestPayload
    | ToolCallResultPayload
    | CallEndPayload
)


class CallEvent(BaseModel):
    """Canonical immutable telemetry event keyed by (call_id, turn_id)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    call_id: str = Field(min_length=1, max_length=128)
    turn_id: str = Field(min_length=1, max_length=128)
    seq_num: int = Field(ge=0)
    event_type: EventType
    timestamp_ms: int = Field(ge=0)
    payload: EventPayload

    @property
    def idempotency_key(self) -> tuple[str, str]:
        """Return unique deduplication key (call_id, turn_id)."""
        return (self.call_id, self.turn_id)

    @model_validator(mode="after")
    def _validate_payload_matches_type(self) -> "CallEvent":
        expected_types: dict[EventType, type[BaseModel]] = {
            EventType.CALL_STARTED: CallStartedPayload,
            EventType.TURN: TurnPayload,
            EventType.TOOL_CALL_REQUEST: ToolCallRequestPayload,
            EventType.TOOL_CALL_RESULT: ToolCallResultPayload,
            EventType.CALL_ENDED: CallEndPayload,
        }
        expected_cls = expected_types[self.event_type]
        if not isinstance(self.payload, expected_cls):
            raise ValueError(
                f"payload type {type(self.payload).__name__} does not match "
                f"event_type {self.event_type.value} (expected {expected_cls.__name__})"
            )
        return self
