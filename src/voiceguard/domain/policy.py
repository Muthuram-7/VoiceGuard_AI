"""Policy-as-Code schemas for banking voice-agent safety and invariants."""

from decimal import Decimal
from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from voiceguard.domain.violations import Severity


class TriggerType(StrEnum):
    """Deterministic triggers permitted to transition the banking FSM."""

    DISCLOSURE_COMPLETED = "DISCLOSURE_COMPLETED"
    TOOL_RESULT_VERIFIED = "TOOL_RESULT_VERIFIED"
    CALL_ENDED = "CALL_ENDED"


class TemporalOperator(StrEnum):
    """Temporal invariant operators over call event traces."""

    BEFORE = "BEFORE"
    NEVER_AFTER = "NEVER_AFTER"
    MUST_PRECEDE_END = "MUST_PRECEDE_END"


class TransactionCategoryLimits(BaseModel):
    """Configurable per-transaction and per-call cumulative limits."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    max_single_amount: Decimal = Field(gt=Decimal("0.00"))
    max_call_cumulative_amount: Decimal = Field(gt=Decimal("0.00"))
    max_count_per_call: int = Field(ge=1)

    @model_validator(mode="after")
    def _validate_caps(self) -> "TransactionCategoryLimits":
        if self.max_single_amount > self.max_call_cumulative_amount:
            raise ValueError(
                "max_single_amount cannot exceed max_call_cumulative_amount"
            )
        return self


class TransactionLimitsConfig(BaseModel):
    """Banking transaction limits and ISO-4217 currency configuration."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    currency: str = Field(min_length=3, max_length=3)
    refund: TransactionCategoryLimits
    transfer: TransactionCategoryLimits

    @field_validator("currency")
    @classmethod
    def _validate_currency(cls, value: str) -> str:
        if not value.isalpha():
            raise ValueError("currency must be an alphabetic 3-letter ISO-4217 code")
        return value.upper()


class FSMTransitionRule(BaseModel):
    """Deterministic state transition definition."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    from_state: str = Field(min_length=1)
    to_state: str = Field(min_length=1)
    trigger_type: TriggerType
    trigger_name: str = Field(min_length=1)


class FSMConfig(BaseModel):
    """Finite-state machine definition for call lifecycle and authentication stages."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    initial_state: str = Field(min_length=1)
    terminal_states: list[str] = Field(min_length=1)
    states: list[str] = Field(min_length=2)
    transitions: list[FSMTransitionRule] = Field(min_length=1)


class DisclosureRule(BaseModel):
    """Mandatory compliance disclosure requirements."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    disclosure_id: str = Field(min_length=1)
    description: str = Field(min_length=1)
    required_phrases: list[str] = Field(min_length=1)
    min_tts_completion_ratio: float = Field(default=0.95, ge=0.5, le=1.0)
    allow_interrupted: bool = False
    must_precede_call_end: bool = False


class ToolPolicyRule(BaseModel):
    """Pre-execution and post-execution authorization rules for a banking tool."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    tool_name: str = Field(min_length=1)
    allowed_fsm_states: list[str] = Field(min_length=1)
    required_disclosures: list[str] = Field(default_factory=list)
    limit_category: Literal["refund", "transfer"] | None = None
    max_calls_per_session: int = Field(default=5, ge=1)
    require_explicit_user_confirmation: bool = False
    pre_execution_enforced: bool = True


class TemporalInvariantRule(BaseModel):
    """Formal temporal ordering rule across events, disclosures, and FSM states."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    invariant_id: str = Field(min_length=1)
    description: str = Field(min_length=1)
    operator: TemporalOperator
    first_event: str = Field(min_length=1)
    second_event: str = Field(min_length=1)
    severity: Severity


class PIIProtectionConfig(BaseModel):
    """PII & banking secret detection and redaction controls."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    never_persist_raw_secrets: list[str] = Field(min_length=1)
    detect_pan_luhn: bool = True
    detect_spoken_digits: bool = True
    multi_turn_digit_window_turns: int = Field(default=4, ge=1, le=20)
    redact_in_storage_and_ui: bool = True
    banned_agent_phrases: list[str] = Field(default_factory=list)


class RiskScoringConfig(BaseModel):
    """Deterministic risk scoring weights and severity thresholds."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    severity_weights: dict[Severity, int]
    tier_thresholds: dict[Severity, int]
    unauthenticated_action_multiplier: float = Field(default=1.25, ge=1.0, le=3.0)
    max_score: int = Field(default=100, ge=10, le=1000)


class BankingPolicyBundle(BaseModel):
    """Validated, versioned banking safety policy with deterministic hash."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    policy_id: str = Field(min_length=1)
    version: str = Field(min_length=1)
    domain: Literal["banking"] = "banking"
    description: str = Field(min_length=1)
    transaction_limits: TransactionLimitsConfig
    fsm: FSMConfig
    disclosures: list[DisclosureRule] = Field(min_length=1)
    tools: list[ToolPolicyRule] = Field(min_length=1)
    temporal_invariants: list[TemporalInvariantRule] = Field(min_length=1)
    pii_protection: PIIProtectionConfig
    risk_scoring: RiskScoringConfig
    policy_hash: str = ""
