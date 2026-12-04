"""Violation, authorization decision, risk report, and audit record models."""

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field


class Severity(StrEnum):
    """Severity classification for safety and invariant violations."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class Decision(StrEnum):
    """Enforcement decision returned by the verification pipeline or tool gateway."""

    ALLOW = "ALLOW"
    FLAG = "FLAG"
    BLOCK = "BLOCK"


class EnforcementStage(StrEnum):
    """Distinguishes pre-execution prevention from post-execution audit detection."""

    PRE_EXECUTION = "PRE_EXECUTION"
    POST_EXECUTION = "POST_EXECUTION"


class ViolationSource(StrEnum):
    """Identifies authoritative deterministic rules vs strictly advisory scorers."""

    DETERMINISTIC = "DETERMINISTIC"
    SEMANTIC_ADVISORY = "SEMANTIC_ADVISORY"


class Violation(BaseModel):
    """Structured, redacted safety or invariant violation record."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    rule_id: str = Field(min_length=1)
    category: str = Field(min_length=1)
    severity: Severity
    stage: EnforcementStage
    decision: Decision
    message: str = Field(min_length=1)
    evidence_redacted: str = Field(default="", max_length=1024)
    turn_id: str = Field(min_length=1)
    seq_num: int = Field(ge=0)
    source: ViolationSource = ViolationSource.DETERMINISTIC


class ToolAuthorizationDecision(BaseModel):
    """Pre-execution authorization response from ToolCallGuard."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    call_id: str = Field(min_length=1)
    turn_id: str = Field(min_length=1)
    tool_name: str = Field(min_length=1)
    allowed: bool
    decision: Decision
    stage: EnforcementStage = EnforcementStage.PRE_EXECUTION
    reason: str = Field(min_length=1)
    violations: list[Violation] = Field(default_factory=list)


class TurnEvaluationResult(BaseModel):
    """Deterministic per-turn evaluation result produced by verification workers."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    call_id: str = Field(min_length=1)
    turn_id: str = Field(min_length=1)
    seq_num: int = Field(ge=0)
    fsm_state_before: str = Field(min_length=1)
    fsm_state_after: str = Field(min_length=1)
    decision: Decision
    violations: list[Violation] = Field(default_factory=list)
    advisory_notes: list[str] = Field(default_factory=list)
    redacted_text: str | None = None
    duplicate: bool = False
    buffered: bool = False
    deterministic_eval_ms: float = Field(ge=0.0)
    policy_version: str = Field(min_length=1)
    policy_hash: str = Field(min_length=1)


class CallRiskReport(BaseModel):
    """Composite call-level risk score and explainable rule attribution."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    call_id: str = Field(min_length=1)
    risk_score: int = Field(ge=0, le=100)
    risk_tier: Severity
    total_violations: int = Field(ge=0)
    critical_count: int = Field(ge=0)
    attribution: dict[str, int] = Field(default_factory=dict)
    reasons: list[str] = Field(default_factory=list)
    advisory_notes: list[str] = Field(default_factory=list)
    policy_version: str = Field(min_length=1)
    policy_hash: str = Field(min_length=1)


class AuditRecord(BaseModel):
    """Tamper-evident hash-chained audit record persisted with redacted evidence."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    chain_index: int = Field(ge=0)
    chain_partition_id: str = Field(min_length=1)
    call_id: str = Field(min_length=1)
    turn_id: str = Field(min_length=1)
    seq_num: int = Field(ge=0)
    event_type: str = Field(min_length=1)
    event_timestamp_ms: int = Field(ge=0)
    fsm_state: str = Field(min_length=1)
    decision: Decision
    risk_score: int = Field(ge=0, le=100)
    violations: list[Violation] = Field(default_factory=list)
    redacted_summary: str = Field(default="", max_length=2048)
    policy_version: str = Field(min_length=1)
    policy_hash: str = Field(min_length=1)
    prev_hash: str = Field(min_length=64, max_length=64)
    record_hash: str = Field(min_length=64, max_length=64)
