"""Independent per-call session state for deterministic verification."""

from decimal import Decimal

from pydantic import BaseModel, ConfigDict, Field

from voiceguard.domain.events import AuthVerificationOutcome, CallEvent


class CallSessionState(BaseModel):
    """Isolated runtime verification state for a single banking call_id."""

    model_config = ConfigDict(extra="forbid")

    call_id: str = Field(min_length=1)
    policy_id: str = Field(min_length=1)
    policy_version: str = Field(min_length=1)
    policy_hash: str = Field(min_length=1)

    fsm_state: str
    kyc_verified: bool = False
    step_up_verified: bool = False
    user_confirmed_latest_action: bool = False

    completed_disclosures: set[str] = Field(default_factory=set)
    cumulative_refund_amount: Decimal = Decimal("0.00")
    cumulative_transfer_amount: Decimal = Decimal("0.00")
    refund_count: int = 0
    transfer_count: int = 0

    tool_call_counts: dict[str, int] = Field(default_factory=dict)
    pending_tool_amounts: dict[str, Decimal] = Field(default_factory=dict)
    executed_tools: list[str] = Field(default_factory=list)
    auth_outcomes: list[AuthVerificationOutcome] = Field(default_factory=list)

    seen_turn_ids: set[str] = Field(default_factory=set)
    expected_seq: int = 0
    last_event_timestamp_ms: int = 0
    buffered_events: dict[int, CallEvent] = Field(default_factory=dict)
    event_first_seen_seq: dict[str, int] = Field(default_factory=dict)
    recent_digit_window: list[str] = Field(default_factory=list)

    reached_states_history: list[str] = Field(default_factory=list)
    call_ended: bool = False
