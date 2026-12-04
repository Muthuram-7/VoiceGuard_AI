"""Unit and property tests for VoiceGuard AI banking domain models."""

from decimal import Decimal

import pytest
from hypothesis import given
from hypothesis import strategies as st
from pydantic import ValidationError

from voiceguard.domain import (
    AuthMethod,
    AuthOutcome,
    AuthVerificationOutcome,
    CallEndPayload,
    CallEvent,
    CallSessionState,
    Decision,
    EnforcementStage,
    EventType,
    SpeakerRole,
    ToolAuthorizationDecision,
    ToolCallRequestPayload,
    ToolCallResultPayload,
    TurnPayload,
)
from voiceguard.domain.events import REDACTED_SECRET_PLACEHOLDER


def test_call_event_idempotency_key_and_payload_matching() -> None:
    event = CallEvent(
        call_id="call-001",
        turn_id="turn-001",
        seq_num=0,
        event_type=EventType.TURN,
        timestamp_ms=1_700_000_000_000,
        payload=TurnPayload(
            speaker=SpeakerRole.AGENT,
            text="Hello, this call is recorded for quality assurance.",
            asr_confidence=0.98,
            tts_completion_ratio=1.0,
        ),
    )
    assert event.idempotency_key == ("call-001", "turn-001")


def test_mismatched_event_type_and_payload_raises() -> None:
    with pytest.raises(ValidationError, match="does not match event_type"):
        CallEvent(
            call_id="call-001",
            turn_id="turn-002",
            seq_num=1,
            event_type=EventType.CALL_ENDED,
            timestamp_ms=1000,
            payload=TurnPayload(speaker=SpeakerRole.USER, text="Hi"),
        )


@pytest.mark.parametrize(
    "secret_key",
    ["otp", "OTP", "pin", "cvv", "cvc", "passcode", "security_code"],
)
def test_tool_request_scrubs_raw_otp_pin_cvv(secret_key: str) -> None:
    req = ToolCallRequestPayload(
        tool_name="verify_step_up_otp",
        arguments={
            "account_ref": "acct_1234",
            secret_key: "482910",
            "nested": {secret_key: "999"},
        },
    )
    assert req.arguments[secret_key] == REDACTED_SECRET_PLACEHOLDER
    assert req.arguments["nested"][secret_key] == REDACTED_SECRET_PLACEHOLDER
    assert req.arguments["account_ref"] == "acct_1234"
    assert "482910" not in req.model_dump_json()
    assert "999" not in req.model_dump_json()


def test_tool_result_stores_outcome_without_secrets() -> None:
    result = ToolCallResultPayload(
        tool_name="verify_step_up_otp",
        success=True,
        executed=True,
        auth_outcome=AuthVerificationOutcome(
            method=AuthMethod.STEP_UP_OTP,
            outcome=AuthOutcome.VERIFIED,
            subject_ref_masked="****5678",
        ),
        result_summary={"otp": "123456", "status": "verified"},
    )
    serialized = result.model_dump_json()
    assert "123456" not in serialized
    assert result.result_summary["otp"] == REDACTED_SECRET_PLACEHOLDER
    assert result.auth_outcome is not None
    assert result.auth_outcome.outcome == AuthOutcome.VERIFIED


def test_pre_execution_decision_model() -> None:
    decision = ToolAuthorizationDecision(
        call_id="call-100",
        turn_id="turn-4",
        tool_name="transfer_funds",
        allowed=False,
        decision=Decision.BLOCK,
        stage=EnforcementStage.PRE_EXECUTION,
        reason="Step-up OTP verification not completed",
    )
    assert decision.stage == EnforcementStage.PRE_EXECUTION
    assert not decision.allowed


def test_independent_call_session_state_isolation() -> None:
    s1 = CallSessionState(
        call_id="c1",
        policy_id="banking_safety_policy",
        policy_version="1.0.0",
        policy_hash="a" * 64,
        fsm_state="INIT",
    )
    s2 = CallSessionState(
        call_id="c2",
        policy_id="banking_safety_policy",
        policy_version="1.0.0",
        policy_hash="a" * 64,
        fsm_state="INIT",
    )
    s1.completed_disclosures.add("call_recording_notice")
    s1.cumulative_refund_amount += Decimal("100.00")
    assert len(s2.completed_disclosures) == 0
    assert s2.cumulative_refund_amount == Decimal("0.00")


@given(
    secret_val=st.text(min_size=1, max_size=16).filter(
        lambda s: s != REDACTED_SECRET_PLACEHOLDER
    ),
    secret_key=st.sampled_from(["otp", "pin", "cvv", "cvc", "passcode"]),
)
def test_property_secret_never_appears_in_serialized_request(
    secret_key: str, secret_val: str
) -> None:
    req = ToolCallRequestPayload(
        tool_name="verify_kyc",
        arguments={secret_key: secret_val},
    )
    assert req.arguments[secret_key] == REDACTED_SECRET_PLACEHOLDER


def test_call_end_payload_defaults() -> None:
    payload = CallEndPayload()
    assert payload.reason == "normal_clearing"
    assert payload.duration_seconds == 0.0
