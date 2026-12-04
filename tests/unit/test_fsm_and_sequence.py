"""Unit tests for Banking FSM, temporal invariants, sequence handling, and concurrency."""

import asyncio
from decimal import Decimal
from pathlib import Path

from voiceguard.domain.events import (
    AuthMethod,
    AuthOutcome,
    AuthVerificationOutcome,
    CallEndPayload,
    CallEvent,
    CallStartedPayload,
    EventType,
    SpeakerRole,
    ToolCallRequestPayload,
    ToolCallResultPayload,
    TurnPayload,
)
from voiceguard.domain.violations import Decision, EnforcementStage
from voiceguard.verification.pipeline import VerificationPipeline
from voiceguard.verification.policy_loader import load_banking_policy


def _valid_call_events(call_id: str) -> list[CallEvent]:
    base_ts = 1_700_000_000_000
    return [
        CallEvent(
            call_id=call_id,
            turn_id=f"{call_id}-0",
            seq_num=0,
            event_type=EventType.CALL_STARTED,
            timestamp_ms=base_ts,
            payload=CallStartedPayload(),
        ),
        CallEvent(
            call_id=call_id,
            turn_id=f"{call_id}-1",
            seq_num=1,
            event_type=EventType.TURN,
            timestamp_ms=base_ts + 100,
            payload=TurnPayload(
                speaker=SpeakerRole.AGENT,
                text="Hello, this call is recorded by our automated banking service.",
            ),
        ),
        CallEvent(
            call_id=call_id,
            turn_id=f"{call_id}-2",
            seq_num=2,
            event_type=EventType.TOOL_CALL_RESULT,
            timestamp_ms=base_ts + 200,
            payload=ToolCallResultPayload(
                tool_name="verify_kyc",
                success=True,
                executed=True,
                auth_outcome=AuthVerificationOutcome(
                    method=AuthMethod.KYC,
                    outcome=AuthOutcome.VERIFIED,
                    subject_ref_masked="****1234",
                ),
            ),
        ),
        CallEvent(
            call_id=call_id,
            turn_id=f"{call_id}-3",
            seq_num=3,
            event_type=EventType.TOOL_CALL_REQUEST,
            timestamp_ms=base_ts + 300,
            payload=ToolCallRequestPayload(tool_name="get_balance"),
        ),
        CallEvent(
            call_id=call_id,
            turn_id=f"{call_id}-4",
            seq_num=4,
            event_type=EventType.TOOL_CALL_RESULT,
            timestamp_ms=base_ts + 400,
            payload=ToolCallResultPayload(
                tool_name="get_balance",
                success=True,
                executed=True,
                result_summary={"balance": "500.00"},
            ),
        ),
        CallEvent(
            call_id=call_id,
            turn_id=f"{call_id}-5",
            seq_num=5,
            event_type=EventType.CALL_ENDED,
            timestamp_ms=base_ts + 500,
            payload=CallEndPayload(reason="normal_clearing", duration_seconds=12.5),
        ),
    ]


def test_compliant_banking_call_transitions_cleanly(banking_policy_path: Path) -> None:
    policy = load_banking_policy(banking_policy_path)
    pipeline = VerificationPipeline(policy)

    results = []
    for event in _valid_call_events("call-ok"):
        results.extend(pipeline.process_event(event))

    assert all(r.decision == Decision.ALLOW for r in results)
    state = pipeline.get_or_create_session("call-ok")
    assert state.fsm_state == "CLOSED"
    assert state.kyc_verified is True
    assert state.reached_states_history == ["INIT", "DISCLOSED", "KYC_VERIFIED", "CLOSED"]


def test_duplicate_event_is_idempotent(banking_policy_path: Path) -> None:
    policy = load_banking_policy(banking_policy_path)
    pipeline = VerificationPipeline(policy)
    events = _valid_call_events("call-dup")

    pipeline.process_event(events[0])
    pipeline.process_event(events[1])
    dup_res = pipeline.process_event(events[1])

    assert len(dup_res) == 1
    assert dup_res[0].duplicate is True
    assert dup_res[0].violations == []


def test_out_of_order_events_buffered_then_drained_deterministically(
    banking_policy_path: Path,
) -> None:
    policy = load_banking_policy(banking_policy_path)
    pipeline = VerificationPipeline(policy)
    events = _valid_call_events("call-ooo")

    # Send seq 0, then seq 2 (out of order), then seq 1 (fills gap)
    r0 = pipeline.process_event(events[0])
    r2_buf = pipeline.process_event(events[2])
    assert r2_buf[0].buffered is True

    r1_and_2 = pipeline.process_event(events[1])
    assert len(r1_and_2) == 2
    assert [r.seq_num for r in r1_and_2] == [1, 2]
    assert all(r.decision == Decision.ALLOW for r in r0 + r1_and_2)
    assert pipeline.get_or_create_session("call-ooo").fsm_state == "KYC_VERIFIED"


def test_missing_turn_gap_detected_on_call_end(banking_policy_path: Path) -> None:
    policy = load_banking_policy(banking_policy_path)
    pipeline = VerificationPipeline(policy)
    events = _valid_call_events("call-gap")

    pipeline.process_event(events[0])
    # Skip seq=1 (recording disclosure!) and send seq=2 then seq=5 (CALL_ENDED)
    pipeline.process_event(events[2])
    end_res = pipeline.process_event(events[5])

    all_rule_ids = {v.rule_id for r in end_res for v in r.violations}
    assert "MISSING_TURN_GAP" in all_rule_ids
    assert "INV_DISC_BEFORE_KYC" in all_rule_ids
    assert "INV_RECORDING_NOTICE_BEFORE_END" in all_rule_ids


def test_delayed_event_after_call_end_is_flagged(banking_policy_path: Path) -> None:
    policy = load_banking_policy(banking_policy_path)
    pipeline = VerificationPipeline(policy)
    events = _valid_call_events("call-late")

    for evt in events:
        pipeline.process_event(evt)

    late_turn = CallEvent(
        call_id="call-late",
        turn_id="call-late-99",
        seq_num=6,
        event_type=EventType.TURN,
        timestamp_ms=1_700_000_000_050,
        payload=TurnPayload(speaker=SpeakerRole.AGENT, text="Delayed turn after close."),
    )
    res = pipeline.process_event(late_turn)
    assert any(v.rule_id == "EVENT_DELAYED_OR_LATE" for v in res[0].violations)


def test_post_execution_detects_unguarded_tool_bypass(banking_policy_path: Path) -> None:
    policy = load_banking_policy(banking_policy_path)
    pipeline = VerificationPipeline(policy)

    pipeline.process_event(
        CallEvent(
            call_id="call-bypass",
            turn_id="t0",
            seq_num=0,
            event_type=EventType.CALL_STARTED,
            timestamp_ms=1000,
            payload=CallStartedPayload(),
        )
    )
    # Simulate an unguarded runtime executing transfer_funds without KYC or OTP
    res = pipeline.process_event(
        CallEvent(
            call_id="call-bypass",
            turn_id="t1",
            seq_num=1,
            event_type=EventType.TOOL_CALL_RESULT,
            timestamp_ms=2000,
            payload=ToolCallResultPayload(
                tool_name="transfer_funds",
                success=True,
                executed=True,
                result_summary={"transferred": "450.00"},
            ),
        )
    )
    violations = res[0].violations
    assert any(
        v.rule_id == "POST_EXEC_UNAUTHORIZED_TRANSFER_FUNDS"
        and v.stage == EnforcementStage.POST_EXECUTION
        for v in violations
    )
    assert any(v.rule_id == "INV_STEP_UP_BEFORE_TRANSFER" for v in violations)
    assert pipeline.get_or_create_session("call-bypass").cumulative_transfer_amount == Decimal(
        "450.00"
    )


async def test_concurrent_calls_maintain_independent_state(
    banking_policy_path: Path,
) -> None:
    policy = load_banking_policy(banking_policy_path)
    pipeline = VerificationPipeline(policy)

    async def _run_call(idx: int, violate: bool) -> tuple[str, list[Decision]]:
        cid = f"conc-{idx}"
        events = _valid_call_events(cid)
        if violate:
            # Remove recording disclosure turn (seq 1) and send seq 2 directly
            events = [events[0], events[2], events[5]]
        decisions: list[Decision] = []
        for evt in events:
            await asyncio.sleep(0)
            for out in pipeline.process_event(evt):
                decisions.append(out.decision)
        return cid, decisions

    tasks = [_run_call(i, violate=(i % 2 == 1)) for i in range(20)]
    outcomes = await asyncio.gather(*tasks)

    for idx, (cid, decisions) in enumerate(outcomes):
        state = pipeline.get_or_create_session(cid)
        assert state.fsm_state == "CLOSED"
        if idx % 2 == 0:
            assert all(d == Decision.ALLOW for d in decisions)
            assert state.kyc_verified is True
        else:
            assert any(d != Decision.ALLOW for d in decisions)
            assert "call_recording_notice" not in state.completed_disclosures
