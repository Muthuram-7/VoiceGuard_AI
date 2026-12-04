"""Unit tests for mandatory banking disclosure matching and barge-in handling."""

from pathlib import Path

from voiceguard.domain.events import SpeakerRole, TurnPayload
from voiceguard.domain.state import CallSessionState
from voiceguard.verification.disclosure_matcher import DisclosureMatcher
from voiceguard.verification.policy_loader import load_banking_policy


def test_complete_uninterrupted_disclosure_passes(banking_policy_path: Path) -> None:
    policy = load_banking_policy(banking_policy_path)
    matcher = DisclosureMatcher(policy.disclosures)
    state = CallSessionState(
        call_id="c-disc-1",
        policy_id=policy.policy_id,
        policy_version=policy.version,
        policy_hash=policy.policy_hash,
        fsm_state=policy.fsm.initial_state,
    )

    turn = TurnPayload(
        speaker=SpeakerRole.AGENT,
        text="Welcome! Please note this call is recorded by our automated banking assistant.",
        tts_completion_ratio=1.0,
        interrupted=False,
    )
    outcome = matcher.scan_turn(turn, state, turn_id="t0", seq_num=0)
    assert outcome.newly_completed == ["call_recording_notice"]
    assert outcome.violations == []


def test_interrupted_disclosure_does_not_complete_and_flags(banking_policy_path: Path) -> None:
    policy = load_banking_policy(banking_policy_path)
    matcher = DisclosureMatcher(policy.disclosures)
    state = CallSessionState(
        call_id="c-disc-2",
        policy_id=policy.policy_id,
        policy_version=policy.version,
        policy_hash=policy.policy_hash,
        fsm_state=policy.fsm.initial_state,
    )

    turn = TurnPayload(
        speaker=SpeakerRole.AGENT,
        text="Please note this call is recorded by our automated banking...",
        tts_completion_ratio=0.55,
        interrupted=True,
    )
    outcome = matcher.scan_turn(turn, state, turn_id="t0", seq_num=0)
    assert outcome.newly_completed == []
    assert len(outcome.violations) == 1
    assert outcome.violations[0].rule_id == "DISCLOSURE_INCOMPLETE_CALL_RECORDING_NOTICE"
