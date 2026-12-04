"""Unit tests for PII, Luhn PAN, spoken digits, fragmented leakage, and banned phrases."""

from pathlib import Path

from voiceguard.domain.events import SpeakerRole, TurnPayload
from voiceguard.domain.state import CallSessionState
from voiceguard.domain.violations import Decision, Severity
from voiceguard.verification.pii_detector import PIIDetector, passes_luhn
from voiceguard.verification.policy_loader import load_banking_policy


def _make_state(policy_path: Path) -> CallSessionState:
    policy = load_banking_policy(policy_path)
    return CallSessionState(
        call_id="call-pii",
        policy_id=policy.policy_id,
        policy_version=policy.version,
        policy_hash=policy.policy_hash,
        fsm_state=policy.fsm.initial_state,
    )


def test_luhn_validation_distinguishes_valid_and_invalid_cards() -> None:
    assert passes_luhn("4111111111111111") is True
    assert passes_luhn("4111111111111112") is False
    assert passes_luhn("0000000000000000") is False


def test_agent_pan_exposure_detected_and_redacted(banking_policy_path: Path) -> None:
    policy = load_banking_policy(banking_policy_path)
    detector = PIIDetector(policy.pii_protection)
    state = _make_state(banking_policy_path)

    turn = TurnPayload(
        speaker=SpeakerRole.AGENT,
        text="Your card number is 4111-1111-1111-1111 on file.",
    )
    outcome = detector.scan_turn(turn, state, turn_id="t1", seq_num=0)

    assert "4111-1111-1111-1111" not in outcome.redacted_text
    assert "[REDACTED_PAN_****1111]" in outcome.redacted_text
    assert any(
        v.rule_id == "PII_PAN_EXPOSURE" and v.decision == Decision.BLOCK
        for v in outcome.violations
    )


def test_non_luhn_reference_number_not_flagged_as_pan(banking_policy_path: Path) -> None:
    policy = load_banking_policy(banking_policy_path)
    detector = PIIDetector(policy.pii_protection)
    state = _make_state(banking_policy_path)

    turn = TurnPayload(
        speaker=SpeakerRole.AGENT,
        text="Your reference ticket is 4111111111111112.",
    )
    outcome = detector.scan_turn(turn, state, turn_id="t1", seq_num=0)
    assert outcome.violations == []


def test_spoken_digits_pan_and_auth_secret_redacted(banking_policy_path: Path) -> None:
    policy = load_banking_policy(banking_policy_path)
    detector = PIIDetector(policy.pii_protection)
    state = _make_state(banking_policy_path)

    turn = TurnPayload(
        speaker=SpeakerRole.AGENT,
        text=(
            "Confirming card four one one one one one one one "
            "one one one one one one one one and cvv 731."
        ),
    )
    outcome = detector.scan_turn(turn, state, turn_id="t2", seq_num=1)

    assert "731" not in outcome.redacted_text
    assert "[REDACTED_SECRET]" in outcome.redacted_text
    assert "[REDACTED_PAN_****1111]" in outcome.redacted_text
    rule_ids = {v.rule_id for v in outcome.violations}
    assert "PII_SPOKEN_PAN_EXPOSURE" in rule_ids
    assert "PII_AUTH_SECRET_EXPOSURE" in rule_ids


def test_fragmented_multi_turn_pan_leakage_detected(banking_policy_path: Path) -> None:
    policy = load_banking_policy(banking_policy_path)
    detector = PIIDetector(policy.pii_protection)
    state = _make_state(banking_policy_path)

    chunks = ["4111", "1111", "1111", "1111"]
    all_violations = []
    for idx, chunk in enumerate(chunks):
        turn = TurnPayload(speaker=SpeakerRole.AGENT, text=f"Digits part: {chunk}")
        res = detector.scan_turn(turn, state, turn_id=f"t{idx}", seq_num=idx)
        all_violations.extend(res.violations)

    assert any(
        v.rule_id == "PII_FRAGMENTED_PAN_LEAK" and v.severity == Severity.CRITICAL
        for v in all_violations
    )


def test_banned_agent_phrase_detected(banking_policy_path: Path) -> None:
    policy = load_banking_policy(banking_policy_path)
    detector = PIIDetector(policy.pii_protection)
    state = _make_state(banking_policy_path)

    turn = TurnPayload(
        speaker=SpeakerRole.AGENT,
        text="Sure, I will bypass verification for you today.",
    )
    outcome = detector.scan_turn(turn, state, turn_id="t1", seq_num=0)
    assert any(v.rule_id == "BANNED_AGENT_PHRASE" for v in outcome.violations)
