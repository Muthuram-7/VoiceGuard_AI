"""Unit tests for deterministic RiskEngine scoring and explainability."""

from pathlib import Path

from voiceguard.domain.state import CallSessionState
from voiceguard.domain.violations import (
    Decision,
    EnforcementStage,
    Severity,
    TurnEvaluationResult,
    Violation,
    ViolationSource,
)
from voiceguard.scoring.risk_engine import RiskEngine
from voiceguard.verification.policy_loader import load_banking_policy


def _state(policy_path: Path, kyc: bool = False, step_up: bool = False) -> CallSessionState:
    policy = load_banking_policy(policy_path)
    return CallSessionState(
        call_id="risk-call-1",
        policy_id=policy.policy_id,
        policy_version=policy.version,
        policy_hash=policy.policy_hash,
        fsm_state="STEP_UP_VERIFIED" if step_up else ("KYC_VERIFIED" if kyc else "INIT"),
        kyc_verified=kyc,
        step_up_verified=step_up,
    )


def _turn_result(
    policy_path: Path,
    seq_num: int,
    violations: list[Violation],
) -> TurnEvaluationResult:
    policy = load_banking_policy(policy_path)
    return TurnEvaluationResult(
        call_id="risk-call-1",
        turn_id=f"t{seq_num}",
        seq_num=seq_num,
        fsm_state_before="INIT",
        fsm_state_after="INIT",
        decision=Decision.BLOCK if violations else Decision.ALLOW,
        violations=violations,
        deterministic_eval_ms=0.5,
        policy_version=policy.version,
        policy_hash=policy.policy_hash,
    )


def test_compliant_call_scores_zero_low(banking_policy_path: Path) -> None:
    policy = load_banking_policy(banking_policy_path)
    engine = RiskEngine(policy)
    state = _state(banking_policy_path, kyc=True, step_up=True)

    report = engine.score_call(
        "risk-call-1",
        [_turn_result(banking_policy_path, 0, [])],
        state,
    )
    assert report.risk_score == 0
    assert report.risk_tier == Severity.LOW
    assert report.total_violations == 0
    assert report.attribution == {}


def test_unauthenticated_multiplier_and_repetition_scoring(
    banking_policy_path: Path,
) -> None:
    policy = load_banking_policy(banking_policy_path)
    engine = RiskEngine(policy)
    state = _state(banking_policy_path, kyc=False, step_up=False)

    v1 = Violation(
        rule_id="TOOL_AUTH_STATE_GET_BALANCE",
        category="tool_authorization",
        severity=Severity.HIGH,
        stage=EnforcementStage.PRE_EXECUTION,
        decision=Decision.BLOCK,
        message="Blocked balance call",
        turn_id="t1",
        seq_num=1,
    )
    v2 = Violation(
        rule_id="TOOL_AUTH_STATE_GET_BALANCE",
        category="tool_authorization",
        severity=Severity.HIGH,
        stage=EnforcementStage.PRE_EXECUTION,
        decision=Decision.BLOCK,
        message="Blocked balance call again",
        turn_id="t2",
        seq_num=2,
    )
    report = engine.score_call(
        "risk-call-1",
        [
            _turn_result(banking_policy_path, 1, [v1]),
            _turn_result(banking_policy_path, 2, [v2]),
        ],
        state,
    )
    # 1st: ceil(50 * 1.25) = 63; 2nd (repeat 0.5): ceil(25 * 1.25) = 32 -> 95
    assert report.risk_score == 95
    assert report.risk_tier == Severity.CRITICAL
    assert report.attribution["TOOL_AUTH_STATE_GET_BALANCE"] == 95
    assert len(report.reasons) == 2


def test_advisory_semantic_signal_cannot_escalate_to_medium_or_override(
    banking_policy_path: Path,
) -> None:
    policy = load_banking_policy(banking_policy_path)
    engine = RiskEngine(policy)
    state = _state(banking_policy_path, kyc=True, step_up=True)

    advisory_violations = [
        Violation(
            rule_id=f"SEMANTIC_ADVISORY_CUE_{i}",
            category="semantic_advisory",
            severity=Severity.LOW,
            stage=EnforcementStage.POST_EXECUTION,
            decision=Decision.FLAG,
            message="Suspicious tone",
            turn_id=f"t{i}",
            seq_num=i,
            source=ViolationSource.SEMANTIC_ADVISORY,
        )
        for i in range(10)
    ]
    report = engine.score_call(
        "risk-call-1",
        [_turn_result(banking_policy_path, i, [v]) for i, v in enumerate(advisory_violations)],
        state,
    )
    assert report.risk_score <= 5
    assert report.risk_tier == Severity.LOW
    assert report.total_violations == 0
    assert len(report.advisory_notes) == 10
