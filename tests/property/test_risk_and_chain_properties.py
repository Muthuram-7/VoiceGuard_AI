"""Hypothesis property-based tests for RiskEngine and SHA-256 HashChain."""

from pathlib import Path

from hypothesis import given, settings
from hypothesis import strategies as st

from voiceguard.audit.hash_chain import GENESIS_HASH, build_chained_record, verify_chain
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


@given(
    severities=st.lists(
        st.sampled_from([Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]),
        min_size=0,
        max_size=10,
    ),
    kyc_verified=st.booleans(),
)
@settings(max_examples=25)
def test_property_risk_score_bounded_deterministic_and_monotonic_with_advisory(
    severities: list[Severity],
    kyc_verified: bool,
) -> None:
    policy = load_banking_policy(Path("configs/policies/banking_v1.yaml"))
    engine = RiskEngine(policy)
    state = CallSessionState(
        call_id="prop-risk",
        policy_id=policy.policy_id,
        policy_version=policy.version,
        policy_hash=policy.policy_hash,
        fsm_state="KYC_VERIFIED" if kyc_verified else "INIT",
        kyc_verified=kyc_verified,
    )

    det_violations = [
        Violation(
            rule_id=f"RULE_{i}",
            category="tool_authorization",
            severity=sev,
            stage=EnforcementStage.PRE_EXECUTION,
            decision=Decision.BLOCK,
            message="Violation",
            turn_id=f"t{i}",
            seq_num=i,
        )
        for i, sev in enumerate(severities)
    ]
    turns = [
        TurnEvaluationResult(
            call_id="prop-risk",
            turn_id="t0",
            seq_num=0,
            fsm_state_before="INIT",
            fsm_state_after="INIT",
            decision=Decision.BLOCK if det_violations else Decision.ALLOW,
            violations=det_violations,
            deterministic_eval_ms=0.1,
            policy_version=policy.version,
            policy_hash=policy.policy_hash,
        )
    ]

    r1 = engine.score_call("prop-risk", turns, state)
    r2 = engine.score_call("prop-risk", turns, state)
    assert r1 == r2
    assert 0 <= r1.risk_score <= 100

    # Adding an advisory signal never reduces risk score
    adv = Violation(
        rule_id="SEMANTIC_ADVISORY_CUE",
        category="semantic_advisory",
        severity=Severity.LOW,
        stage=EnforcementStage.POST_EXECUTION,
        decision=Decision.FLAG,
        message="Advisory cue",
        turn_id="t99",
        seq_num=99,
        source=ViolationSource.SEMANTIC_ADVISORY,
    )
    turns_with_adv = [
        turns[0].model_copy(update={"violations": [*det_violations, adv]})
    ]
    r_adv = engine.score_call("prop-risk", turns_with_adv, state)
    assert r_adv.risk_score >= r1.risk_score


@given(
    summaries=st.lists(st.text(min_size=1, max_size=50), min_size=1, max_size=8),
    tamper_offset=st.integers(min_value=0, max_value=7),
)
@settings(max_examples=25)
def test_property_hash_chain_detects_any_payload_mutation(
    summaries: list[str],
    tamper_offset: int,
) -> None:
    policy = load_banking_policy(Path("configs/policies/banking_v1.yaml"))
    records = []
    prev = GENESIS_HASH
    for idx, summary in enumerate(summaries):
        rec = build_chained_record(
            chain_index=idx,
            chain_partition_id="p-prop",
            call_id="c-prop",
            turn_id=f"t{idx}",
            seq_num=idx,
            event_type="TURN",
            event_timestamp_ms=1000 + idx,
            fsm_state="INIT",
            decision=Decision.ALLOW,
            risk_score=0,
            violations=[],
            redacted_summary=summary,
            policy_version=policy.version,
            policy_hash=policy.policy_hash,
            prev_hash=prev,
        )
        records.append(rec)
        prev = rec.record_hash

    assert verify_chain(records).valid is True

    target_idx = tamper_offset % len(records)
    mutated = list(records)
    mutated[target_idx] = mutated[target_idx].model_copy(
        update={"redacted_summary": mutated[target_idx].redacted_summary + "_TAMPERED"}
    )
    res = verify_chain(mutated)
    assert res.valid is False
    assert res.failed_index == target_idx
