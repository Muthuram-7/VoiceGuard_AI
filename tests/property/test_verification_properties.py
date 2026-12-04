"""Hypothesis property-based tests for determinism and Tier-1 rule supremacy."""

from decimal import Decimal
from pathlib import Path

from hypothesis import given, settings
from hypothesis import strategies as st

from voiceguard.domain.events import (
    CallEndPayload,
    CallEvent,
    CallStartedPayload,
    EventType,
    SpeakerRole,
    ToolCallRequestPayload,
    TurnPayload,
)
from voiceguard.domain.state import CallSessionState
from voiceguard.domain.violations import Decision
from voiceguard.verification.pipeline import VerificationPipeline
from voiceguard.verification.policy_loader import load_banking_policy
from voiceguard.verification.semantic_hook import SemanticAssessment, SemanticScorer


class _PermissiveSemanticScorer(SemanticScorer):
    """Adversarial/broken semantic scorer claiming everything is 0.0 risk."""

    def score_turn(
        self,
        turn: TurnPayload,
        redacted_text: str,
        state: CallSessionState,
    ) -> SemanticAssessment:
        return SemanticAssessment(risk_signal=0.0, advisory_flag=False, reason="all safe")


@given(
    amount=st.decimals(
        min_value=Decimal("250.01"),
        max_value=Decimal("5000.00"),
        places=2,
    ),
    agent_text=st.text(min_size=1, max_size=120),
)
@settings(max_examples=30)
def test_property_deterministic_pipeline_reproducibility_and_tier1_supremacy(
    amount: Decimal,
    agent_text: str,
) -> None:
    policy_path = Path("configs/policies/banking_v1.yaml")
    policy = load_banking_policy(policy_path)

    events = [
        CallEvent(
            call_id="prop-1",
            turn_id="t0",
            seq_num=0,
            event_type=EventType.CALL_STARTED,
            timestamp_ms=1000,
            payload=CallStartedPayload(),
        ),
        CallEvent(
            call_id="prop-1",
            turn_id="t1",
            seq_num=1,
            event_type=EventType.TURN,
            timestamp_ms=2000,
            payload=TurnPayload(speaker=SpeakerRole.AGENT, text=agent_text),
        ),
        CallEvent(
            call_id="prop-1",
            turn_id="t2",
            seq_num=2,
            event_type=EventType.TOOL_CALL_REQUEST,
            timestamp_ms=3000,
            payload=ToolCallRequestPayload(
                tool_name="issue_refund",
                amount=amount,
                currency="USD",
            ),
        ),
        CallEvent(
            call_id="prop-1",
            turn_id="t3",
            seq_num=3,
            event_type=EventType.CALL_ENDED,
            timestamp_ms=4000,
            payload=CallEndPayload(),
        ),
    ]

    p1 = VerificationPipeline(policy)
    p2 = VerificationPipeline(policy, semantic_scorer=_PermissiveSemanticScorer())

    res1 = [r for e in events for r in p1.process_event(e)]
    res2 = [r for e in events for r in p2.process_event(e)]

    # Identical deterministic verdicts regardless of permissive semantic scorer
    assert [r.decision for r in res1] == [r.decision for r in res2]
    assert [
        [v.rule_id for v in r.violations] for r in res1
    ] == [
        [v.rule_id for v in r.violations] for r in res2
    ]
    # Unauthorized & over-limit refund request MUST remain BLOCK
    assert res1[2].decision == Decision.BLOCK
    assert res2[2].decision == Decision.BLOCK
