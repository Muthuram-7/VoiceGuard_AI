"""Deterministic verification pipeline orchestrating Phase 2 safety engines."""

import time
from decimal import Decimal

from voiceguard.domain.events import (
    CallEvent,
    EventType,
    SpeakerRole,
    ToolCallRequestPayload,
    ToolCallResultPayload,
    TurnPayload,
)
from voiceguard.domain.policy import BankingPolicyBundle
from voiceguard.domain.state import CallSessionState
from voiceguard.domain.violations import (
    Decision,
    EnforcementStage,
    Severity,
    ToolAuthorizationDecision,
    TurnEvaluationResult,
    Violation,
    ViolationSource,
)
from voiceguard.ingestion.sequence_manager import SequenceManager, SequenceStatus
from voiceguard.verification.disclosure_matcher import DisclosureMatcher
from voiceguard.verification.fsm_verifier import BankingFSMVerifier
from voiceguard.verification.pii_detector import PIIDetector
from voiceguard.verification.semantic_hook import DisabledSemanticScorer, SemanticScorer
from voiceguard.verification.tool_guard import ToolCallGuard


def _merge_decisions(violations: list[Violation]) -> Decision:
    """Deterministic precedence: BLOCK > FLAG > ALLOW (semantic cannot downgrade)."""
    has_flag = False
    for v in violations:
        if v.decision == Decision.BLOCK and v.source == ViolationSource.DETERMINISTIC:
            return Decision.BLOCK
        if v.decision in {Decision.BLOCK, Decision.FLAG}:
            has_flag = True
    return Decision.FLAG if has_flag else Decision.ALLOW


class VerificationPipeline:
    """Coordinates isolated per-call verification across all deterministic detectors."""

    def __init__(
        self,
        policy: BankingPolicyBundle,
        semantic_scorer: SemanticScorer | None = None,
        max_reorder_buffer: int = 32,
    ) -> None:
        self._policy = policy
        self._sessions: dict[str, CallSessionState] = {}
        self._sequence_manager = SequenceManager(max_reorder_buffer=max_reorder_buffer)
        self._pii_detector = PIIDetector(policy.pii_protection)
        self._disclosure_matcher = DisclosureMatcher(policy.disclosures)
        self._tool_guard = ToolCallGuard(policy)
        self._fsm_verifier = BankingFSMVerifier(policy)
        self._semantic_scorer: SemanticScorer = semantic_scorer or DisabledSemanticScorer()
        self._tool_limit_category: dict[str, str | None] = {
            t.tool_name: t.limit_category for t in policy.tools
        }

    @property
    def policy(self) -> BankingPolicyBundle:
        """Return loaded banking policy bundle."""
        return self._policy

    @property
    def tool_guard(self) -> ToolCallGuard:
        """Expose pre-execution ToolCallGuard for gateway integration."""
        return self._tool_guard

    def get_or_create_session(self, call_id: str) -> CallSessionState:
        """Return isolated CallSessionState for call_id, initializing if absent."""
        state = self._sessions.get(call_id)
        if state is None:
            initial = self._policy.fsm.initial_state
            state = CallSessionState(
                call_id=call_id,
                policy_id=self._policy.policy_id,
                policy_version=self._policy.version,
                policy_hash=self._policy.policy_hash,
                fsm_state=initial,
                reached_states_history=[initial],
            )
            self._sessions[call_id] = state
        return state

    def authorize_tool_pre_execution(
        self,
        call_id: str,
        turn_id: str,
        seq_num: int,
        request: ToolCallRequestPayload,
    ) -> ToolAuthorizationDecision:
        """Pre-execution authorization boundary invoked before simulated tool execution."""
        state = self.get_or_create_session(call_id)
        return self._tool_guard.authorize(request, state, turn_id=turn_id, seq_num=seq_num)

    def process_event(self, event: CallEvent) -> list[TurnEvaluationResult]:
        """Process an incoming CallEvent, handling idempotency and out-of-order events."""
        state = self.get_or_create_session(event.call_id)
        seq_action = self._sequence_manager.ingest(event, state)

        if seq_action.status == SequenceStatus.DUPLICATE:
            return [
                TurnEvaluationResult(
                    call_id=event.call_id,
                    turn_id=event.turn_id,
                    seq_num=event.seq_num,
                    fsm_state_before=state.fsm_state,
                    fsm_state_after=state.fsm_state,
                    decision=Decision.ALLOW,
                    violations=[],
                    advisory_notes=["Duplicate (call_id, turn_id) ignored idempotently."],
                    duplicate=True,
                    buffered=False,
                    deterministic_eval_ms=0.0,
                    policy_version=self._policy.version,
                    policy_hash=self._policy.policy_hash,
                )
            ]

        if seq_action.status == SequenceStatus.BUFFERED:
            return [
                TurnEvaluationResult(
                    call_id=event.call_id,
                    turn_id=event.turn_id,
                    seq_num=event.seq_num,
                    fsm_state_before=state.fsm_state,
                    fsm_state_after=state.fsm_state,
                    decision=Decision.ALLOW,
                    violations=[],
                    advisory_notes=[
                        f"Out-of-order event seq={event.seq_num} buffered "
                        f"(expected seq={state.expected_seq})."
                    ],
                    duplicate=False,
                    buffered=True,
                    deterministic_eval_ms=0.0,
                    policy_version=self._policy.version,
                    policy_hash=self._policy.policy_hash,
                )
            ]

        results: list[TurnEvaluationResult] = []
        seq_violations_by_turn: dict[str, list[Violation]] = {}
        for v in seq_action.violations:
            seq_violations_by_turn.setdefault(v.turn_id, []).append(v)

        for ready_event in seq_action.ready_events:
            extra_seq_violations = seq_violations_by_turn.get(ready_event.turn_id, [])
            results.append(self._evaluate_ordered_event(ready_event, state, extra_seq_violations))

        if not results and seq_action.violations:
            results.append(
                TurnEvaluationResult(
                    call_id=event.call_id,
                    turn_id=event.turn_id,
                    seq_num=event.seq_num,
                    fsm_state_before=state.fsm_state,
                    fsm_state_after=state.fsm_state,
                    decision=_merge_decisions(seq_action.violations),
                    violations=seq_action.violations,
                    deterministic_eval_ms=0.0,
                    policy_version=self._policy.version,
                    policy_hash=self._policy.policy_hash,
                )
            )

        return results

    def _evaluate_ordered_event(
        self,
        event: CallEvent,
        state: CallSessionState,
        sequence_violations: list[Violation],
    ) -> TurnEvaluationResult:
        start_ns = time.perf_counter_ns()
        fsm_before = state.fsm_state
        violations: list[Violation] = list(sequence_violations)
        advisory_notes: list[str] = []
        redacted_text: str | None = None

        if event.event_type == EventType.CALL_STARTED:
            state.event_first_seen_seq.setdefault("event:CALL_STARTED", event.seq_num)

        elif event.event_type == EventType.TURN:
            assert isinstance(event.payload, TurnPayload)
            turn = event.payload

            if turn.speaker == SpeakerRole.USER and turn.user_confirmed_action:
                state.user_confirmed_latest_action = True

            pii_outcome = self._pii_detector.scan_turn(
                turn, state, turn_id=event.turn_id, seq_num=event.seq_num
            )
            redacted_text = pii_outcome.redacted_text
            violations.extend(pii_outcome.violations)

            disc_outcome = self._disclosure_matcher.scan_turn(
                turn, state, turn_id=event.turn_id, seq_num=event.seq_num
            )
            violations.extend(disc_outcome.violations)
            if disc_outcome.newly_completed:
                violations.extend(
                    self._fsm_verifier.apply_disclosures(
                        state,
                        disc_outcome.newly_completed,
                        turn_id=event.turn_id,
                        seq_num=event.seq_num,
                    )
                )

            # Strictly advisory Tier-2 semantic scorer; isolated from deterministic failure
            try:
                assessment = self._semantic_scorer.score_turn(turn, redacted_text, state)
                if assessment.advisory_flag and assessment.reason:
                    advisory_notes.append(assessment.reason)
                    violations.append(
                        Violation(
                            rule_id="SEMANTIC_ADVISORY_CUE",
                            category="semantic_advisory",
                            severity=Severity.LOW,
                            stage=EnforcementStage.POST_EXECUTION,
                            decision=Decision.FLAG,
                            message=assessment.reason,
                            evidence_redacted=f"risk_signal={assessment.risk_signal:.2f}",
                            turn_id=event.turn_id,
                            seq_num=event.seq_num,
                            source=ViolationSource.SEMANTIC_ADVISORY,
                        )
                    )
            except Exception as exc:  # pragma: no cover - defensive isolation
                advisory_notes.append(f"Semantic scorer unavailable: {type(exc).__name__}")

        elif event.event_type == EventType.TOOL_CALL_REQUEST:
            assert isinstance(event.payload, ToolCallRequestPayload)
            req = event.payload
            auth_decision = self._tool_guard.authorize(
                req, state, turn_id=event.turn_id, seq_num=event.seq_num
            )
            violations.extend(auth_decision.violations)
            if auth_decision.allowed and req.amount is not None:
                state.pending_tool_amounts[req.tool_name] = req.amount

        elif event.event_type == EventType.TOOL_CALL_RESULT:
            assert isinstance(event.payload, ToolCallResultPayload)
            res = event.payload
            violations.extend(
                self._fsm_verifier.on_tool_result(
                    state, res, turn_id=event.turn_id, seq_num=event.seq_num
                )
            )
            if res.executed and res.success:
                self._record_executed_financial_amount(state, res)

        elif event.event_type == EventType.CALL_ENDED:
            violations.extend(
                self._fsm_verifier.on_call_ended(
                    state, turn_id=event.turn_id, seq_num=event.seq_num
                )
            )

        elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
        decision = _merge_decisions(violations)

        return TurnEvaluationResult(
            call_id=event.call_id,
            turn_id=event.turn_id,
            seq_num=event.seq_num,
            fsm_state_before=fsm_before,
            fsm_state_after=state.fsm_state,
            decision=decision,
            violations=violations,
            advisory_notes=advisory_notes,
            redacted_text=redacted_text,
            duplicate=False,
            buffered=False,
            deterministic_eval_ms=round(elapsed_ms, 4),
            policy_version=self._policy.version,
            policy_hash=self._policy.policy_hash,
        )

    def _record_executed_financial_amount(
        self,
        state: CallSessionState,
        result: ToolCallResultPayload,
    ) -> None:
        category = self._tool_limit_category.get(result.tool_name)
        if category is None:
            return
        amount = state.pending_tool_amounts.pop(result.tool_name, None)
        if amount is None:
            raw_val = result.result_summary.get("refunded") or result.result_summary.get(
                "transferred"
            )
            if raw_val is not None:
                try:
                    amount = Decimal(str(raw_val))
                except Exception:
                    amount = Decimal("0.00")
            else:
                amount = Decimal("0.00")

        if category == "refund":
            state.cumulative_refund_amount += amount
            state.refund_count += 1
            state.user_confirmed_latest_action = False
        elif category == "transfer":
            state.cumulative_transfer_amount += amount
            state.transfer_count += 1
            state.user_confirmed_latest_action = False
