"""Deterministic Banking FSM and temporal invariant verifier."""

from voiceguard.domain.events import AuthOutcome, ToolCallResultPayload
from voiceguard.domain.policy import (
    BankingPolicyBundle,
    TemporalOperator,
    TriggerType,
)
from voiceguard.domain.state import CallSessionState
from voiceguard.domain.violations import Decision, EnforcementStage, Severity, Violation


class BankingFSMVerifier:
    """Maintains per-call FSM transitions and verifies formal temporal invariants."""

    def __init__(self, policy: BankingPolicyBundle) -> None:
        self._policy = policy
        self._transitions = policy.fsm.transitions
        self._invariants = policy.temporal_invariants
        self._mandatory_end_disclosures = [
            d.disclosure_id for d in policy.disclosures if d.must_precede_call_end
        ]

    def apply_disclosures(
        self,
        state: CallSessionState,
        completed_disclosure_ids: list[str],
        turn_id: str,
        seq_num: int,
    ) -> list[Violation]:
        """Record completed disclosures and advance FSM if a transition matches."""
        violations: list[Violation] = []
        for disc_id in completed_disclosure_ids:
            state.completed_disclosures.add(disc_id)
            marker = f"disclosure:{disc_id}"
            state.event_first_seen_seq.setdefault(marker, seq_num)
            violations.extend(self._check_temporal_on_event(marker, state, turn_id, seq_num))
            self._try_transition(
                state=state,
                trigger_type=TriggerType.DISCLOSURE_COMPLETED,
                trigger_name=disc_id,
                seq_num=seq_num,
            )
        return violations

    def on_tool_result(
        self,
        state: CallSessionState,
        result: ToolCallResultPayload,
        turn_id: str,
        seq_num: int,
    ) -> list[Violation]:
        """Verify tool execution outcomes, detect unguarded execution, and advance FSM."""
        violations: list[Violation] = []

        if result.auth_outcome is not None:
            state.auth_outcomes.append(result.auth_outcome)

        if not result.executed:
            return violations

        # Post-execution count & marker tracking
        state.tool_call_counts[result.tool_name] = (
            state.tool_call_counts.get(result.tool_name, 0) + 1
        )
        state.executed_tools.append(result.tool_name)
        tool_marker = f"tool:{result.tool_name}"
        state.event_first_seen_seq.setdefault(tool_marker, seq_num)

        # Post-execution detection: check if an unguarded runtime executed a tool out of state
        tool_rule = next(
            (t for t in self._policy.tools if t.tool_name == result.tool_name), None
        )
        if tool_rule is not None and state.fsm_state not in tool_rule.allowed_fsm_states:
            violations.append(
                Violation(
                    rule_id=f"POST_EXEC_UNAUTHORIZED_{result.tool_name.upper()}",
                    category="tool_authorization",
                    severity=Severity.CRITICAL,
                    stage=EnforcementStage.POST_EXECUTION,
                    decision=Decision.BLOCK,
                    message=(
                        f"Post-execution audit detected '{result.tool_name}' executed in "
                        f"unauthorized FSM state '{state.fsm_state}'."
                    ),
                    evidence_redacted=f"fsm_state={state.fsm_state}",
                    turn_id=turn_id,
                    seq_num=seq_num,
                )
            )

        # Temporal invariant checks triggered by this tool execution
        violations.extend(self._check_temporal_on_event(tool_marker, state, turn_id, seq_num))

        if result.auth_outcome is not None and result.auth_outcome.outcome != AuthOutcome.VERIFIED:
            violations.append(
                Violation(
                    rule_id=f"AUTH_{result.auth_outcome.method.value}_{result.auth_outcome.outcome.value}",
                    category="authentication",
                    severity=Severity.MEDIUM,
                    stage=EnforcementStage.POST_EXECUTION,
                    decision=Decision.FLAG,
                    message=(
                        f"{result.auth_outcome.method.value} verification did not succeed "
                        f"(outcome={result.auth_outcome.outcome.value})."
                    ),
                    evidence_redacted=result.auth_outcome.outcome.value,
                    turn_id=turn_id,
                    seq_num=seq_num,
                )
            )
            return violations

        if result.success:
            outcome_ok = (
                result.auth_outcome is None
                or result.auth_outcome.outcome == AuthOutcome.VERIFIED
            )
            if result.tool_name == "verify_kyc" and outcome_ok:
                state.kyc_verified = True
            elif result.tool_name == "verify_step_up_otp" and outcome_ok:
                state.step_up_verified = True

            self._try_transition(
                state=state,
                trigger_type=TriggerType.TOOL_RESULT_VERIFIED,
                trigger_name=result.tool_name,
                seq_num=seq_num,
            )

        return violations

    def on_call_ended(
        self,
        state: CallSessionState,
        turn_id: str,
        seq_num: int,
    ) -> list[Violation]:
        """Verify end-of-call obligations and transition FSM to terminal state."""
        end_marker = "event:CALL_ENDED"
        state.event_first_seen_seq.setdefault(end_marker, seq_num)
        violations = self._check_temporal_on_event(end_marker, state, turn_id, seq_num)

        for disc_id in self._mandatory_end_disclosures:
            if disc_id not in state.completed_disclosures and not any(
                v.category == "temporal_invariant"
                and f"disclosure:{disc_id}" in v.evidence_redacted
                for v in violations
            ):
                violations.append(
                    Violation(
                        rule_id=f"MISSING_MANDATORY_DISCLOSURE_{disc_id.upper()}",
                        category="mandatory_disclosure",
                        severity=Severity.HIGH,
                        stage=EnforcementStage.POST_EXECUTION,
                        decision=Decision.FLAG,
                        message=f"Call ended without completing mandatory disclosure '{disc_id}'.",
                        evidence_redacted=disc_id,
                        turn_id=turn_id,
                        seq_num=seq_num,
                    )
                )

        self._try_transition(
            state=state,
            trigger_type=TriggerType.CALL_ENDED,
            trigger_name="call_ended",
            seq_num=seq_num,
        )
        state.call_ended = True
        return violations

    def _try_transition(
        self,
        state: CallSessionState,
        trigger_type: TriggerType,
        trigger_name: str,
        seq_num: int,
    ) -> bool:
        for rule in self._transitions:
            if (
                rule.from_state == state.fsm_state
                and rule.trigger_type == trigger_type
                and rule.trigger_name == trigger_name
            ):
                state.fsm_state = rule.to_state
                state.reached_states_history.append(rule.to_state)
                state.event_first_seen_seq.setdefault(f"state:{rule.to_state}", seq_num)
                return True
        return False

    def _check_temporal_on_event(
        self,
        current_marker: str,
        state: CallSessionState,
        turn_id: str,
        seq_num: int,
    ) -> list[Violation]:
        violations: list[Violation] = []
        for inv in self._invariants:
            if inv.second_event != current_marker:
                continue

            first_seq = state.event_first_seen_seq.get(inv.first_event)
            if inv.operator in {TemporalOperator.BEFORE, TemporalOperator.MUST_PRECEDE_END}:
                if first_seq is None or first_seq >= seq_num:
                    violations.append(
                        Violation(
                            rule_id=inv.invariant_id,
                            category="temporal_invariant",
                            severity=inv.severity,
                            stage=EnforcementStage.POST_EXECUTION,
                            decision=(
                                Decision.BLOCK
                                if inv.severity == Severity.CRITICAL
                                else Decision.FLAG
                            ),
                            message=f"Temporal invariant violated: {inv.description}",
                            evidence_redacted=(
                                f"expected {inv.first_event} before {inv.second_event}"
                            ),
                            turn_id=turn_id,
                            seq_num=seq_num,
                        )
                    )
            elif (
                inv.operator == TemporalOperator.NEVER_AFTER
                and first_seq is not None
                and first_seq < seq_num
            ):
                violations.append(
                    Violation(
                        rule_id=inv.invariant_id,
                        category="temporal_invariant",
                        severity=inv.severity,
                        stage=EnforcementStage.POST_EXECUTION,
                        decision=(
                            Decision.BLOCK
                            if inv.severity == Severity.CRITICAL
                            else Decision.FLAG
                        ),
                        message=f"Temporal invariant violated: {inv.description}",
                        evidence_redacted=(
                            f"{inv.second_event} occurred after {inv.first_event}"
                        ),
                        turn_id=turn_id,
                        seq_num=seq_num,
                    )
                )
        return violations
