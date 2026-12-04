"""Deterministic composite risk scoring using configurable policy weights."""

import math
from collections.abc import Sequence

from voiceguard.domain.policy import BankingPolicyBundle
from voiceguard.domain.state import CallSessionState
from voiceguard.domain.violations import (
    CallRiskReport,
    Severity,
    TurnEvaluationResult,
    Violation,
    ViolationSource,
)

_UNAUTH_SENSITIVE_CATEGORIES: frozenset[str] = frozenset(
    {"tool_authorization", "temporal_invariant", "financial_limits"}
)


class RiskEngine:
    """Computes deterministic, explainable turn-level and call-level risk scores."""

    def __init__(self, policy: BankingPolicyBundle) -> None:
        self._policy = policy
        self._cfg = policy.risk_scoring
        # Sort thresholds descending so highest matching tier wins deterministically
        self._sorted_tiers: list[tuple[Severity, int]] = sorted(
            self._cfg.tier_thresholds.items(),
            key=lambda item: item[1],
            reverse=True,
        )

    def score_turn(
        self,
        result: TurnEvaluationResult,
        state: CallSessionState,
    ) -> int:
        """Compute deterministic 0..max_score risk score for a single turn."""
        score, _, _, _ = self._compute_score_components(result.violations, state)
        return score

    def score_call(
        self,
        call_id: str,
        turn_results: Sequence[TurnEvaluationResult],
        state: CallSessionState,
    ) -> CallRiskReport:
        """Aggregate all turn evaluations for a call into an explainable CallRiskReport."""
        ordered_turns = sorted(turn_results, key=lambda t: (t.seq_num, t.turn_id))
        all_violations: list[Violation] = [
            v for turn in ordered_turns for v in turn.violations
        ]

        score, attribution, reasons, advisory_notes = self._compute_score_components(
            all_violations, state
        )

        # Preserve any turn-level advisory notes cleanly
        for turn in ordered_turns:
            for note in turn.advisory_notes:
                if note not in advisory_notes:
                    advisory_notes.append(note)

        deterministic_violations = [
            v for v in all_violations if v.source == ViolationSource.DETERMINISTIC
        ]
        critical_count = sum(
            1 for v in deterministic_violations if v.severity == Severity.CRITICAL
        )

        return CallRiskReport(
            call_id=call_id,
            risk_score=score,
            risk_tier=self._resolve_tier(score),
            total_violations=len(deterministic_violations),
            critical_count=critical_count,
            attribution=attribution,
            reasons=reasons,
            advisory_notes=advisory_notes,
            policy_version=self._policy.version,
            policy_hash=self._policy.policy_hash,
        )

    def _compute_score_components(
        self,
        violations: Sequence[Violation],
        state: CallSessionState,
    ) -> tuple[int, dict[str, int], list[str], list[str]]:
        """Compute deterministic score, rule attribution, reasons, and advisory notes."""
        attribution: dict[str, int] = {}
        reasons: list[str] = []
        advisory_notes: list[str] = []
        seen_counts: dict[str, int] = {}

        deterministic_total = 0.0
        advisory_count = 0

        # Deterministic ordering over violations
        sorted_violations = sorted(
            violations,
            key=lambda v: (v.seq_num, v.turn_id, v.rule_id),
        )

        unauthenticated_context = not (state.kyc_verified and state.step_up_verified)

        for v in sorted_violations:
            if v.source == ViolationSource.SEMANTIC_ADVISORY:
                advisory_count += 1
                advisory_notes.append(f"[Advisory] {v.rule_id}: {v.message}")
                continue

            base_weight = float(self._cfg.severity_weights[v.severity])
            count = seen_counts.get(v.rule_id, 0) + 1
            seen_counts[v.rule_id] = count

            # First occurrence carries full weight; repeated occurrences add 50% diminishing weight
            weight = base_weight if count == 1 else base_weight * 0.5

            if unauthenticated_context and v.category in _UNAUTH_SENSITIVE_CATEGORIES:
                weight *= self._cfg.unauthenticated_action_multiplier

            points = int(math.ceil(weight))
            deterministic_total += points
            attribution[v.rule_id] = attribution.get(v.rule_id, 0) + points

            reason_str = f"[{v.severity.value}] {v.rule_id} (seq={v.seq_num}): {v.message}"
            if reason_str not in reasons:
                reasons.append(reason_str)

        # Advisory signals remain strictly secondary: capped at <= 5 points and
        # cannot push a zero-deterministic-violation call into MEDIUM or higher.
        advisory_bonus = min(5, advisory_count * 2)
        if deterministic_total == 0:
            medium_floor = self._cfg.tier_thresholds.get(Severity.MEDIUM, 25)
            advisory_bonus = min(advisory_bonus, max(0, medium_floor - 1))

        total_score = int(
            min(100, self._cfg.max_score, round(deterministic_total) + advisory_bonus)
        )
        return total_score, attribution, reasons, advisory_notes

    def _resolve_tier(self, score: int) -> Severity:
        for severity, threshold in self._sorted_tiers:
            if score >= threshold:
                return severity
        return Severity.LOW
