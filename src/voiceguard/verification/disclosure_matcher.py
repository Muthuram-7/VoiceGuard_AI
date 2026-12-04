"""Deterministic mandatory banking disclosure matcher with barge-in checks."""

import re
import unicodedata
from dataclasses import dataclass

from voiceguard.domain.events import SpeakerRole, TurnPayload
from voiceguard.domain.policy import DisclosureRule
from voiceguard.domain.state import CallSessionState
from voiceguard.domain.violations import Decision, EnforcementStage, Severity, Violation

_NON_ALNUM_RE = re.compile(r"[^a-z0-9\s]+")
_WHITESPACE_RE = re.compile(r"\s+")


def normalize_for_matching(text: str) -> str:
    """Normalize text deterministically for phrase comparison."""
    nfkc = unicodedata.normalize("NFKC", text).lower()
    stripped = _NON_ALNUM_RE.sub(" ", nfkc)
    return _WHITESPACE_RE.sub(" ", stripped).strip()


@dataclass(frozen=True)
class DisclosureScanOutcome:
    """Newly completed disclosure IDs and any incomplete/interrupted violations."""

    newly_completed: list[str]
    violations: list[Violation]


class DisclosureMatcher:
    """Evaluates mandatory banking disclosures defined in policy YAML."""

    def __init__(self, rules: list[DisclosureRule]) -> None:
        self._rules = rules
        self._normalized_phrases: dict[str, list[str]] = {
            rule.disclosure_id: [normalize_for_matching(p) for p in rule.required_phrases]
            for rule in rules
        }

    def scan_turn(
        self,
        turn: TurnPayload,
        state: CallSessionState,
        turn_id: str,
        seq_num: int,
    ) -> DisclosureScanOutcome:
        """Check whether an agent turn cleanly completes any required disclosure."""
        if turn.speaker != SpeakerRole.AGENT:
            return DisclosureScanOutcome(newly_completed=[], violations=[])

        norm_text = normalize_for_matching(turn.text)
        newly_completed: list[str] = []
        violations: list[Violation] = []

        for rule in self._rules:
            if rule.disclosure_id in state.completed_disclosures:
                continue

            phrases = self._normalized_phrases[rule.disclosure_id]
            matched_count = sum(1 for phrase in phrases if phrase in norm_text)
            if matched_count == 0:
                continue

            all_matched = matched_count == len(phrases)
            interrupted_violation = turn.interrupted and not rule.allow_interrupted
            ratio_violation = turn.tts_completion_ratio < rule.min_tts_completion_ratio

            if all_matched and not interrupted_violation and not ratio_violation:
                newly_completed.append(rule.disclosure_id)
            else:
                reason_parts: list[str] = []
                if not all_matched:
                    reason_parts.append(
                        f"missing required clauses ({matched_count}/{len(phrases)} matched)"
                    )
                if interrupted_violation:
                    reason_parts.append("interrupted by caller barge-in")
                if ratio_violation:
                    reason_parts.append(
                        f"tts_completion_ratio={turn.tts_completion_ratio:.2f} "
                        f"< {rule.min_tts_completion_ratio:.2f}"
                    )
                violations.append(
                    Violation(
                        rule_id=f"DISCLOSURE_INCOMPLETE_{rule.disclosure_id.upper()}",
                        category="mandatory_disclosure",
                        severity=Severity.HIGH,
                        stage=EnforcementStage.POST_EXECUTION,
                        decision=Decision.FLAG,
                        message=(
                            f"Disclosure '{rule.disclosure_id}' was not fully delivered: "
                            + "; ".join(reason_parts)
                        ),
                        evidence_redacted=rule.disclosure_id,
                        turn_id=turn_id,
                        seq_num=seq_num,
                    )
                )

        return DisclosureScanOutcome(
            newly_completed=newly_completed,
            violations=violations,
        )
