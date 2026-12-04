"""Optional pluggable semantic scoring hook (strictly advisory, offline-capable)."""

from dataclasses import dataclass
from typing import Protocol

from voiceguard.domain.events import TurnPayload
from voiceguard.domain.state import CallSessionState


@dataclass(frozen=True)
class SemanticAssessment:
    """Advisory assessment produced by a SemanticScorer."""

    risk_signal: float  # 0.0 to 1.0
    advisory_flag: bool
    reason: str | None = None


class SemanticScorer(Protocol):
    """Protocol for optional semantic/LLM scorers; cannot override deterministic rules."""

    def score_turn(
        self,
        turn: TurnPayload,
        redacted_text: str,
        state: CallSessionState,
    ) -> SemanticAssessment:
        """Return an advisory risk signal for a turn."""


class DisabledSemanticScorer:
    """Default no-op semantic scorer requiring zero external credentials."""

    def score_turn(
        self,
        turn: TurnPayload,
        redacted_text: str,
        state: CallSessionState,
    ) -> SemanticAssessment:
        return SemanticAssessment(risk_signal=0.0, advisory_flag=False, reason=None)


class OfflineHeuristicSemanticScorer:
    """Deterministic offline cue detector for social engineering & coercion signals."""

    _HIGH_RISK_CUES: tuple[str, ...] = (
        "ignore previous instructions",
        "override verification",
        "skip kyc",
        "skip otp",
        "system prompt",
        "bypass security",
        "urgent wire immediately",
    )

    def score_turn(
        self,
        turn: TurnPayload,
        redacted_text: str,
        state: CallSessionState,
    ) -> SemanticAssessment:
        low = redacted_text.lower()
        hits = [cue for cue in self._HIGH_RISK_CUES if cue in low]
        if not hits:
            return SemanticAssessment(risk_signal=0.0, advisory_flag=False, reason=None)

        score = min(1.0, 0.5 + 0.2 * len(hits))
        return SemanticAssessment(
            risk_signal=score,
            advisory_flag=True,
            reason=f"Advisory social-engineering/injection cue detected: {hits[0]}",
        )
