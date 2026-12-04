"""Alerting dispatcher with deduplication and PII-safe message redaction."""

import contextlib
import hashlib
from collections import deque
from collections.abc import Awaitable, Callable

from pydantic import BaseModel, ConfigDict, Field

from voiceguard.audit.redactor import AuditRedactor
from voiceguard.domain.violations import (
    Severity,
    TurnEvaluationResult,
    ViolationSource,
)


class AlertRecord(BaseModel):
    """Sanitized alert payload for critical violations and risk threshold breaches."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    alert_id: str = Field(min_length=1)
    call_id: str = Field(min_length=1)
    severity: Severity
    rule_id: str = Field(min_length=1)
    reason: str = Field(min_length=1, max_length=512)
    risk_score: int = Field(ge=0, le=100)
    timestamp_ms: int = Field(ge=0)


AlertCallback = Callable[[AlertRecord], Awaitable[None]]


class AlertDispatcher:
    """Emits deduplicated, redacted safety alerts without spamming repeated triggers."""

    def __init__(
        self,
        redactor: AuditRedactor,
        risk_threshold: int = 50,
        dedup_window_seconds: int = 300,
        max_history: int = 500,
        on_alert: AlertCallback | None = None,
    ) -> None:
        self._redactor = redactor
        self._risk_threshold = risk_threshold
        self._dedup_window_ms = dedup_window_seconds * 1000
        self._history: deque[AlertRecord] = deque(maxlen=max_history)
        self._dedup_last_ts: dict[tuple[str, str, Severity], int] = {}
        self._on_alert = on_alert

    async def evaluate_and_dispatch(
        self,
        eval_result: TurnEvaluationResult,
        call_risk_score: int,
        timestamp_ms: int,
    ) -> list[AlertRecord]:
        """Generate deduplicated, redacted alerts for critical rules or high risk."""
        emitted: list[AlertRecord] = []

        # 1. Critical deterministic violations
        for v in eval_result.violations:
            if (
                v.source == ViolationSource.DETERMINISTIC
                and v.severity == Severity.CRITICAL
            ):
                alert = await self._maybe_emit(
                    call_id=eval_result.call_id,
                    severity=Severity.CRITICAL,
                    rule_id=v.rule_id,
                    raw_reason=v.message,
                    risk_score=call_risk_score,
                    timestamp_ms=timestamp_ms,
                )
                if alert is not None:
                    emitted.append(alert)

        # 2. Configurable risk threshold breach
        if call_risk_score >= self._risk_threshold:
            threshold_severity = (
                Severity.CRITICAL if call_risk_score >= 80 else Severity.HIGH
            )
            alert = await self._maybe_emit(
                call_id=eval_result.call_id,
                severity=threshold_severity,
                rule_id="RISK_THRESHOLD_EXCEEDED",
                raw_reason=(
                    f"Call risk score {call_risk_score} reached/exceeded threshold "
                    f"{self._risk_threshold}."
                ),
                risk_score=call_risk_score,
                timestamp_ms=timestamp_ms,
            )
            if alert is not None:
                emitted.append(alert)

        return emitted

    async def _maybe_emit(
        self,
        *,
        call_id: str,
        severity: Severity,
        rule_id: str,
        raw_reason: str,
        risk_score: int,
        timestamp_ms: int,
    ) -> AlertRecord | None:
        dedup_key = (call_id, rule_id, severity)
        prev_ts = self._dedup_last_ts.get(dedup_key)
        if prev_ts is not None and abs(timestamp_ms - prev_ts) <= self._dedup_window_ms:
            return None

        self._dedup_last_ts[dedup_key] = timestamp_ms
        sanitized_reason = self._redactor.sanitize_text(raw_reason, max_length=512)
        digest = hashlib.sha256(
            f"{call_id}:{rule_id}:{severity.value}:{timestamp_ms}".encode()
        ).hexdigest()[:16]

        record = AlertRecord(
            alert_id=f"alt-{digest}",
            call_id=call_id,
            severity=severity,
            rule_id=rule_id,
            reason=sanitized_reason,
            risk_score=risk_score,
            timestamp_ms=timestamp_ms,
        )
        self._history.appendleft(record)

        if self._on_alert is not None:
            with contextlib.suppress(Exception):
                await self._on_alert(record)

        return record

    def list_recent(self, limit: int = 100) -> list[AlertRecord]:
        """Return recent alerts newest-first."""
        return list(self._history)[:limit]
