"""Unit & async tests for PartitionedAsyncQueue and AlertDispatcher."""

import asyncio
from pathlib import Path

import pytest

from voiceguard.alerting.dispatcher import AlertDispatcher
from voiceguard.audit.redactor import AuditRedactor
from voiceguard.domain.violations import (
    Decision,
    EnforcementStage,
    Severity,
    TurnEvaluationResult,
    Violation,
)
from voiceguard.monitoring.metrics import VoiceGuardMetrics
from voiceguard.queue.asyncio_queue import PartitionedAsyncQueue
from voiceguard.queue.base import QueueFullError, QueueShutdownError
from voiceguard.verification.policy_loader import load_banking_policy


async def test_partitioned_queue_preserves_per_call_order_and_concurrency() -> None:
    observed_per_call: dict[str, list[int]] = {}
    active_concurrent = 0
    max_concurrent = 0

    async def _handler(_part: str, item: tuple[str, int]) -> None:
        nonlocal active_concurrent, max_concurrent
        cid, seq = item
        active_concurrent += 1
        max_concurrent = max(max_concurrent, active_concurrent)
        try:
            # Earlier seq sleeps slightly longer; FIFO per partition must still hold
            await asyncio.sleep(0.015 if seq == 0 else 0.002)
            observed_per_call.setdefault(cid, []).append(seq)
        finally:
            active_concurrent -= 1

    queue = PartitionedAsyncQueue[tuple[str, int]](
        num_partitions=4,
        max_queue_size_per_partition=50,
        handler=_handler,
    )
    await queue.start()
    try:
        for seq in range(5):
            for cid in ("alpha", "bravo", "charlie", "delta", "echo"):
                await queue.enqueue(cid, (cid, seq))
        await queue.drain()

        for cid in ("alpha", "bravo", "charlie", "delta", "echo"):
            assert observed_per_call[cid] == [0, 1, 2, 3, 4]
        assert max_concurrent >= 2
    finally:
        await queue.stop()


async def test_queue_backpressure_and_graceful_shutdown_drain() -> None:
    gate = asyncio.Event()
    processed: list[int] = []

    async def _slow_handler(_part: str, item: int) -> None:
        await gate.wait()
        processed.append(item)

    queue = PartitionedAsyncQueue[int](
        num_partitions=1,
        max_queue_size_per_partition=2,
        handler=_slow_handler,
    )
    await queue.start()

    # Worker pulls item 0 and blocks on gate; queue holds items 1 and 2 (capacity 2)
    await queue.enqueue("single-call", 0)
    await asyncio.sleep(0.01)
    await queue.enqueue("single-call", 1)
    await queue.enqueue("single-call", 2)

    with pytest.raises(QueueFullError):
        await queue.enqueue("single-call", 3)

    # Release gate and trigger graceful shutdown -> all 3 accepted items must finish
    gate.set()
    await queue.stop(drain=True, timeout_seconds=5.0)
    assert processed == [0, 1, 2]

    with pytest.raises(QueueShutdownError):
        await queue.enqueue("single-call", 99)


async def test_worker_recovers_after_item_exception() -> None:
    metrics = VoiceGuardMetrics()
    succeeded: list[int] = []
    failures: list[str] = []

    async def _flaky_handler(_part: str, item: int) -> None:
        if item == 1:
            raise RuntimeError("transient error")
        succeeded.append(item)

    async def _on_failure(part: str, item: int, exc: Exception) -> None:
        failures.append(f"{part}:{item}:{type(exc).__name__}")

    queue = PartitionedAsyncQueue[int](
        num_partitions=1,
        max_queue_size_per_partition=10,
        handler=_flaky_handler,
        metrics=metrics,
        on_failure=_on_failure,
    )
    await queue.start()
    try:
        for i in (0, 1, 2):
            await queue.enqueue("call-rec", i)
        await queue.drain()

        assert succeeded == [0, 2]
        assert queue.dead_letter_count == 1
        assert len(failures) == 1
        assert queue.is_running() is True
        raw_metrics, _ = metrics.render_prometheus()
        assert b'voiceguard_processing_failures_total{stage="worker"} 1.0' in raw_metrics
    finally:
        await queue.stop()


async def test_alert_dispatcher_deduplication_threshold_and_redaction(
    banking_policy_path: Path,
) -> None:
    policy = load_banking_policy(banking_policy_path)
    redactor = AuditRedactor(policy)
    webhook_received: list[str] = []

    async def _broken_or_tracking_webhook(alert) -> None:  # type: ignore[no-untyped-def]
        webhook_received.append(alert.alert_id)
        raise RuntimeError("webhook down")

    dispatcher = AlertDispatcher(
        redactor=redactor,
        risk_threshold=50,
        dedup_window_seconds=60,
        on_alert=_broken_or_tracking_webhook,
    )

    crit_violation = Violation(
        rule_id="PII_AUTH_SECRET_EXPOSURE",
        category="pii_protection",
        severity=Severity.CRITICAL,
        stage=EnforcementStage.POST_EXECUTION,
        decision=Decision.BLOCK,
        message="Agent leaked otp=482910 and card 4111-1111-1111-1111",
        evidence_redacted="otp=482910",
        turn_id="t1",
        seq_num=1,
    )
    eval_res = TurnEvaluationResult(
        call_id="call-alert",
        turn_id="t1",
        seq_num=1,
        fsm_state_before="INIT",
        fsm_state_after="INIT",
        decision=Decision.BLOCK,
        violations=[crit_violation],
        deterministic_eval_ms=0.2,
        policy_version=policy.version,
        policy_hash=policy.policy_hash,
    )

    # 1st trigger emits 1 critical rule alert + 1 risk threshold alert
    emitted1 = await dispatcher.evaluate_and_dispatch(
        eval_res, call_risk_score=85, timestamp_ms=10_000
    )
    assert len(emitted1) == 2
    for alert in emitted1:
        assert "482910" not in alert.reason
        assert "4111-1111-1111-1111" not in alert.reason

    # Repeated trigger within 60s dedup window -> 0 new alerts (no spam)
    emitted2 = await dispatcher.evaluate_and_dispatch(
        eval_res, call_risk_score=85, timestamp_ms=25_000
    )
    assert emitted2 == []

    # Trigger after 60s window expires -> emits again
    emitted3 = await dispatcher.evaluate_and_dispatch(
        eval_res, call_risk_score=85, timestamp_ms=80_000
    )
    assert len(emitted3) == 2
    assert len(webhook_received) == 4
