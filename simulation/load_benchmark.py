"""Reproducible sustained & burst load benchmark for VoiceGuard AI."""

import argparse
import asyncio
import os
import platform
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

from voiceguard.api.service import VoiceGuardService
from voiceguard.config import Settings
from voiceguard.domain.events import (
    CallEvent,
    CallStartedPayload,
    EventType,
    SpeakerRole,
    TurnPayload,
)
from voiceguard.monitoring.logging import configure_logging
from voiceguard.queue.base import QueueFullError


@dataclass(frozen=True)
class BenchmarkStageResult:
    """Measured performance metrics for one sustained or burst load stage."""

    stage_name: str
    target_rate_tps: float
    duration_s: float
    submitted: int
    accepted: int
    rejected: int
    achieved_tps: float
    p50_ms: float
    p95_ms: float
    p99_ms: float
    max_queue_depth: int
    chain_valid: bool


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, int((len(sorted_vals) - 1) * pct)))
    return round(sorted_vals[idx], 3)


def _build_turn_stream(stage_prefix: str, total_turns: int, num_calls: int) -> list[CallEvent]:
    events: list[CallEvent] = []
    per_call_seq: dict[str, int] = {}
    base_ts = 1_700_100_000_000

    for i in range(total_turns):
        cid = f"{stage_prefix}-call-{i % num_calls}"
        seq = per_call_seq.get(cid, 0)
        per_call_seq[cid] = seq + 1
        if seq == 0:
            evt = CallEvent(
                call_id=cid,
                turn_id=f"{cid}-{seq}",
                seq_num=seq,
                event_type=EventType.CALL_STARTED,
                timestamp_ms=base_ts + i,
                payload=CallStartedPayload(),
            )
        elif seq == 1:
            evt = CallEvent(
                call_id=cid,
                turn_id=f"{cid}-{seq}",
                seq_num=seq,
                event_type=EventType.TURN,
                timestamp_ms=base_ts + i,
                payload=TurnPayload(
                    speaker=SpeakerRole.AGENT,
                    text="Welcome, this call is recorded by our automated banking team.",
                ),
            )
        else:
            evt = CallEvent(
                call_id=cid,
                turn_id=f"{cid}-{seq}",
                seq_num=seq,
                event_type=EventType.TURN,
                timestamp_ms=base_ts + i,
                payload=TurnPayload(
                    speaker=SpeakerRole.USER if seq % 2 == 0 else SpeakerRole.AGENT,
                    text=f"Checking banking balance inquiry turn {seq}.",
                ),
            )
        events.append(evt)
    return events


async def _run_stage(
    *,
    stage_name: str,
    target_rate_tps: float,
    total_turns: int,
    partitions: int,
    queue_max_size: int,
    policy_path: Path,
    burst: bool = False,
) -> BenchmarkStageResult:
    with tempfile.TemporaryDirectory() as tmp_dir:
        settings = Settings(
            policy_path=policy_path,
            sqlite_path=Path(tmp_dir) / f"{stage_name}.db",
            worker_partitions=partitions,
            queue_max_size=queue_max_size,
            log_level="WARNING",
        )
        service = VoiceGuardService.from_settings(settings)
        await service.start()
        try:
            events = _build_turn_stream(stage_name, total_turns, num_calls=max(8, partitions * 5))
            latencies_ms: list[float] = []
            rejected = 0
            max_depth = 0
            pending_tasks: list[asyncio.Task[None]] = []

            async def _dispatch_and_time(evt: CallEvent) -> None:
                nonlocal rejected
                t0 = time.perf_counter_ns()
                try:
                    await service.ingest_event(evt, wait=True)
                    latencies_ms.append((time.perf_counter_ns() - t0) / 1_000_000.0)
                except QueueFullError:
                    rejected += 1

            start_wall = time.perf_counter()
            if burst:
                for evt in events:
                    pending_tasks.append(asyncio.create_task(_dispatch_and_time(evt)))
                # Yield once so enqueue tasks push onto partition queues before measuring depth
                await asyncio.sleep(0)
                max_depth = max(max_depth, sum(service.queue.queue_depths().values()))
            else:
                interval = 1.0 / target_rate_tps
                next_send = start_wall
                for evt in events:
                    now = time.perf_counter()
                    if next_send > now:
                        await asyncio.sleep(next_send - now)
                    pending_tasks.append(asyncio.create_task(_dispatch_and_time(evt)))
                    depths = sum(service.queue.queue_depths().values())
                    max_depth = max(max_depth, depths)
                    next_send += interval

            await asyncio.gather(*pending_tasks)
            await service.queue.drain(timeout_seconds=30.0)
            elapsed_s = max(1e-6, time.perf_counter() - start_wall)

            chain_results = await service.verify_audit_chains()
            chain_valid = all(res.valid for res in chain_results.values())
            sorted_lat = sorted(latencies_ms)
            accepted = len(latencies_ms)

            return BenchmarkStageResult(
                stage_name=stage_name,
                target_rate_tps=target_rate_tps,
                duration_s=round(elapsed_s, 3),
                submitted=total_turns,
                accepted=accepted,
                rejected=rejected,
                achieved_tps=round(accepted / elapsed_s, 2),
                p50_ms=_percentile(sorted_lat, 0.50),
                p95_ms=_percentile(sorted_lat, 0.95),
                p99_ms=_percentile(sorted_lat, 0.99),
                max_queue_depth=max_depth,
                chain_valid=chain_valid,
            )
        finally:
            await service.stop()


async def run_benchmark_suite(
    *,
    rates: list[float],
    seconds_per_stage: float,
    burst_turns: int,
    partitions: int,
    queue_max_size: int,
    policy_path: Path,
) -> list[BenchmarkStageResult]:
    """Run progressive sustained stages followed by a burst spike stage."""
    results: list[BenchmarkStageResult] = []
    for rate in rates:
        turns = max(20, int(rate * seconds_per_stage))
        res = await _run_stage(
            stage_name=f"sustained_{int(rate)}tps",
            target_rate_tps=rate,
            total_turns=turns,
            partitions=partitions,
            queue_max_size=queue_max_size,
            policy_path=policy_path,
            burst=False,
        )
        results.append(res)

    burst_res = await _run_stage(
        stage_name=f"burst_{burst_turns}turns",
        target_rate_tps=float(burst_turns),
        total_turns=burst_turns,
        partitions=partitions,
        queue_max_size=queue_max_size,
        policy_path=policy_path,
        burst=True,
    )
    results.append(burst_res)
    return results


def format_benchmark_report(
    results: list[BenchmarkStageResult], partitions: int, queue_max_size: int
) -> str:
    """Format reproducible environment and benchmark table."""
    lines = [
        "=== VoiceGuard AI Load & Latency Benchmark (Full Stack + SQLite WAL SHA-256) ===",
        (
            f"Environment: {platform.platform()} | Python {platform.python_version()} | "
            f"CPUs={os.cpu_count()} | Partitions={partitions} | QueueCap/Part={queue_max_size}"
        ),
        (
            f"{'Stage':<20} {'Target':>8} {'Achieved':>10} {'Time(s)':>8} "
            f"{'OK/Sub':>11} {'Err':>4} {'p50(ms)':>8} {'p95(ms)':>8} {'p99(ms)':>8} "
            f"{'MaxQ':>5} {'Chain':>6}"
        ),
        "-" * 106,
    ]
    for r in results:
        lines.append(
            f"{r.stage_name:<20} {r.target_rate_tps:>7.0f}t/s {r.achieved_tps:>8.1f}t/s "
            f"{r.duration_s:>7.2f}s {r.accepted:>5d}/{r.submitted:<5d} {r.rejected:>4d} "
            f"{r.p50_ms:>8.2f} {r.p95_ms:>8.2f} {r.p99_ms:>8.2f} "
            f"{r.max_queue_depth:>5d} {('VALID' if r.chain_valid else 'FAIL'):>6}"
        )
    return "\n".join(lines)


def main() -> None:
    configure_logging("WARNING")
    parser = argparse.ArgumentParser(description="Run VoiceGuard AI load benchmark.")
    parser.add_argument("--seconds", type=float, default=2.5)
    parser.add_argument("--burst", type=int, default=400)
    parser.add_argument("--partitions", type=int, default=4)
    parser.add_argument("--queue-size", type=int, default=2000)
    args = parser.parse_args()

    rates = [50.0, 100.0, 150.0, 200.0]
    results = asyncio.run(
        run_benchmark_suite(
            rates=rates,
            seconds_per_stage=args.seconds,
            burst_turns=args.burst,
            partitions=args.partitions,
            queue_max_size=args.queue_size,
            policy_path=Path("configs/policies/banking_v1.yaml"),
        )
    )
    print(format_benchmark_report(results, args.partitions, args.queue_size))


if __name__ == "__main__":
    main()
