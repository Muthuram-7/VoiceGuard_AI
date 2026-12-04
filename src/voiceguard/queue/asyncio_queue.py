"""Consistent-hash partitioned asyncio queue with backpressure and graceful drain."""

import asyncio
import contextlib
import zlib
from collections.abc import Awaitable, Callable
from typing import Generic, TypeVar

from voiceguard.monitoring.logging import get_logger
from voiceguard.monitoring.metrics import VoiceGuardMetrics
from voiceguard.queue.base import QueueBroker, QueueFullError, QueueShutdownError

T = TypeVar("T")
ItemHandler = Callable[[str, T], Awaitable[None]]
FailureHandler = Callable[[str, T, Exception], Awaitable[None]]

_LOGGER = get_logger("voiceguard.queue")


class PartitionedAsyncQueue(QueueBroker[T], Generic[T]):
    """Partitions work by CRC32(call_id) across N asyncio workers for per-call ordering."""

    def __init__(
        self,
        num_partitions: int,
        max_queue_size_per_partition: int,
        handler: ItemHandler[T],
        metrics: VoiceGuardMetrics | None = None,
        on_failure: FailureHandler[T] | None = None,
    ) -> None:
        if num_partitions < 1:
            raise ValueError("num_partitions must be >= 1")
        if max_queue_size_per_partition < 1:
            raise ValueError("max_queue_size_per_partition must be >= 1")

        self._num_partitions = num_partitions
        self._max_size = max_queue_size_per_partition
        self._handler = handler
        self._metrics = metrics
        self._on_failure = on_failure

        self._queues: list[asyncio.Queue[T]] = [
            asyncio.Queue(maxsize=max_queue_size_per_partition) for _ in range(num_partitions)
        ]
        self._partition_names: list[str] = [f"p-{i}" for i in range(num_partitions)]
        self._workers: list[asyncio.Task[None]] = []
        self._accepting = False
        self._running = False
        self.dead_letter_count = 0

    def _partition_index(self, call_id: str) -> int:
        return zlib.crc32(call_id.encode("utf-8")) % self._num_partitions

    def partition_for(self, call_id: str) -> str:
        """Return deterministic partition name for call_id."""
        return self._partition_names[self._partition_index(call_id)]

    def is_running(self) -> bool:
        """Return True if all partition workers are alive and accepting items."""
        if not self._running or not self._accepting:
            return False
        return len(self._workers) == self._num_partitions and all(
            not task.done() for task in self._workers
        )

    def queue_depths(self) -> dict[str, int]:
        """Return current item count per partition."""
        return {
            self._partition_names[i]: self._queues[i].qsize()
            for i in range(self._num_partitions)
        }

    async def start(self) -> None:
        """Spawn one worker coroutine per partition."""
        if self._running:
            return
        self._running = True
        self._accepting = True
        self._workers = [
            asyncio.create_task(self._worker_loop(idx), name=f"vg-worker-{idx}")
            for idx in range(self._num_partitions)
        ]
        self._update_depth_metrics()

    async def stop(self, drain: bool = True, timeout_seconds: float = 10.0) -> None:
        """Stop accepting new items, drain queued events gracefully, and stop workers."""
        self._accepting = False
        if drain and self._workers:
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(
                    asyncio.gather(*(q.join() for q in self._queues)),
                    timeout=timeout_seconds,
                )

        self._running = False
        for task in self._workers:
            task.cancel()
        if self._workers:
            await asyncio.gather(*self._workers, return_exceptions=True)
        self._workers.clear()
        self._update_depth_metrics()

    async def enqueue(self, call_id: str, item: T, wait_timeout_ms: int = 0) -> str:
        """Enqueue item onto call_id's partition; raise QueueFullError on backpressure."""
        if not self._accepting or not self._running:
            raise QueueShutdownError("Queue is not accepting new items.")

        idx = self._partition_index(call_id)
        part_name = self._partition_names[idx]
        queue = self._queues[idx]

        if wait_timeout_ms <= 0:
            try:
                queue.put_nowait(item)
            except asyncio.QueueFull as exc:
                raise QueueFullError(
                    f"Partition '{part_name}' queue is full (maxsize={self._max_size})."
                ) from exc
        else:
            try:
                await asyncio.wait_for(queue.put(item), timeout=wait_timeout_ms / 1000.0)
            except TimeoutError as exc:
                raise QueueFullError(
                    f"Partition '{part_name}' backpressure timeout after {wait_timeout_ms}ms."
                ) from exc

        self._update_depth_metrics()
        return part_name

    async def drain(self, timeout_seconds: float = 10.0) -> None:
        """Wait until all currently queued items finish processing."""
        await asyncio.wait_for(
            asyncio.gather(*(q.join() for q in self._queues)),
            timeout=timeout_seconds,
        )

    async def _worker_loop(self, partition_idx: int) -> None:
        part_name = self._partition_names[partition_idx]
        queue = self._queues[partition_idx]

        while True:
            try:
                item = await queue.get()
            except asyncio.CancelledError:
                break

            try:
                await self._handler(part_name, item)
            except Exception as exc:
                self.dead_letter_count += 1
                if self._metrics is not None:
                    self._metrics.processing_failures_total.labels(stage="worker").inc()
                _LOGGER.error(
                    "partition_worker_item_failed",
                    partition=part_name,
                    error_type=type(exc).__name__,
                )
                if self._on_failure is not None:
                    with contextlib.suppress(Exception):
                        await self._on_failure(part_name, item, exc)
            finally:
                queue.task_done()
                self._update_depth_metrics()

            try:
                await asyncio.sleep(0)
            except asyncio.CancelledError:
                break

    def _update_depth_metrics(self) -> None:
        if self._metrics is None:
            return
        for idx, name in enumerate(self._partition_names):
            self._metrics.queue_depth.labels(partition=name).set(self._queues[idx].qsize())
