"""Abstract queue broker contract enabling asyncio now and Redis Streams later."""

from abc import ABC, abstractmethod
from typing import Generic, TypeVar

T = TypeVar("T")


class QueueFullError(Exception):
    """Raised when a partition queue reaches capacity (backpressure signal)."""


class QueueShutdownError(Exception):
    """Raised when enqueue is attempted while the queue is shutting down."""


class QueueBroker(ABC, Generic[T]):
    """Partitioned async queue interface keyed by call_id."""

    @abstractmethod
    def partition_for(self, call_id: str) -> str:
        """Deterministically map a call_id to a partition identifier."""

    @abstractmethod
    async def start(self) -> None:
        """Start worker tasks."""

    @abstractmethod
    async def stop(self, drain: bool = True, timeout_seconds: float = 10.0) -> None:
        """Stop accepting new items, optionally drain queued work, and terminate workers."""

    @abstractmethod
    async def enqueue(self, call_id: str, item: T, wait_timeout_ms: int = 0) -> str:
        """Enqueue an item onto call_id's partition; return partition_id."""

    @abstractmethod
    def queue_depths(self) -> dict[str, int]:
        """Return current queue depth per partition."""

    @abstractmethod
    def is_running(self) -> bool:
        """Return True when workers are active and accepting work."""
