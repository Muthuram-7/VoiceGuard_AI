"""Abstract repository contract for tamper-evident audit persistence."""

from abc import ABC, abstractmethod
from dataclasses import dataclass

from voiceguard.audit.hash_chain import ChainVerificationResult
from voiceguard.domain.violations import AuditRecord, CallRiskReport, Decision, Severity, Violation


@dataclass(frozen=True)
class DashboardAggregates:
    """Efficient SQL-aggregated counters for the operations dashboard."""

    total_calls: int
    processed_events: int
    total_violations: int
    blocked_tool_calls: int
    decision_counts: dict[str, int]
    risk_distribution: dict[str, int]


@dataclass(frozen=True)
class CallSummaryRecord:
    """Sanitized call summary row for dashboard call listing."""

    call_id: str
    risk_score: int
    risk_tier: Severity
    total_violations: int
    critical_count: int
    reasons: list[str]
    updated_at_ms: int


@dataclass(frozen=True)
class AuditWriteInput:
    """Redacted-ready input payload for appending a hash-chained audit record."""

    chain_partition_id: str
    call_id: str
    turn_id: str
    seq_num: int
    event_type: str
    event_timestamp_ms: int
    fsm_state: str
    decision: Decision
    risk_score: int
    violations: list[Violation]
    redacted_summary: str
    policy_version: str
    policy_hash: str


class AuditRepository(ABC):
    """Persistence abstraction enabling SQLite WAL initially and PostgreSQL later."""

    @abstractmethod
    async def initialize(self) -> None:
        """Initialize schema, pragmas/indexes, and recover chain state if needed."""

    @abstractmethod
    async def close(self) -> None:
        """Close underlying database connections cleanly."""

    @abstractmethod
    async def append_audit_record(self, item: AuditWriteInput) -> tuple[AuditRecord, bool]:
        """Atomically append a hash-chained audit record.

        Returns (record, created) where created=False indicates an idempotent duplicate.
        """

    @abstractmethod
    async def get_records_by_call(self, call_id: str) -> list[AuditRecord]:
        """Return all audit records for a given call_id ordered by seq_num."""

    @abstractmethod
    async def get_records_by_partition(self, chain_partition_id: str) -> list[AuditRecord]:
        """Return all audit records for a partition ordered by chain_index."""

    @abstractmethod
    async def list_partitions(self) -> list[str]:
        """Return all known chain_partition_id values."""

    @abstractmethod
    async def verify_partition_chain(
        self, chain_partition_id: str
    ) -> ChainVerificationResult:
        """Verify SHA-256 hash-chain integrity for a given partition."""

    @abstractmethod
    async def verify_all_chains(self) -> dict[str, ChainVerificationResult]:
        """Verify SHA-256 hash-chain integrity across all partitions."""

    @abstractmethod
    async def upsert_call_risk_report(
        self, report: CallRiskReport, updated_at_ms: int
    ) -> None:
        """Persist or update the latest CallRiskReport for a call_id."""

    @abstractmethod
    async def get_call_risk_report(self, call_id: str) -> CallRiskReport | None:
        """Fetch stored CallRiskReport for a call_id, if present."""

    @abstractmethod
    async def list_recent_records(self, limit: int = 100) -> list[AuditRecord]:
        """Fetch recent audit records across partitions."""

    @abstractmethod
    async def get_dashboard_aggregates(
        self,
        start_ms: int | None = None,
        end_ms: int | None = None,
    ) -> DashboardAggregates:
        """Compute indexed aggregate counts without full-table JSON parsing."""

    @abstractmethod
    async def list_call_summaries(
        self,
        *,
        start_ms: int | None = None,
        end_ms: int | None = None,
        risk_tier: Severity | None = None,
        limit: int = 50,
    ) -> list[CallSummaryRecord]:
        """Return recent sanitized call summaries filtered by optional time range & tier."""
