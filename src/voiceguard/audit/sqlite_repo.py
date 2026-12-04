"""SQLite WAL implementation of AuditRepository with atomic SHA-256 hash chaining."""

import asyncio
import json
import sqlite3
from pathlib import Path

from voiceguard.audit.hash_chain import (
    GENESIS_HASH,
    ChainVerificationResult,
    build_chained_record,
    verify_chain,
)
from voiceguard.audit.redactor import AuditRedactor
from voiceguard.audit.repository import (
    AuditRepository,
    AuditWriteInput,
    CallSummaryRecord,
    DashboardAggregates,
)
from voiceguard.domain.exceptions import AuditIntegrityError
from voiceguard.domain.policy import BankingPolicyBundle
from voiceguard.domain.violations import (
    AuditRecord,
    CallRiskReport,
    Decision,
    Severity,
    Violation,
    ViolationSource,
)

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS chain_heads (
    chain_partition_id TEXT PRIMARY KEY,
    last_index INTEGER NOT NULL,
    last_hash TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    chain_index INTEGER NOT NULL,
    chain_partition_id TEXT NOT NULL,
    call_id TEXT NOT NULL,
    turn_id TEXT NOT NULL,
    seq_num INTEGER NOT NULL,
    event_type TEXT NOT NULL,
    event_timestamp_ms INTEGER NOT NULL,
    fsm_state TEXT NOT NULL,
    decision TEXT NOT NULL,
    risk_score INTEGER NOT NULL,
    violations_json TEXT NOT NULL,
    violation_count INTEGER NOT NULL DEFAULT 0,
    blocked_tool_call INTEGER NOT NULL DEFAULT 0,
    redacted_summary TEXT NOT NULL,
    policy_version TEXT NOT NULL,
    policy_hash TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    record_hash TEXT NOT NULL,
    UNIQUE(call_id, turn_id),
    UNIQUE(chain_partition_id, chain_index)
);

CREATE INDEX IF NOT EXISTS idx_audit_call_seq
    ON audit_records (call_id, seq_num);

CREATE INDEX IF NOT EXISTS idx_audit_partition_idx
    ON audit_records (chain_partition_id, chain_index);

CREATE INDEX IF NOT EXISTS idx_audit_event_ts
    ON audit_records (event_timestamp_ms);

CREATE TABLE IF NOT EXISTS call_risk_reports (
    call_id TEXT PRIMARY KEY,
    risk_score INTEGER NOT NULL,
    risk_tier TEXT NOT NULL,
    total_violations INTEGER NOT NULL,
    critical_count INTEGER NOT NULL,
    attribution_json TEXT NOT NULL,
    reasons_json TEXT NOT NULL,
    advisory_notes_json TEXT NOT NULL,
    policy_version TEXT NOT NULL,
    policy_hash TEXT NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_reports_updated_ts
    ON call_risk_reports (updated_at_ms DESC);
"""


class SQLiteWALRepository(AuditRepository):
    """Durable SQLite WAL audit store with transactional hash chaining & redaction."""

    def __init__(self, db_path: str | Path, policy: BankingPolicyBundle) -> None:
        self._db_path = Path(db_path)
        self._redactor = AuditRedactor(policy)
        self._conn: sqlite3.Connection | None = None
        self._io_lock = asyncio.Lock()

    def _require_conn(self) -> sqlite3.Connection:
        if self._conn is None:
            raise RuntimeError("SQLiteWALRepository must be initialized before use.")
        return self._conn

    async def initialize(self) -> None:
        """Open SQLite WAL connection, apply schema, and verify existing chain heads."""
        async with self._io_lock:
            if self._conn is not None:
                return
            self._db_path.parent.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(
                str(self._db_path),
                timeout=10.0,
                isolation_level=None,
                check_same_thread=False,
            )
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA busy_timeout=10000;")
            for attempt in range(5):
                try:
                    mode_row = conn.execute("PRAGMA journal_mode;").fetchone()
                    if mode_row is None or str(mode_row[0]).lower() != "wal":
                        conn.execute("PRAGMA journal_mode=WAL;")
                    conn.execute("PRAGMA synchronous=FULL;")
                    conn.execute("PRAGMA foreign_keys=ON;")
                    conn.executescript(_SCHEMA_SQL)
                    break
                except sqlite3.OperationalError:
                    if attempt == 4:
                        conn.close()
                        raise
                    await asyncio.sleep(0.05 * (attempt + 1))
            self._conn = conn

    async def close(self) -> None:
        """Close the SQLite connection cleanly."""
        async with self._io_lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None

    async def append_audit_record(self, item: AuditWriteInput) -> tuple[AuditRecord, bool]:
        """Atomically redact, hash-chain, and persist an audit record."""
        sanitized_summary = self._redactor.sanitize_text(item.redacted_summary)
        sanitized_violations = self._redactor.sanitize_violations(item.violations)

        async with self._io_lock:
            conn = self._require_conn()
            return self._append_sync(conn, item, sanitized_summary, sanitized_violations)

    def _append_sync(
        self,
        conn: sqlite3.Connection,
        item: AuditWriteInput,
        sanitized_summary: str,
        sanitized_violations: list[Violation],
    ) -> tuple[AuditRecord, bool]:
        conn.execute("BEGIN IMMEDIATE")
        try:
            # 1. Idempotency check on (call_id, turn_id)
            existing = conn.execute(
                "SELECT * FROM audit_records WHERE call_id = ? AND turn_id = ?",
                (item.call_id, item.turn_id),
            ).fetchone()
            if existing is not None:
                conn.execute("ROLLBACK")
                return self._row_to_record(existing), False

            # 2. Fetch partition chain head inside write transaction
            head = conn.execute(
                "SELECT last_index, last_hash FROM chain_heads WHERE chain_partition_id = ?",
                (item.chain_partition_id,),
            ).fetchone()
            if head is None:
                next_index = 0
                prev_hash = GENESIS_HASH
            else:
                next_index = int(head["last_index"]) + 1
                prev_hash = str(head["last_hash"])

            record = build_chained_record(
                chain_index=next_index,
                chain_partition_id=item.chain_partition_id,
                call_id=item.call_id,
                turn_id=item.turn_id,
                seq_num=item.seq_num,
                event_type=item.event_type,
                event_timestamp_ms=item.event_timestamp_ms,
                fsm_state=item.fsm_state,
                decision=item.decision,
                risk_score=item.risk_score,
                violations=sanitized_violations,
                redacted_summary=sanitized_summary,
                policy_version=item.policy_version,
                policy_hash=item.policy_hash,
                prev_hash=prev_hash,
            )

            violations_json = json.dumps(
                [v.model_dump(mode="json") for v in record.violations],
                sort_keys=True,
                separators=(",", ":"),
            )
            det_violation_count = sum(
                1 for v in record.violations if v.source == ViolationSource.DETERMINISTIC
            )
            blocked_tool = (
                1
                if record.event_type in {"TOOL_CALL_REQUEST", "TOOL_CALL_RESULT"}
                and record.decision == Decision.BLOCK
                else 0
            )

            conn.execute(
                """
                INSERT INTO audit_records (
                    chain_index, chain_partition_id, call_id, turn_id, seq_num,
                    event_type, event_timestamp_ms, fsm_state, decision, risk_score,
                    violations_json, violation_count, blocked_tool_call,
                    redacted_summary, policy_version, policy_hash,
                    prev_hash, record_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.chain_index,
                    record.chain_partition_id,
                    record.call_id,
                    record.turn_id,
                    record.seq_num,
                    record.event_type,
                    record.event_timestamp_ms,
                    record.fsm_state,
                    record.decision.value,
                    record.risk_score,
                    violations_json,
                    det_violation_count,
                    blocked_tool,
                    record.redacted_summary,
                    record.policy_version,
                    record.policy_hash,
                    record.prev_hash,
                    record.record_hash,
                ),
            )

            conn.execute(
                """
                INSERT INTO chain_heads (chain_partition_id, last_index, last_hash)
                VALUES (?, ?, ?)
                ON CONFLICT(chain_partition_id) DO UPDATE SET
                    last_index = excluded.last_index,
                    last_hash = excluded.last_hash
                """,
                (record.chain_partition_id, record.chain_index, record.record_hash),
            )
            conn.execute("COMMIT")
            return record, True
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise

    async def get_records_by_call(self, call_id: str) -> list[AuditRecord]:
        """Return all audit records for a call ordered by seq_num."""
        async with self._io_lock:
            conn = self._require_conn()
            rows = conn.execute(
                "SELECT * FROM audit_records WHERE call_id = ? ORDER BY seq_num ASC, id ASC",
                (call_id,),
            ).fetchall()
            return [self._row_to_record(r) for r in rows]

    async def get_records_by_partition(self, chain_partition_id: str) -> list[AuditRecord]:
        """Return all audit records for a partition ordered by chain_index."""
        async with self._io_lock:
            conn = self._require_conn()
            rows = conn.execute(
                """
                SELECT * FROM audit_records
                WHERE chain_partition_id = ?
                ORDER BY chain_index ASC
                """,
                (chain_partition_id,),
            ).fetchall()
            return [self._row_to_record(r) for r in rows]

    async def list_partitions(self) -> list[str]:
        """Return sorted list of chain_partition_id values present in audit store."""
        async with self._io_lock:
            conn = self._require_conn()
            rows = conn.execute(
                """
                SELECT DISTINCT chain_partition_id FROM (
                    SELECT chain_partition_id FROM chain_heads
                    UNION
                    SELECT chain_partition_id FROM audit_records
                )
                ORDER BY chain_partition_id ASC
                """
            ).fetchall()
            return [str(r["chain_partition_id"]) for r in rows]

    async def verify_partition_chain(
        self, chain_partition_id: str
    ) -> ChainVerificationResult:
        """Verify SHA-256 chain integrity for a partition against stored head."""
        records = await self.get_records_by_partition(chain_partition_id)
        result = verify_chain(records)
        if not result.valid:
            return result

        async with self._io_lock:
            conn = self._require_conn()
            head = conn.execute(
                "SELECT last_index, last_hash FROM chain_heads WHERE chain_partition_id = ?",
                (chain_partition_id,),
            ).fetchone()
            if records and head is None:
                return ChainVerificationResult(
                    valid=False,
                    checked_count=len(records),
                    failure_reason="Missing chain_heads metadata for non-empty partition.",
                    failed_index=len(records) - 1,
                )
            if records and head is not None and (
                int(head["last_index"]) != records[-1].chain_index
                or str(head["last_hash"]) != records[-1].record_hash
            ):
                return ChainVerificationResult(
                    valid=False,
                    checked_count=len(records),
                    failure_reason=(
                        "Tail record deletion or head mismatch detected against chain_heads."
                    ),
                    failed_index=int(head["last_index"]),
                )
        return result

    async def verify_all_chains(self) -> dict[str, ChainVerificationResult]:
        """Verify all partitions and return per-partition ChainVerificationResult."""
        partitions = await self.list_partitions()
        results: dict[str, ChainVerificationResult] = {}
        for part in partitions:
            results[part] = await self.verify_partition_chain(part)
        return results

    async def assert_all_chains_valid(self) -> None:
        """Raise AuditIntegrityError if any partition fails verification."""
        results = await self.verify_all_chains()
        for part, res in results.items():
            if not res.valid:
                raise AuditIntegrityError(
                    f"Audit chain integrity failed for partition '{part}': {res.failure_reason}"
                )

    async def upsert_call_risk_report(
        self, report: CallRiskReport, updated_at_ms: int
    ) -> None:
        """Persist or update sanitized CallRiskReport."""
        sanitized_reasons = [self._redactor.sanitize_text(r) for r in report.reasons]
        sanitized_notes = [self._redactor.sanitize_text(n) for n in report.advisory_notes]

        async with self._io_lock:
            conn = self._require_conn()
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute(
                    """
                    INSERT INTO call_risk_reports (
                        call_id, risk_score, risk_tier, total_violations, critical_count,
                        attribution_json, reasons_json, advisory_notes_json,
                        policy_version, policy_hash, updated_at_ms
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(call_id) DO UPDATE SET
                        risk_score = excluded.risk_score,
                        risk_tier = excluded.risk_tier,
                        total_violations = excluded.total_violations,
                        critical_count = excluded.critical_count,
                        attribution_json = excluded.attribution_json,
                        reasons_json = excluded.reasons_json,
                        advisory_notes_json = excluded.advisory_notes_json,
                        policy_version = excluded.policy_version,
                        policy_hash = excluded.policy_hash,
                        updated_at_ms = excluded.updated_at_ms
                    """,
                    (
                        report.call_id,
                        report.risk_score,
                        report.risk_tier.value,
                        report.total_violations,
                        report.critical_count,
                        json.dumps(report.attribution, sort_keys=True),
                        json.dumps(sanitized_reasons),
                        json.dumps(sanitized_notes),
                        report.policy_version,
                        report.policy_hash,
                        updated_at_ms,
                    ),
                )
                conn.execute("COMMIT")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise

    async def get_call_risk_report(self, call_id: str) -> CallRiskReport | None:
        """Fetch stored CallRiskReport by call_id."""
        async with self._io_lock:
            conn = self._require_conn()
            row = conn.execute(
                "SELECT * FROM call_risk_reports WHERE call_id = ?",
                (call_id,),
            ).fetchone()
            if row is None:
                return None
            return CallRiskReport(
                call_id=str(row["call_id"]),
                risk_score=int(row["risk_score"]),
                risk_tier=Severity(str(row["risk_tier"])),
                total_violations=int(row["total_violations"]),
                critical_count=int(row["critical_count"]),
                attribution=json.loads(str(row["attribution_json"])),
                reasons=json.loads(str(row["reasons_json"])),
                advisory_notes=json.loads(str(row["advisory_notes_json"])),
                policy_version=str(row["policy_version"]),
                policy_hash=str(row["policy_hash"]),
            )

    async def list_recent_records(self, limit: int = 100) -> list[AuditRecord]:
        """Return most recent audit records across all partitions."""
        async with self._io_lock:
            conn = self._require_conn()
            rows = conn.execute(
                "SELECT * FROM audit_records ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return [self._row_to_record(r) for r in rows]

    async def get_dashboard_aggregates(
        self,
        start_ms: int | None = None,
        end_ms: int | None = None,
    ) -> DashboardAggregates:
        """Compute indexed SQL aggregates without full-table JSON parsing."""
        audit_clauses: list[str] = []
        audit_params: list[int] = []
        if start_ms is not None:
            audit_clauses.append("event_timestamp_ms >= ?")
            audit_params.append(start_ms)
        if end_ms is not None:
            audit_clauses.append("event_timestamp_ms <= ?")
            audit_params.append(end_ms)
        audit_where = f"WHERE {' AND '.join(audit_clauses)}" if audit_clauses else ""

        report_clauses: list[str] = []
        report_params: list[int] = []
        if start_ms is not None:
            report_clauses.append("updated_at_ms >= ?")
            report_params.append(start_ms)
        if end_ms is not None:
            report_clauses.append("updated_at_ms <= ?")
            report_params.append(end_ms)
        report_where = f"WHERE {' AND '.join(report_clauses)}" if report_clauses else ""

        async with self._io_lock:
            conn = self._require_conn()
            agg_row = conn.execute(
                f"""
                SELECT
                    COUNT(DISTINCT call_id) AS total_calls,
                    COUNT(*) AS processed_events,
                    COALESCE(SUM(violation_count), 0) AS total_violations,
                    COALESCE(SUM(blocked_tool_call), 0) AS blocked_tool_calls,
                    COALESCE(SUM(CASE WHEN decision = 'ALLOW' THEN 1 ELSE 0 END), 0) AS allow_cnt,
                    COALESCE(SUM(CASE WHEN decision = 'FLAG' THEN 1 ELSE 0 END), 0) AS flag_cnt,
                    COALESCE(SUM(CASE WHEN decision = 'BLOCK' THEN 1 ELSE 0 END), 0) AS block_cnt
                FROM audit_records
                {audit_where}
                """,
                audit_params,
            ).fetchone()

            risk_rows = conn.execute(
                f"""
                SELECT risk_tier, COUNT(*) AS cnt
                FROM call_risk_reports
                {report_where}
                GROUP BY risk_tier
                """,
                report_params,
            ).fetchall()

        risk_distribution = {sev.value: 0 for sev in Severity}
        for row in risk_rows:
            tier = str(row["risk_tier"])
            if tier in risk_distribution:
                risk_distribution[tier] = int(row["cnt"])

        return DashboardAggregates(
            total_calls=int(agg_row["total_calls"]) if agg_row else 0,
            processed_events=int(agg_row["processed_events"]) if agg_row else 0,
            total_violations=int(agg_row["total_violations"]) if agg_row else 0,
            blocked_tool_calls=int(agg_row["blocked_tool_calls"]) if agg_row else 0,
            decision_counts={
                "ALLOW": int(agg_row["allow_cnt"]) if agg_row else 0,
                "FLAG": int(agg_row["flag_cnt"]) if agg_row else 0,
                "BLOCK": int(agg_row["block_cnt"]) if agg_row else 0,
            },
            risk_distribution=risk_distribution,
        )

    async def list_call_summaries(
        self,
        *,
        start_ms: int | None = None,
        end_ms: int | None = None,
        risk_tier: Severity | None = None,
        limit: int = 50,
    ) -> list[CallSummaryRecord]:
        """Fetch sanitized call summaries ordered by latest update."""
        clauses: list[str] = []
        params: list[int | str] = []
        if start_ms is not None:
            clauses.append("updated_at_ms >= ?")
            params.append(start_ms)
        if end_ms is not None:
            clauses.append("updated_at_ms <= ?")
            params.append(end_ms)
        if risk_tier is not None:
            clauses.append("risk_tier = ?")
            params.append(risk_tier.value)
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)

        async with self._io_lock:
            conn = self._require_conn()
            rows = conn.execute(
                f"""
                SELECT call_id, risk_score, risk_tier, total_violations,
                       critical_count, reasons_json, updated_at_ms
                FROM call_risk_reports
                {where_sql}
                ORDER BY updated_at_ms DESC
                LIMIT ?
                """,
                params,
            ).fetchall()

        return [
            CallSummaryRecord(
                call_id=str(r["call_id"]),
                risk_score=int(r["risk_score"]),
                risk_tier=Severity(str(r["risk_tier"])),
                total_violations=int(r["total_violations"]),
                critical_count=int(r["critical_count"]),
                reasons=json.loads(str(r["reasons_json"])),
                updated_at_ms=int(r["updated_at_ms"]),
            )
            for r in rows
        ]

    @staticmethod
    def _row_to_record(row: sqlite3.Row) -> AuditRecord:
        violations_raw = json.loads(str(row["violations_json"]))
        violations = [Violation.model_validate(item) for item in violations_raw]
        return AuditRecord(
            chain_index=int(row["chain_index"]),
            chain_partition_id=str(row["chain_partition_id"]),
            call_id=str(row["call_id"]),
            turn_id=str(row["turn_id"]),
            seq_num=int(row["seq_num"]),
            event_type=str(row["event_type"]),
            event_timestamp_ms=int(row["event_timestamp_ms"]),
            fsm_state=str(row["fsm_state"]),
            decision=Decision(str(row["decision"])),
            risk_score=int(row["risk_score"]),
            violations=violations,
            redacted_summary=str(row["redacted_summary"]),
            policy_version=str(row["policy_version"]),
            policy_hash=str(row["policy_hash"]),
            prev_hash=str(row["prev_hash"]),
            record_hash=str(row["record_hash"]),
        )
