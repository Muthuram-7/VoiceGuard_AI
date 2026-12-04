"""Tamper-evident audit persistence, redaction, and hash-chain verification."""

from voiceguard.audit.hash_chain import (
    GENESIS_HASH,
    ChainVerificationResult,
    build_chained_record,
    compute_record_hash,
    verify_chain,
)
from voiceguard.audit.redactor import AuditRedactor
from voiceguard.audit.repository import (
    AuditRepository,
    AuditWriteInput,
    CallSummaryRecord,
    DashboardAggregates,
)
from voiceguard.audit.sqlite_repo import SQLiteWALRepository

__all__ = [
    "GENESIS_HASH",
    "AuditRedactor",
    "AuditRepository",
    "AuditWriteInput",
    "CallSummaryRecord",
    "ChainVerificationResult",
    "DashboardAggregates",
    "SQLiteWALRepository",
    "build_chained_record",
    "compute_record_hash",
    "verify_chain",
]
