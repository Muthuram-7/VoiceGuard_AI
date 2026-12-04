"""SHA-256 hash-chained audit record builder and integrity verifier."""

import hashlib
import json
from collections.abc import Sequence
from dataclasses import dataclass

from voiceguard.domain.violations import AuditRecord, Decision, Violation

GENESIS_HASH: str = "0" * 64


@dataclass(frozen=True)
class ChainVerificationResult:
    """Outcome of verifying a sequence of hash-chained audit records."""

    valid: bool
    checked_count: int
    failure_reason: str | None = None
    failed_index: int | None = None


def compute_record_hash(record: AuditRecord) -> str:
    """Compute canonical SHA-256 hash over an AuditRecord excluding record_hash."""
    payload = record.model_dump(mode="json", exclude={"record_hash"})
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def build_chained_record(
    *,
    chain_index: int,
    chain_partition_id: str,
    call_id: str,
    turn_id: str,
    seq_num: int,
    event_type: str,
    event_timestamp_ms: int,
    fsm_state: str,
    decision: Decision,
    risk_score: int,
    violations: list[Violation],
    redacted_summary: str,
    policy_version: str,
    policy_hash: str,
    prev_hash: str,
) -> AuditRecord:
    """Construct an immutable AuditRecord with its deterministic SHA-256 record_hash."""
    draft = AuditRecord(
        chain_index=chain_index,
        chain_partition_id=chain_partition_id,
        call_id=call_id,
        turn_id=turn_id,
        seq_num=seq_num,
        event_type=event_type,
        event_timestamp_ms=event_timestamp_ms,
        fsm_state=fsm_state,
        decision=decision,
        risk_score=risk_score,
        violations=violations,
        redacted_summary=redacted_summary,
        policy_version=policy_version,
        policy_hash=policy_hash,
        prev_hash=prev_hash,
        record_hash=GENESIS_HASH,
    )
    digest = compute_record_hash(draft)
    return draft.model_copy(update={"record_hash": digest})


def verify_chain(records: Sequence[AuditRecord]) -> ChainVerificationResult:
    """Verify hash-chain continuity, index completeness, and payload integrity."""
    if not records:
        return ChainVerificationResult(valid=True, checked_count=0)

    expected_partition = records[0].chain_partition_id
    expected_prev_hash = GENESIS_HASH

    for expected_idx, record in enumerate(records):
        if record.chain_partition_id != expected_partition:
            return ChainVerificationResult(
                valid=False,
                checked_count=expected_idx,
                failure_reason=(
                    f"Partition mismatch at index {expected_idx}: "
                    f"expected '{expected_partition}', got '{record.chain_partition_id}'."
                ),
                failed_index=record.chain_index,
            )

        if record.chain_index != expected_idx:
            return ChainVerificationResult(
                valid=False,
                checked_count=expected_idx,
                failure_reason=(
                    "Missing or out-of-sequence audit record: "
                    f"expected chain_index={expected_idx}, got {record.chain_index}."
                ),
                failed_index=expected_idx,
            )

        if record.prev_hash != expected_prev_hash:
            return ChainVerificationResult(
                valid=False,
                checked_count=expected_idx,
                failure_reason=(
                    f"Broken hash chain at chain_index={record.chain_index}: "
                    "prev_hash does not match preceding record_hash."
                ),
                failed_index=record.chain_index,
            )

        recomputed = compute_record_hash(record)
        if recomputed != record.record_hash:
            return ChainVerificationResult(
                valid=False,
                checked_count=expected_idx,
                failure_reason=(
                    f"Payload or hash tampering detected at chain_index={record.chain_index}: "
                    "recomputed SHA-256 does not match stored record_hash."
                ),
                failed_index=record.chain_index,
            )

        expected_prev_hash = record.record_hash

    return ChainVerificationResult(valid=True, checked_count=len(records))
