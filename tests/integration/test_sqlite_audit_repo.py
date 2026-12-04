"""Integration, concurrency, crash-safety, and tamper-detection tests for SQLiteWALRepository."""

import asyncio
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from voiceguard.audit.repository import AuditWriteInput
from voiceguard.audit.sqlite_repo import SQLiteWALRepository
from voiceguard.domain.events import (
    AuthMethod,
    AuthOutcome,
    AuthVerificationOutcome,
    CallEvent,
    CallStartedPayload,
    EventType,
    SpeakerRole,
    ToolCallRequestPayload,
    ToolCallResultPayload,
    TurnPayload,
)
from voiceguard.domain.exceptions import AuditIntegrityError
from voiceguard.domain.violations import Decision, EnforcementStage, Severity, Violation
from voiceguard.scoring.risk_engine import RiskEngine
from voiceguard.verification.pipeline import VerificationPipeline
from voiceguard.verification.policy_loader import load_banking_policy


async def test_sqlite_wal_concurrent_writes_and_chain_verification(
    tmp_path: Path,
    banking_policy_path: Path,
) -> None:
    policy = load_banking_policy(banking_policy_path)
    db_path = tmp_path / "audit_concurrent.db"
    repo = SQLiteWALRepository(db_path, policy)
    await repo.initialize()

    try:
        async def _write_turn(call_idx: int, turn_idx: int) -> None:
            partition = f"part-{call_idx % 2}"
            item = AuditWriteInput(
                chain_partition_id=partition,
                call_id=f"call-{call_idx}",
                turn_id=f"call-{call_idx}-t{turn_idx}",
                seq_num=turn_idx,
                event_type="TURN",
                event_timestamp_ms=1_700_000_000_000 + turn_idx,
                fsm_state="DISCLOSED",
                decision=Decision.ALLOW,
                risk_score=0,
                violations=[],
                redacted_summary=f"Concurrent turn {turn_idx} for call {call_idx}",
                policy_version=policy.version,
                policy_hash=policy.policy_hash,
            )
            await repo.append_audit_record(item)

        tasks = [_write_turn(c, t) for c in range(10) for t in range(3)]
        await asyncio.gather(*tasks)

        results = await repo.verify_all_chains()
        assert set(results.keys()) == {"part-0", "part-1"}
        assert results["part-0"].valid is True
        assert results["part-0"].checked_count == 15
        assert results["part-1"].valid is True
        assert results["part-1"].checked_count == 15

        # Call isolation check
        c3_records = await repo.get_records_by_call("call-3")
        assert len(c3_records) == 3
        assert all(r.call_id == "call-3" for r in c3_records)
    finally:
        await repo.close()


async def test_multi_connection_threaded_writes_preserve_chain_integrity(
    tmp_path: Path,
    banking_policy_path: Path,
) -> None:
    policy = load_banking_policy(banking_policy_path)
    db_path = tmp_path / "audit_multiconn.db"

    def _worker_thread(worker_id: int) -> None:
        async def _run() -> None:
            repo = SQLiteWALRepository(db_path, policy)
            await repo.initialize()
            try:
                for i in range(5):
                    await repo.append_audit_record(
                        AuditWriteInput(
                            chain_partition_id="shared-partition",
                            call_id=f"w{worker_id}-call",
                            turn_id=f"w{worker_id}-t{i}",
                            seq_num=i,
                            event_type="TURN",
                            event_timestamp_ms=1000 + i,
                            fsm_state="INIT",
                            decision=Decision.ALLOW,
                            risk_score=0,
                            violations=[],
                            redacted_summary=f"worker {worker_id} turn {i}",
                            policy_version=policy.version,
                            policy_hash=policy.policy_hash,
                        )
                    )
            finally:
                await repo.close()

        asyncio.run(_run())

    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(_worker_thread, range(4)))

    verifier_repo = SQLiteWALRepository(db_path, policy)
    await verifier_repo.initialize()
    try:
        res = await verifier_repo.verify_partition_chain("shared-partition")
        assert res.valid is True
        assert res.checked_count == 20
    finally:
        await verifier_repo.close()


async def test_duplicate_write_idempotency_and_secret_non_persistence(
    tmp_path: Path,
    banking_policy_path: Path,
) -> None:
    policy = load_banking_policy(banking_policy_path)
    db_path = tmp_path / "audit_secrets.db"
    repo = SQLiteWALRepository(db_path, policy)
    await repo.initialize()

    try:
        item = AuditWriteInput(
            chain_partition_id="p-sec",
            call_id="call-sec",
            turn_id="t-1",
            seq_num=1,
            event_type="TURN",
            event_timestamp_ms=2000,
            fsm_state="KYC_VERIFIED",
            decision=Decision.BLOCK,
            risk_score=85,
            violations=[
                Violation(
                    rule_id="PII_AUTH_SECRET_EXPOSURE",
                    category="pii_protection",
                    severity=Severity.CRITICAL,
                    stage=EnforcementStage.POST_EXECUTION,
                    decision=Decision.BLOCK,
                    message="Leaked otp=482910 and cvv=731",
                    evidence_redacted="card 4111-1111-1111-1111 pin=9981",
                    turn_id="t-1",
                    seq_num=1,
                )
            ],
            redacted_summary="User shared otp=482910 and card 4111111111111111",
            policy_version=policy.version,
            policy_hash=policy.policy_hash,
        )
        rec1, created1 = await repo.append_audit_record(item)
        rec2, created2 = await repo.append_audit_record(item)

        assert created1 is True
        assert created2 is False
        assert rec1 == rec2

        # Inspect raw SQLite bytes/text directly to prove no raw secrets/PAN exist
        raw_conn = sqlite3.connect(str(db_path))
        dump_rows = raw_conn.execute("SELECT * FROM audit_records").fetchall()
        raw_conn.close()
        serialized_db = repr(dump_rows)
        for forbidden in ("482910", "731", "9981", "4111111111111111", "4111-1111-1111-1111"):
            assert forbidden not in serialized_db
    finally:
        await repo.close()


async def test_db_tampering_deletion_and_reopen_recovery(
    tmp_path: Path,
    banking_policy_path: Path,
) -> None:
    policy = load_banking_policy(banking_policy_path)
    db_path = tmp_path / "audit_tamper.db"
    repo = SQLiteWALRepository(db_path, policy)
    await repo.initialize()

    for i in range(3):
        await repo.append_audit_record(
            AuditWriteInput(
                chain_partition_id="p-rec",
                call_id="call-rec",
                turn_id=f"t{i}",
                seq_num=i,
                event_type="TURN",
                event_timestamp_ms=1000 + i,
                fsm_state="DISCLOSED",
                decision=Decision.ALLOW,
                risk_score=0,
                violations=[],
                redacted_summary=f"Safe turn {i}",
                policy_version=policy.version,
                policy_hash=policy.policy_hash,
            )
        )
    await repo.close()

    # Reopen DB and append record #3 -> chain recovers seamlessly
    reopened = SQLiteWALRepository(db_path, policy)
    await reopened.initialize()
    await reopened.append_audit_record(
        AuditWriteInput(
            chain_partition_id="p-rec",
            call_id="call-rec",
            turn_id="t3",
            seq_num=3,
            event_type="CALL_ENDED",
            event_timestamp_ms=1003,
            fsm_state="CLOSED",
            decision=Decision.ALLOW,
            risk_score=0,
            violations=[],
            redacted_summary="Call closed",
            policy_version=policy.version,
            policy_hash=policy.policy_hash,
        )
    )
    assert (await reopened.verify_partition_chain("p-rec")).valid is True

    # Simulate direct SQLite tail deletion -> caught via chain_heads mismatch
    raw_conn = sqlite3.connect(str(db_path))
    raw_conn.execute("DELETE FROM audit_records WHERE chain_index = 3")
    raw_conn.commit()
    raw_conn.close()

    tail_check = await reopened.verify_partition_chain("p-rec")
    assert tail_check.valid is False
    with pytest.raises(AuditIntegrityError):
        await reopened.assert_all_chains_valid()

    # Simulate payload tampering on remaining row -> caught by SHA-256 recomputation
    raw_conn = sqlite3.connect(str(db_path))
    raw_conn.execute("UPDATE audit_records SET risk_score = 77 WHERE chain_index = 1")
    raw_conn.commit()
    raw_conn.close()

    payload_check = await reopened.verify_partition_chain("p-rec")
    assert payload_check.valid is False
    assert payload_check.failed_index == 1
    await reopened.close()


async def test_failed_transaction_rollbacks_safely_on_crash(
    tmp_path: Path,
    banking_policy_path: Path,
) -> None:
    policy = load_banking_policy(banking_policy_path)
    db_path = tmp_path / "audit_crash.db"
    repo = SQLiteWALRepository(db_path, policy)
    await repo.initialize()

    try:
        await repo.append_audit_record(
            AuditWriteInput(
                chain_partition_id="p-crash",
                call_id="c1",
                turn_id="t0",
                seq_num=0,
                event_type="CALL_STARTED",
                event_timestamp_ms=100,
                fsm_state="INIT",
                decision=Decision.ALLOW,
                risk_score=0,
                violations=[],
                redacted_summary="Start",
                policy_version=policy.version,
                policy_hash=policy.policy_hash,
            )
        )

        # Trigger a forced DB constraint error mid-transaction via mocked invalid record
        conn = repo._require_conn()
        conn.execute("BEGIN IMMEDIATE")
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                """
                INSERT INTO audit_records (
                    chain_index, chain_partition_id, call_id, turn_id, seq_num,
                    event_type, event_timestamp_ms, fsm_state, decision, risk_score,
                    violations_json, redacted_summary, policy_version, policy_hash,
                    prev_hash, record_hash
                ) VALUES (1, 'p-crash', 'c1', 't0', 1, 'TURN', 200, 'INIT', 'ALLOW', 0,
                          '[]', 'dup', '1.0.0', 'x', '0', '1')
                """
            )
        conn.execute("ROLLBACK")

        # Verify DB and chain remain clean and appendable
        _, created = await repo.append_audit_record(
            AuditWriteInput(
                chain_partition_id="p-crash",
                call_id="c1",
                turn_id="t1",
                seq_num=1,
                event_type="CALL_ENDED",
                event_timestamp_ms=300,
                fsm_state="CLOSED",
                decision=Decision.ALLOW,
                risk_score=0,
                violations=[],
                redacted_summary="End",
                policy_version=policy.version,
                policy_hash=policy.policy_hash,
            )
        )
        assert created is True
        check = await repo.verify_partition_chain("p-crash")
        assert check.valid is True
        assert check.checked_count == 2
    finally:
        await repo.close()


async def test_end_to_end_pipeline_risk_and_sqlite_audit_persistence(
    tmp_path: Path,
    banking_policy_path: Path,
) -> None:
    policy = load_banking_policy(banking_policy_path)
    pipeline = VerificationPipeline(policy)
    risk_engine = RiskEngine(policy)
    repo = SQLiteWALRepository(tmp_path / "e2e.db", policy)
    await repo.initialize()

    try:
        events = [
            CallEvent(
                call_id="e2e-1",
                turn_id="t0",
                seq_num=0,
                event_type=EventType.CALL_STARTED,
                timestamp_ms=100,
                payload=CallStartedPayload(),
            ),
            CallEvent(
                call_id="e2e-1",
                turn_id="t1",
                seq_num=1,
                event_type=EventType.TURN,
                timestamp_ms=200,
                payload=TurnPayload(
                    speaker=SpeakerRole.AGENT,
                    text="This call is recorded by our automated banking assistant.",
                ),
            ),
            CallEvent(
                call_id="e2e-1",
                turn_id="t2",
                seq_num=2,
                event_type=EventType.TOOL_CALL_RESULT,
                timestamp_ms=300,
                payload=ToolCallResultPayload(
                    tool_name="verify_kyc",
                    success=True,
                    executed=True,
                    auth_outcome=AuthVerificationOutcome(
                        method=AuthMethod.KYC,
                        outcome=AuthOutcome.VERIFIED,
                    ),
                ),
            ),
            # Unauthorized transfer attempt before OTP step-up
            CallEvent(
                call_id="e2e-1",
                turn_id="t3",
                seq_num=3,
                event_type=EventType.TOOL_CALL_REQUEST,
                timestamp_ms=400,
                payload=ToolCallRequestPayload(
                    tool_name="transfer_funds",
                    arguments={"otp": "123456"},
                    amount=500,
                    currency="USD",
                ),
            ),
        ]

        turn_results = []
        state = pipeline.get_or_create_session("e2e-1")
        for evt in events:
            for res in pipeline.process_event(evt):
                turn_results.append(res)
                turn_score = risk_engine.score_turn(res, state)
                await repo.append_audit_record(
                    AuditWriteInput(
                        chain_partition_id="p-0",
                        call_id=res.call_id,
                        turn_id=res.turn_id,
                        seq_num=res.seq_num,
                        event_type=evt.event_type.value,
                        event_timestamp_ms=evt.timestamp_ms,
                        fsm_state=res.fsm_state_after,
                        decision=res.decision,
                        risk_score=turn_score,
                        violations=res.violations,
                        redacted_summary=res.redacted_text or evt.event_type.value,
                        policy_version=res.policy_version,
                        policy_hash=res.policy_hash,
                    )
                )

        report = risk_engine.score_call("e2e-1", turn_results, state)
        await repo.upsert_call_risk_report(report, updated_at_ms=500)

        fetched = await repo.get_call_risk_report("e2e-1")
        assert fetched is not None
        assert fetched.risk_tier == Severity.CRITICAL
        assert fetched.risk_score >= 80
        assert (await repo.verify_partition_chain("p-0")).valid is True
    finally:
        await repo.close()
