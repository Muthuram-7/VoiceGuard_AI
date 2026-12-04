"""Unit tests for AuditRedactor and SHA-256 hash-chain tamper detection."""

from pathlib import Path

from voiceguard.audit.hash_chain import (
    GENESIS_HASH,
    build_chained_record,
    verify_chain,
)
from voiceguard.audit.redactor import AuditRedactor
from voiceguard.domain.violations import Decision, EnforcementStage, Severity, Violation
from voiceguard.verification.policy_loader import load_banking_policy


def test_redactor_scrubs_secrets_and_pan_before_storage(
    banking_policy_path: Path,
) -> None:
    policy = load_banking_policy(banking_policy_path)
    redactor = AuditRedactor(policy)

    raw = (
        "Agent echoed card 4111-1111-1111-1111, [otp=482910], "
        "pin: 9981, cvv=731, ssn 123-45-6789."
    )
    sanitized = redactor.sanitize_text(raw)
    assert "4111-1111-1111-1111" not in sanitized
    assert "482910" not in sanitized
    assert "9981" not in sanitized
    assert "731" not in sanitized
    assert "123-45-6789" not in sanitized
    assert "[REDACTED_PAN_****1111]" in sanitized
    assert "[otp=[REDACTED_SECRET]]" in sanitized
    assert "[REDACTED_SSN]" in sanitized


def test_hash_chain_detects_tampering_deletion_and_corruption(
    banking_policy_path: Path,
) -> None:
    policy = load_banking_policy(banking_policy_path)
    records = []
    prev = GENESIS_HASH
    for idx in range(4):
        rec = build_chained_record(
            chain_index=idx,
            chain_partition_id="p-0",
            call_id="call-hc",
            turn_id=f"t{idx}",
            seq_num=idx,
            event_type="TURN",
            event_timestamp_ms=1000 + idx,
            fsm_state="DISCLOSED",
            decision=Decision.ALLOW,
            risk_score=0,
            violations=[],
            redacted_summary=f"Turn {idx}",
            policy_version=policy.version,
            policy_hash=policy.policy_hash,
            prev_hash=prev,
        )
        records.append(rec)
        prev = rec.record_hash

    assert verify_chain(records).valid is True

    # 1. Payload tampering
    tampered_payload = list(records)
    tampered_payload[1] = tampered_payload[1].model_copy(update={"risk_score": 99})
    res_payload = verify_chain(tampered_payload)
    assert res_payload.valid is False
    assert res_payload.failed_index == 1

    # 2. Modified record_hash
    tampered_hash = list(records)
    tampered_hash[2] = tampered_hash[2].model_copy(update={"record_hash": "f" * 64})
    res_hash = verify_chain(tampered_hash)
    assert res_hash.valid is False
    assert res_hash.failed_index == 2

    # 3. Deleted middle record
    missing_middle = [records[0], records[2], records[3]]
    res_missing = verify_chain(missing_middle)
    assert res_missing.valid is False
    assert res_missing.failed_index == 1

    # 4. Deleted genesis record
    missing_genesis = records[1:]
    res_genesis = verify_chain(missing_genesis)
    assert res_genesis.valid is False
    assert res_genesis.failed_index == 0


def test_redactor_sanitizes_violation_evidence(banking_policy_path: Path) -> None:
    policy = load_banking_policy(banking_policy_path)
    redactor = AuditRedactor(policy)
    v = Violation(
        rule_id="PII_AUTH_SECRET_EXPOSURE",
        category="pii_protection",
        severity=Severity.CRITICAL,
        stage=EnforcementStage.POST_EXECUTION,
        decision=Decision.BLOCK,
        message="Leaked cvv=912 and card 4111111111111111",
        evidence_redacted="otp=654321",
        turn_id="t1",
        seq_num=1,
    )
    cleaned = redactor.sanitize_violation(v)
    assert "912" not in cleaned.message
    assert "4111111111111111" not in cleaned.message
    assert "654321" not in cleaned.evidence_redacted
