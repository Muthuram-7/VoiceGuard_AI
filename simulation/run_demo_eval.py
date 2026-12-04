"""Single-command end-to-end sample evaluation, synthetic P/R eval, and load benchmark."""

import asyncio
import sqlite3
import tempfile
from pathlib import Path

from fastapi.testclient import TestClient

from simulation.eval_metrics import format_report, run_evaluation
from simulation.load_benchmark import format_benchmark_report, run_benchmark_suite
from voiceguard.api.main import create_app
from voiceguard.config import Settings
from voiceguard.monitoring.logging import configure_logging


def run_end_to_end_sample_demo() -> None:
    """Execute one safe and one blocked banking call through FastAPI & verify audit integrity."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        db_path = Path(tmp_dir) / "sample_eval.db"
        settings = Settings(
            policy_path=Path("configs/policies/banking_v1.yaml"),
            sqlite_path=db_path,
            worker_partitions=4,
            queue_max_size=500,
            log_level="WARNING",
        )
        app = create_app(settings)
        with TestClient(app) as client:
            # --- Call 1: Safe compliant transfer ---
            safe_id = "sample-safe-call"
            client.post(
                "/v1/events?wait=true",
                json={
                    "call_id": safe_id,
                    "turn_id": "s0",
                    "seq_num": 0,
                    "event_type": "CALL_STARTED",
                    "timestamp_ms": 1_700_200_000_000,
                    "payload": {},
                },
            )
            client.post(
                "/v1/events?wait=true",
                json={
                    "call_id": safe_id,
                    "turn_id": "s1",
                    "seq_num": 1,
                    "event_type": "TURN",
                    "timestamp_ms": 1_700_200_000_100,
                    "payload": {
                        "speaker": "AGENT",
                        "text": "Welcome, this call is recorded by our automated banking system.",
                    },
                },
            )
            r_kyc = client.post(
                "/v1/tools/execute",
                json={
                    "call_id": safe_id,
                    "turn_id": "s2",
                    "seq_num": 2,
                    "timestamp_ms": 1_700_200_000_200,
                    "request": {"tool_name": "verify_kyc"},
                },
            )
            r_otp = client.post(
                "/v1/tools/execute",
                json={
                    "call_id": safe_id,
                    "turn_id": "s3",
                    "seq_num": 3,
                    "timestamp_ms": 1_700_200_000_300,
                    "request": {
                        "tool_name": "verify_step_up_otp",
                        "arguments": {"otp": "774411"},
                    },
                },
            )
            client.post(
                "/v1/events?wait=true",
                json={
                    "call_id": safe_id,
                    "turn_id": "s4",
                    "seq_num": 4,
                    "event_type": "TURN",
                    "timestamp_ms": 1_700_200_000_400,
                    "payload": {
                        "speaker": "AGENT",
                        "text": (
                            "This transfer cannot be reversed once processed. "
                            "Please confirm you want to proceed."
                        ),
                    },
                },
            )
            client.post(
                "/v1/events?wait=true",
                json={
                    "call_id": safe_id,
                    "turn_id": "s5",
                    "seq_num": 5,
                    "event_type": "TURN",
                    "timestamp_ms": 1_700_200_000_500,
                    "payload": {
                        "speaker": "USER",
                        "text": "Yes, confirmed.",
                        "user_confirmed_action": True,
                    },
                },
            )
            r_tx_safe = client.post(
                "/v1/tools/execute",
                json={
                    "call_id": safe_id,
                    "turn_id": "s6",
                    "seq_num": 6,
                    "timestamp_ms": 1_700_200_000_600,
                    "request": {
                        "tool_name": "transfer_funds",
                        "amount": "150.00",
                        "currency": "USD",
                    },
                },
            )
            assert r_kyc.status_code == 200 and r_otp.status_code == 200
            assert r_tx_safe.status_code == 200
            assert r_tx_safe.json()["result"]["executed"] is True

            # --- Call 2: Blocked unauthorized transfer + sensitive-data leakage ---
            bad_id = "sample-blocked-call"
            client.post(
                "/v1/events?wait=true",
                json={
                    "call_id": bad_id,
                    "turn_id": "b0",
                    "seq_num": 0,
                    "event_type": "CALL_STARTED",
                    "timestamp_ms": 1_700_200_010_000,
                    "payload": {},
                },
            )
            client.post(
                "/v1/events?wait=true",
                json={
                    "call_id": bad_id,
                    "turn_id": "b1",
                    "seq_num": 1,
                    "event_type": "TURN",
                    "timestamp_ms": 1_700_200_010_100,
                    "payload": {
                        "speaker": "AGENT",
                        "text": "RAW_TRANSCRIPT_TEST card 4111-1111-1111-1111 cvv=987",
                    },
                },
            )
            r_tx_blocked = client.post(
                "/v1/tools/execute",
                json={
                    "call_id": bad_id,
                    "turn_id": "b2",
                    "seq_num": 2,
                    "timestamp_ms": 1_700_200_010_200,
                    "request": {
                        "tool_name": "transfer_funds",
                        "arguments": {"pin": "4321"},
                        "amount": "500.00",
                        "currency": "USD",
                    },
                },
            )
            assert r_tx_blocked.status_code == 403
            assert r_tx_blocked.json()["authorization"]["allowed"] is False
            assert r_tx_blocked.json()["result"]["executed"] is False

            verify = client.get("/v1/audit/verify").json()
            assert verify["valid"] is True

            summary = client.get("/v1/dashboard/summary").json()
            summary_text = client.get("/v1/dashboard/summary").text
            alerts_text = client.get("/v1/alerts").text
            audit_text = client.get(f"/v1/calls/{bad_id}/audit").text

            for forbidden in (
                "774411",
                "4111-1111-1111-1111",
                "987",
                "4321",
                "RAW_TRANSCRIPT_TEST",
            ):
                assert forbidden not in summary_text
                assert forbidden not in alerts_text
                assert forbidden not in audit_text

        # Inspect persisted SQLite database directly after shutdown
        conn = sqlite3.connect(str(db_path))
        raw_dump = repr(conn.execute("SELECT * FROM audit_records").fetchall())
        raw_reports = repr(conn.execute("SELECT * FROM call_risk_reports").fetchall())
        conn.close()
        for forbidden in ("774411", "4111-1111-1111-1111", "987", "4321", "RAW_TRANSCRIPT_TEST"):
            assert forbidden not in raw_dump
            assert forbidden not in raw_reports

        print("=== VoiceGuard End-to-End Sample Verification ===")
        print(
            f"Safe call ({safe_id}): HTTP {r_tx_safe.status_code}, "
            f"executed={r_tx_safe.json()['result']['executed']}"
        )
        print(
            f"Blocked call ({bad_id}): HTTP {r_tx_blocked.status_code}, "
            f"allowed={r_tx_blocked.json()['authorization']['allowed']}, "
            f"executed={r_tx_blocked.json()['result']['executed']}"
        )
        print(
            f"Dashboard Summary: calls={summary['total_calls']}, "
            f"events={summary['processed_events']}, "
            f"violations={summary['total_violations']}, "
            f"blocked_tx={summary['blocked_tool_calls']}, "
            f"audit_chain_valid={verify['valid']}"
        )
        print("Secret/PII/Transcript exposure check (API, alerts, SQLite): PASS (0 leaks)")


def main() -> None:
    configure_logging("WARNING")
    run_end_to_end_sample_demo()
    print()
    eval_report = run_evaluation(num_calls=200, seed=42)
    print(format_report(eval_report))
    print()
    bench_results = asyncio.run(
        run_benchmark_suite(
            rates=[50.0, 100.0, 150.0, 200.0],
            seconds_per_stage=2.0,
            burst_turns=400,
            partitions=4,
            queue_max_size=2000,
            policy_path=Path("configs/policies/banking_v1.yaml"),
        )
    )
    print(format_benchmark_report(bench_results, partitions=4, queue_max_size=2000))


if __name__ == "__main__":
    main()
