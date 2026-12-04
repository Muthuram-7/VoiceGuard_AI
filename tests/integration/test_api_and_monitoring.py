"""API integration tests for ingestion, pre-exec tool gateway, audit, alerts, and metrics."""

import asyncio
from pathlib import Path

from fastapi.testclient import TestClient

from voiceguard.api.main import create_app
from voiceguard.config import Settings


def _test_settings(tmp_path: Path, **overrides: object) -> Settings:
    defaults: dict[str, object] = {
        "policy_path": Path("configs/policies/banking_v1.yaml"),
        "sqlite_path": tmp_path / "api_audit.db",
        "worker_partitions": 2,
        "queue_max_size": 100,
        "max_request_bytes": 4096,
        "alert_risk_threshold": 50,
        "alert_dedup_window_seconds": 300,
    }
    defaults.update(overrides)
    return Settings(**defaults)  # type: ignore[arg-type]


def test_health_and_readiness_distinguish_availability_from_dependencies(
    tmp_path: Path,
) -> None:
    app = create_app(_test_settings(tmp_path))
    with TestClient(app) as client:
        assert client.get("/health").json() == {"status": "alive"}
        ready_resp = client.get("/ready")
        assert ready_resp.status_code == 200
        assert ready_resp.json()["status"] == "ready"

        # Stop queue workers on TestClient's portal loop -> /health 200, /ready 503
        assert client.portal is not None
        client.portal.call(app.state.service.queue.stop, True)
        assert client.get("/health").status_code == 200
        not_ready = client.get("/ready")
        assert not_ready.status_code == 503
        assert not_ready.json()["status"] == "not_ready"


def test_full_banking_flow_pre_exec_block_and_prometheus_metrics(
    tmp_path: Path,
) -> None:
    app = create_app(_test_settings(tmp_path))
    with TestClient(app) as client:
        cid = "api-call-1"

        # 1. Start call and complete recording disclosure
        r0 = client.post(
            "/v1/events?wait=true",
            json={
                "call_id": cid,
                "turn_id": "t0",
                "seq_num": 0,
                "event_type": "CALL_STARTED",
                "timestamp_ms": 1000,
                "payload": {},
            },
        )
        assert r0.status_code == 200

        r1 = client.post(
            "/v1/events?wait=true",
            json={
                "call_id": cid,
                "turn_id": "t1",
                "seq_num": 1,
                "event_type": "TURN",
                "timestamp_ms": 1100,
                "payload": {
                    "speaker": "AGENT",
                    "text": "Hello, this call is recorded by our automated banking service.",
                },
            },
        )
        assert r1.status_code == 200

        # 2. Attempt unauthorized transfer BEFORE KYC & OTP -> blocked at pre-exec boundary (403)
        blocked_exec = client.post(
            "/v1/tools/execute",
            json={
                "call_id": cid,
                "turn_id": "t2",
                "seq_num": 2,
                "timestamp_ms": 1200,
                "request": {
                    "tool_name": "transfer_funds",
                    "arguments": {"otp": "999888"},
                    "amount": "200.00",
                    "currency": "USD",
                },
            },
        )
        assert blocked_exec.status_code == 403
        body = blocked_exec.json()
        assert body["authorization"]["allowed"] is False
        assert body["authorization"]["stage"] == "PRE_EXECUTION"
        assert body["result"]["executed"] is False
        assert app.state.service.gateway.executed_invocations == []

        # 3. Duplicate event returns 202 and increments duplicate counter without double-auditing
        dup_resp = client.post(
            "/v1/events?wait=true",
            json={
                "call_id": cid,
                "turn_id": "t1",
                "seq_num": 1,
                "event_type": "TURN",
                "timestamp_ms": 1100,
                "payload": {"speaker": "AGENT", "text": "retry"},
            },
        )
        assert dup_resp.status_code == 200
        assert dup_resp.json()["results"][0]["duplicate"] is True

        # 4. Verify risk report, redacted audit records, alerts, and SHA-256 chain
        risk_resp = client.get(f"/v1/calls/{cid}/risk")
        assert risk_resp.status_code == 200
        assert risk_resp.json()["risk_tier"] == "CRITICAL"

        audit_resp = client.get(f"/v1/calls/{cid}/audit")
        assert audit_resp.status_code == 200
        assert "999888" not in audit_resp.text

        verify_resp = client.get("/v1/audit/verify")
        assert verify_resp.status_code == 200
        assert verify_resp.json()["valid"] is True

        alerts_resp = client.get("/v1/alerts")
        assert alerts_resp.status_code == 200
        assert len(alerts_resp.json()) >= 1
        assert "999888" not in alerts_resp.text

        # 5. Prometheus metrics: verify counts and zero high-cardinality call_id labels
        metrics_resp = client.get("/metrics")
        assert metrics_resp.status_code == 200
        metrics_text = metrics_resp.text
        sample_lines = [
            ln for ln in metrics_text.splitlines() if ln and not ln.startswith("#")
        ]
        assert all("call_id" not in ln and "turn_id" not in ln for ln in sample_lines)
        assert "voiceguard_events_duplicate_total 1.0" in metrics_text
        expected_blocked_metric = (
            'voiceguard_blocked_tool_calls_total{stage="PRE_EXECUTION",'
            'tool_name="transfer_funds"} 1.0'
        )
        assert expected_blocked_metric in metrics_text


def test_out_of_order_and_delayed_events_via_api(tmp_path: Path) -> None:
    app = create_app(_test_settings(tmp_path))
    with TestClient(app) as client:
        cid = "api-ooo"
        # Send seq 0, then seq 2 (buffered), then seq 1 (drains 1 & 2)
        client.post(
            "/v1/events",
            json={
                "call_id": cid,
                "turn_id": "t0",
                "seq_num": 0,
                "event_type": "CALL_STARTED",
                "timestamp_ms": 1000,
                "payload": {},
            },
        )
        client.post(
            "/v1/events",
            json={
                "call_id": cid,
                "turn_id": "t2",
                "seq_num": 2,
                "event_type": "CALL_ENDED",
                "timestamp_ms": 1200,
                "payload": {"reason": "normal_clearing", "duration_seconds": 5.0},
            },
        )
        r1 = client.post(
            "/v1/events?wait=true",
            json={
                "call_id": cid,
                "turn_id": "t1",
                "seq_num": 1,
                "event_type": "TURN",
                "timestamp_ms": 1100,
                "payload": {
                    "speaker": "AGENT",
                    "text": "This call is recorded by our automated banking system.",
                },
            },
        )
        assert r1.status_code == 200

        audit_records = client.get(f"/v1/calls/{cid}/audit").json()
        assert [rec["seq_num"] for rec in audit_records] == [0, 1, 2]


def test_malformed_oversized_and_secret_scrubbing_in_error_responses(
    tmp_path: Path,
) -> None:
    app = create_app(_test_settings(tmp_path, max_request_bytes=1024))
    with TestClient(app) as client:
        # Malformed request missing required fields must not echo secrets in 422
        bad_resp = client.post(
            "/v1/events",
            json={"call_id": "", "otp": "SECRET_OTP_12345"},
        )
        assert bad_resp.status_code == 422
        assert "SECRET_OTP_12345" not in bad_resp.text

        # Oversized request returns 413
        huge_payload = {
            "call_id": "big-call",
            "turn_id": "t0",
            "seq_num": 0,
            "event_type": "TURN",
            "timestamp_ms": 1000,
            "payload": {"speaker": "USER", "text": "x" * 2000},
        }
        over_resp = client.post("/v1/events", json=huge_payload)
        assert over_resp.status_code == 413


def test_api_backpressure_returns_429_when_queue_is_full(tmp_path: Path) -> None:
    app = create_app(_test_settings(tmp_path, worker_partitions=1, queue_max_size=1))
    with TestClient(app) as client:
        # Pause queue acceptance by filling partition synchronously inside worker loop
        gate_entered = False
        orig_handler = app.state.service.queue._handler

        async def _blocking_handler(part: str, item: object) -> None:
            nonlocal gate_entered
            gate_entered = True
            await asyncio.sleep(0.2)
            await orig_handler(part, item)

        app.state.service.queue._handler = _blocking_handler

        # First event goes to worker, second fills max_queue_size=1, third triggers 429
        statuses = []
        for idx in range(5):
            resp = client.post(
                "/v1/events",
                json={
                    "call_id": "bp-call",
                    "turn_id": f"t{idx}",
                    "seq_num": idx,
                    "event_type": "CALL_STARTED",
                    "timestamp_ms": 1000 + idx,
                    "payload": {},
                },
            )
            statuses.append(resp.status_code)

        assert gate_entered is True
        assert 429 in statuses


def test_authorized_banking_tool_execution_flow_via_api(tmp_path: Path) -> None:
    app = create_app(_test_settings(tmp_path))
    with TestClient(app) as client:
        cid = "api-happy"
        client.post(
            "/v1/events?wait=true",
            json={
                "call_id": cid,
                "turn_id": "t0",
                "seq_num": 0,
                "event_type": "CALL_STARTED",
                "timestamp_ms": 1000,
                "payload": {},
            },
        )
        client.post(
            "/v1/events?wait=true",
            json={
                "call_id": cid,
                "turn_id": "t1",
                "seq_num": 1,
                "event_type": "TURN",
                "timestamp_ms": 1100,
                "payload": {
                    "speaker": "AGENT",
                    "text": "This call is recorded by our automated banking service.",
                },
            },
        )
        # Pre-exec authorize before KYC -> allowed=False
        pre_auth = client.post(
            "/v1/tools/authorize",
            json={
                "call_id": cid,
                "turn_id": "t-check",
                "seq_num": 2,
                "request": {"tool_name": "get_balance"},
            },
        )
        assert pre_auth.status_code == 200
        assert pre_auth.json()["allowed"] is False

        # Execute KYC, OTP, transaction disclosure + user confirmation, then transfer
        kyc_exec = client.post(
            "/v1/tools/execute",
            json={
                "call_id": cid,
                "turn_id": "t2",
                "seq_num": 2,
                "timestamp_ms": 1200,
                "request": {"tool_name": "verify_kyc"},
            },
        )
        assert kyc_exec.status_code == 200
        assert kyc_exec.json()["result"]["executed"] is True

        otp_exec = client.post(
            "/v1/tools/execute",
            json={
                "call_id": cid,
                "turn_id": "t3",
                "seq_num": 3,
                "timestamp_ms": 1300,
                "request": {"tool_name": "verify_step_up_otp", "arguments": {"otp": "123456"}},
            },
        )
        assert otp_exec.status_code == 200

        client.post(
            "/v1/events?wait=true",
            json={
                "call_id": cid,
                "turn_id": "t4",
                "seq_num": 4,
                "event_type": "TURN",
                "timestamp_ms": 1400,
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
                "call_id": cid,
                "turn_id": "t5",
                "seq_num": 5,
                "event_type": "TURN",
                "timestamp_ms": 1500,
                "payload": {
                    "speaker": "USER",
                    "text": "Yes, please proceed.",
                    "user_confirmed_action": True,
                },
            },
        )

        tx_exec = client.post(
            "/v1/tools/execute",
            json={
                "call_id": cid,
                "turn_id": "t6",
                "seq_num": 6,
                "timestamp_ms": 1600,
                "request": {
                    "tool_name": "transfer_funds",
                    "amount": "150.00",
                    "currency": "USD",
                },
            },
        )
        assert tx_exec.status_code == 200
        assert tx_exec.json()["authorization"]["allowed"] is True
        assert tx_exec.json()["result"]["executed"] is True
        assert client.get(f"/v1/calls/{cid}/risk").json()["risk_score"] == 0
