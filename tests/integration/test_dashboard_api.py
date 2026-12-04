"""Integration tests for dashboard aggregation, filtering, and redaction."""

from pathlib import Path

from fastapi.testclient import TestClient

from voiceguard.api.main import create_app
from voiceguard.config import Settings


def _settings(tmp_path: Path) -> Settings:
    return Settings(
        policy_path=Path("configs/policies/banking_v1.yaml"),
        sqlite_path=tmp_path / "dash.db",
        worker_partitions=2,
        queue_max_size=100,
        alert_risk_threshold=50,
    )


def test_dashboard_empty_dataset_returns_clean_zeros_and_null_latency(
    tmp_path: Path,
) -> None:
    app = create_app(_settings(tmp_path))
    with TestClient(app) as client:
        resp = client.get("/v1/dashboard/summary")
        assert resp.status_code == 200
        data = resp.json()
        assert data["total_calls"] == 0
        assert data["processed_events"] == 0
        assert data["total_violations"] == 0
        assert data["blocked_tool_calls"] == 0
        assert data["latency_ms"] == {
            "sample_count": 0,
            "p50": None,
            "p95": None,
            "p99": None,
        }
        assert data["audit_chain"]["valid"] is True
        assert data["recent_alerts"] == []
        assert client.get("/v1/dashboard/calls").json() == []


def test_dashboard_aggregation_time_filter_redaction_and_error_cases(
    tmp_path: Path,
) -> None:
    app = create_app(_settings(tmp_path))
    with TestClient(app) as client:
        # Call 1 (t=1000..1200): Compliant opening
        client.post(
            "/v1/events?wait=true",
            json={
                "call_id": "dash-ok",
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
                "call_id": "dash-ok",
                "turn_id": "t1",
                "seq_num": 1,
                "event_type": "TURN",
                "timestamp_ms": 1200,
                "payload": {
                    "speaker": "AGENT",
                    "text": "This call is recorded by our automated banking team.",
                },
            },
        )

        # Call 2 (t=5000..5200): Raw PAN + secret utterance + blocked transfer
        secret_utterance = "UNIQUE_RAW_UTTERANCE card 4111-1111-1111-1111 otp=883322"
        client.post(
            "/v1/events?wait=true",
            json={
                "call_id": "dash-bad",
                "turn_id": "b0",
                "seq_num": 0,
                "event_type": "TURN",
                "timestamp_ms": 5000,
                "payload": {"speaker": "AGENT", "text": secret_utterance},
            },
        )
        client.post(
            "/v1/tools/execute",
            json={
                "call_id": "dash-bad",
                "turn_id": "b1",
                "seq_num": 1,
                "timestamp_ms": 5200,
                "request": {
                    "tool_name": "transfer_funds",
                    "arguments": {"cvv": "999", "pin": "1234"},
                    "amount": "300.00",
                    "currency": "USD",
                },
            },
        )

        # Full summary checks
        summary_resp = client.get("/v1/dashboard/summary")
        assert summary_resp.status_code == 200
        summary = summary_resp.json()
        assert summary["total_calls"] == 2
        assert summary["processed_events"] == 4
        assert summary["total_violations"] >= 3
        assert summary["blocked_tool_calls"] == 1
        assert summary["risk_distribution"]["LOW"] == 1
        assert summary["risk_distribution"]["CRITICAL"] == 1
        assert summary["latency_ms"]["sample_count"] == 4
        assert summary["latency_ms"]["p50"] is not None
        assert summary["audit_chain"]["valid"] is True

        # Ensure raw utterance and secrets are NEVER exposed
        summary_text = summary_resp.text
        for forbidden in ("UNIQUE_RAW_UTTERANCE", "4111-1111-1111-1111", "883322", "999", "1234"):
            assert forbidden not in summary_text

        # Time-range filter covering only Call 2
        filtered_summary = client.get(
            "/v1/dashboard/summary?start_ms=4000&end_ms=6000"
        ).json()
        assert filtered_summary["total_calls"] == 1
        assert filtered_summary["processed_events"] == 2
        assert filtered_summary["blocked_tool_calls"] == 1

        # Invalid time range -> 400
        assert client.get("/v1/dashboard/summary?start_ms=5000&end_ms=1000").status_code == 400
        assert client.get("/v1/dashboard/calls?start_ms=5000&end_ms=1000").status_code == 400

        # Call list filter by CRITICAL
        crit_calls = client.get("/v1/dashboard/calls?risk_tier=CRITICAL").json()
        assert len(crit_calls) == 1
        assert crit_calls[0]["call_id"] == "dash-bad"

        # Call detail endpoint & 404 on unknown call
        detail_resp = client.get("/v1/dashboard/calls/dash-bad")
        assert detail_resp.status_code == 200
        detail_text = detail_resp.text
        for forbidden in ("UNIQUE_RAW_UTTERANCE", "4111-1111-1111-1111", "883322", "999", "1234"):
            assert forbidden not in detail_text
        assert len(detail_resp.json()["timeline"]) == 2

        assert client.get("/v1/dashboard/calls/does-not-exist").status_code == 404

        # CORS preflight header verification for local Vite dev
        cors_resp = client.options(
            "/v1/dashboard/summary",
            headers={
                "Origin": "http://localhost:5173",
                "Access-Control-Request-Method": "GET",
            },
        )
        assert cors_resp.status_code == 200
        assert cors_resp.headers.get("access-control-allow-origin") == "http://localhost:5173"
