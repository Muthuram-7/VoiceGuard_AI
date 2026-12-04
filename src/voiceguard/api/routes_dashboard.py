"""Dashboard aggregation and sanitized call-detail endpoints."""

from dataclasses import asdict
from typing import Annotated

from fastapi import APIRouter, HTTPException, Query, Request, status
from pydantic import BaseModel, ConfigDict

from voiceguard.alerting.dispatcher import AlertRecord
from voiceguard.api.routes_audit import PartitionChainStatus
from voiceguard.api.service import VoiceGuardService
from voiceguard.domain.violations import AuditRecord, CallRiskReport, Severity

router = APIRouter(prefix="/v1/dashboard", tags=["dashboard"])


class QueueHealthSummary(BaseModel):
    """Queue and worker runtime health snapshot."""

    model_config = ConfigDict(frozen=True)

    running: bool
    total_depth: int
    partitions: dict[str, int]
    dead_letter_count: int


class LatencyStatsMs(BaseModel):
    """Observed worker latency percentiles in milliseconds (null if no samples)."""

    model_config = ConfigDict(frozen=True)

    sample_count: int
    p50: float | None
    p95: float | None
    p99: float | None


class AuditChainSummary(BaseModel):
    """Overall SHA-256 chain integrity snapshot."""

    model_config = ConfigDict(frozen=True)

    valid: bool
    total_partitions: int
    partitions: dict[str, PartitionChainStatus]


class DashboardSummaryResponse(BaseModel):
    """Sanitized operations dashboard summary aggregated from SQLite WAL."""

    model_config = ConfigDict(frozen=True)

    total_calls: int
    processed_events: int
    total_violations: int
    blocked_tool_calls: int
    decision_counts: dict[str, int]
    risk_distribution: dict[str, int]
    queue_health: QueueHealthSummary
    latency_ms: LatencyStatsMs
    audit_chain: AuditChainSummary
    recent_alerts: list[AlertRecord]
    policy_version: str
    policy_hash: str
    currency: str


class CallSummaryItem(BaseModel):
    """Sanitized per-call risk summary item."""

    model_config = ConfigDict(frozen=True)

    call_id: str
    risk_score: int
    risk_tier: Severity
    total_violations: int
    critical_count: int
    reasons: list[str]
    updated_at_ms: int


class CallDetailResponse(BaseModel):
    """Combined sanitized CallRiskReport and hash-chained audit timeline."""

    model_config = ConfigDict(frozen=True)

    risk_report: CallRiskReport
    timeline: list[AuditRecord]


def _get_service(request: Request) -> VoiceGuardService:
    service: VoiceGuardService = request.app.state.service
    return service


@router.get("/summary", response_model=DashboardSummaryResponse)
async def get_dashboard_summary(
    request: Request,
    start_ms: int | None = Query(default=None, ge=0),
    end_ms: int | None = Query(default=None, ge=0),
    alerts_limit: int = Query(default=20, ge=1, le=100),
) -> DashboardSummaryResponse:
    """Return aggregated dashboard KPIs, risk distribution, alerts, and chain status."""
    if start_ms is not None and end_ms is not None and start_ms > end_ms:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="start_ms cannot be greater than end_ms.",
        )

    service = _get_service(request)
    agg = await service.get_dashboard_aggregates(start_ms=start_ms, end_ms=end_ms)
    chain_map = await service.verify_audit_chains()
    partitions_status = {
        part: PartitionChainStatus(**asdict(res)) for part, res in chain_map.items()
    }
    chain_valid = all(item.valid for item in partitions_status.values())

    depths = service.queue.queue_depths()
    lat = service.metrics.get_latency_percentiles_ms()

    raw_alerts = service.list_alerts(limit=alerts_limit * 2)
    filtered_alerts = [
        a
        for a in raw_alerts
        if (start_ms is None or a.timestamp_ms >= start_ms)
        and (end_ms is None or a.timestamp_ms <= end_ms)
    ][:alerts_limit]

    return DashboardSummaryResponse(
        total_calls=agg.total_calls,
        processed_events=agg.processed_events,
        total_violations=agg.total_violations,
        blocked_tool_calls=agg.blocked_tool_calls,
        decision_counts=agg.decision_counts,
        risk_distribution=agg.risk_distribution,
        queue_health=QueueHealthSummary(
            running=service.queue.is_running(),
            total_depth=sum(depths.values()),
            partitions=depths,
            dead_letter_count=service.queue.dead_letter_count,
        ),
        latency_ms=LatencyStatsMs(
            sample_count=int(lat["sample_count"] or 0),
            p50=float(lat["p50"]) if lat["p50"] is not None else None,
            p95=float(lat["p95"]) if lat["p95"] is not None else None,
            p99=float(lat["p99"]) if lat["p99"] is not None else None,
        ),
        audit_chain=AuditChainSummary(
            valid=chain_valid,
            total_partitions=len(partitions_status),
            partitions=partitions_status,
        ),
        recent_alerts=filtered_alerts,
        policy_version=service.policy.version,
        policy_hash=service.policy.policy_hash,
        currency=service.policy.transaction_limits.currency,
    )


@router.get("/calls", response_model=list[CallSummaryItem])
async def list_dashboard_calls(
    request: Request,
    start_ms: int | None = Query(default=None, ge=0),
    end_ms: int | None = Query(default=None, ge=0),
    risk_tier: Annotated[Severity | None, Query()] = None,
    limit: int = Query(default=50, ge=1, le=200),
) -> list[CallSummaryItem]:
    """Return sanitized recent banking calls with optional time-range and tier filter."""
    if start_ms is not None and end_ms is not None and start_ms > end_ms:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="start_ms cannot be greater than end_ms.",
        )
    service = _get_service(request)
    rows = await service.list_call_summaries(
        start_ms=start_ms, end_ms=end_ms, risk_tier=risk_tier, limit=limit
    )
    return [CallSummaryItem(**asdict(r)) for r in rows]


@router.get("/calls/{call_id}", response_model=CallDetailResponse)
async def get_dashboard_call_detail(
    call_id: str, request: Request
) -> CallDetailResponse:
    """Return sanitized risk report and verification timeline for a single call_id."""
    service = _get_service(request)
    report = await service.get_call_risk(call_id)
    if report is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"No risk report found for call_id '{call_id}'.",
        )
    timeline = await service.get_call_audit(call_id)
    return CallDetailResponse(risk_report=report, timeline=timeline)
