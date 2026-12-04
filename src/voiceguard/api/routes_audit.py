"""Audit-chain verification, call risk report, and alerts API routes."""

from dataclasses import asdict

from fastapi import APIRouter, HTTPException, Query, Request, status
from pydantic import BaseModel, ConfigDict

from voiceguard.alerting.dispatcher import AlertRecord
from voiceguard.api.service import VoiceGuardService
from voiceguard.domain.violations import AuditRecord, CallRiskReport

router = APIRouter(prefix="/v1", tags=["audit"])


class PartitionChainStatus(BaseModel):
    """Serializable chain verification result for one partition."""

    model_config = ConfigDict(frozen=True)

    valid: bool
    checked_count: int
    failure_reason: str | None = None
    failed_index: int | None = None


class AuditVerifyResponse(BaseModel):
    """Overall SHA-256 audit-chain verification response."""

    model_config = ConfigDict(frozen=True)

    valid: bool
    total_partitions: int
    partitions: dict[str, PartitionChainStatus]


def _get_service(request: Request) -> VoiceGuardService:
    service: VoiceGuardService = request.app.state.service
    return service


@router.get("/calls/{call_id}/risk", response_model=CallRiskReport)
async def get_call_risk(call_id: str, request: Request) -> CallRiskReport:
    """Return latest CallRiskReport for call_id."""
    service = _get_service(request)
    report = await service.get_call_risk(call_id)
    if report is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"No risk report found for call_id '{call_id}'.",
        )
    return report


@router.get("/calls/{call_id}/audit", response_model=list[AuditRecord])
async def get_call_audit(call_id: str, request: Request) -> list[AuditRecord]:
    """Return redacted, hash-chained audit records for call_id."""
    service = _get_service(request)
    records = await service.get_call_audit(call_id)
    if not records:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"No audit records found for call_id '{call_id}'.",
        )
    return records


@router.get("/audit/verify", response_model=AuditVerifyResponse)
async def verify_audit_chain(
    request: Request,
    partition_id: str | None = Query(default=None),
) -> AuditVerifyResponse:
    """Verify SHA-256 hash-chain integrity across all or one partition."""
    service = _get_service(request)
    raw_results = await service.verify_audit_chains(partition_id=partition_id)
    partitions = {
        part: PartitionChainStatus(**asdict(res))
        for part, res in raw_results.items()
    }
    all_valid = all(item.valid for item in partitions.values())
    return AuditVerifyResponse(
        valid=all_valid,
        total_partitions=len(partitions),
        partitions=partitions,
    )


@router.get("/alerts", response_model=list[AlertRecord])
async def get_recent_alerts(
    request: Request,
    limit: int = Query(default=100, ge=1, le=500),
) -> list[AlertRecord]:
    """Return recent deduplicated, redacted safety alerts."""
    service = _get_service(request)
    return service.list_alerts(limit=limit)
