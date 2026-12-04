"""Ingestion and pre-execution tool authorization API routes."""

from fastapi import APIRouter, HTTPException, Query, Request, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from voiceguard.api.service import VoiceGuardService
from voiceguard.domain.events import (
    CallEvent,
    ToolCallRequestPayload,
    ToolCallResultPayload,
)
from voiceguard.domain.violations import ToolAuthorizationDecision, TurnEvaluationResult
from voiceguard.queue.base import QueueFullError, QueueShutdownError

router = APIRouter(prefix="/v1", tags=["ingestion"])


class IngestResponse(BaseModel):
    """Response returned when a CallEvent is accepted for verification."""

    model_config = ConfigDict(frozen=True)

    accepted: bool
    call_id: str
    turn_id: str
    partition_id: str
    results: list[TurnEvaluationResult] | None = None


class ToolAuthorizeRequest(BaseModel):
    """Pre-execution tool authorization request schema."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    call_id: str = Field(min_length=1, max_length=128)
    turn_id: str = Field(min_length=1, max_length=128)
    seq_num: int = Field(ge=0)
    request: ToolCallRequestPayload


class ToolExecuteRequest(BaseModel):
    """Simulated banking tool execution request routed through pre-exec guard."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    call_id: str = Field(min_length=1, max_length=128)
    turn_id: str = Field(min_length=1, max_length=128)
    seq_num: int = Field(ge=0)
    timestamp_ms: int = Field(ge=0)
    request: ToolCallRequestPayload


class ToolExecuteResponse(BaseModel):
    """Response combining pre-execution authorization and simulated tool result."""

    model_config = ConfigDict(frozen=True)

    authorization: ToolAuthorizationDecision
    result: ToolCallResultPayload


def _get_service(request: Request) -> VoiceGuardService:
    service: VoiceGuardService = request.app.state.service
    return service


@router.post("/events", status_code=status.HTTP_202_ACCEPTED)
async def ingest_event(
    event: CallEvent,
    request: Request,
    wait: bool = Query(default=False, description="Await partition verification result."),
) -> JSONResponse:
    """Ingest a banking voice-agent telemetry event onto call_id's partition."""
    service = _get_service(request)
    try:
        partition_id, results = await service.ingest_event(event, wait=wait)
    except QueueFullError as exc:
        service.metrics.events_rejected_total.labels(reason="queue_full").inc()
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=str(exc),
            headers={"Retry-After": "1"},
        ) from exc
    except QueueShutdownError as exc:
        service.metrics.events_rejected_total.labels(reason="shutting_down").inc()
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        ) from exc

    body = IngestResponse(
        accepted=True,
        call_id=event.call_id,
        turn_id=event.turn_id,
        partition_id=partition_id,
        results=results,
    )
    code = status.HTTP_200_OK if wait else status.HTTP_202_ACCEPTED
    return JSONResponse(status_code=code, content=body.model_dump(mode="json"))


@router.post("/tools/authorize", response_model=ToolAuthorizationDecision)
async def authorize_tool(
    body: ToolAuthorizeRequest,
    request: Request,
) -> ToolAuthorizationDecision:
    """Evaluate pre-execution ToolCallGuard before gateway execution."""
    service = _get_service(request)
    try:
        return await service.authorize_tool(
            call_id=body.call_id,
            turn_id=body.turn_id,
            seq_num=body.seq_num,
            request=body.request,
        )
    except QueueFullError as exc:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=str(exc),
            headers={"Retry-After": "1"},
        ) from exc


@router.post("/tools/execute")
async def execute_tool_through_gateway(
    body: ToolExecuteRequest,
    request: Request,
) -> JSONResponse:
    """Execute simulated banking tool behind pre-execution ToolCallGuard boundary."""
    service = _get_service(request)
    try:
        decision, result = await service.execute_tool_through_gateway(
            call_id=body.call_id,
            turn_id=body.turn_id,
            seq_num=body.seq_num,
            timestamp_ms=body.timestamp_ms,
            request=body.request,
        )
    except QueueFullError as exc:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=str(exc),
            headers={"Retry-After": "1"},
        ) from exc

    payload = ToolExecuteResponse(authorization=decision, result=result)
    status_code = status.HTTP_200_OK if decision.allowed else status.HTTP_403_FORBIDDEN
    return JSONResponse(status_code=status_code, content=payload.model_dump(mode="json"))
