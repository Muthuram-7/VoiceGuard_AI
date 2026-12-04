"""Liveness, dependency readiness, and Prometheus /metrics endpoints."""

from fastapi import APIRouter, Request, Response, status
from fastapi.responses import JSONResponse

from voiceguard.api.service import VoiceGuardService

router = APIRouter(tags=["observability"])


def _get_service(request: Request) -> VoiceGuardService:
    service: VoiceGuardService = request.app.state.service
    return service


@router.get("/health")
async def health_liveness() -> dict[str, str]:
    """Liveness probe: confirms FastAPI service process is responsive."""
    return {"status": "alive"}


@router.get("/ready")
async def readiness_check(request: Request) -> JSONResponse:
    """Readiness probe: confirms SQLite WAL DB and partition workers are ready."""
    service = _get_service(request)
    ready, checks = await service.is_ready()
    payload = {
        "status": "ready" if ready else "not_ready",
        "checks": checks,
        "queue_depths": service.queue.queue_depths(),
    }
    return JSONResponse(
        status_code=status.HTTP_200_OK if ready else status.HTTP_503_SERVICE_UNAVAILABLE,
        content=payload,
    )


@router.get("/metrics")
async def prometheus_metrics(request: Request) -> Response:
    """Expose Prometheus-compatible metrics with low-cardinality labels."""
    service = _get_service(request)
    payload, content_type = service.metrics.render_prometheus()
    return Response(content=payload, media_type=content_type)
