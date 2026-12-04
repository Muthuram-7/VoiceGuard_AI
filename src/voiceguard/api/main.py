"""FastAPI application factory, lifespan management, and security middleware."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from voiceguard.api.routes_audit import router as audit_router
from voiceguard.api.routes_dashboard import router as dashboard_router
from voiceguard.api.routes_health import router as health_router
from voiceguard.api.routes_ingest import router as ingest_router
from voiceguard.api.service import VoiceGuardService
from voiceguard.config import Settings, get_settings
from voiceguard.monitoring.logging import configure_logging


def _sanitize_validation_errors(errors: list[Any]) -> list[dict[str, Any]]:
    """Strip input echo values from 422 errors so raw secrets/PII are never returned."""
    sanitized: list[dict[str, Any]] = []
    for err in errors:
        if isinstance(err, dict):
            sanitized.append(
                {
                    "loc": err.get("loc"),
                    "msg": err.get("msg"),
                    "type": err.get("type"),
                }
            )
    return sanitized


def create_app(settings: Settings | None = None) -> FastAPI:
    """Construct the FastAPI app with lifecycle-managed VoiceGuardService."""
    cfg = settings or get_settings()
    configure_logging(cfg.log_level)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        service = VoiceGuardService.from_settings(cfg)
        app.state.service = service
        await service.start()
        try:
            yield
        finally:
            await service.stop()

    app = FastAPI(
        title=cfg.app_name,
        version="0.1.0",
        description="Deterministic Safety & Invariant Verification for Banking Voice Agents",
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.cors_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["Content-Type", "Authorization"],
    )

    @app.middleware("http")
    async def enforce_max_payload_size(request: Request, call_next: Any) -> Any:
        content_len = request.headers.get("content-length")
        if content_len is not None:
            try:
                if int(content_len) > cfg.max_request_bytes:
                    service: VoiceGuardService | None = getattr(
                        app.state, "service", None
                    )
                    if service is not None:
                        service.metrics.events_rejected_total.labels(
                            reason="oversized"
                        ).inc()
                    return JSONResponse(
                        status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                        content={
                            "error": "payload_too_large",
                            "max_request_bytes": cfg.max_request_bytes,
                        },
                    )
            except ValueError:
                return JSONResponse(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    content={"error": "invalid_content_length"},
                )

        body = await request.body()
        if len(body) > cfg.max_request_bytes:
            service = getattr(app.state, "service", None)
            if service is not None:
                service.metrics.events_rejected_total.labels(reason="oversized").inc()
            return JSONResponse(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                content={
                    "error": "payload_too_large",
                    "max_request_bytes": cfg.max_request_bytes,
                },
            )
        return await call_next(request)

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(
        _request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        service: VoiceGuardService | None = getattr(app.state, "service", None)
        if service is not None:
            service.metrics.events_rejected_total.labels(reason="validation_error").inc()
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            content={
                "error": "validation_error",
                "details": _sanitize_validation_errors(list(exc.errors())),
            },
        )

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(
        _request: Request, exc: Exception
    ) -> JSONResponse:
        service: VoiceGuardService | None = getattr(app.state, "service", None)
        if service is not None:
            service.metrics.processing_failures_total.labels(stage="api").inc()
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={
                "error": "internal_server_error",
                "type": type(exc).__name__,
            },
        )

    app.include_router(health_router)
    app.include_router(ingest_router)
    app.include_router(audit_router)
    app.include_router(dashboard_router)
    return app


app = create_app()
