"""Typed runtime configuration for VoiceGuard AI."""

from pathlib import Path
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded from environment variables with VOICEGUARD_ prefix."""

    model_config = SettingsConfigDict(
        env_prefix="VOICEGUARD_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "VoiceGuard AI"
    environment: Literal["development", "test", "production"] = "development"
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"

    # Policy configuration
    policy_path: Path = Field(default=Path("configs/policies/banking_v1.yaml"))

    # Storage backend: SQLite WAL initially, Postgres optional extension
    db_backend: Literal["sqlite", "postgres"] = "sqlite"
    sqlite_path: Path = Field(default=Path("data/voiceguard_audit.db"))
    postgres_dsn: str | None = None

    # Queue backend: asyncio partitioned queue initially, Redis Streams optional extension
    queue_backend: Literal["asyncio", "redis"] = "asyncio"
    redis_url: str | None = None
    worker_partitions: int = Field(default=4, ge=1, le=64)
    queue_max_size: int = Field(default=10_000, ge=1)
    shutdown_drain_timeout_seconds: float = Field(default=10.0, ge=0.1, le=120.0)

    # API & payload safeguards
    max_request_bytes: int = Field(default=65_536, ge=1024, le=1_048_576)
    cors_origins: list[str] = Field(
        default_factory=lambda: [
            "http://localhost:5173",
            "http://127.0.0.1:5173",
            "http://localhost:3000",
        ]
    )

    # Alerting controls
    alert_risk_threshold: int = Field(default=50, ge=1, le=100)
    alert_dedup_window_seconds: int = Field(default=300, ge=0, le=86_400)

    # Sequence & ordering controls
    reorder_window_ms: int = Field(default=250, ge=0, le=10_000)
    max_reorder_buffer: int = Field(default=32, ge=1, le=256)

    # Optional semantic scorer (strictly advisory, offline by default)
    semantic_scorer_enabled: bool = False
    semantic_timeout_ms: int = Field(default=50, ge=5, le=2000)


def get_settings() -> Settings:
    """Return validated application settings."""
    return Settings()
