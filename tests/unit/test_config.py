"""Tests for runtime configuration loading and validation."""

from pathlib import Path

import pytest
from pydantic import ValidationError

from voiceguard.config import Settings, get_settings


def test_default_settings_use_simple_local_backends(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("VOICEGUARD_DB_BACKEND", raising=False)
    monkeypatch.delenv("VOICEGUARD_QUEUE_BACKEND", raising=False)
    settings = get_settings()
    assert settings.db_backend == "sqlite"
    assert settings.queue_backend == "asyncio"
    assert settings.semantic_scorer_enabled is False
    assert settings.policy_path == Path("configs/policies/banking_v1.yaml")


def test_settings_env_override(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("VOICEGUARD_WORKER_PARTITIONS", "8")
    monkeypatch.setenv("VOICEGUARD_LOG_LEVEL", "DEBUG")
    settings = Settings()
    assert settings.worker_partitions == 8
    assert settings.log_level == "DEBUG"


def test_invalid_worker_partitions_rejected() -> None:
    with pytest.raises(ValidationError):
        Settings(worker_partitions=0)
