"""Shared fixtures for VoiceGuard AI Phase 1 tests."""

from pathlib import Path

import pytest


@pytest.fixture(scope="session")
def project_root() -> Path:
    """Return repository root path."""
    return Path(__file__).resolve().parent.parent


@pytest.fixture(scope="session")
def banking_policy_path(project_root: Path) -> Path:
    """Return default banking policy YAML path."""
    return project_root / "configs" / "policies" / "banking_v1.yaml"
