"""FastAPI service and routes for VoiceGuard AI."""

from voiceguard.api.main import app, create_app
from voiceguard.api.service import VoiceGuardService

__all__ = ["VoiceGuardService", "app", "create_app"]
