"""Typed domain exceptions for VoiceGuard AI."""


class VoiceGuardError(Exception):
    """Base exception for all VoiceGuard domain and verification errors."""


class PolicyValidationError(VoiceGuardError):
    """Raised when a YAML policy bundle fails schema or referential integrity checks."""


class EventValidationError(VoiceGuardError):
    """Raised when an incoming call event violates canonical schema requirements."""


class SensitiveSecretPersistenceError(VoiceGuardError):
    """Raised if raw OTP, PIN, or CVV secrets attempt to enter persistent state or audit logs."""


class DuplicateEventError(VoiceGuardError):
    """Raised when an event with an already processed (call_id, turn_id) arrives."""


class UnauthorizedToolCallError(VoiceGuardError):
    """Raised when a banking tool call violates pre-execution authorization invariants."""


class SequenceOrderError(VoiceGuardError):
    """Raised when call event sequence ordering violates reorder bounds."""


class AuditIntegrityError(VoiceGuardError):
    """Raised when SHA-256 audit hash-chain verification detects tampering or a fork."""
