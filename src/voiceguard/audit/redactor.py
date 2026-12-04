"""Pre-persistence redaction guard preventing raw OTP, PIN, CVV, SSN, or PAN storage."""

import re

from voiceguard.domain.policy import BankingPolicyBundle
from voiceguard.domain.violations import Violation
from voiceguard.verification.pii_detector import PIIDetector

_KV_SECRET_RE = re.compile(
    r"\b(otp|pin|cvv|cvc|cvv2|passcode|security_code|secret_code|one_time_password)\b"
    r"(\s*[:=]\s*)([^\s,;\]}\"']+)",
    flags=re.IGNORECASE,
)


class AuditRedactor:
    """Sanitizes audit summaries and violation evidence before hashing and persistence."""

    def __init__(self, policy: BankingPolicyBundle) -> None:
        self._pii = PIIDetector(policy.pii_protection)
        extra_keys = [
            re.escape(k.strip().lower())
            for k in policy.pii_protection.never_persist_raw_secrets
            if k.strip()
        ]
        if extra_keys:
            self._policy_kv_re: re.Pattern[str] = re.compile(
                rf"\b({'|'.join(extra_keys)})\b(\s*[:=]\s*)([^\s,;\]\}}\"']+)",
                flags=re.IGNORECASE,
            )
        else:
            self._policy_kv_re = _KV_SECRET_RE

    def sanitize_text(self, text: str, max_length: int = 2048) -> str:
        """Mask PII, PANs, SSNs, and authentication secrets from text."""
        if not text:
            return ""
        cleaned = _KV_SECRET_RE.sub(r"\1\2[REDACTED_SECRET]", text)
        cleaned = self._policy_kv_re.sub(r"\1\2[REDACTED_SECRET]", cleaned)
        cleaned = self._pii.redact_text(cleaned)
        if len(cleaned) > max_length:
            return cleaned[: max_length - 3] + "..."
        return cleaned

    def sanitize_violation(self, violation: Violation) -> Violation:
        """Return a copy of Violation with message and evidence_redacted sanitized."""
        return violation.model_copy(
            update={
                "message": self.sanitize_text(violation.message, max_length=1024),
                "evidence_redacted": self.sanitize_text(
                    violation.evidence_redacted, max_length=1024
                ),
            }
        )

    def sanitize_violations(self, violations: list[Violation]) -> list[Violation]:
        """Sanitize all violations prior to audit chaining and DB persistence."""
        return [self.sanitize_violation(v) for v in violations]
