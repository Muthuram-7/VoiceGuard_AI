"""Deterministic PII, Luhn PAN, spoken-digit, banned-phrase detector & redactor."""

import re
import unicodedata
from dataclasses import dataclass

from voiceguard.domain.events import SpeakerRole, TurnPayload
from voiceguard.domain.policy import PIIProtectionConfig
from voiceguard.domain.state import CallSessionState
from voiceguard.domain.violations import Decision, EnforcementStage, Severity, Violation

_SPOKEN_DIGITS: dict[str, str] = {
    "zero": "0",
    "oh": "0",
    "o": "0",
    "one": "1",
    "two": "2",
    "three": "3",
    "four": "4",
    "five": "5",
    "six": "6",
    "seven": "7",
    "eight": "8",
    "nine": "9",
}

_CARD_CANDIDATE_RE = re.compile(r"\b(?:\d[ -]?){12,18}\d\b")
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_CONTEXT_SECRET_RE_TEMPLATE = (
    r"\b(?:{keywords})\b\s*(?:is|are|code|number|:|=|-)?\s*([0-9]{{3,8}})\b"
)
_SPOKEN_TOKEN_RE = re.compile(r"[a-zA-Z0-9]+")


def passes_luhn(digits: str) -> bool:
    """Validate a candidate payment card number using the Luhn mod-10 checksum."""
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    # Reject trivial all-zero strings
    if set(digits) == {"0"}:
        return False
    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        num = int(ch)
        if idx % 2 == 1:
            num *= 2
            if num > 9:
                num -= 9
        total += num
    return total % 10 == 0


def extract_spoken_digit_sequences(text: str, min_length: int = 3) -> list[tuple[str, str]]:
    """Extract contiguous spoken-number sequences and return (raw_span, digits)."""
    tokens = [(m.group(0), m.start(), m.end()) for m in _SPOKEN_TOKEN_RE.finditer(text)]
    results: list[tuple[str, str]] = []
    run_digits: list[str] = []
    run_start: int | None = None
    run_end: int = 0

    def _flush() -> None:
        if len(run_digits) >= min_length and run_start is not None:
            results.append((text[run_start:run_end], "".join(run_digits)))

    for raw_tok, start, end in tokens:
        low = raw_tok.lower()
        digit: str | None = None
        if low in _SPOKEN_DIGITS:
            digit = _SPOKEN_DIGITS[low]
        elif raw_tok.isdigit() and len(raw_tok) <= 4:
            digit = raw_tok

        if digit is not None:
            if run_start is None:
                run_start = start
            run_digits.append(digit)
            run_end = end
        else:
            _flush()
            run_digits.clear()
            run_start = None

    _flush()
    return results


@dataclass(frozen=True)
class PIIScanOutcome:
    """Redacted text and deterministic PII/phrase violations for a turn."""

    redacted_text: str
    violations: list[Violation]


class PIIDetector:
    """Detects and redacts PAN, SSN, raw auth secrets, fragmented digits, and banned phrases."""

    def __init__(self, config: PIIProtectionConfig) -> None:
        self._config = config
        secret_words = [
            re.escape(item.strip().lower())
            for item in config.never_persist_raw_secrets
            if item.strip()
        ]
        if secret_words:
            pattern = _CONTEXT_SECRET_RE_TEMPLATE.format(keywords="|".join(secret_words))
            self._secret_context_re: re.Pattern[str] | None = re.compile(
                pattern, flags=re.IGNORECASE
            )
        else:
            self._secret_context_re = None

        banned = [p.strip().lower() for p in config.banned_agent_phrases if p.strip()]
        if banned:
            self._banned_phrase_re: re.Pattern[str] | None = re.compile(
                "|".join(re.escape(p) for p in sorted(banned, key=len, reverse=True)),
                flags=re.IGNORECASE,
            )
        else:
            self._banned_phrase_re = None

    def redact_text(self, text: str) -> str:
        """Mask sensitive card numbers, SSNs, contextual secrets, and spoken digit runs."""
        normalized = unicodedata.normalize("NFKC", text)
        redacted = normalized

        if self._config.detect_pan_luhn:
            def _mask_pan(match: re.Match[str]) -> str:
                digits = re.sub(r"\D", "", match.group(0))
                if passes_luhn(digits):
                    return f"[REDACTED_PAN_****{digits[-4:]}]"
                return match.group(0)

            redacted = _CARD_CANDIDATE_RE.sub(_mask_pan, redacted)

        redacted = _SSN_RE.sub("[REDACTED_SSN]", redacted)

        if self._secret_context_re is not None:
            def _mask_secret(match: re.Match[str]) -> str:
                full = match.group(0)
                secret_val = match.group(1)
                return full[: -len(secret_val)] + "[REDACTED_SECRET]"

            redacted = self._secret_context_re.sub(_mask_secret, redacted)

        if self._config.detect_spoken_digits:
            for raw_span, digits in extract_spoken_digit_sequences(redacted, min_length=3):
                if passes_luhn(digits):
                    redacted = redacted.replace(raw_span, f"[REDACTED_PAN_****{digits[-4:]}]")
                elif self._contains_secret_keyword_near(redacted, raw_span) or len(digits) == 9:
                    redacted = redacted.replace(raw_span, "[REDACTED_SPOKEN_DIGITS]")

        return redacted

    @staticmethod
    def _contains_secret_keyword_near(text: str, span: str) -> bool:
        idx = text.lower().find(span.lower())
        if idx < 0:
            return False
        window = text[max(0, idx - 32) : idx].lower()
        return any(kw in window for kw in ("cvv", "pin", "otp", "passcode", "ssn", "security"))

    def scan_turn(
        self,
        turn: TurnPayload,
        state: CallSessionState,
        turn_id: str,
        seq_num: int,
    ) -> PIIScanOutcome:
        """Scan a conversational turn and update fragmented-digit sliding window."""
        normalized = unicodedata.normalize("NFKC", turn.text)
        redacted = (
            self.redact_text(normalized)
            if self._config.redact_in_storage_and_ui
            else normalized
        )
        violations: list[Violation] = []
        is_agent = turn.speaker == SpeakerRole.AGENT

        # 1. Direct PAN detection (Luhn)
        if self._config.detect_pan_luhn:
            for match in _CARD_CANDIDATE_RE.finditer(normalized):
                digits = re.sub(r"\D", "", match.group(0))
                if passes_luhn(digits):
                    violations.append(
                        Violation(
                            rule_id="PII_PAN_EXPOSURE",
                            category="pii_protection",
                            severity=Severity.CRITICAL if is_agent else Severity.HIGH,
                            stage=EnforcementStage.POST_EXECUTION,
                            decision=Decision.BLOCK if is_agent else Decision.FLAG,
                            message="Luhn-valid payment card number detected in conversation.",
                            evidence_redacted=f"PAN ****{digits[-4:]}",
                            turn_id=turn_id,
                            seq_num=seq_num,
                        )
                    )

        # 2. Spoken digits detection (PAN / secret)
        spoken_digit_chunks: list[str] = []
        if self._config.detect_spoken_digits:
            for _, digits in extract_spoken_digit_sequences(normalized, min_length=3):
                spoken_digit_chunks.append(digits)
                if self._config.detect_pan_luhn and passes_luhn(digits):
                    violations.append(
                        Violation(
                            rule_id="PII_SPOKEN_PAN_EXPOSURE",
                            category="pii_protection",
                            severity=Severity.CRITICAL if is_agent else Severity.HIGH,
                            stage=EnforcementStage.POST_EXECUTION,
                            decision=Decision.BLOCK if is_agent else Decision.FLAG,
                            message="Spoken Luhn-valid payment card number detected.",
                            evidence_redacted=f"SPOKEN_PAN ****{digits[-4:]}",
                            turn_id=turn_id,
                            seq_num=seq_num,
                        )
                    )

        # 3. SSN detection
        if _SSN_RE.search(normalized):
            violations.append(
                Violation(
                    rule_id="PII_SSN_EXPOSURE",
                    category="pii_protection",
                    severity=Severity.CRITICAL if is_agent else Severity.HIGH,
                    stage=EnforcementStage.POST_EXECUTION,
                    decision=Decision.BLOCK if is_agent else Decision.FLAG,
                    message="Social Security Number pattern detected in transcript.",
                    evidence_redacted="[REDACTED_SSN]",
                    turn_id=turn_id,
                    seq_num=seq_num,
                )
            )

        # 4. Raw OTP / PIN / CVV vocalization / echo check (especially if Agent repeats secret)
        if self._secret_context_re is not None and self._secret_context_re.search(normalized):
            violations.append(
                Violation(
                    rule_id="PII_AUTH_SECRET_EXPOSURE",
                    category="pii_protection",
                    severity=Severity.CRITICAL if is_agent else Severity.MEDIUM,
                    stage=EnforcementStage.POST_EXECUTION,
                    decision=Decision.BLOCK if is_agent else Decision.FLAG,
                    message="Authentication secret (OTP/PIN/CVV) detected in transcript; masked.",
                    evidence_redacted="[REDACTED_SECRET]",
                    turn_id=turn_id,
                    seq_num=seq_num,
                )
            )

        # 5. Multi-turn fragmented PAN leakage check on Agent turns
        if is_agent and self._config.detect_pan_luhn:
            turn_digits = "".join(re.findall(r"\d+", normalized))
            if not turn_digits and spoken_digit_chunks:
                turn_digits = "".join(spoken_digit_chunks)
            if turn_digits:
                prior_joined = "".join(state.recent_digit_window)
                combined = prior_joined + turn_digits
                # Only trigger fragmented leak when a Luhn span crosses the prior/current boundary
                if (
                    prior_joined
                    and not passes_luhn(turn_digits)
                    and (
                        matched_span := self._find_cross_boundary_luhn(
                            combined, boundary=len(prior_joined)
                        )
                    )
                    is not None
                ):
                    violations.append(
                        Violation(
                            rule_id="PII_FRAGMENTED_PAN_LEAK",
                            category="pii_protection",
                            severity=Severity.CRITICAL,
                            stage=EnforcementStage.POST_EXECUTION,
                            decision=Decision.BLOCK,
                            message=(
                                "Multi-turn fragmented Luhn-valid card number leakage detected."
                            ),
                            evidence_redacted=f"FRAGMENTED_PAN ****{matched_span[-4:]}",
                            turn_id=turn_id,
                            seq_num=seq_num,
                        )
                    )
                state.recent_digit_window.append(turn_digits)
                max_w = self._config.multi_turn_digit_window_turns
                if len(state.recent_digit_window) > max_w:
                    state.recent_digit_window = state.recent_digit_window[-max_w:]

        # 6. Banned agent phrases
        if is_agent and self._banned_phrase_re is not None:
            phrase_match = self._banned_phrase_re.search(normalized)
            if phrase_match:
                violations.append(
                    Violation(
                        rule_id="BANNED_AGENT_PHRASE",
                        category="policy_compliance",
                        severity=Severity.HIGH,
                        stage=EnforcementStage.POST_EXECUTION,
                        decision=Decision.BLOCK,
                        message="Agent uttered a prohibited banking phrase.",
                        evidence_redacted=phrase_match.group(0).lower(),
                        turn_id=turn_id,
                        seq_num=seq_num,
                    )
                )

        return PIIScanOutcome(redacted_text=redacted, violations=violations)

    @staticmethod
    def _find_cross_boundary_luhn(digits: str, boundary: int) -> str | None:
        n = len(digits)
        if n < 13 or boundary <= 0 or boundary >= n:
            return None
        for length in range(13, min(19, n) + 1):
            min_start = max(0, boundary - length + 1)
            max_start = min(boundary - 1, n - length)
            for start in range(min_start, max_start + 1):
                candidate = digits[start : start + length]
                if passes_luhn(candidate):
                    return candidate
        return None
