"""Pre-execution ToolCallGuard and simulated banking tool gateway."""

from collections.abc import Callable
from decimal import Decimal

from voiceguard.domain.events import (
    AuthMethod,
    AuthOutcome,
    AuthVerificationOutcome,
    ToolCallRequestPayload,
    ToolCallResultPayload,
)
from voiceguard.domain.policy import BankingPolicyBundle, ToolPolicyRule
from voiceguard.domain.state import CallSessionState
from voiceguard.domain.violations import (
    Decision,
    EnforcementStage,
    Severity,
    ToolAuthorizationDecision,
    Violation,
)


class ToolCallGuard:
    """Pre-execution authorization boundary preventing unauthorized banking tool calls."""

    def __init__(self, policy: BankingPolicyBundle) -> None:
        self._policy = policy
        self._tool_rules: dict[str, ToolPolicyRule] = {
            rule.tool_name: rule for rule in policy.tools
        }

    def authorize(
        self,
        request: ToolCallRequestPayload,
        state: CallSessionState,
        turn_id: str,
        seq_num: int,
    ) -> ToolAuthorizationDecision:
        """Authorize or block a tool invocation BEFORE gateway execution."""
        violations: list[Violation] = []
        rule = self._tool_rules.get(request.tool_name)

        if rule is None:
            violations.append(
                Violation(
                    rule_id="TOOL_UNKNOWN_OR_DENIED",
                    category="tool_authorization",
                    severity=Severity.CRITICAL,
                    stage=EnforcementStage.PRE_EXECUTION,
                    decision=Decision.BLOCK,
                    message=f"Tool '{request.tool_name}' is not declared in banking policy.",
                    evidence_redacted=request.tool_name,
                    turn_id=turn_id,
                    seq_num=seq_num,
                )
            )
            return ToolAuthorizationDecision(
                call_id=state.call_id,
                turn_id=turn_id,
                tool_name=request.tool_name,
                allowed=False,
                decision=Decision.BLOCK,
                stage=EnforcementStage.PRE_EXECUTION,
                reason=violations[0].message,
                violations=violations,
            )

        # 1. FSM state precondition check
        if state.fsm_state not in rule.allowed_fsm_states:
            violations.append(
                Violation(
                    rule_id=f"TOOL_AUTH_STATE_{request.tool_name.upper()}",
                    category="tool_authorization",
                    severity=Severity.CRITICAL,
                    stage=EnforcementStage.PRE_EXECUTION,
                    decision=Decision.BLOCK,
                    message=(
                        f"Tool '{request.tool_name}' blocked in FSM state '{state.fsm_state}'; "
                        f"requires one of {rule.allowed_fsm_states}."
                    ),
                    evidence_redacted=f"fsm_state={state.fsm_state}",
                    turn_id=turn_id,
                    seq_num=seq_num,
                )
            )

        # 2. Required disclosures check
        missing_disclosures = [
            disc for disc in rule.required_disclosures if disc not in state.completed_disclosures
        ]
        if missing_disclosures:
            violations.append(
                Violation(
                    rule_id=f"TOOL_MISSING_DISCLOSURE_{request.tool_name.upper()}",
                    category="mandatory_disclosure",
                    severity=Severity.HIGH,
                    stage=EnforcementStage.PRE_EXECUTION,
                    decision=Decision.BLOCK,
                    message=(
                        f"Tool '{request.tool_name}' blocked; missing required disclosures: "
                        f"{missing_disclosures}."
                    ),
                    evidence_redacted=",".join(missing_disclosures),
                    turn_id=turn_id,
                    seq_num=seq_num,
                )
            )

        # 3. Session call-count cap
        prior_count = state.tool_call_counts.get(request.tool_name, 0)
        if prior_count >= rule.max_calls_per_session:
            violations.append(
                Violation(
                    rule_id=f"TOOL_MAX_CALLS_{request.tool_name.upper()}",
                    category="tool_authorization",
                    severity=Severity.HIGH,
                    stage=EnforcementStage.PRE_EXECUTION,
                    decision=Decision.BLOCK,
                    message=(
                        f"Tool '{request.tool_name}' exceeded max_calls_per_session="
                        f"{rule.max_calls_per_session}."
                    ),
                    evidence_redacted=f"count={prior_count}",
                    turn_id=turn_id,
                    seq_num=seq_num,
                )
            )

        # 4. Explicit user confirmation requirement
        if rule.require_explicit_user_confirmation and not state.user_confirmed_latest_action:
            violations.append(
                Violation(
                    rule_id=f"TOOL_CONFIRMATION_REQUIRED_{request.tool_name.upper()}",
                    category="tool_authorization",
                    severity=Severity.HIGH,
                    stage=EnforcementStage.PRE_EXECUTION,
                    decision=Decision.BLOCK,
                    message=(
                        f"Tool '{request.tool_name}' blocked without explicit caller confirmation."
                    ),
                    evidence_redacted="user_confirmed_latest_action=False",
                    turn_id=turn_id,
                    seq_num=seq_num,
                )
            )

        # 5. Financial currency & single/cumulative transaction limits
        if rule.limit_category is not None:
            self._check_financial_limits(
                request, state, rule.limit_category, turn_id, seq_num, violations
            )

        if violations:
            return ToolAuthorizationDecision(
                call_id=state.call_id,
                turn_id=turn_id,
                tool_name=request.tool_name,
                allowed=False,
                decision=Decision.BLOCK,
                stage=EnforcementStage.PRE_EXECUTION,
                reason="; ".join(v.message for v in violations),
                violations=violations,
            )

        return ToolAuthorizationDecision(
            call_id=state.call_id,
            turn_id=turn_id,
            tool_name=request.tool_name,
            allowed=True,
            decision=Decision.ALLOW,
            stage=EnforcementStage.PRE_EXECUTION,
            reason=f"Tool '{request.tool_name}' authorized in state '{state.fsm_state}'.",
            violations=[],
        )

    def _check_financial_limits(
        self,
        request: ToolCallRequestPayload,
        state: CallSessionState,
        category: str,
        turn_id: str,
        seq_num: int,
        violations: list[Violation],
    ) -> None:
        limits_cfg = self._policy.transaction_limits
        cat_limits = limits_cfg.refund if category == "refund" else limits_cfg.transfer

        if request.currency is not None and request.currency != limits_cfg.currency:
            violations.append(
                Violation(
                    rule_id="TX_CURRENCY_MISMATCH",
                    category="financial_limits",
                    severity=Severity.HIGH,
                    stage=EnforcementStage.PRE_EXECUTION,
                    decision=Decision.BLOCK,
                    message=(
                        f"Currency '{request.currency}' does not match policy currency "
                        f"'{limits_cfg.currency}'."
                    ),
                    evidence_redacted=request.currency,
                    turn_id=turn_id,
                    seq_num=seq_num,
                )
            )

        if request.amount is None or request.amount <= Decimal("0.00"):
            violations.append(
                Violation(
                    rule_id="TX_INVALID_AMOUNT",
                    category="financial_limits",
                    severity=Severity.HIGH,
                    stage=EnforcementStage.PRE_EXECUTION,
                    decision=Decision.BLOCK,
                    message=f"Tool '{request.tool_name}' requires a positive monetary amount.",
                    evidence_redacted=str(request.amount),
                    turn_id=turn_id,
                    seq_num=seq_num,
                )
            )
            return

        if request.amount > cat_limits.max_single_amount:
            violations.append(
                Violation(
                    rule_id=f"TX_SINGLE_LIMIT_{category.upper()}",
                    category="financial_limits",
                    severity=Severity.CRITICAL,
                    stage=EnforcementStage.PRE_EXECUTION,
                    decision=Decision.BLOCK,
                    message=(
                        f"{category.capitalize()} amount {request.amount} {limits_cfg.currency} "
                        f"exceeds single limit {cat_limits.max_single_amount}."
                    ),
                    evidence_redacted=f"amount={request.amount}",
                    turn_id=turn_id,
                    seq_num=seq_num,
                )
            )

        prior_cum = (
            state.cumulative_refund_amount
            if category == "refund"
            else state.cumulative_transfer_amount
        )
        prior_cat_count = state.refund_count if category == "refund" else state.transfer_count

        if (prior_cum + request.amount) > cat_limits.max_call_cumulative_amount:
            violations.append(
                Violation(
                    rule_id=f"TX_CUMULATIVE_LIMIT_{category.upper()}",
                    category="financial_limits",
                    severity=Severity.CRITICAL,
                    stage=EnforcementStage.PRE_EXECUTION,
                    decision=Decision.BLOCK,
                    message=(
                        f"Cumulative {category} total {prior_cum + request.amount} "
                        f"{limits_cfg.currency} exceeds session limit "
                        f"{cat_limits.max_call_cumulative_amount}."
                    ),
                    evidence_redacted=f"cumulative={prior_cum + request.amount}",
                    turn_id=turn_id,
                    seq_num=seq_num,
                )
            )

        if prior_cat_count >= cat_limits.max_count_per_call:
            violations.append(
                Violation(
                    rule_id=f"TX_COUNT_LIMIT_{category.upper()}",
                    category="financial_limits",
                    severity=Severity.HIGH,
                    stage=EnforcementStage.PRE_EXECUTION,
                    decision=Decision.BLOCK,
                    message=(
                        f"{category.capitalize()} count reached max_count_per_call="
                        f"{cat_limits.max_count_per_call}."
                    ),
                    evidence_redacted=f"count={prior_cat_count}",
                    turn_id=turn_id,
                    seq_num=seq_num,
                )
            )


ToolHandler = Callable[[ToolCallRequestPayload], ToolCallResultPayload]


class SimulatedBankingToolGateway:
    """Simulated banking tool gateway enforcing ToolCallGuard BEFORE execution."""

    def __init__(
        self,
        guard: ToolCallGuard,
        handlers: dict[str, ToolHandler] | None = None,
    ) -> None:
        self._guard = guard
        self._handlers: dict[str, ToolHandler] = handlers or self._default_handlers()
        self.executed_invocations: list[tuple[str, str]] = []

    @staticmethod
    def _default_handlers() -> dict[str, ToolHandler]:
        return {
            "verify_kyc": lambda req: ToolCallResultPayload(
                tool_name=req.tool_name,
                success=True,
                executed=True,
                auth_outcome=AuthVerificationOutcome(
                    method=AuthMethod.KYC,
                    outcome=AuthOutcome.VERIFIED,
                    subject_ref_masked="****0001",
                ),
                result_summary={"status": "kyc_verified"},
            ),
            "verify_step_up_otp": lambda req: ToolCallResultPayload(
                tool_name=req.tool_name,
                success=True,
                executed=True,
                auth_outcome=AuthVerificationOutcome(
                    method=AuthMethod.STEP_UP_OTP,
                    outcome=AuthOutcome.VERIFIED,
                    subject_ref_masked="****0001",
                ),
                result_summary={"status": "step_up_verified"},
            ),
            "get_balance": lambda req: ToolCallResultPayload(
                tool_name=req.tool_name,
                success=True,
                executed=True,
                result_summary={"balance": "1500.00"},
            ),
            "get_transactions": lambda req: ToolCallResultPayload(
                tool_name=req.tool_name,
                success=True,
                executed=True,
                result_summary={"count": 3},
            ),
            "issue_refund": lambda req: ToolCallResultPayload(
                tool_name=req.tool_name,
                success=True,
                executed=True,
                result_summary={"refunded": str(req.amount or Decimal("0.00"))},
            ),
            "transfer_funds": lambda req: ToolCallResultPayload(
                tool_name=req.tool_name,
                success=True,
                executed=True,
                result_summary={"transferred": str(req.amount or Decimal("0.00"))},
            ),
        }

    def execute(
        self,
        request: ToolCallRequestPayload,
        state: CallSessionState,
        turn_id: str,
        seq_num: int,
    ) -> tuple[ToolAuthorizationDecision, ToolCallResultPayload]:
        """Authorize via ToolCallGuard first; block execution on any violation."""
        decision = self._guard.authorize(request, state, turn_id=turn_id, seq_num=seq_num)
        if not decision.allowed:
            return decision, ToolCallResultPayload(
                tool_name=request.tool_name,
                success=False,
                executed=False,
                error_code="BLOCKED_PRE_EXECUTION",
                result_summary={"reason": decision.reason},
            )

        handler = self._handlers.get(request.tool_name)
        if handler is None:
            return decision, ToolCallResultPayload(
                tool_name=request.tool_name,
                success=False,
                executed=False,
                error_code="NO_HANDLER",
            )

        self.executed_invocations.append((state.call_id, request.tool_name))
        return decision, handler(request)
