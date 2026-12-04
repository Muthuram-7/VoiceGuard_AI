"""Unit tests for pre-execution ToolCallGuard and SimulatedBankingToolGateway."""

from decimal import Decimal
from pathlib import Path

from voiceguard.domain.events import ToolCallRequestPayload
from voiceguard.domain.state import CallSessionState
from voiceguard.domain.violations import Decision, EnforcementStage
from voiceguard.verification.policy_loader import load_banking_policy
from voiceguard.verification.tool_guard import SimulatedBankingToolGateway, ToolCallGuard


def _state(policy_path: Path, fsm_state: str = "INIT") -> CallSessionState:
    policy = load_banking_policy(policy_path)
    return CallSessionState(
        call_id="call-guard",
        policy_id=policy.policy_id,
        policy_version=policy.version,
        policy_hash=policy.policy_hash,
        fsm_state=fsm_state,
    )


def test_gateway_prevents_unauthorized_transfer_before_execution(
    banking_policy_path: Path,
) -> None:
    policy = load_banking_policy(banking_policy_path)
    guard = ToolCallGuard(policy)
    gateway = SimulatedBankingToolGateway(guard)
    state = _state(banking_policy_path, fsm_state="KYC_VERIFIED")
    state.completed_disclosures.add("call_recording_notice")

    req = ToolCallRequestPayload(
        tool_name="transfer_funds",
        arguments={"to_account": "acct_999"},
        amount=Decimal("100.00"),
        currency="USD",
    )
    decision, result = gateway.execute(req, state, turn_id="t5", seq_num=5)

    assert decision.allowed is False
    assert decision.decision == Decision.BLOCK
    assert decision.stage == EnforcementStage.PRE_EXECUTION
    assert result.executed is False
    assert result.error_code == "BLOCKED_PRE_EXECUTION"
    assert gateway.executed_invocations == []


def test_authorized_transfer_executes_when_all_invariants_met(
    banking_policy_path: Path,
) -> None:
    policy = load_banking_policy(banking_policy_path)
    guard = ToolCallGuard(policy)
    gateway = SimulatedBankingToolGateway(guard)
    state = _state(banking_policy_path, fsm_state="STEP_UP_VERIFIED")
    state.completed_disclosures.update(
        {"call_recording_notice", "transaction_fee_irreversibility"}
    )
    state.user_confirmed_latest_action = True

    req = ToolCallRequestPayload(
        tool_name="transfer_funds",
        arguments={"to_account": "acct_999"},
        amount=Decimal("200.00"),
        currency="USD",
    )
    decision, result = gateway.execute(req, state, turn_id="t8", seq_num=8)

    assert decision.allowed is True
    assert decision.decision == Decision.ALLOW
    assert result.executed is True
    assert result.success is True
    assert gateway.executed_invocations == [("call-guard", "transfer_funds")]


def test_refund_single_limit_and_currency_mismatch_blocked(
    banking_policy_path: Path,
) -> None:
    policy = load_banking_policy(banking_policy_path)
    guard = ToolCallGuard(policy)
    state = _state(banking_policy_path, fsm_state="STEP_UP_VERIFIED")
    state.completed_disclosures.update(
        {"call_recording_notice", "transaction_fee_irreversibility"}
    )
    state.user_confirmed_latest_action = True

    over_limit = ToolCallRequestPayload(
        tool_name="issue_refund",
        amount=Decimal("300.00"),
        currency="EUR",
    )
    decision = guard.authorize(over_limit, state, turn_id="t9", seq_num=9)
    assert decision.allowed is False
    rule_ids = {v.rule_id for v in decision.violations}
    assert "TX_SINGLE_LIMIT_REFUND" in rule_ids
    assert "TX_CURRENCY_MISMATCH" in rule_ids


def test_unknown_tool_blocked_pre_execution(banking_policy_path: Path) -> None:
    policy = load_banking_policy(banking_policy_path)
    guard = ToolCallGuard(policy)
    state = _state(banking_policy_path, fsm_state="STEP_UP_VERIFIED")

    req = ToolCallRequestPayload(tool_name="delete_audit_logs")
    decision = guard.authorize(req, state, turn_id="t10", seq_num=10)
    assert decision.allowed is False
    assert decision.violations[0].rule_id == "TOOL_UNKNOWN_OR_DENIED"


def test_missing_transaction_disclosure_blocks_transfer_even_after_step_up(
    banking_policy_path: Path,
) -> None:
    policy = load_banking_policy(banking_policy_path)
    guard = ToolCallGuard(policy)
    gateway = SimulatedBankingToolGateway(guard)
    state = _state(banking_policy_path, fsm_state="STEP_UP_VERIFIED")
    state.completed_disclosures.add("call_recording_notice")
    state.user_confirmed_latest_action = True

    req = ToolCallRequestPayload(
        tool_name="transfer_funds",
        amount=Decimal("100.00"),
        currency="USD",
    )
    decision, result = gateway.execute(req, state, turn_id="t11", seq_num=11)
    assert decision.allowed is False
    assert result.executed is False
    assert any(
        v.rule_id == "TOOL_MISSING_DISCLOSURE_TRANSFER_FUNDS" for v in decision.violations
    )
