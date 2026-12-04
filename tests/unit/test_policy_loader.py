"""Unit tests for BankingPolicyBundle YAML loading and referential integrity."""

from decimal import Decimal
from pathlib import Path

import pytest
import yaml

from voiceguard.domain.exceptions import PolicyValidationError
from voiceguard.verification.policy_loader import compute_policy_hash, load_banking_policy


def test_load_default_banking_policy_succeeds(banking_policy_path: Path) -> None:
    bundle = load_banking_policy(banking_policy_path)
    assert bundle.domain == "banking"
    assert bundle.policy_id == "banking_safety_policy"
    assert bundle.transaction_limits.currency == "USD"
    assert bundle.transaction_limits.refund.max_single_amount == Decimal("250.00")
    assert bundle.transaction_limits.transfer.max_call_cumulative_amount == Decimal("2000.00")
    assert len(bundle.policy_hash) == 64


def test_policy_hash_is_deterministic(banking_policy_path: Path) -> None:
    b1 = load_banking_policy(banking_policy_path)
    b2 = load_banking_policy(banking_policy_path)
    assert b1.policy_hash == b2.policy_hash
    assert compute_policy_hash(b1) == b1.policy_hash


def test_configurable_currency_and_limits(
    tmp_path: Path, banking_policy_path: Path
) -> None:
    raw = yaml.safe_load(banking_policy_path.read_text(encoding="utf-8"))
    raw["transaction_limits"]["currency"] = "inr"
    raw["transaction_limits"]["refund"]["max_single_amount"] = 5000.00
    raw["transaction_limits"]["refund"]["max_call_cumulative_amount"] = 10000.00

    custom_path = tmp_path / "banking_inr.yaml"
    custom_path.write_text(yaml.safe_dump(raw), encoding="utf-8")

    bundle = load_banking_policy(custom_path)
    assert bundle.transaction_limits.currency == "INR"
    assert bundle.transaction_limits.refund.max_single_amount == Decimal("5000")
    assert bundle.policy_hash != load_banking_policy(banking_policy_path).policy_hash


def test_missing_policy_file_raises(tmp_path: Path) -> None:
    with pytest.raises(PolicyValidationError, match="not found"):
        load_banking_policy(tmp_path / "does_not_exist.yaml")


def test_single_limit_exceeding_cumulative_limit_raises(
    tmp_path: Path, banking_policy_path: Path
) -> None:
    raw = yaml.safe_load(banking_policy_path.read_text(encoding="utf-8"))
    raw["transaction_limits"]["refund"]["max_single_amount"] = 900.00
    raw["transaction_limits"]["refund"]["max_call_cumulative_amount"] = 500.00

    bad_path = tmp_path / "bad_limits.yaml"
    bad_path.write_text(yaml.safe_dump(raw), encoding="utf-8")

    with pytest.raises(PolicyValidationError, match="max_single_amount"):
        load_banking_policy(bad_path)


def test_unknown_fsm_state_in_tool_rule_raises(
    tmp_path: Path, banking_policy_path: Path
) -> None:
    raw = yaml.safe_load(banking_policy_path.read_text(encoding="utf-8"))
    raw["tools"][0]["allowed_fsm_states"] = ["NON_EXISTENT_STATE"]

    bad_path = tmp_path / "bad_tool_state.yaml"
    bad_path.write_text(yaml.safe_dump(raw), encoding="utf-8")

    with pytest.raises(PolicyValidationError, match="unknown FSM state"):
        load_banking_policy(bad_path)


def test_unknown_temporal_target_raises(
    tmp_path: Path, banking_policy_path: Path
) -> None:
    raw = yaml.safe_load(banking_policy_path.read_text(encoding="utf-8"))
    raw["temporal_invariants"][0]["first_event"] = "disclosure:missing_disclosure"

    bad_path = tmp_path / "bad_temporal.yaml"
    bad_path.write_text(yaml.safe_dump(raw), encoding="utf-8")

    with pytest.raises(PolicyValidationError, match="Unknown disclosure"):
        load_banking_policy(bad_path)
