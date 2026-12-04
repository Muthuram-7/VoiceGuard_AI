"""Policy-as-Code YAML loader with schema, referential integrity, and hash computation."""

import hashlib
import json
from pathlib import Path

import yaml
from pydantic import ValidationError

from voiceguard.domain.events import EventType
from voiceguard.domain.exceptions import PolicyValidationError
from voiceguard.domain.policy import BankingPolicyBundle, TriggerType
from voiceguard.domain.violations import Severity

_VALID_EVENT_NAMES = frozenset(item.value for item in EventType)


def compute_policy_hash(bundle: BankingPolicyBundle) -> str:
    """Compute a deterministic SHA-256 hash over canonical JSON representation."""
    payload = bundle.model_dump(mode="json", exclude={"policy_hash"})
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _validate_unique_ids(items: list[str], label: str) -> set[str]:
    seen: set[str] = set()
    for item in items:
        if item in seen:
            raise PolicyValidationError(f"Duplicate {label}: '{item}'")
        seen.add(item)
    return seen


def _validate_temporal_target(
    target: str,
    state_names: set[str],
    disclosure_ids: set[str],
    tool_names: set[str],
) -> None:
    if ":" not in target:
        raise PolicyValidationError(
            f"Temporal invariant target '{target}' must use '<kind>:<name>' format"
        )
    kind, name = target.split(":", 1)
    if kind == "state" and name not in state_names:
        raise PolicyValidationError(f"Unknown FSM state '{name}' in temporal invariant")
    elif kind == "disclosure" and name not in disclosure_ids:
        raise PolicyValidationError(f"Unknown disclosure '{name}' in temporal invariant")
    elif kind == "tool" and name not in tool_names:
        raise PolicyValidationError(f"Unknown tool '{name}' in temporal invariant")
    elif kind == "event" and name not in _VALID_EVENT_NAMES:
        raise PolicyValidationError(f"Unknown event '{name}' in temporal invariant")
    elif kind not in {"state", "disclosure", "tool", "event"}:
        raise PolicyValidationError(f"Unsupported temporal target prefix '{kind}' in '{target}'")


def _validate_referential_integrity(bundle: BankingPolicyBundle) -> None:
    state_names = _validate_unique_ids(bundle.fsm.states, "FSM state")
    disclosure_ids = _validate_unique_ids(
        [d.disclosure_id for d in bundle.disclosures], "disclosure_id"
    )
    tool_names = _validate_unique_ids([t.tool_name for t in bundle.tools], "tool_name")
    _validate_unique_ids(
        [inv.invariant_id for inv in bundle.temporal_invariants], "invariant_id"
    )

    if bundle.fsm.initial_state not in state_names:
        raise PolicyValidationError(
            f"FSM initial_state '{bundle.fsm.initial_state}' is not in fsm.states"
        )
    for term_state in bundle.fsm.terminal_states:
        if term_state not in state_names:
            raise PolicyValidationError(
                f"FSM terminal_state '{term_state}' is not in fsm.states"
            )

    for transition in bundle.fsm.transitions:
        if transition.from_state not in state_names:
            raise PolicyValidationError(
                f"Transition from_state '{transition.from_state}' is not in fsm.states"
            )
        if transition.to_state not in state_names:
            raise PolicyValidationError(
                f"Transition to_state '{transition.to_state}' is not in fsm.states"
            )
        if (
            transition.trigger_type == TriggerType.DISCLOSURE_COMPLETED
            and transition.trigger_name not in disclosure_ids
        ):
            raise PolicyValidationError(
                f"Transition references unknown disclosure '{transition.trigger_name}'"
            )
        if (
            transition.trigger_type == TriggerType.TOOL_RESULT_VERIFIED
            and transition.trigger_name not in tool_names
        ):
            raise PolicyValidationError(
                f"Transition references unknown tool '{transition.trigger_name}'"
            )

    for tool in bundle.tools:
        for state in tool.allowed_fsm_states:
            if state not in state_names:
                raise PolicyValidationError(
                    f"Tool '{tool.tool_name}' references unknown FSM state '{state}'"
                )
        for disc_id in tool.required_disclosures:
            if disc_id not in disclosure_ids:
                raise PolicyValidationError(
                    f"Tool '{tool.tool_name}' references unknown disclosure '{disc_id}'"
                )

    for inv in bundle.temporal_invariants:
        _validate_temporal_target(inv.first_event, state_names, disclosure_ids, tool_names)
        _validate_temporal_target(inv.second_event, state_names, disclosure_ids, tool_names)

    for severity in Severity:
        if severity not in bundle.risk_scoring.severity_weights:
            raise PolicyValidationError(
                f"risk_scoring.severity_weights missing severity '{severity.value}'"
            )
        if severity not in bundle.risk_scoring.tier_thresholds:
            raise PolicyValidationError(
                f"risk_scoring.tier_thresholds missing severity '{severity.value}'"
            )


def load_banking_policy(path: str | Path) -> BankingPolicyBundle:
    """Load, validate, and hash a banking safety policy YAML file."""
    policy_path = Path(path)
    if not policy_path.is_file():
        raise PolicyValidationError(f"Policy file not found: {policy_path}")

    try:
        raw_content = policy_path.read_text(encoding="utf-8")
        raw_data = yaml.safe_load(raw_content)
    except (OSError, yaml.YAMLError) as exc:
        raise PolicyValidationError(f"Failed to read/parse policy YAML: {exc}") from exc

    if not isinstance(raw_data, dict):
        raise PolicyValidationError("Policy YAML root must be a mapping")

    try:
        bundle = BankingPolicyBundle.model_validate(raw_data)
    except ValidationError as exc:
        raise PolicyValidationError(f"Policy schema validation failed: {exc}") from exc

    _validate_referential_integrity(bundle)
    digest = compute_policy_hash(bundle)
    return bundle.model_copy(update={"policy_hash": digest})
