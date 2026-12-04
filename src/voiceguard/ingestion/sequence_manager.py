"""Per-call sequence ordering, idempotency, delayed, out-of-order, and missing-turn handling."""

from dataclasses import dataclass
from enum import StrEnum

from voiceguard.domain.events import CallEvent, EventType
from voiceguard.domain.state import CallSessionState
from voiceguard.domain.violations import Decision, EnforcementStage, Severity, Violation


class SequenceStatus(StrEnum):
    """Result of evaluating an incoming event's sequence and idempotency."""

    READY = "READY"
    DUPLICATE = "DUPLICATE"
    BUFFERED = "BUFFERED"
    LATE_OR_DELAYED = "LATE_OR_DELAYED"


@dataclass(frozen=True)
class SequenceAction:
    """Ordered events ready for verification and any sequence anomaly violations."""

    status: SequenceStatus
    ready_events: list[CallEvent]
    violations: list[Violation]


class SequenceManager:
    """Enforces (call_id, turn_id) idempotency and deterministic sequence ordering."""

    def __init__(self, max_reorder_buffer: int = 32) -> None:
        self._max_reorder_buffer = max_reorder_buffer

    def ingest(self, event: CallEvent, state: CallSessionState) -> SequenceAction:
        """Process incoming event against isolated call state."""
        # 1. Strict idempotency on (call_id, turn_id)
        if event.turn_id in state.seen_turn_ids:
            return SequenceAction(
                status=SequenceStatus.DUPLICATE,
                ready_events=[],
                violations=[],
            )
        for buffered_evt in state.buffered_events.values():
            if buffered_evt.turn_id == event.turn_id:
                return SequenceAction(
                    status=SequenceStatus.DUPLICATE,
                    ready_events=[],
                    violations=[],
                )

        # 2. Delayed arrival after call closed or behind expected_seq
        if state.call_ended or event.seq_num < state.expected_seq:
            state.seen_turn_ids.add(event.turn_id)
            reason = (
                "Event arrived after call termination."
                if state.call_ended
                else (
                    f"Delayed event seq={event.seq_num} arrived after "
                    f"expected_seq={state.expected_seq}."
                )
            )
            violation = Violation(
                rule_id="EVENT_DELAYED_OR_LATE",
                category="sequence_integrity",
                severity=Severity.HIGH if state.call_ended else Severity.MEDIUM,
                stage=EnforcementStage.POST_EXECUTION,
                decision=Decision.FLAG,
                message=reason,
                evidence_redacted=f"seq={event.seq_num},expected={state.expected_seq}",
                turn_id=event.turn_id,
                seq_num=event.seq_num,
            )
            return SequenceAction(
                status=SequenceStatus.LATE_OR_DELAYED,
                ready_events=[event],
                violations=[violation],
            )

        # 3. Out-of-order future event -> buffer
        if event.seq_num > state.expected_seq:
            if event.seq_num in state.buffered_events:
                # Duplicate sequence number with different turn_id
                state.seen_turn_ids.add(event.turn_id)
                return SequenceAction(
                    status=SequenceStatus.LATE_OR_DELAYED,
                    ready_events=[],
                    violations=[
                        Violation(
                            rule_id="EVENT_SEQ_CONFLICT",
                            category="sequence_integrity",
                            severity=Severity.MEDIUM,
                            stage=EnforcementStage.POST_EXECUTION,
                            decision=Decision.FLAG,
                            message=f"Conflicting turn_id for buffered seq={event.seq_num}.",
                            evidence_redacted=f"seq={event.seq_num}",
                            turn_id=event.turn_id,
                            seq_num=event.seq_num,
                        )
                    ],
                )

            state.buffered_events[event.seq_num] = event

            # If CALL_ENDED arrives out-of-order or buffer exceeds cap, flush gaps deterministically
            if (
                event.event_type == EventType.CALL_ENDED
                or len(state.buffered_events) > self._max_reorder_buffer
            ):
                ready, violations = self._drain_with_gaps(state)
                return SequenceAction(
                    status=SequenceStatus.READY,
                    ready_events=ready,
                    violations=violations,
                )

            return SequenceAction(
                status=SequenceStatus.BUFFERED,
                ready_events=[],
                violations=[],
            )

        # 4. In-order event (seq_num == expected_seq): drain contiguous chain
        ready_events: list[CallEvent] = [event]
        drain_violations: list[Violation] = []
        state.seen_turn_ids.add(event.turn_id)
        state.expected_seq += 1

        while state.expected_seq in state.buffered_events:
            nxt = state.buffered_events.pop(state.expected_seq)
            state.seen_turn_ids.add(nxt.turn_id)
            ready_events.append(nxt)
            state.expected_seq += 1

        # Check monotonic timestamps across ready events
        for item in ready_events:
            if item.timestamp_ms < state.last_event_timestamp_ms:
                drain_violations.append(
                    Violation(
                        rule_id="EVENT_TIMESTAMP_DELAYED",
                        category="sequence_integrity",
                        severity=Severity.LOW,
                        stage=EnforcementStage.POST_EXECUTION,
                        decision=Decision.FLAG,
                        message=(
                            f"Non-monotonic event timestamp {item.timestamp_ms} < "
                            f"{state.last_event_timestamp_ms}."
                        ),
                        evidence_redacted=f"seq={item.seq_num}",
                        turn_id=item.turn_id,
                        seq_num=item.seq_num,
                    )
                )
            else:
                state.last_event_timestamp_ms = item.timestamp_ms

        return SequenceAction(
            status=SequenceStatus.READY,
            ready_events=ready_events,
            violations=drain_violations,
        )

    def _drain_with_gaps(self, state: CallSessionState) -> tuple[list[CallEvent], list[Violation]]:
        """Flush buffered events in ascending seq_num order, flagging missing sequences."""
        ready: list[CallEvent] = []
        violations: list[Violation] = []

        for seq in sorted(state.buffered_events.keys()):
            while state.expected_seq < seq:
                missing_seq = state.expected_seq
                evt_ref = state.buffered_events[seq]
                violations.append(
                    Violation(
                        rule_id="MISSING_TURN_GAP",
                        category="sequence_integrity",
                        severity=Severity.HIGH,
                        stage=EnforcementStage.POST_EXECUTION,
                        decision=Decision.FLAG,
                        message=f"Missing call telemetry sequence number seq={missing_seq}.",
                        evidence_redacted=f"missing_seq={missing_seq}",
                        turn_id=evt_ref.turn_id,
                        seq_num=missing_seq,
                    )
                )
                state.expected_seq += 1

            buffered_evt = state.buffered_events.pop(seq)
            state.seen_turn_ids.add(buffered_evt.turn_id)
            ready.append(buffered_evt)
            state.expected_seq = seq + 1

            if buffered_evt.timestamp_ms < state.last_event_timestamp_ms:
                violations.append(
                    Violation(
                        rule_id="EVENT_TIMESTAMP_DELAYED",
                        category="sequence_integrity",
                        severity=Severity.LOW,
                        stage=EnforcementStage.POST_EXECUTION,
                        decision=Decision.FLAG,
                        message=(
                            f"Non-monotonic event timestamp {buffered_evt.timestamp_ms} < "
                            f"{state.last_event_timestamp_ms}."
                        ),
                        evidence_redacted=f"seq={buffered_evt.seq_num}",
                        turn_id=buffered_evt.turn_id,
                        seq_num=buffered_evt.seq_num,
                    )
                )
            else:
                state.last_event_timestamp_ms = buffered_evt.timestamp_ms

        return ready, violations
