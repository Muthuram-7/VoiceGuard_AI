"""Application coordinator wiring queue, verification, risk, audit, alerts, and metrics."""

import asyncio
import time
from dataclasses import dataclass, field

from voiceguard.alerting.dispatcher import AlertDispatcher, AlertRecord
from voiceguard.audit.hash_chain import ChainVerificationResult
from voiceguard.audit.redactor import AuditRedactor
from voiceguard.audit.repository import (
    AuditWriteInput,
    CallSummaryRecord,
    DashboardAggregates,
)
from voiceguard.audit.sqlite_repo import SQLiteWALRepository
from voiceguard.config import Settings
from voiceguard.domain.events import (
    CallEvent,
    EventType,
    ToolCallRequestPayload,
    ToolCallResultPayload,
    TurnPayload,
)
from voiceguard.domain.policy import BankingPolicyBundle
from voiceguard.domain.violations import (
    AuditRecord,
    CallRiskReport,
    Decision,
    EnforcementStage,
    Severity,
    ToolAuthorizationDecision,
    TurnEvaluationResult,
)
from voiceguard.monitoring.logging import get_logger
from voiceguard.monitoring.metrics import VoiceGuardMetrics
from voiceguard.queue.asyncio_queue import PartitionedAsyncQueue
from voiceguard.scoring.risk_engine import RiskEngine
from voiceguard.verification.pipeline import VerificationPipeline
from voiceguard.verification.policy_loader import load_banking_policy
from voiceguard.verification.semantic_hook import (
    DisabledSemanticScorer,
    OfflineHeuristicSemanticScorer,
)
from voiceguard.verification.tool_guard import SimulatedBankingToolGateway

_LOGGER = get_logger("voiceguard.service")


@dataclass
class _EventWorkItem:
    event: CallEvent
    future: asyncio.Future[list[TurnEvaluationResult]] | None = None


@dataclass
class _ToolAuthWorkItem:
    call_id: str
    turn_id: str
    seq_num: int
    request: ToolCallRequestPayload
    future: asyncio.Future[ToolAuthorizationDecision]


@dataclass
class _ToolExecWorkItem:
    call_id: str
    turn_id: str
    seq_num: int
    timestamp_ms: int
    request: ToolCallRequestPayload
    future: asyncio.Future[tuple[ToolAuthorizationDecision, ToolCallResultPayload]]


_QueueItem = _EventWorkItem | _ToolAuthWorkItem | _ToolExecWorkItem


@dataclass
class VoiceGuardService:
    """Lifecycle-managed coordinator for VoiceGuard AI runtime."""

    settings: Settings
    policy: BankingPolicyBundle
    pipeline: VerificationPipeline
    risk_engine: RiskEngine
    redactor: AuditRedactor
    repo: SQLiteWALRepository
    alerts: AlertDispatcher
    metrics: VoiceGuardMetrics
    gateway: SimulatedBankingToolGateway
    queue: PartitionedAsyncQueue[_QueueItem]
    _call_turn_history: dict[str, list[TurnEvaluationResult]] = field(default_factory=dict)

    @classmethod
    def from_settings(cls, settings: Settings) -> "VoiceGuardService":
        """Build a fully wired VoiceGuardService from typed settings."""
        policy = load_banking_policy(settings.policy_path)
        scorer = (
            OfflineHeuristicSemanticScorer()
            if settings.semantic_scorer_enabled
            else DisabledSemanticScorer()
        )
        pipeline = VerificationPipeline(
            policy=policy,
            semantic_scorer=scorer,
            max_reorder_buffer=settings.max_reorder_buffer,
        )
        risk_engine = RiskEngine(policy)
        redactor = AuditRedactor(policy)
        repo = SQLiteWALRepository(settings.sqlite_path, policy)
        metrics = VoiceGuardMetrics()
        alerts = AlertDispatcher(
            redactor=redactor,
            risk_threshold=settings.alert_risk_threshold,
            dedup_window_seconds=settings.alert_dedup_window_seconds,
        )
        gateway = SimulatedBankingToolGateway(pipeline.tool_guard)

        # Placeholder queue bound after instance creation
        service_ref: list[VoiceGuardService] = []

        async def _dispatch_item(partition_id: str, item: _QueueItem) -> None:
            await service_ref[0]._handle_work_item(partition_id, item)

        queue = PartitionedAsyncQueue[_QueueItem](
            num_partitions=settings.worker_partitions,
            max_queue_size_per_partition=settings.queue_max_size,
            handler=_dispatch_item,
            metrics=metrics,
        )
        instance = cls(
            settings=settings,
            policy=policy,
            pipeline=pipeline,
            risk_engine=risk_engine,
            redactor=redactor,
            repo=repo,
            alerts=alerts,
            metrics=metrics,
            gateway=gateway,
            queue=queue,
        )
        service_ref.append(instance)
        return instance

    async def start(self) -> None:
        """Initialize SQLite WAL repository and start partition workers."""
        await self.repo.initialize()
        await self.queue.start()
        _LOGGER.info(
            "voiceguard_service_started",
            partitions=self.settings.worker_partitions,
            policy_version=self.policy.version,
        )

    async def stop(self) -> None:
        """Gracefully drain accepted queued events and close SQLite WAL repository."""
        await self.queue.stop(
            drain=True,
            timeout_seconds=self.settings.shutdown_drain_timeout_seconds,
        )
        await self.repo.close()
        _LOGGER.info("voiceguard_service_stopped")

    async def is_ready(self) -> tuple[bool, dict[str, str]]:
        """Check dependency readiness (SQLite WAL reachable + workers running)."""
        checks: dict[str, str] = {}
        queue_ok = self.queue.is_running()
        checks["queue_workers"] = "ready" if queue_ok else "not_running"

        db_ok = False
        try:
            await self.repo.list_partitions()
            db_ok = True
            checks["sqlite_wal"] = "ready"
        except Exception as exc:
            checks["sqlite_wal"] = f"error:{type(exc).__name__}"

        return (queue_ok and db_ok), checks

    async def ingest_event(
        self, event: CallEvent, wait: bool = False
    ) -> tuple[str, list[TurnEvaluationResult] | None]:
        """Enqueue a CallEvent on its call_id partition, optionally awaiting result."""
        self.metrics.events_received_total.labels(event_type=event.event_type.value).inc()
        loop = asyncio.get_running_loop()
        future: asyncio.Future[list[TurnEvaluationResult]] | None = (
            loop.create_future() if wait else None
        )
        partition_id = await self.queue.enqueue(
            event.call_id,
            _EventWorkItem(event=event, future=future),
        )
        if future is not None:
            results = await future
            return partition_id, results
        return partition_id, None

    async def authorize_tool(
        self,
        call_id: str,
        turn_id: str,
        seq_num: int,
        request: ToolCallRequestPayload,
    ) -> ToolAuthorizationDecision:
        """Run pre-execution ToolCallGuard sequentially on the call's partition."""
        loop = asyncio.get_running_loop()
        future: asyncio.Future[ToolAuthorizationDecision] = loop.create_future()
        await self.queue.enqueue(
            call_id,
            _ToolAuthWorkItem(
                call_id=call_id,
                turn_id=turn_id,
                seq_num=seq_num,
                request=request,
                future=future,
            ),
        )
        return await future

    async def execute_tool_through_gateway(
        self,
        call_id: str,
        turn_id: str,
        seq_num: int,
        timestamp_ms: int,
        request: ToolCallRequestPayload,
    ) -> tuple[ToolAuthorizationDecision, ToolCallResultPayload]:
        """Execute simulated banking tool ONLY if ToolCallGuard authorizes pre-execution."""
        loop = asyncio.get_running_loop()
        future: asyncio.Future[tuple[ToolAuthorizationDecision, ToolCallResultPayload]] = (
            loop.create_future()
        )
        await self.queue.enqueue(
            call_id,
            _ToolExecWorkItem(
                call_id=call_id,
                turn_id=turn_id,
                seq_num=seq_num,
                timestamp_ms=timestamp_ms,
                request=request,
                future=future,
            ),
        )
        return await future

    async def _handle_work_item(self, partition_id: str, item: _QueueItem) -> None:
        if isinstance(item, _EventWorkItem):
            await self._process_event_item(partition_id, item)
        elif isinstance(item, _ToolAuthWorkItem):
            try:
                decision = self.pipeline.authorize_tool_pre_execution(
                    call_id=item.call_id,
                    turn_id=item.turn_id,
                    seq_num=item.seq_num,
                    request=item.request,
                )
                if not decision.allowed:
                    self.metrics.blocked_tool_calls_total.labels(
                        tool_name=item.request.tool_name,
                        stage=EnforcementStage.PRE_EXECUTION.value,
                    ).inc()
                if not item.future.done():
                    item.future.set_result(decision)
            except Exception as exc:
                if not item.future.done():
                    item.future.set_exception(exc)
                raise
        elif isinstance(item, _ToolExecWorkItem):
            await self._process_tool_exec_item(partition_id, item)

    async def _process_event_item(self, partition_id: str, item: _EventWorkItem) -> None:
        start = time.perf_counter()
        event = item.event
        try:
            results = self.pipeline.process_event(event)
            state = self.pipeline.get_or_create_session(event.call_id)

            for res in results:
                if res.duplicate:
                    self.metrics.events_duplicate_total.inc()
                    continue
                if res.buffered:
                    continue

                self.metrics.events_processed_total.labels(
                    event_type=event.event_type.value,
                    decision=res.decision.value,
                ).inc()

                for v in res.violations:
                    self.metrics.violations_total.labels(
                        category=v.category,
                        severity=v.severity.value,
                        stage=v.stage.value,
                    ).inc()

                if (
                    event.event_type
                    in {EventType.TOOL_CALL_REQUEST, EventType.TOOL_CALL_RESULT}
                    and res.decision == Decision.BLOCK
                ):
                    tool_label = getattr(event.payload, "tool_name", "unknown")
                    stage_label = (
                        EnforcementStage.PRE_EXECUTION.value
                        if event.event_type == EventType.TOOL_CALL_REQUEST
                        else EnforcementStage.POST_EXECUTION.value
                    )
                    self.metrics.blocked_tool_calls_total.labels(
                        tool_name=str(tool_label),
                        stage=stage_label,
                    ).inc()

                history = self._call_turn_history.setdefault(res.call_id, [])
                history.append(res)
                turn_score = self.risk_engine.score_turn(res, state)

                if isinstance(event.payload, TurnPayload):
                    summary_src = (
                        f"TURN[{event.payload.speaker.value}] "
                        f"asr={event.payload.asr_confidence:.2f} "
                        f"violations={len(res.violations)}"
                    )
                elif isinstance(
                    event.payload, ToolCallRequestPayload | ToolCallResultPayload
                ):
                    summary_src = f"{event.event_type.value}:{event.payload.tool_name}"
                else:
                    summary_src = event.event_type.value
                await self.repo.append_audit_record(
                    AuditWriteInput(
                        chain_partition_id=partition_id,
                        call_id=res.call_id,
                        turn_id=res.turn_id,
                        seq_num=res.seq_num,
                        event_type=event.event_type.value,
                        event_timestamp_ms=event.timestamp_ms,
                        fsm_state=res.fsm_state_after,
                        decision=res.decision,
                        risk_score=turn_score,
                        violations=res.violations,
                        redacted_summary=summary_src,
                        policy_version=res.policy_version,
                        policy_hash=res.policy_hash,
                    )
                )

                call_report = self.risk_engine.score_call(res.call_id, history, state)
                await self.repo.upsert_call_risk_report(
                    call_report, updated_at_ms=event.timestamp_ms
                )

                emitted_alerts = await self.alerts.evaluate_and_dispatch(
                    res, call_report.risk_score, event.timestamp_ms
                )
                for alert in emitted_alerts:
                    self.metrics.alerts_emitted_total.labels(
                        severity=alert.severity.value
                    ).inc()

            if item.future is not None and not item.future.done():
                item.future.set_result(results)
        except Exception as exc:
            if item.future is not None and not item.future.done():
                item.future.set_exception(exc)
            raise
        finally:
            elapsed = time.perf_counter() - start
            self.metrics.observe_latency_seconds(event.event_type.value, elapsed)

    async def _process_tool_exec_item(
        self, partition_id: str, item: _ToolExecWorkItem
    ) -> None:
        try:
            state = self.pipeline.get_or_create_session(item.call_id)
            decision, result = self.gateway.execute(
                item.request, state, turn_id=item.turn_id, seq_num=item.seq_num
            )
            if not decision.allowed:
                # Audit the blocked pre-execution request via standard event pipeline
                req_event = CallEvent(
                    call_id=item.call_id,
                    turn_id=item.turn_id,
                    seq_num=item.seq_num,
                    event_type=EventType.TOOL_CALL_REQUEST,
                    timestamp_ms=item.timestamp_ms,
                    payload=item.request,
                )
                await self._process_event_item(
                    partition_id, _EventWorkItem(event=req_event, future=None)
                )
            else:
                res_event = CallEvent(
                    call_id=item.call_id,
                    turn_id=item.turn_id,
                    seq_num=item.seq_num,
                    event_type=EventType.TOOL_CALL_RESULT,
                    timestamp_ms=item.timestamp_ms,
                    payload=result,
                )
                await self._process_event_item(
                    partition_id, _EventWorkItem(event=res_event, future=None)
                )

            if not item.future.done():
                item.future.set_result((decision, result))
        except Exception as exc:
            if not item.future.done():
                item.future.set_exception(exc)
            raise

    async def get_call_risk(self, call_id: str) -> CallRiskReport | None:
        """Fetch latest CallRiskReport for call_id."""
        return await self.repo.get_call_risk_report(call_id)

    async def get_call_audit(self, call_id: str) -> list[AuditRecord]:
        """Fetch sanitized audit records for call_id."""
        return await self.repo.get_records_by_call(call_id)

    async def verify_audit_chains(
        self, partition_id: str | None = None
    ) -> dict[str, ChainVerificationResult]:
        """Verify SHA-256 chain integrity for one or all partitions."""
        if partition_id is not None:
            return {partition_id: await self.repo.verify_partition_chain(partition_id)}
        return await self.repo.verify_all_chains()

    def list_alerts(self, limit: int = 100) -> list[AlertRecord]:
        """Return recent redacted safety alerts."""
        return self.alerts.list_recent(limit=limit)

    async def get_dashboard_aggregates(
        self,
        start_ms: int | None = None,
        end_ms: int | None = None,
    ) -> DashboardAggregates:
        """Return SQL-aggregated dashboard KPIs and distributions."""
        return await self.repo.get_dashboard_aggregates(
            start_ms=start_ms, end_ms=end_ms
        )

    async def list_call_summaries(
        self,
        *,
        start_ms: int | None = None,
        end_ms: int | None = None,
        risk_tier: Severity | None = None,
        limit: int = 50,
    ) -> list[CallSummaryRecord]:
        """Return sanitized call summaries for the dashboard."""
        return await self.repo.list_call_summaries(
            start_ms=start_ms,
            end_ms=end_ms,
            risk_tier=risk_tier,
            limit=limit,
        )
