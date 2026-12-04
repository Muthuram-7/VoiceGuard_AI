"""Prometheus-compatible metrics with low-cardinality labels."""

from collections import deque

from prometheus_client import (
    CONTENT_TYPE_LATEST,
    CollectorRegistry,
    Counter,
    Gauge,
    Histogram,
    generate_latest,
)


class VoiceGuardMetrics:
    """Isolated Prometheus metrics registry avoiding high-cardinality call_id labels."""

    def __init__(self, registry: CollectorRegistry | None = None) -> None:
        self.registry = registry or CollectorRegistry()
        self._latency_samples_ms: deque[float] = deque(maxlen=2000)

        self.events_received_total = Counter(
            "voiceguard_events_received_total",
            "Total telemetry events received at ingestion.",
            labelnames=["event_type"],
            registry=self.registry,
        )
        self.events_processed_total = Counter(
            "voiceguard_events_processed_total",
            "Total telemetry events verified by workers.",
            labelnames=["event_type", "decision"],
            registry=self.registry,
        )
        self.events_duplicate_total = Counter(
            "voiceguard_events_duplicate_total",
            "Total duplicate events deduplicated by idempotency key.",
            registry=self.registry,
        )
        self.events_rejected_total = Counter(
            "voiceguard_events_rejected_total",
            "Total events rejected at ingestion boundary.",
            labelnames=["reason"],
            registry=self.registry,
        )
        self.violations_total = Counter(
            "voiceguard_violations_total",
            "Total safety and invariant violations detected.",
            labelnames=["category", "severity", "stage"],
            registry=self.registry,
        )
        self.blocked_tool_calls_total = Counter(
            "voiceguard_blocked_tool_calls_total",
            "Total banking tool calls blocked by authorization or post-exec detection.",
            labelnames=["tool_name", "stage"],
            registry=self.registry,
        )
        self.queue_depth = Gauge(
            "voiceguard_queue_depth",
            "Current number of queued events per worker partition.",
            labelnames=["partition"],
            registry=self.registry,
        )
        self.processing_failures_total = Counter(
            "voiceguard_processing_failures_total",
            "Total unexpected worker or persistence failures.",
            labelnames=["stage"],
            registry=self.registry,
        )
        self.alerts_emitted_total = Counter(
            "voiceguard_alerts_emitted_total",
            "Total deduplicated safety alerts emitted.",
            labelnames=["severity"],
            registry=self.registry,
        )
        self.processing_latency_seconds = Histogram(
            "voiceguard_processing_latency_seconds",
            "End-to-end worker verification and persistence latency.",
            labelnames=["event_type"],
            buckets=(0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0),
            registry=self.registry,
        )

    def observe_latency_seconds(self, event_type: str, elapsed_seconds: float) -> None:
        """Record latency in Prometheus histogram and bounded sample window."""
        self.processing_latency_seconds.labels(event_type=event_type).observe(
            elapsed_seconds
        )
        self._latency_samples_ms.append(elapsed_seconds * 1000.0)

    def get_latency_percentiles_ms(self) -> dict[str, float | int | None]:
        """Compute empirical p50, p95, p99 in ms from actual observed samples."""
        samples = sorted(self._latency_samples_ms)
        count = len(samples)
        if count == 0:
            return {"sample_count": 0, "p50": None, "p95": None, "p99": None}

        def _pct(p: float) -> float:
            idx = min(count - 1, max(0, int((count - 1) * p)))
            return round(samples[idx], 3)

        return {
            "sample_count": count,
            "p50": _pct(0.50),
            "p95": _pct(0.95),
            "p99": _pct(0.99),
        }

    def render_prometheus(self) -> tuple[bytes, str]:
        """Render Prometheus exposition payload and content-type header."""
        return generate_latest(self.registry), CONTENT_TYPE_LATEST
