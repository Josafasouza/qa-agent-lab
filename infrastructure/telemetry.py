from __future__ import annotations

from collections import defaultdict
import threading

from domain.enums import (
    AutonomyLevel,
    ExecutionEnvironment,
    HitlDecisionAction,
    IsoMti,
    PaymentChannel,
    PipelineStatus,
    TriageClassification,
    UserRole,
)

try:
    from prometheus_client import (
        CONTENT_TYPE_LATEST,
        CollectorRegistry,
        Counter,
        Histogram,
        generate_latest,
    )

    _PROMETHEUS_AVAILABLE = True
except ImportError:
    _PROMETHEUS_AVAILABLE = False
    CONTENT_TYPE_LATEST = "text/plain; version=0.0.4; charset=utf-8"


class PrometheusTelemetryAdapter:
    """Isolated-registry Prometheus adapter safe for repeated instantiation in unit tests."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._fallback_counters: dict[str, float] = defaultdict(float)

        if _PROMETHEUS_AVAILABLE:
            self._registry = CollectorRegistry()
            self._pipeline_runs = Counter(
                "qa_pipeline_runs_total",
                "Total QA agent pipeline executions",
                labelnames=("channel", "environment", "autonomy_level", "status"),
                registry=self._registry,
            )
            self._hitl_decisions = Counter(
                "qa_hitl_decisions_total",
                "Total HITL gate decisions by action and role",
                labelnames=("decision", "role"),
                registry=self._registry,
            )
            self._security_events = Counter(
                "qa_security_events_total",
                "Total PII/PCI redaction and Prompt Injection security events",
                labelnames=("event_type", "engine"),
                registry=self._registry,
            )
            self._iso_payloads = Counter(
                "qa_iso_payloads_total",
                "Total deterministic ISO 8583 payloads built",
                labelnames=("channel", "mti"),
                registry=self._registry,
            )
            self._channel_executions = Counter(
                "qa_channel_executions_total",
                "Total simulated ATM/POS/PDV channel executions",
                labelnames=("channel", "de39", "triage"),
                registry=self._registry,
            )
            self._step_duration = Histogram(
                "qa_pipeline_step_duration_seconds",
                "Duration of individual QA pipeline stages in seconds",
                labelnames=("step",),
                buckets=(0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0),
                registry=self._registry,
            )
            self._finops_tokens = Counter(
                "qa_finops_tokens_total",
                "Simulated or observed LLM tokens consumed",
                labelnames=("mode", "cache_status"),
                registry=self._registry,
            )
            self._finops_cost_usd = Counter(
                "qa_finops_estimated_cost_usd_total",
                "Simulated or observed estimated LLM cost in USD",
                labelnames=("mode",),
                registry=self._registry,
            )
        else:
            self._registry = None

    def record_pipeline_run(
        self,
        *,
        channel: str,
        environment: ExecutionEnvironment,
        autonomy_level: AutonomyLevel,
        status: PipelineStatus,
    ) -> None:
        if _PROMETHEUS_AVAILABLE:
            self._pipeline_runs.labels(
                channel=channel,
                environment=environment.value,
                autonomy_level=autonomy_level.value,
                status=status.value,
            ).inc()
            return
        with self._lock:
            key = (
                f'qa_pipeline_runs_total{{channel="{channel}",environment="{environment.value}",'
                f'autonomy_level="{autonomy_level.value}",status="{status.value}"}}'
            )
            self._fallback_counters[key] += 1.0

    def record_hitl_decision(self, *, decision: HitlDecisionAction, role: UserRole) -> None:
        if _PROMETHEUS_AVAILABLE:
            self._hitl_decisions.labels(decision=decision.value, role=role.value).inc()
            return
        with self._lock:
            key = f'qa_hitl_decisions_total{{decision="{decision.value}",role="{role.value}"}}'
            self._fallback_counters[key] += 1.0

    def record_security_event(self, *, event_type: str, engine: str) -> None:
        if _PROMETHEUS_AVAILABLE:
            self._security_events.labels(event_type=event_type, engine=engine).inc()
            return
        with self._lock:
            key = f'qa_security_events_total{{event_type="{event_type}",engine="{engine}"}}'
            self._fallback_counters[key] += 1.0

    def record_iso_payload(self, *, channel: PaymentChannel, mti: IsoMti) -> None:
        if _PROMETHEUS_AVAILABLE:
            self._iso_payloads.labels(channel=channel.value, mti=mti.value).inc()
            return
        with self._lock:
            key = f'qa_iso_payloads_total{{channel="{channel.value}",mti="{mti.value}"}}'
            self._fallback_counters[key] += 1.0

    def record_channel_execution(
        self,
        *,
        channel: PaymentChannel,
        de39: str,
        triage: TriageClassification,
    ) -> None:
        if _PROMETHEUS_AVAILABLE:
            self._channel_executions.labels(
                channel=channel.value,
                de39=de39,
                triage=triage.value,
            ).inc()
            return
        with self._lock:
            key = (
                f'qa_channel_executions_total{{channel="{channel.value}",'
                f'de39="{de39}",triage="{triage.value}"}}'
            )
            self._fallback_counters[key] += 1.0

    def observe_step_duration(self, *, step: str, duration_seconds: float) -> None:
        safe_duration = max(0.0, float(duration_seconds))
        if _PROMETHEUS_AVAILABLE:
            self._step_duration.labels(step=step).observe(safe_duration)
            return
        with self._lock:
            self._fallback_counters[f'qa_pipeline_step_duration_seconds_sum{{step="{step}"}}'] += safe_duration
            self._fallback_counters[f'qa_pipeline_step_duration_seconds_count{{step="{step}"}}'] += 1.0

    def record_finops_usage(
        self,
        *,
        mode: str,
        tokens: int,
        cache_hit: bool,
        estimated_cost_usd: float,
    ) -> None:
        cache_status = "hit" if cache_hit else "miss"
        safe_tokens = max(0, int(tokens))
        safe_cost = max(0.0, float(estimated_cost_usd))
        if _PROMETHEUS_AVAILABLE:
            self._finops_tokens.labels(mode=mode, cache_status=cache_status).inc(safe_tokens)
            self._finops_cost_usd.labels(mode=mode).inc(safe_cost)
            return
        with self._lock:
            self._fallback_counters[
                f'qa_finops_tokens_total{{mode="{mode}",cache_status="{cache_status}"}}'
            ] += float(safe_tokens)
            self._fallback_counters[
                f'qa_finops_estimated_cost_usd_total{{mode="{mode}"}}'
            ] += safe_cost

    def render_metrics(self) -> tuple[bytes, str]:
        if _PROMETHEUS_AVAILABLE and self._registry is not None:
            return generate_latest(self._registry), CONTENT_TYPE_LATEST
        header_lines = [
            "# HELP qa_pipeline_runs_total Total QA agent pipeline executions",
            "# TYPE qa_pipeline_runs_total counter",
            "# HELP qa_hitl_decisions_total Total HITL gate decisions by action and role",
            "# TYPE qa_hitl_decisions_total counter",
            "# HELP qa_security_events_total Total PII/PCI redaction and Prompt Injection security events",
            "# TYPE qa_security_events_total counter",
            "# HELP qa_iso_payloads_total Total deterministic ISO 8583 payloads built",
            "# TYPE qa_iso_payloads_total counter",
            "# HELP qa_channel_executions_total Total simulated ATM/POS/PDV channel executions",
            "# TYPE qa_channel_executions_total counter",
            "# HELP qa_pipeline_step_duration_seconds Duration of individual QA pipeline stages in seconds",
            "# TYPE qa_pipeline_step_duration_seconds histogram",
            "# HELP qa_finops_tokens_total Simulated or observed LLM tokens consumed",
            "# TYPE qa_finops_tokens_total counter",
            "# HELP qa_finops_estimated_cost_usd_total Simulated or observed estimated LLM cost in USD",
            "# TYPE qa_finops_estimated_cost_usd_total counter",
        ]
        with self._lock:
            metric_lines = [
                f"{metric} {value}" for metric, value in sorted(self._fallback_counters.items())
            ]
        payload = ("\n".join([*header_lines, *metric_lines]) + "\n").encode("utf-8")
        return payload, CONTENT_TYPE_LATEST
