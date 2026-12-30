from __future__ import annotations

from typing import Any, Protocol

from domain.entities import (
    AuditEvent,
    AuditVerificationResult,
    ChannelExecutionResult,
    InterpretedRequirement,
    Iso8583Message,
    KnowledgeChunk,
    PipelineCheckpoint,
    SanitizationResult,
)
from domain.enums import (
    AutonomyLevel,
    ExecutionEnvironment,
    FailureScenario,
    HitlDecisionAction,
    IsoMti,
    PaymentChannel,
    PipelineStatus,
    TriageClassification,
    UserRole,
)


class AtomicStanGeneratorPort(Protocol):
    def next_stan(self, terminal_id: str) -> str:
        """Generate the next atomic 6-digit DE11 STAN for a terminal."""


class CheckpointStorePort(Protocol):
    def save(self, checkpoint: PipelineCheckpoint) -> None:
        """Persist or update a pipeline checkpoint."""

    def get(self, thread_id: str) -> PipelineCheckpoint | None:
        """Retrieve a checkpoint by thread identifier."""

    def list_recent(self, limit: int = 50) -> list[PipelineCheckpoint]:
        """List recent checkpoints ordered by latest update."""

    def health_check(self) -> bool:
        """Verify storage backend connectivity."""


class KnowledgeRetrieverPort(Protocol):
    def search(self, query: str, top_k: int = 4) -> list[KnowledgeChunk]:
        """Retrieve relevant knowledge base chunks for a query."""

    def document_count(self) -> int:
        """Return total indexed chunks in the local knowledge base."""


class RequirementInterpreterPort(Protocol):
    def interpret(
        self,
        sanitized_text: str,
        retrieved_chunks: list[KnowledgeChunk],
        channel_hint: PaymentChannel | None = None,
    ) -> InterpretedRequirement:
        """Translate a sanitized requirement into a structured QA schema with BDD scenarios."""


class DataSanitizerPort(Protocol):
    def sanitize(self, text: str) -> SanitizationResult:
        """Mask PII/PCI data and inspect text for prompt injection attempts."""


class AuditLoggerPort(Protocol):
    def append(
        self,
        *,
        event_type: str,
        actor_id: str,
        actor_role: str,
        payload: dict[str, Any],
        thread_id: str | None = None,
    ) -> AuditEvent:
        """Append an immutable HMAC-chained audit event."""

    def list_events(self, limit: int = 100) -> list[AuditEvent]:
        """List recent audit events."""

    def verify_chain(self) -> AuditVerificationResult:
        """Validate HMAC signatures and hash-chain integrity across all stored events."""

    def run_tamper_demo(self) -> dict[str, Any]:
        """Run an isolated temporary-database tamper detection demonstration."""


class ChannelSimulatorPort(Protocol):
    def execute(
        self,
        *,
        message: Iso8583Message,
        channel: PaymentChannel,
        failure_scenario: FailureScenario,
    ) -> ChannelExecutionResult:
        """Simulate transaction dispatch on ATM, POS, or PDV and return triage classification."""


class TelemetryPort(Protocol):
    def record_pipeline_run(
        self,
        *,
        channel: str,
        environment: ExecutionEnvironment,
        autonomy_level: AutonomyLevel,
        status: PipelineStatus,
    ) -> None: ...

    def record_hitl_decision(self, *, decision: HitlDecisionAction, role: UserRole) -> None: ...

    def record_security_event(self, *, event_type: str, engine: str) -> None: ...

    def record_iso_payload(self, *, channel: PaymentChannel, mti: IsoMti) -> None: ...

    def record_channel_execution(
        self,
        *,
        channel: PaymentChannel,
        de39: str,
        triage: TriageClassification,
    ) -> None: ...

    def observe_step_duration(self, *, step: str, duration_seconds: float) -> None: ...

    def record_finops_usage(
        self,
        *,
        mode: str,
        tokens: int,
        cache_hit: bool,
        estimated_cost_usd: float,
    ) -> None: ...

    def render_metrics(self) -> tuple[bytes, str]: ...
